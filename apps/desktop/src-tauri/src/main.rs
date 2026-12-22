// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Aegis desktop shell. Commands are thin calls into `aegis-core`.

mod agent_socket;
mod commands;
mod file_dialog;
mod logging;
mod renderer;

use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use aegis_core::Aegis;
use aegis_model::{AppInfo, BridgeState, BridgeStatus};
use tauri::{AppHandle, Manager, RunEvent, State, WindowEvent};

/// The agent channel as it started: either the live sockets (for agents
/// started outside Aegis, and for the ones Aelo hosts) or the reason why not,
/// and the tasks that accept connections.
#[derive(Debug)]
struct AgentChannel {
    state: Mutex<Result<[agent_socket::SocketGuard; 2], String>>,
    tasks: Mutex<Vec<tauri::async_runtime::JoinHandle<()>>>,
}

impl AgentChannel {
    fn disabled(reason: String) -> Self {
        Self {
            state: Mutex::new(Err(reason)),
            tasks: Mutex::default(),
        }
    }

    /// Stops accepting and removes the socket files.
    fn close(&self) {
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.is_ok() {
            // Dropping the guards removes the socket files.
            *state = Err("shutting down".to_owned());
            tracing::info!("agent socket closed and removed");
        }
    }
}

/// Shutdown runs once, whichever way the app is asked to end.
#[derive(Debug)]
struct Lifecycle {
    done: AtomicBool,
    log: logging::Tee,
}

/// The most a shutdown waits for the engine before the process exits anyway.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(8);

#[tauri::command]
fn app_info() -> AppInfo {
    aegis_core::app_info()
}

/// Quits the app (Ctrl+Q), after the same orderly shutdown as closing the
/// window.
#[tauri::command]
async fn app_quit(app: AppHandle) {
    tracing::info!(reason = "quit from the keyboard", "quit requested");
    shutdown(&app, "quit").await;
    app.exit(0);
}

#[tauri::command]
fn agent_bridge_status(channel: State<'_, AgentChannel>) -> BridgeStatus {
    let disabled = |detail: &str| BridgeStatus {
        state: BridgeState::Disabled,
        detail: Some(detail.to_owned()),
    };
    match channel.state.lock().as_deref() {
        Ok(Ok(guards)) if guards.iter().all(agent_socket::SocketGuard::is_present) => {
            BridgeStatus {
                state: BridgeState::Listening,
                detail: None,
            }
        }
        Ok(Ok(_)) => disabled("the agent socket was removed; restart Aegis"),
        Ok(Err(reason)) => disabled(reason),
        Err(_) => disabled("internal error"),
    }
}

/// The `aegis-mcp` bridge program, by absolute path: beside this program (a
/// development build), or where the package installs it.
fn aegis_mcp_program() -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("aegis-mcp")));
    beside
        .into_iter()
        .chain([std::path::PathBuf::from("/usr/bin/aegis-mcp")])
        .find(|p| {
            p.is_absolute()
                && std::fs::metadata(p)
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// A failure here disables the agent channel only; the app stays usable.
fn start_agent_channel(aegis: Aegis) -> AgentChannel {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    let open = |runtime_dir: Option<&std::ffi::OsStr>, audience| {
        let (listener, guard) = agent_socket::bind(runtime_dir)?;
        let listener = tauri::async_runtime::block_on(async { agent_socket::register(listener) })?;
        let serving = agent_socket::run(listener, aegis.clone(), audience);
        Ok::<_, agent_socket::StartError>((guard, tauri::async_runtime::spawn(serving)))
    };
    let started =
        open(runtime_dir.as_deref(), agent_socket::Audience::Outside).and_then(|outside| {
            // The agents Aelo hosts are shown a socket of their own, by way of
            // aegis-mcp started inside their sandbox (ADR-0043, review G-1).
            let runtime = agent_socket::hosted_runtime(runtime_dir.as_deref())?;
            let hosted = open(Some(runtime.as_os_str()), agent_socket::Audience::Hosted)?;
            if let (Some(socket_dir), Some(mcp)) = (
                aegis_ipc::socket_dir(Some(runtime.as_os_str())),
                aegis_mcp_program(),
            ) {
                aegis.set_agent_bridge(mcp, runtime.into_os_string(), socket_dir);
            }
            Ok((outside, hosted))
        });
    match started {
        Ok(((outside, task), (hosted, hosted_task))) => {
            tracing::info!("agent socket listening");
            AgentChannel {
                state: Mutex::new(Ok([outside, hosted])),
                tasks: Mutex::new(vec![task, hosted_task]),
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "agent channel disabled");
            AgentChannel::disabled(e.to_string())
        }
    }
}

/// Orderly shutdown: the agent socket first, so no client connects to a
/// closing app, then the engine (jobs cancelled, held messages passed on,
/// the proxy stopped and its recording finished), then the log flushed.
async fn shutdown(app: &AppHandle, why: &'static str) {
    let Some(life) = app.try_state::<Lifecycle>() else {
        return;
    };
    if life.done.swap(true, Ordering::SeqCst) {
        return;
    }
    tracing::info!(reason = why, "shutting down");
    if let Some(channel) = app.try_state::<AgentChannel>() {
        channel.close();
    }
    if let Some(aegis) = app.try_state::<Aegis>() {
        let aegis = aegis.inner().clone();
        if tokio::time::timeout(SHUTDOWN_LIMIT, aegis.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("the engine did not stop in time; exiting anyway");
        }
    }
    tracing::info!("shutdown complete");
    logging::sync(&life.log);
}

/// For event handlers on the main thread, outside the async runtime.
fn shutdown_blocking(app: &AppHandle, why: &'static str) {
    tauri::async_runtime::block_on(shutdown(app, why));
}

/// Ends the app on SIGTERM, SIGINT or SIGHUP the same way as closing it, so a
/// session logout or `kill` also removes the socket and stops the proxy.
fn handle_signals(app: AppHandle) {
    use tokio::signal::unix::{SignalKind, signal};
    tauri::async_runtime::spawn(async move {
        let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        ) else {
            tracing::warn!("signal handlers could not be installed");
            return;
        };
        let name = tokio::select! {
            _ = term.recv() => "SIGTERM",
            _ = int.recv() => "SIGINT",
            _ = hup.recv() => "SIGHUP",
        };
        tracing::info!(signal = name, "signal received");
        shutdown(&app, "signal").await;
        app.exit(0);
    });
}

/// `$XDG_DATA_HOME/aegis`, or `~/.local/share/aegis`.
fn data_dir() -> Option<PathBuf> {
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/share")))
        .map(|base| base.join("aegis"))
}

const HELP: &str = "\
Aegis: local-first web security testing workbench.

Usage: aegis-desktop [OPTION]

With no option, opens the Aegis window.

Options:
  -h, --help       Print this help and exit.
  -V, --version    Print the version and exit.

Files:
  data   $XDG_DATA_HOME/aegis (default ~/.local/share/aegis)
  log    $XDG_STATE_HOME/aegis/logs/aegis.log (default ~/.local/state/aegis/logs)

Agents (Claude Code, Antigravity, any MCP client) connect through aegis-mcp
while this window is open.
";

/// What the command line asks for, decided before any window or engine.
#[derive(Debug, PartialEq, Eq)]
enum Cli {
    Run,
    Help,
    Version,
    Unknown(String),
}

fn parse_cli(mut args: impl Iterator<Item = std::ffi::OsString>) -> Cli {
    match args.next() {
        None => Cli::Run,
        Some(arg) => match arg.to_str() {
            Some("-h" | "--help") => Cli::Help,
            Some("-V" | "--version") => Cli::Version,
            _ => Cli::Unknown(arg.to_string_lossy().into_owned()),
        },
    }
}

/// Writes a command-line answer; a closed pipe is not an error worth more.
fn say(out: &mut impl std::io::Write, text: &str, code: ExitCode) -> ExitCode {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => code,
        Err(_) => ExitCode::FAILURE,
    }
}

fn init_logging() -> logging::Tee {
    let tee = logging::log_dir()
        .and_then(|dir| logging::open(&dir).ok())
        .unwrap_or_else(logging::stderr_only);
    tracing_subscriber::fmt()
        .with_writer(tee.clone())
        .with_ansi(false)
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    if !tee.has_file() {
        tracing::warn!("the log file could not be opened; logging to stderr only");
    }
    tee
}

fn main() -> ExitCode {
    match parse_cli(std::env::args_os().skip(1)) {
        Cli::Run => {}
        Cli::Help => return say(&mut std::io::stdout(), HELP, ExitCode::SUCCESS),
        Cli::Version => {
            let line = format!("aegis-desktop {}\n", env!("CARGO_PKG_VERSION"));
            return say(&mut std::io::stdout(), &line, ExitCode::SUCCESS);
        }
        Cli::Unknown(arg) => {
            let line =
                format!("aegis-desktop: unknown option '{arg}'\nTry 'aegis-desktop --help'.\n");
            return say(&mut std::io::stderr(), &line, ExitCode::from(2));
        }
    }
    // Before GTK, WebKit or any thread starts (see renderer.rs).
    renderer::choose();
    let log = init_logging();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        pid = std::process::id(),
        "Aegis starting"
    );
    // The process holds the unlocked CA key: keep other processes of the same
    // user from reading its memory through ptrace or a core dump.
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        tracing::warn!(error = %e, "could not mark the process non-dumpable");
    }

    let app = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            app_info,
            agent_bridge_status,
            commands::page_error,
            commands::project_list,
            commands::project_last_opened,
            commands::project_create,
            commands::project_open,
            commands::project_rename,
            commands::project_set_archived,
            commands::project_delete,
            commands::project_set_settings,
            commands::project_verify,
            commands::scope_add_rule,
            commands::scope_remove_rule,
            commands::scope_check,
            commands::ca_status,
            commands::ca_create,
            commands::ca_unlock,
            commands::ca_lock,
            commands::ca_delete,
            commands::proxy_status,
            commands::proxy_start,
            commands::proxy_stop,
            commands::intercept_set,
            commands::intercept_set_websockets,
            commands::intercept_list,
            commands::intercept_get,
            commands::intercept_decide,
            commands::history_query,
            commands::history_exchange,
            commands::history_annotate,
            commands::history_tags,
            commands::ws_messages,
            commands::history_export_save,
            commands::history_import_pick,
            app_quit,
            commands::project_export_archive,
            commands::project_import_archive,
            commands::scan_report_save,
            commands::project_summary,
            commands::window_theme,
            commands::window_zoom,
            commands::oob_settings,
            commands::oob_settings_set,
            commands::oob_payload_new,
            commands::oob_poll,
            commands::oob_interactions,
            commands::oob_clear,
            commands::upstream_settings,
            commands::upstream_proxy_save,
            commands::upstream_proxy_delete,
            commands::upstream_rules_set,
            commands::ws_replay_open,
            commands::ws_replay_send,
            commands::ws_replay_status,
            commands::ws_replay_close,
            commands::history_import,
            commands::history_export,
            commands::organizer_remove,
            commands::organizer_edit,
            commands::organizer_items,
            commands::organizer_add,
            commands::crawl_cancel,
            commands::crawl_progress,
            commands::crawl_run,
            commands::sequencer_cancel,
            commands::sequencer_run,
            commands::scan_report,
            commands::scan_cancel,
            commands::scan_pause,
            commands::scan_issue_dismiss,
            commands::scan_issue_mark_fixed,
            commands::scan_progress,
            commands::active_runs,
            commands::scan_issue_types,
            commands::scan_oob_state,
            commands::scan_active,
            commands::scan_clear,
            commands::scan_findings,
            commands::scan_occurrences,
            commands::scan_passive,
            commands::intruder_cancel,
            commands::intruder_run,
            commands::intruder_preview,
            commands::match_rules_test,
            commands::match_rules_set,
            commands::match_rules,
            commands::site_map,
            commands::env_list,
            commands::env_save,
            commands::env_delete,
            commands::env_set_active,
            commands::import_parse,
            commands::access_roles,
            commands::access_role_save,
            commands::access_role_delete,
            commands::access_run,
            commands::repeater_tabs,
            commands::repeater_save,
            commands::repeater_delete,
            commands::repeater_from_exchange,
            commands::repeater_send,
            commands::repeater_follow,
            commands::repeater_settings,
            commands::repeater_settings_set,
            commands::browser_status,
            commands::browser_open,
            commands::browser_remove_trust,
            commands::ai_settings_get,
            commands::ai_model_save,
            commands::ai_model_delete,
            commands::ai_set_active,
            commands::ai_models_discover,
            commands::ai_set_cloud_allowed,
            commands::ai_chat_get,
            commands::ai_chat_send,
            commands::ai_chat_clear,
            commands::ai_chat_cancel,
            commands::ai_references_describe,
            commands::ai_agent_stop,
            commands::ai_agent_sandbox_check,
            commands::ai_chat_watch,
            commands::ai_preview_exchange,
            commands::ai_action_decide,
            commands::agent_share,
            commands::agent_shared,
            commands::session_cookies,
            commands::session_cookie_save,
            commands::session_cookie_delete,
            commands::session_cookies_clear,
            commands::session_macros,
            commands::session_macro_save,
            commands::session_macro_delete,
            commands::session_macro_run,
            commands::session_macro_cancel,
            commands::session_rules,
            commands::session_rule_save,
            commands::session_rule_delete,
        ])
        .setup(move |app| {
            let aegis = data_dir().map_or_else(
                || Aegis::unavailable("no data directory: HOME is not set"),
                |dir| Aegis::open(&dir),
            );
            if aegis.data_folder_in_use() {
                // A second window on the same data would show errors on
                // every screen; it says once, plainly, why it can do nothing.
                tracing::warn!(
                    "another Aegis is already running with this data folder; \
                     switch to that window, or close it first"
                );
                app.manage(AgentChannel::disabled(
                    "another Aegis is already running with this data folder".to_owned(),
                ));
            } else {
                app.manage(start_agent_channel(aegis.clone()));
            }
            app.manage(aegis);
            app.manage(Lifecycle {
                done: AtomicBool::new(false),
                log: log.clone(),
            });
            handle_signals(app.handle().clone());
            tracing::info!("window ready");
            Ok(())
        })
        .build(tauri::generate_context!());

    match app {
        Ok(app) => {
            app.run(|handle, event| match event {
                RunEvent::WindowEvent {
                    label,
                    event: WindowEvent::CloseRequested { .. },
                    ..
                } if label == "main" => {
                    // Before GTK tears the window down, so a failure there
                    // cannot leave the socket or the proxy behind.
                    shutdown_blocking(handle, "window closed");
                }
                RunEvent::ExitRequested { .. } => shutdown_blocking(handle, "exit"),
                RunEvent::Exit => {
                    shutdown_blocking(handle, "exit");
                    tracing::info!("Aegis exited");
                }
                _ => {}
            });
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(error = %e, "Aegis could not start");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Cli {
        parse_cli(args.iter().map(std::ffi::OsString::from))
    }

    #[test]
    fn version_and_help_are_answered_without_a_window() {
        assert_eq!(cli(&[]), Cli::Run);
        assert_eq!(cli(&["--version"]), Cli::Version);
        assert_eq!(cli(&["-V"]), Cli::Version);
        assert_eq!(cli(&["--help"]), Cli::Help);
        assert_eq!(cli(&["-h"]), Cli::Help);
        assert_eq!(cli(&["--bogus"]), Cli::Unknown("--bogus".to_owned()));
        assert!(HELP.contains("--version") && HELP.contains("aegis.log"));
    }
}
