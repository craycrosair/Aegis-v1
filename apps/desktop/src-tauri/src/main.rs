// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Aegis desktop shell. Commands are thin calls into `aegis-core`.

mod agent_socket;
mod commands;
mod renderer;

use std::{path::PathBuf, process::ExitCode, sync::Mutex};

use aegis_core::Aegis;
use aegis_model::{AppInfo, BridgeState, BridgeStatus};
use tauri::{Manager, RunEvent, State};

/// The agent channel as it started: either a live socket or the reason why not.
#[derive(Debug)]
struct AgentChannel(Mutex<Result<agent_socket::SocketGuard, String>>);

#[tauri::command]
fn app_info() -> AppInfo {
    aegis_core::app_info()
}

#[tauri::command]
fn agent_bridge_status(channel: State<'_, AgentChannel>) -> BridgeStatus {
    let disabled = |detail: &str| BridgeStatus {
        state: BridgeState::Disabled,
        detail: Some(detail.to_owned()),
    };
    match channel.0.lock().as_deref() {
        Ok(Ok(guard)) if guard.is_present() => BridgeStatus {
            state: BridgeState::Listening,
            detail: None,
        },
        Ok(Ok(_)) => disabled("the agent socket was removed; restart Aegis"),
        Ok(Err(reason)) => disabled(reason),
        Err(_) => disabled("internal error"),
    }
}

/// A failure here disables the agent channel only; the app stays usable.
fn start_agent_channel(aegis: Aegis) -> AgentChannel {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    let started = agent_socket::bind(runtime_dir.as_deref()).and_then(|(listener, guard)| {
        let listener = tauri::async_runtime::block_on(async { agent_socket::register(listener) })?;
        tauri::async_runtime::spawn(agent_socket::run(listener, aegis));
        Ok(guard)
    });
    let state = started.map_err(|e| {
        tracing::warn!(error = %e, "agent channel disabled");
        e.to_string()
    });
    AgentChannel(Mutex::new(state))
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

fn main() -> ExitCode {
    // Before GTK, WebKit or any thread starts (see renderer.rs).
    renderer::choose();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .init();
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
            commands::crawl_run,
            commands::sequencer_cancel,
            commands::sequencer_run,
            commands::scan_report,
            commands::scan_cancel,
            commands::scan_pause,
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
        .setup(|app| {
            let aegis = data_dir().map_or_else(
                || Aegis::unavailable("no data directory: HOME is not set"),
                |dir| Aegis::open(&dir),
            );
            app.manage(start_agent_channel(aegis.clone()));
            app.manage(aegis);
            Ok(())
        })
        .build(tauri::generate_context!());

    match app {
        Ok(app) => {
            app.run(|handle, event| {
                if let RunEvent::Exit = event
                    && let Some(channel) = handle.try_state::<AgentChannel>()
                    && let Ok(mut state) = channel.0.lock()
                {
                    // Dropping the guard removes the socket file.
                    *state = Err("shutting down".to_owned());
                }
            });
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(error = %e, "Aegis could not start");
            ExitCode::FAILURE
        }
    }
}
