// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Checks that the sandbox for the operator's own agents works on this
//! computer, before any agent is started (ADR-0043).
//!
//! Each step really runs: the programs are looked for, a sandbox is started
//! with a trivial command in it, and a second one is given its own network
//! with pasta and reads its own routing table. Nothing contacts the internet,
//! and nothing changes a system setting: a step that fails says what failed
//! and what the operator can do, in plain words.

use std::{path::Path, process::Stdio, time::Duration};

/// Where one step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxStepState {
    Passed,
    Failed,
    /// An earlier step failed, so this one could not be tried.
    NotRun,
}

/// One step of the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStep {
    pub label: String,
    pub state: SandboxStepState,
    /// What happened, when it failed.
    pub detail: Option<String>,
    /// What the operator can do about it.
    pub fix: Option<String>,
}

use crate::sandbox::{BWRAP, PASTA, SandboxError};

const BWRAP_STEP: &str = "bubblewrap is installed";
const PASTA_STEP: &str = "pasta is installed";
const SANDBOX_STEP: &str = "A sandbox starts";
const NETWORK_STEP: &str = "The sandbox gets its own network";

fn step(label: &str, state: SandboxStepState) -> SandboxStep {
    SandboxStep {
        label: label.to_owned(),
        state,
        detail: None,
        fix: None,
    }
}

fn failed(label: &str, detail: String, fix: String) -> SandboxStep {
    SandboxStep {
        label: label.to_owned(),
        state: SandboxStepState::Failed,
        detail: Some(detail),
        fix: Some(fix),
    }
}

/// Runs the check. `scratch` is an empty folder Aegis owns, used for pasta's
/// process id file and emptied afterwards.
pub async fn check(scratch: &Path) -> Vec<SandboxStep> {
    let mut steps = Vec::new();
    let bwrap = Path::new(BWRAP).is_file();
    steps.push(if bwrap {
        step(BWRAP_STEP, SandboxStepState::Passed)
    } else {
        failed(
            BWRAP_STEP,
            format!("{BWRAP} is missing."),
            "Install it with: sudo apt install bubblewrap".to_owned(),
        )
    });
    let pasta = Path::new(PASTA).is_file();
    steps.push(if pasta {
        step(PASTA_STEP, SandboxStepState::Passed)
    } else {
        failed(
            PASTA_STEP,
            format!("{PASTA} is missing."),
            "Install it with: sudo apt install passt".to_owned(),
        )
    });
    if !bwrap {
        steps.push(step(SANDBOX_STEP, SandboxStepState::NotRun));
        steps.push(step(NETWORK_STEP, SandboxStepState::NotRun));
        return steps;
    }
    let started = match crate::sandbox::sandbox_runs().await {
        Ok(()) => {
            steps.push(step(SANDBOX_STEP, SandboxStepState::Passed));
            true
        }
        Err(said) => {
            steps.push(failed(SANDBOX_STEP, said, namespace_fix(&Settings::read())));
            false
        }
    };
    if !started || !pasta {
        steps.push(step(NETWORK_STEP, SandboxStepState::NotRun));
        return steps;
    }
    steps.push(match own_network(scratch).await {
        Ok(()) => step(NETWORK_STEP, SandboxStepState::Passed),
        Err(said) => failed(
            NETWORK_STEP,
            said,
            "Update passt with: sudo apt install --only-upgrade passt. Until pasta works here, Aegis does not start agents."
                .to_owned(),
        ),
    });
    let _ = crate::sandbox::wipe(scratch);
    steps
}

/// The kernel settings that decide whether programs may make user
/// namespaces, as read from `/proc/sys`. Absent where the kernel has none.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    userns_clone: Option<String>,
    apparmor_restrict: Option<String>,
    max_user_namespaces: Option<String>,
}

impl Settings {
    fn read() -> Self {
        let get = |path: &str| {
            std::fs::read_to_string(path)
                .ok()
                .map(|v| v.trim().to_owned())
        };
        Self {
            userns_clone: get("/proc/sys/kernel/unprivileged_userns_clone"),
            apparmor_restrict: get("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
            max_user_namespaces: get("/proc/sys/user/max_user_namespaces"),
        }
    }
}

/// An AppArmor profile that lets bubblewrap make user namespaces where
/// AppArmor restricts them (Ubuntu 24.04 and later). Any program can still
/// get one by running bubblewrap, so it is narrower than lifting the
/// restriction, not bubblewrap-only.
pub const BWRAP_PROFILE: &str = "abi <abi/4.0>, include <tunables/global> profile bwrap /usr/bin/bwrap flags=(unconfined) { userns, include if exists <local/bwrap> }";

/// What the operator can do when the sandbox cannot start, from the setting
/// that stops it. Aegis only says; it never changes a setting.
pub(crate) fn namespace_fix(settings: &Settings) -> String {
    let keep = "These are system security settings; Aegis does not change them. To keep a change after a restart, put the same setting in a file under /etc/sysctl.d/.";
    if settings.userns_clone.as_deref() == Some("0") {
        return format!(
            "This kernel does not let programs make user namespaces (kernel.unprivileged_userns_clone is 0). To allow it, run: sudo sysctl -w kernel.unprivileged_userns_clone=1. {keep}"
        );
    }
    if settings.max_user_namespaces.as_deref() == Some("0") {
        return format!(
            "User namespaces are switched off (user.max_user_namespaces is 0). To allow them, run: sudo sysctl -w user.max_user_namespaces=15000. {keep}"
        );
    }
    if settings.apparmor_restrict.as_deref() == Some("1") {
        return format!(
            "AppArmor stops programs from making user namespaces (kernel.apparmor_restrict_unprivileged_userns is 1). The narrower fix is an AppArmor profile for bubblewrap: put these lines in a file /etc/apparmor.d/bwrap, then run sudo apparmor_parser -r /etc/apparmor.d/bwrap. {BWRAP_PROFILE} Any program can still get a user namespace by running bubblewrap, so this is narrower than turning the restriction off, not limited to bubblewrap's own use. Turning the restriction off instead (sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0) removes this protection for every program on this computer, not only bubblewrap. {keep}"
        );
    }
    "bubblewrap could not start a sandbox here for the reason shown. Check that it is the version from your distribution (sudo apt install --reinstall bubblewrap). Aegis does not start agents without the sandbox."
        .to_owned()
}

/// Starts a sandbox held until pasta has given it its own network, as an
/// agent's is, and has it print its own routing table: a default route
/// shows that pasta set the network up.
async fn own_network(scratch: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(scratch)
        .map_err(|e| format!("Aegis could not make its check folder: {e}"))?;
    let (hold, release) = crate::sandbox::hold_pipe().map_err(|e| e.to_string())?;
    let mut argv: Vec<std::ffi::OsString> = crate::sandbox::check_base()
        .into_iter()
        .map(Into::into)
        .collect();
    argv.push("--block-fd".into());
    argv.push(std::os::fd::AsRawFd::as_raw_fd(&hold).to_string().into());
    argv.extend(["/usr/bin/cat", "/proc/net/route"].map(Into::into));
    let (child, pasta) = crate::sandbox::run_held(
        argv,
        Vec::new(),
        hold,
        release,
        &scratch.join("pasta.pid"),
        Stdio::piped(),
    )
    .await
    .map_err(|e| match e {
        SandboxError::NetworkFailed(said) => format!("pasta: {said}"),
        other => other.to_string(),
    })?;
    let out = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output()).await;
    crate::sandbox::end_network(pasta);
    let out = match out {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(format!("The sandbox could not be read: {e}")),
        Err(_) => return Err("The sandbox did not finish within 10 seconds.".to_owned()),
    };
    if has_default_route(&String::from_utf8_lossy(&out.stdout)) {
        Ok(())
    } else {
        Err("pasta started, but the sandbox has no route out.".to_owned())
    }
}

/// Whether `/proc/net/route` text holds a default route.
pub(crate) fn has_default_route(table: &str) -> bool {
    table
        .lines()
        .skip(1)
        .any(|line| line.split_whitespace().nth(1) == Some("00000000"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kernel_setting_gets_its_own_fix() {
        let off = Settings {
            userns_clone: Some("0".into()),
            ..Settings::default()
        };
        assert!(namespace_fix(&off).contains("sysctl -w kernel.unprivileged_userns_clone=1"));
        let apparmor = Settings {
            apparmor_restrict: Some("1".into()),
            ..Settings::default()
        };
        // The narrow fix comes first; the setting that affects every program
        // comes second and says so (review C-1).
        let text = namespace_fix(&apparmor);
        let profile = text.find("/etc/apparmor.d/bwrap").unwrap();
        let sysctl = text
            .find("apparmor_restrict_unprivileged_userns=0")
            .unwrap();
        assert!(profile < sysctl, "{text}");
        assert!(text.contains("profile bwrap /usr/bin/bwrap") && text.contains("userns,"));
        assert!(
            text.contains("for every program on this computer"),
            "{text}"
        );
        let none = Settings {
            max_user_namespaces: Some("0".into()),
            ..Settings::default()
        };
        assert!(namespace_fix(&none).contains("user.max_user_namespaces"));
        for s in [off, apparmor, none] {
            assert!(namespace_fix(&s).contains("Aegis does not change them"));
        }
        assert!(namespace_fix(&Settings::default()).contains("reinstall bubblewrap"));
    }

    #[test]
    fn a_default_route_is_found_in_the_routing_table() {
        let table = "Iface\tDestination\tGateway\tFlags\n\
                     eth0\t00000000\t0102000A\t0003\n";
        assert!(has_default_route(table));
        assert!(!has_default_route("Iface\tDestination\n"));
        assert!(!has_default_route(
            "Iface\tDestination\nlo\t0000007F\t00000000\n"
        ));
    }

    #[tokio::test]
    async fn the_check_runs_here() {
        // Where bubblewrap and pasta are installed, every step must pass;
        // where they are not, the check says which and runs nothing after.
        let dir = tempfile::tempdir().unwrap();
        let steps = check(&dir.path().join("check")).await;
        assert_eq!(steps.len(), 4);
        let installed = Path::new(BWRAP).is_file() && Path::new(PASTA).is_file();
        if installed {
            for s in &steps {
                assert_eq!(s.state, SandboxStepState::Passed, "{s:?}");
            }
        } else {
            assert!(steps.iter().any(|s| s.state == SandboxStepState::Failed));
            for s in steps.iter().filter(|s| s.state == SandboxStepState::Failed) {
                assert!(
                    s.fix
                        .as_deref()
                        .is_some_and(|f| f.contains("sudo apt install"))
                );
            }
        }
        assert!(!dir.path().join("check").exists(), "its folder is emptied");
    }
}
