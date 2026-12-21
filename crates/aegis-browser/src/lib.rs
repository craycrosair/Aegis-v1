// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Dedicated browser profiles (ADR-0017). Aegis starts Firefox ESR and
//! Chromium with profiles of its own that send traffic to the Aegis proxy,
//! have QUIC switched off, and trust the Aegis CA. Nothing outside those
//! profiles is changed: not the system trust store, not the user's own
//! browser profiles, not their NSS database.
//!
//! Chromium on Linux reads extra trust only from `$HOME/.pki/nssdb`, so it is
//! started with `HOME` pointing at a directory Aegis owns.
//!
//! Programs are started only from `run.rs`.

mod run;

use std::collections::HashMap;
use std::fs::{self, DirBuilder, Permissions};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Mutex, PoisonError};

use aegis_model::{BrowserKind, BrowserStatus};

/// The nickname the CA is stored under in each Aegis profile.
pub const CA_NICKNAME: &str = "Aegis Interception CA";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BrowserError {
    #[error("{0} is not installed (looked for {1})")]
    NotInstalled(&'static str, String),
    #[error("certutil is not installed; it comes with the libnss3-tools package")]
    NoCertutil,
    #[error("{0} started by Aegis is already open; use that window")]
    AlreadyRunning(&'static str),
    #[error("{0}")]
    Failed(String),
}

impl From<std::io::Error> for BrowserError {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(format!("file error: {}", e.kind()))
    }
}

const fn name(kind: BrowserKind) -> &'static str {
    match kind {
        BrowserKind::Firefox => "Firefox",
        BrowserKind::Chromium => "Chromium",
    }
}

const fn candidates(kind: BrowserKind) -> &'static [&'static str] {
    match kind {
        BrowserKind::Firefox => &["firefox-esr", "firefox"],
        BrowserKind::Chromium => &["chromium", "chromium-browser"],
    }
}

/// The first of `names` found as an executable file on `PATH`.
fn find_on_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for name in names {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join(name);
            if fs::metadata(&candidate)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            {
                return Some(candidate);
            }
        }
    }
    None
}

fn private_dir(path: &Path) -> Result<(), BrowserError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(BrowserError::Failed(
            "a browser profile path is not a plain directory".to_owned(),
        )),
        Ok(_) => {
            fs::set_permissions(path, Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            fs::set_permissions(path, Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Firefox preferences: the proxy for every scheme, no QUIC, no first-run
/// pages, no background services that would fill history with noise.
///
/// Firefox sends `localhost`, 127.0.0.0/8 and `::1` around any proxy unless
/// `network.proxy.allow_hijacking_localhost` is set (F-03), so a lab on this
/// machine would never be recorded. The proxy itself refuses requests aimed
/// at its own port, so this cannot loop.
fn firefox_prefs(proxy: SocketAddr) -> String {
    let host = proxy.ip();
    let port = proxy.port();
    let prefs: [(&str, String); 25] = [
        ("network.proxy.type", "1".to_owned()),
        ("network.proxy.http", format!("\"{host}\"")),
        ("network.proxy.http_port", port.to_string()),
        ("network.proxy.ssl", format!("\"{host}\"")),
        ("network.proxy.ssl_port", port.to_string()),
        ("network.proxy.share_proxy_settings", "false".to_owned()),
        ("network.proxy.socks", "\"\"".to_owned()),
        ("network.proxy.no_proxies_on", "\"\"".to_owned()),
        ("network.proxy.allow_hijacking_localhost", "true".to_owned()),
        ("network.http.http3.enable", "false".to_owned()),
        ("network.http.http3.enabled", "false".to_owned()),
        ("network.dns.echconfig.enabled", "false".to_owned()),
        ("network.trr.mode", "5".to_owned()),
        ("security.enterprise_roots.enabled", "false".to_owned()),
        ("browser.shell.checkDefaultBrowser", "false".to_owned()),
        ("browser.startup.homepage", "\"about:blank\"".to_owned()),
        ("browser.startup.page", "0".to_owned()),
        ("startup.homepage_welcome_url", "\"\"".to_owned()),
        ("browser.aboutwelcome.enabled", "false".to_owned()),
        (
            "datareporting.policy.dataSubmissionEnabled",
            "false".to_owned(),
        ),
        (
            "toolkit.telemetry.reportingpolicy.firstRun",
            "false".to_owned(),
        ),
        ("app.update.auto", "false".to_owned()),
        ("network.captive-portal-service.enabled", "false".to_owned()),
        ("network.connectivity-service.enabled", "false".to_owned()),
        (
            "browser.newtabpage.activity-stream.feeds.topsites",
            "false".to_owned(),
        ),
    ];
    let mut text = String::from("// Written by Aegis each time it starts this browser.\n");
    for (key, value) in prefs {
        text.push_str(&format!("user_pref(\"{key}\", {value});\n"));
    }
    text
}

fn normalise_pem(pem: &str) -> String {
    pem.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The browsers Aegis has started, and their profiles under `root`.
#[derive(Debug)]
pub struct Browsers {
    root: PathBuf,
    children: Mutex<HashMap<&'static str, Child>>,
}

impl Browsers {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            children: Mutex::default(),
        }
    }

    fn profile(&self, kind: BrowserKind) -> PathBuf {
        match kind {
            BrowserKind::Firefox => self.root.join("firefox"),
            BrowserKind::Chromium => self.root.join("chromium").join("profile"),
        }
    }

    /// Chromium's stand-in home directory.
    fn chromium_home(&self) -> PathBuf {
        self.root.join("chromium").join("home")
    }

    /// The NSS database that browser reads trust from.
    fn nssdb(&self, kind: BrowserKind) -> PathBuf {
        match kind {
            BrowserKind::Firefox => self.profile(kind),
            BrowserKind::Chromium => self.chromium_home().join(".pki").join("nssdb"),
        }
    }

    fn running(&self, kind: BrowserKind) -> bool {
        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        let alive = children
            .get_mut(name(kind))
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        if !alive {
            children.remove(name(kind));
        }
        alive
    }

    /// Whether the profile's NSS database holds exactly `root_pem` under the
    /// Aegis nickname.
    fn trusts(&self, kind: BrowserKind, root_pem: Option<&str>) -> bool {
        let Some(root_pem) = root_pem else {
            return false;
        };
        let db = self.nssdb(kind);
        if !db.join("cert9.db").exists() {
            return false;
        }
        let Some(certutil) = find_on_path(&["certutil"]) else {
            return false;
        };
        match run::certutil_output(&certutil, &db, &["-L", "-n", CA_NICKNAME, "-a"]) {
            Ok(pem) => normalise_pem(&pem) == normalise_pem(root_pem),
            Err(_) => false,
        }
    }

    #[must_use]
    pub fn status(&self, kind: BrowserKind, root_pem: Option<&str>) -> BrowserStatus {
        BrowserStatus {
            kind,
            executable: find_on_path(candidates(kind)).map(|p| p.display().to_string()),
            trusts_ca: self.trusts(kind, root_pem),
            running: self.running(kind),
        }
    }

    /// Makes the profile trust the certificate at `root_pem_path` and nothing
    /// else under the Aegis nickname.
    fn install_trust(&self, kind: BrowserKind, root_pem_path: &Path) -> Result<(), BrowserError> {
        let certutil = find_on_path(&["certutil"]).ok_or(BrowserError::NoCertutil)?;
        let db = self.nssdb(kind);
        private_dir(&db)?;
        if !db.join("cert9.db").exists() {
            run::certutil(&certutil, &db, &["-N", "--empty-password"])?;
        }
        remove_nickname(&certutil, &db)?;
        let path = root_pem_path
            .to_str()
            .ok_or_else(|| BrowserError::Failed("the CA path is not text".to_owned()))?;
        run::certutil(
            &certutil,
            &db,
            &["-A", "-n", CA_NICKNAME, "-t", "C,,", "-i", path],
        )
    }

    /// Removes the Aegis CA from this browser's profile. A profile that was
    /// never made has nothing to remove.
    pub fn remove_trust(&self, kind: BrowserKind) -> Result<(), BrowserError> {
        let db = self.nssdb(kind);
        if !db.join("cert9.db").exists() {
            return Ok(());
        }
        let certutil = find_on_path(&["certutil"]).ok_or(BrowserError::NoCertutil)?;
        remove_nickname(&certutil, &db)
    }

    /// Starts the browser with its Aegis profile, using `proxy`, trusting the
    /// CA whose certificate is at `root_pem_path` when there is one.
    pub fn launch(
        &self,
        kind: BrowserKind,
        proxy: SocketAddr,
        root_pem_path: Option<&Path>,
        url: Option<&str>,
    ) -> Result<(), BrowserError> {
        if !proxy.ip().is_loopback() {
            return Err(BrowserError::Failed(
                "the proxy must listen on a loopback address".to_owned(),
            ));
        }
        if let Some(url) = url
            && !(url.starts_with("http://") || url.starts_with("https://"))
        {
            return Err(BrowserError::Failed(
                "only http:// and https:// addresses can be opened".to_owned(),
            ));
        }
        if self.running(kind) {
            return Err(BrowserError::AlreadyRunning(name(kind)));
        }
        let executable = find_on_path(candidates(kind))
            .ok_or_else(|| BrowserError::NotInstalled(name(kind), candidates(kind).join(" or ")))?;
        let profile = self.profile(kind);
        private_dir(&self.root)?;
        private_dir(&profile)?;
        match root_pem_path {
            Some(path) => self.install_trust(kind, path)?,
            None => self.remove_trust(kind)?,
        }
        let child = match kind {
            BrowserKind::Firefox => {
                fs::write(profile.join("user.js"), firefox_prefs(proxy))?;
                let mut args = vec![
                    "--no-remote".to_owned(),
                    "--new-instance".to_owned(),
                    "--profile".to_owned(),
                    profile.display().to_string(),
                ];
                args.extend(url.map(str::to_owned));
                run::spawn(&executable, &args, &[])?
            }
            BrowserKind::Chromium => {
                let home = self.chromium_home();
                private_dir(&home)?;
                let args = chromium_args(&profile, proxy, url);
                let mut env = vec![("HOME".to_owned(), home.display().to_string())];
                // X11 finds its cookie through HOME unless told where it is.
                if std::env::var_os("XAUTHORITY").is_none()
                    && let Some(real_home) = std::env::var_os("HOME")
                {
                    let cookie = Path::new(&real_home).join(".Xauthority");
                    if cookie.exists() {
                        env.push(("XAUTHORITY".to_owned(), cookie.display().to_string()));
                    }
                }
                run::spawn(&executable, &args, &env)?
            }
        };
        tracing::info!(browser = name(kind), "browser started");
        self.children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name(kind), child);
        Ok(())
    }
}

/// Chromium's command line.
///
/// Chromium never sends `localhost`, `*.localhost`, 127.0.0.0/8 or `[::1]`
/// to a proxy unless the bypass list removes that rule with `<-loopback>`
/// (F-03: the owner's 127.0.0.1 lab was not recorded in 0.11.0). The proxy
/// refuses requests aimed at its own port, so this cannot loop.
fn chromium_args(profile: &Path, proxy: SocketAddr, url: Option<&str>) -> Vec<String> {
    let mut args = vec![
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server=http://{proxy}"),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        "--disable-quic".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--password-store=basic".to_owned(),
        "--disable-background-networking".to_owned(),
    ];
    args.extend(url.map(str::to_owned));
    args
}

/// Deletes every certificate stored under the Aegis nickname.
fn remove_nickname(certutil: &Path, db: &Path) -> Result<(), BrowserError> {
    // NSS can hold more than one certificate per nickname; each -D removes one.
    for _ in 0..16 {
        if run::certutil_output(certutil, db, &["-L", "-n", CA_NICKNAME]).is_err() {
            return Ok(());
        }
        run::certutil(certutil, db, &["-D", "-n", CA_NICKNAME])?;
    }
    Err(BrowserError::Failed(
        "the Aegis CA could not be removed from a browser profile".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firefox_uses_the_proxy_for_both_schemes_and_no_quic() {
        let prefs = firefox_prefs("127.0.0.1:8080".parse().unwrap());
        assert!(prefs.contains("user_pref(\"network.proxy.http\", \"127.0.0.1\");"));
        assert!(prefs.contains("user_pref(\"network.proxy.ssl_port\", 8080);"));
        assert!(prefs.contains("user_pref(\"network.http.http3.enable\", false);"));
        assert!(prefs.contains("user_pref(\"security.enterprise_roots.enabled\", false);"));
    }

    #[test]
    fn firefox_sends_loopback_targets_through_the_proxy() {
        let prefs = firefox_prefs("127.0.0.1:8080".parse().unwrap());
        assert!(prefs.contains("user_pref(\"network.proxy.allow_hijacking_localhost\", true);"));
        assert!(prefs.contains("user_pref(\"network.proxy.no_proxies_on\", \"\");"));
    }

    #[test]
    fn chromium_sends_loopback_targets_through_the_proxy() {
        let args = chromium_args(
            Path::new("/p"),
            "127.0.0.1:8080".parse().unwrap(),
            Some("http://127.0.0.1:3000/"),
        );
        assert!(args.contains(&"--proxy-server=http://127.0.0.1:8080".to_owned()));
        assert!(args.contains(&"--proxy-bypass-list=<-loopback>".to_owned()));
        // No other bypass rule is added.
        assert_eq!(
            args.iter()
                .filter(|a| a.starts_with("--proxy-bypass-list"))
                .count(),
            1
        );
        assert_eq!(args.last().unwrap(), "http://127.0.0.1:3000/");
        // An IPv6 loopback proxy is written so Chromium can parse it.
        let v6 = chromium_args(Path::new("/p"), "[::1]:8080".parse().unwrap(), None);
        assert!(v6.contains(&"--proxy-server=http://[::1]:8080".to_owned()));
    }

    #[test]
    fn pem_comparison_ignores_layout_only() {
        assert_eq!(normalise_pem("a\r\nb\n\n"), normalise_pem("a\nb"));
        assert_ne!(normalise_pem("a\nb"), normalise_pem("a\nc"));
    }

    #[test]
    fn launching_refuses_a_proxy_off_loopback_and_odd_urls() {
        let dir = tempfile::tempdir().unwrap();
        let browsers = Browsers::new(dir.path().join("b"));
        assert!(
            browsers
                .launch(
                    BrowserKind::Firefox,
                    "192.0.2.1:8080".parse().unwrap(),
                    None,
                    None
                )
                .is_err()
        );
        assert!(
            browsers
                .launch(
                    BrowserKind::Firefox,
                    "127.0.0.1:8080".parse().unwrap(),
                    None,
                    Some("file:///etc/passwd")
                )
                .is_err()
        );
        assert!(!dir.path().join("b").exists(), "nothing made before checks");
    }
}
