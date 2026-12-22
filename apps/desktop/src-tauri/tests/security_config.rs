// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! AC-10: the WebView's privileges are exactly what is committed here.

// Test code: a failed assumption should fail the test loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{collections::BTreeMap, fs, path::PathBuf};

use serde_json::Value;

const ALLOWED_PERMISSIONS: [&str; 138] = [
    "allow-app-info",
    "allow-agent-bridge-status",
    // Writes one log line, a command name from build.rs and a fixed kind of
    // error; it reads nothing and answers nothing.
    "allow-page-error",
    "allow-project-list",
    "allow-project-last-opened",
    "allow-project-create",
    "allow-project-open",
    "allow-project-rename",
    "allow-project-set-archived",
    "allow-project-delete",
    "allow-project-set-settings",
    "allow-project-verify",
    "allow-scope-add-rule",
    "allow-scope-remove-rule",
    "allow-scope-check",
    "allow-ca-status",
    "allow-ca-create",
    "allow-ca-unlock",
    "allow-ca-lock",
    "allow-ca-delete",
    "allow-proxy-status",
    "allow-proxy-start",
    "allow-proxy-stop",
    "allow-intercept-set",
    "allow-intercept-set-websockets",
    "allow-intercept-list",
    "allow-intercept-get",
    "allow-intercept-decide",
    "allow-history-query",
    "allow-history-exchange",
    "allow-history-annotate",
    "allow-history-tags",
    "allow-ws-messages",
    "allow-history-export-save",
    "allow-history-import-pick",
    "allow-app-quit",
    "allow-project-export-archive",
    "allow-project-import-archive",
    "allow-scan-report-save",
    "allow-project-summary",
    "allow-window-theme",
    "allow-window-zoom",
    "allow-oob-settings",
    "allow-oob-settings-set",
    "allow-oob-payload-new",
    "allow-oob-poll",
    "allow-oob-interactions",
    "allow-oob-clear",
    "allow-upstream-settings",
    "allow-upstream-proxy-save",
    "allow-upstream-proxy-delete",
    "allow-upstream-rules-set",
    "allow-ws-replay-open",
    "allow-ws-replay-send",
    "allow-ws-replay-status",
    "allow-ws-replay-close",
    "allow-history-import",
    "allow-history-export",
    "allow-organizer-remove",
    "allow-organizer-edit",
    "allow-organizer-items",
    "allow-organizer-add",
    "allow-crawl-cancel",
    "allow-crawl-progress",
    "allow-crawl-run",
    "allow-sequencer-cancel",
    "allow-sequencer-run",
    "allow-scan-report",
    "allow-scan-cancel",
    "allow-scan-pause",
    "allow-scan-issue-dismiss",
    "allow-scan-issue-mark-fixed",
    "allow-scan-progress",
    "allow-active-runs",
    "allow-scan-issue-types",
    "allow-scan-oob-state",
    "allow-scan-active",
    "allow-scan-clear",
    "allow-scan-findings",
    "allow-scan-occurrences",
    "allow-scan-passive",
    "allow-intruder-cancel",
    "allow-intruder-run",
    "allow-intruder-preview",
    "allow-match-rules-test",
    "allow-match-rules-set",
    "allow-match-rules",
    "allow-site-map",
    "allow-env-list",
    "allow-env-save",
    "allow-env-delete",
    "allow-env-set-active",
    "allow-import-parse",
    "allow-access-roles",
    "allow-access-role-save",
    "allow-access-role-delete",
    "allow-access-run",
    "allow-repeater-tabs",
    "allow-repeater-save",
    "allow-repeater-delete",
    "allow-repeater-from-exchange",
    "allow-repeater-send",
    "allow-repeater-follow",
    "allow-repeater-settings",
    "allow-repeater-settings-set",
    "allow-browser-status",
    "allow-browser-open",
    "allow-browser-remove-trust",
    "allow-ai-settings-get",
    "allow-ai-model-save",
    "allow-ai-model-delete",
    "allow-ai-set-active",
    "allow-ai-models-discover",
    "allow-ai-set-cloud-allowed",
    "allow-ai-chat-get",
    "allow-ai-chat-send",
    "allow-ai-chat-clear",
    "allow-ai-chat-cancel",
    "allow-ai-references-describe",
    "allow-ai-agent-stop",
    "allow-ai-agent-sandbox-check",
    "allow-ai-chat-watch",
    "allow-ai-preview-exchange",
    "allow-ai-action-decide",
    "allow-agent-share",
    "allow-agent-shared",
    "allow-session-cookies",
    "allow-session-cookie-save",
    "allow-session-cookie-delete",
    "allow-session-cookies-clear",
    "allow-session-macros",
    "allow-session-macro-save",
    "allow-session-macro-delete",
    "allow-session-macro-run",
    "allow-session-macro-cancel",
    "allow-session-rules",
    "allow-session-rule-save",
    "allow-session-rule-delete",
];

fn read(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn config() -> Value {
    serde_json::from_str(&read("tauri.conf.json")).unwrap()
}

/// The whole production policy. Any change must be made here too.
const EXPECTED_CSP: [(&str, &str); 11] = [
    ("default-src", "'self'"),
    ("script-src", "'self'"),
    ("style-src", "'self'"),
    ("img-src", "'self' data:"),
    ("font-src", "'self'"),
    ("connect-src", "ipc: http://ipc.localhost"),
    ("object-src", "'none'"),
    ("frame-src", "'none'"),
    ("base-uri", "'none'"),
    ("form-action", "'none'"),
    ("frame-ancestors", "'none'"),
];

/// Browsers honour the first of duplicate directives, so duplicates are refused.
fn parse_csp(policy: &str) -> Result<BTreeMap<String, String>, String> {
    let mut directives = BTreeMap::new();
    for directive in policy.split(';') {
        let mut words = directive.split_whitespace();
        let Some(name) = words.next() else { continue };
        let sources = words.collect::<Vec<_>>().join(" ");
        if directives
            .insert(name.to_ascii_lowercase(), sources)
            .is_some()
        {
            return Err(format!("duplicate directive {name}"));
        }
    }
    Ok(directives)
}

#[test]
fn csp_is_exactly_the_strict_policy() {
    let config = config();
    let policy = config["app"]["security"]["csp"].as_str().expect("a CSP");
    let expected: BTreeMap<String, String> = EXPECTED_CSP
        .iter()
        .map(|(name, sources)| ((*name).to_owned(), (*sources).to_owned()))
        .collect();
    assert_eq!(parse_csp(policy).unwrap(), expected);
    assert!(parse_csp("script-src *; script-src 'self'").is_err());
}

#[test]
fn no_global_api_and_no_security_escape_hatches() {
    let config = config();
    assert_eq!(config["app"]["withGlobalTauri"], false);
    let security = &config["app"]["security"];
    for key in [
        "dangerousDisableAssetCspModification",
        "assetProtocol",
        "capabilities",
        "dangerousRemoteDomainIpcAccess",
    ] {
        assert!(security[key].is_null(), "{key} must not be set");
    }
    assert!(config["plugins"].is_null());
}

#[test]
fn capabilities_equal_the_allowlist_and_are_local_only() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("capabilities");
    let files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(files, ["main.json"]);
    let capability: Value = serde_json::from_str(&read("capabilities/main.json")).unwrap();
    assert!(capability["remote"].is_null(), "no remote IPC access");
    assert_eq!(capability["windows"], serde_json::json!(["main"]));
    assert_eq!(
        capability["permissions"],
        serde_json::json!(ALLOWED_PERMISSIONS.to_vec())
    );
}

#[test]
fn no_tauri_plugins_are_linked() {
    assert!(!read("../../../Cargo.lock").contains("name = \"tauri-plugin-"));
    assert!(!read("../package-lock.json").contains("@tauri-apps/plugin-"));
}

#[test]
fn window_content_is_local_and_tauri_has_no_extra_features() {
    for window in config()["app"]["windows"].as_array().unwrap() {
        assert!(window["url"].is_null(), "windows load bundled content only");
    }
    assert!(read("Cargo.toml").contains("\ntauri = { version = \"2\", features = [] }\n"));
}
