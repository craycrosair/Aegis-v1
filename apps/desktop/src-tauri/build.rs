// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Declaring the commands makes each one require an explicit capability.
    let manifest = tauri_build::AppManifest::new().commands(&[
        "app_info",
        "agent_bridge_status",
        "project_list",
        "project_last_opened",
        "project_create",
        "project_open",
        "project_rename",
        "project_set_archived",
        "project_delete",
        "project_set_settings",
        "project_verify",
        "scope_add_rule",
        "scope_remove_rule",
        "scope_check",
        "ca_status",
        "ca_create",
        "ca_unlock",
        "ca_lock",
        "ca_delete",
        "proxy_status",
        "proxy_start",
        "proxy_stop",
        "intercept_set",
        "intercept_list",
        "intercept_get",
        "intercept_decide",
        "history_query",
        "history_exchange",
        "repeater_tabs",
        "repeater_save",
        "repeater_delete",
        "repeater_from_exchange",
        "repeater_send",
        "browser_status",
        "browser_open",
        "browser_remove_trust",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))?;
    Ok(())
}
