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
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))?;
    Ok(())
}
