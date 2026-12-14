//! Project and scope commands. Each is a thin call into `aegis-core`, run off
//! the UI thread because it touches disk.
//!
//! These exist only on the UI interface: the agent socket protocol has no
//! message for any of them.

use aegis_core::Aegis;
use aegis_model::{
    AegisError, ErrorCode, Project, ProjectDetail, ProjectId, ProjectSettings, ScopeRuleInput,
    ScopeVerdict,
};
use tauri::State;

async fn run<T: Send + 'static>(
    aegis: State<'_, Aegis>,
    work: impl FnOnce(Aegis) -> Result<T, AegisError> + Send + 'static,
) -> Result<T, AegisError> {
    let aegis = aegis.inner().clone();
    tauri::async_runtime::spawn_blocking(move || work(aegis))
        .await
        .unwrap_or_else(|_| {
            Err(AegisError {
                code: ErrorCode::Internal,
                message: "the operation failed unexpectedly".to_owned(),
            })
        })
}

#[tauri::command]
pub(crate) async fn project_list(aegis: State<'_, Aegis>) -> Result<Vec<Project>, AegisError> {
    run(aegis, |a| a.projects()).await
}

#[tauri::command]
pub(crate) async fn project_last_opened(
    aegis: State<'_, Aegis>,
) -> Result<Option<ProjectId>, AegisError> {
    run(aegis, |a| a.last_opened()).await
}

#[tauri::command]
pub(crate) async fn project_create(
    aegis: State<'_, Aegis>,
    name: String,
) -> Result<Project, AegisError> {
    run(aegis, move |a| a.create_project(&name)).await
}

#[tauri::command]
pub(crate) async fn project_open(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<ProjectDetail, AegisError> {
    run(aegis, move |a| a.open_project(&id)).await
}

#[tauri::command]
pub(crate) async fn project_rename(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    name: String,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.rename_project(&id, &name)).await
}

#[tauri::command]
pub(crate) async fn project_set_archived(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    archived: bool,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.set_archived(&id, archived)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn project_delete(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    confirm_name: String,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.delete_project(&id, &confirm_name)).await
}

#[tauri::command]
pub(crate) async fn project_set_settings(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    settings: ProjectSettings,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.set_settings(&id, settings)).await
}

#[tauri::command]
pub(crate) async fn project_verify(
    aegis: State<'_, Aegis>,
    id: ProjectId,
) -> Result<(), AegisError> {
    run(aegis, move |a| a.verify_project(&id)).await
}

#[tauri::command]
pub(crate) async fn scope_add_rule(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rule: ScopeRuleInput,
) -> Result<ProjectDetail, AegisError> {
    run(aegis, move |a| a.add_rule(&id, &rule)).await
}

#[tauri::command(rename_all = "snake_case")]
pub(crate) async fn scope_remove_rule(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    rule_id: i64,
) -> Result<ProjectDetail, AegisError> {
    run(aegis, move |a| a.remove_rule(&id, rule_id)).await
}

#[tauri::command]
pub(crate) async fn scope_check(
    aegis: State<'_, Aegis>,
    id: ProjectId,
    url: String,
) -> Result<ScopeVerdict, AegisError> {
    run(aegis, move |a| a.check_scope(&id, &url)).await
}
