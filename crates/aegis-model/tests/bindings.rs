// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! TypeScript binding generation and drift check for `aegis-model`.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use aegis_model::{
    AccessCell, AccessHeader, AccessReport, AccessRoleView, AccessRow, AccessVerdict, ActiveRuns,
    ActiveScanProgress, ActiveScanReport, AegisError, AiAction, AiActionKind, AiActionState,
    AiAuthor, AiFilledSecret, AiModel, AiModelInput, AiPreparing, AiProviderKind, AiRoute,
    AiSettings, AppInfo, BodyView, BridgeState, BridgeStatus, BrowserKind, BrowserStatus,
    CaProtection, CaState, CaStatus, ChatContext, ChatEntry, ChatRole, ChatView, CrawlProgress,
    CrawlReport, EnvVariable, EnvironmentView, Environments, ErrorCode, ExchangeAnnotation,
    ExchangeView, ExtractedVar, HeldDecision, HeldDetail, HeldDirection, HeldItem, Highlight,
    HistoryImportReport, HistoryPage, HistoryQuery, HistoryRow, HistorySource, HostKind,
    HostedAgent, ImportPreview, ImportedProject, ImportedRequest, IntruderAttack, IntruderConfig,
    IntruderGrep, IntruderReport, IntruderRow, MacroExtractSource, MacroExtractor, MacroRunReport,
    MacroStepOutcome, MatchRule, MatchTarget, MatchTestResult, MessageView, OobInteractionView,
    OobPayloadView, OobPollReport, OobProtocol, OobSettingsInput, OobSettingsView, OrganizerItem,
    OrganizerState, PayloadRule, PayloadSet, PayloadSource, Project, ProjectDetail, ProjectId,
    ProjectSettings, ProxyStatus, RedirectFollow, RepeaterFollowed, RepeaterHop, RepeaterRedirect,
    RepeaterResponse, RepeaterResult, RepeaterSettings, RepeaterTabView, RepeaterVersion,
    RuleAction, SandboxStep, SandboxStepState, ScanConfidence, ScanError, ScanInsertionPoints,
    ScanIssue, ScanIssueType, ScanOccurrence, ScanOobState, ScanPoint, ScanPointKind, ScanSeverity,
    ScanTier, Scheme, ScopeRule, ScopeRuleInput, ScopeVerdict, SequencerConfig, SequencerReport,
    SessionCookie, SessionMacro, SessionMacroStep, SessionRule, SessionValidityCheck, SiteMap,
    SiteMapEntry, TagCount, TokenAnalysis, TokenSource, UpstreamCredentialChange,
    UpstreamCredentials, UpstreamHostMatch, UpstreamKind, UpstreamProxy, UpstreamProxyInput,
    UpstreamRuleInput, UpstreamSettings, WsMessageKind, WsMessagePage, WsMessageView,
    WsReplayMessage, WsReplayView,
};
use ts_rs::{Config, TS};

const REGEN_CMD: &str = "AEGIS_UPDATE_BINDINGS=1 cargo test -p aegis-model --test bindings";

fn generate_bindings() -> Result<[(&'static str, String); 139], ts_rs::ExportError> {
    let cfg = Config::new();
    Ok([
        ("AppInfo.ts", AppInfo::export_to_string(&cfg)?),
        ("SiteMap.ts", SiteMap::export_to_string(&cfg)?),
        ("MatchRule.ts", MatchRule::export_to_string(&cfg)?),
        ("MatchTarget.ts", MatchTarget::export_to_string(&cfg)?),
        (
            "MatchTestResult.ts",
            MatchTestResult::export_to_string(&cfg)?,
        ),
        ("IntruderAttack.ts", IntruderAttack::export_to_string(&cfg)?),
        ("PayloadSource.ts", PayloadSource::export_to_string(&cfg)?),
        ("PayloadRule.ts", PayloadRule::export_to_string(&cfg)?),
        ("PayloadSet.ts", PayloadSet::export_to_string(&cfg)?),
        ("IntruderGrep.ts", IntruderGrep::export_to_string(&cfg)?),
        ("IntruderConfig.ts", IntruderConfig::export_to_string(&cfg)?),
        ("IntruderRow.ts", IntruderRow::export_to_string(&cfg)?),
        ("IntruderReport.ts", IntruderReport::export_to_string(&cfg)?),
        ("ScanSeverity.ts", ScanSeverity::export_to_string(&cfg)?),
        ("ScanConfidence.ts", ScanConfidence::export_to_string(&cfg)?),
        ("ScanIssue.ts", ScanIssue::export_to_string(&cfg)?),
        ("ScanPoint.ts", ScanPoint::export_to_string(&cfg)?),
        ("ScanTier.ts", ScanTier::export_to_string(&cfg)?),
        (
            "ScanInsertionPoints.ts",
            ScanInsertionPoints::export_to_string(&cfg)?,
        ),
        ("ScanPointKind.ts", ScanPointKind::export_to_string(&cfg)?),
        ("ScanOccurrence.ts", ScanOccurrence::export_to_string(&cfg)?),
        ("ActiveRuns.ts", ActiveRuns::export_to_string(&cfg)?),
        ("CrawlProgress.ts", CrawlProgress::export_to_string(&cfg)?),
        ("CrawlReport.ts", CrawlReport::export_to_string(&cfg)?),
        (
            "ActiveScanProgress.ts",
            ActiveScanProgress::export_to_string(&cfg)?,
        ),
        (
            "ActiveScanReport.ts",
            ActiveScanReport::export_to_string(&cfg)?,
        ),
        ("ScanError.ts", ScanError::export_to_string(&cfg)?),
        ("ScanIssueType.ts", ScanIssueType::export_to_string(&cfg)?),
        ("ScanOobState.ts", ScanOobState::export_to_string(&cfg)?),
        ("OrganizerState.ts", OrganizerState::export_to_string(&cfg)?),
        ("OrganizerItem.ts", OrganizerItem::export_to_string(&cfg)?),
        ("TokenSource.ts", TokenSource::export_to_string(&cfg)?),
        (
            "SequencerConfig.ts",
            SequencerConfig::export_to_string(&cfg)?,
        ),
        ("TokenAnalysis.ts", TokenAnalysis::export_to_string(&cfg)?),
        (
            "SequencerReport.ts",
            SequencerReport::export_to_string(&cfg)?,
        ),
        ("SiteMapEntry.ts", SiteMapEntry::export_to_string(&cfg)?),
        ("AccessCell.ts", AccessCell::export_to_string(&cfg)?),
        ("AccessHeader.ts", AccessHeader::export_to_string(&cfg)?),
        ("AccessReport.ts", AccessReport::export_to_string(&cfg)?),
        ("AccessRoleView.ts", AccessRoleView::export_to_string(&cfg)?),
        ("AccessRow.ts", AccessRow::export_to_string(&cfg)?),
        ("AccessVerdict.ts", AccessVerdict::export_to_string(&cfg)?),
        ("AiAction.ts", AiAction::export_to_string(&cfg)?),
        ("AiActionKind.ts", AiActionKind::export_to_string(&cfg)?),
        ("AiActionState.ts", AiActionState::export_to_string(&cfg)?),
        ("AiAuthor.ts", AiAuthor::export_to_string(&cfg)?),
        ("AiFilledSecret.ts", AiFilledSecret::export_to_string(&cfg)?),
        ("AiRoute.ts", AiRoute::export_to_string(&cfg)?),
        ("AiModel.ts", AiModel::export_to_string(&cfg)?),
        ("AiModelInput.ts", AiModelInput::export_to_string(&cfg)?),
        ("AiProviderKind.ts", AiProviderKind::export_to_string(&cfg)?),
        ("AiSettings.ts", AiSettings::export_to_string(&cfg)?),
        ("HostedAgent.ts", HostedAgent::export_to_string(&cfg)?),
        ("AiPreparing.ts", AiPreparing::export_to_string(&cfg)?),
        ("SandboxStep.ts", SandboxStep::export_to_string(&cfg)?),
        (
            "SandboxStepState.ts",
            SandboxStepState::export_to_string(&cfg)?,
        ),
        ("ChatContext.ts", ChatContext::export_to_string(&cfg)?),
        ("ChatEntry.ts", ChatEntry::export_to_string(&cfg)?),
        ("ChatRole.ts", ChatRole::export_to_string(&cfg)?),
        ("ChatView.ts", ChatView::export_to_string(&cfg)?),
        ("BridgeState.ts", BridgeState::export_to_string(&cfg)?),
        ("BridgeStatus.ts", BridgeStatus::export_to_string(&cfg)?),
        ("ErrorCode.ts", ErrorCode::export_to_string(&cfg)?),
        ("AegisError.ts", AegisError::export_to_string(&cfg)?),
        ("HostKind.ts", HostKind::export_to_string(&cfg)?),
        ("Project.ts", Project::export_to_string(&cfg)?),
        ("ProjectDetail.ts", ProjectDetail::export_to_string(&cfg)?),
        ("ProjectId.ts", ProjectId::export_to_string(&cfg)?),
        (
            "ProjectSettings.ts",
            ProjectSettings::export_to_string(&cfg)?,
        ),
        ("RuleAction.ts", RuleAction::export_to_string(&cfg)?),
        ("Scheme.ts", Scheme::export_to_string(&cfg)?),
        ("ScopeRule.ts", ScopeRule::export_to_string(&cfg)?),
        ("ScopeRuleInput.ts", ScopeRuleInput::export_to_string(&cfg)?),
        ("ScopeVerdict.ts", ScopeVerdict::export_to_string(&cfg)?),
        ("BodyView.ts", BodyView::export_to_string(&cfg)?),
        ("BrowserKind.ts", BrowserKind::export_to_string(&cfg)?),
        ("BrowserStatus.ts", BrowserStatus::export_to_string(&cfg)?),
        ("CaProtection.ts", CaProtection::export_to_string(&cfg)?),
        ("CaState.ts", CaState::export_to_string(&cfg)?),
        ("CaStatus.ts", CaStatus::export_to_string(&cfg)?),
        (
            "ExchangeAnnotation.ts",
            ExchangeAnnotation::export_to_string(&cfg)?,
        ),
        ("ExchangeView.ts", ExchangeView::export_to_string(&cfg)?),
        ("Highlight.ts", Highlight::export_to_string(&cfg)?),
        ("TagCount.ts", TagCount::export_to_string(&cfg)?),
        ("EnvVariable.ts", EnvVariable::export_to_string(&cfg)?),
        (
            "EnvironmentView.ts",
            EnvironmentView::export_to_string(&cfg)?,
        ),
        ("Environments.ts", Environments::export_to_string(&cfg)?),
        ("ImportPreview.ts", ImportPreview::export_to_string(&cfg)?),
        (
            "ImportedRequest.ts",
            ImportedRequest::export_to_string(&cfg)?,
        ),
        ("HeldDecision.ts", HeldDecision::export_to_string(&cfg)?),
        ("HeldDetail.ts", HeldDetail::export_to_string(&cfg)?),
        ("HeldDirection.ts", HeldDirection::export_to_string(&cfg)?),
        ("HeldItem.ts", HeldItem::export_to_string(&cfg)?),
        (
            "HistoryImportReport.ts",
            HistoryImportReport::export_to_string(&cfg)?,
        ),
        ("HistoryPage.ts", HistoryPage::export_to_string(&cfg)?),
        ("HistoryQuery.ts", HistoryQuery::export_to_string(&cfg)?),
        ("HistoryRow.ts", HistoryRow::export_to_string(&cfg)?),
        ("HistorySource.ts", HistorySource::export_to_string(&cfg)?),
        ("MessageView.ts", MessageView::export_to_string(&cfg)?),
        ("ProxyStatus.ts", ProxyStatus::export_to_string(&cfg)?),
        (
            "RepeaterResponse.ts",
            RepeaterResponse::export_to_string(&cfg)?,
        ),
        ("RepeaterResult.ts", RepeaterResult::export_to_string(&cfg)?),
        (
            "RepeaterTabView.ts",
            RepeaterTabView::export_to_string(&cfg)?,
        ),
        (
            "RepeaterVersion.ts",
            RepeaterVersion::export_to_string(&cfg)?,
        ),
        ("SessionCookie.ts", SessionCookie::export_to_string(&cfg)?),
        (
            "MacroExtractSource.ts",
            MacroExtractSource::export_to_string(&cfg)?,
        ),
        ("MacroExtractor.ts", MacroExtractor::export_to_string(&cfg)?),
        (
            "SessionMacroStep.ts",
            SessionMacroStep::export_to_string(&cfg)?,
        ),
        ("SessionMacro.ts", SessionMacro::export_to_string(&cfg)?),
        (
            "SessionValidityCheck.ts",
            SessionValidityCheck::export_to_string(&cfg)?,
        ),
        ("SessionRule.ts", SessionRule::export_to_string(&cfg)?),
        ("ExtractedVar.ts", ExtractedVar::export_to_string(&cfg)?),
        (
            "MacroStepOutcome.ts",
            MacroStepOutcome::export_to_string(&cfg)?,
        ),
        ("MacroRunReport.ts", MacroRunReport::export_to_string(&cfg)?),
        ("WsMessageKind.ts", WsMessageKind::export_to_string(&cfg)?),
        ("WsMessagePage.ts", WsMessagePage::export_to_string(&cfg)?),
        ("WsMessageView.ts", WsMessageView::export_to_string(&cfg)?),
        (
            "WsReplayMessage.ts",
            WsReplayMessage::export_to_string(&cfg)?,
        ),
        ("WsReplayView.ts", WsReplayView::export_to_string(&cfg)?),
        (
            "OobSettingsView.ts",
            OobSettingsView::export_to_string(&cfg)?,
        ),
        (
            "OobSettingsInput.ts",
            OobSettingsInput::export_to_string(&cfg)?,
        ),
        ("OobPayloadView.ts", OobPayloadView::export_to_string(&cfg)?),
        ("OobProtocol.ts", OobProtocol::export_to_string(&cfg)?),
        (
            "OobInteractionView.ts",
            OobInteractionView::export_to_string(&cfg)?,
        ),
        ("OobPollReport.ts", OobPollReport::export_to_string(&cfg)?),
        ("UpstreamKind.ts", UpstreamKind::export_to_string(&cfg)?),
        (
            "UpstreamProxyInput.ts",
            UpstreamProxyInput::export_to_string(&cfg)?,
        ),
        ("UpstreamProxy.ts", UpstreamProxy::export_to_string(&cfg)?),
        (
            "UpstreamCredentials.ts",
            UpstreamCredentials::export_to_string(&cfg)?,
        ),
        (
            "UpstreamHostMatch.ts",
            UpstreamHostMatch::export_to_string(&cfg)?,
        ),
        (
            "UpstreamRuleInput.ts",
            UpstreamRuleInput::export_to_string(&cfg)?,
        ),
        (
            "UpstreamSettings.ts",
            UpstreamSettings::export_to_string(&cfg)?,
        ),
        (
            "UpstreamCredentialChange.ts",
            UpstreamCredentialChange::export_to_string(&cfg)?,
        ),
        (
            "ImportedProject.ts",
            ImportedProject::export_to_string(&cfg)?,
        ),
        ("RedirectFollow.ts", RedirectFollow::export_to_string(&cfg)?),
        (
            "RepeaterFollowed.ts",
            RepeaterFollowed::export_to_string(&cfg)?,
        ),
        ("RepeaterHop.ts", RepeaterHop::export_to_string(&cfg)?),
        (
            "RepeaterRedirect.ts",
            RepeaterRedirect::export_to_string(&cfg)?,
        ),
        (
            "RepeaterSettings.ts",
            RepeaterSettings::export_to_string(&cfg)?,
        ),
    ])
}

#[test]
fn typescript_bindings_match_rust_types() -> Result<(), Box<dyn std::error::Error>> {
    let bindings = generate_bindings()?;

    // A new exported type must be added to the list above.
    let src = Path::new(&std::env::var("CARGO_MANIFEST_DIR")?).join("src");
    let mut source = String::new();
    for entry in fs::read_dir(src)? {
        source.push_str(&fs::read_to_string(entry?.path())?);
    }
    let derived = source
        .lines()
        .filter(|line| line.starts_with("#[derive(") && line.ends_with(" TS)]"))
        .count();
    assert_eq!(
        derived,
        bindings.len(),
        "a derived type is not drift-checked"
    );
    assert_eq!(
        source.matches("TS)]").count(),
        derived,
        "put TS last in a one-line derive so it is counted"
    );
    // Read at run time: a cached test binary must not point at another checkout.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")?;
    let dir = &Path::new(&manifest_dir).join("../../apps/desktop/src/bindings");

    if std::env::var_os("AEGIS_UPDATE_BINDINGS").as_deref() == Some(OsStr::new("1")) {
        fs::create_dir_all(dir)?;
        for (filename, content) in &bindings {
            fs::write(dir.join(filename), content)?;
        }
        return Ok(());
    }

    let mut problems = Vec::new();
    let mut expected_names = BTreeSet::new();

    for (filename, expected) in &bindings {
        expected_names.insert(*filename);
        let path = dir.join(filename);
        match fs::read_to_string(&path) {
            Ok(actual) => {
                if actual != *expected {
                    problems.push(format!("drift detected in {filename}"));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                problems.push(format!("missing binding file: {filename}"));
            }
            Err(err) => {
                problems.push(format!("failed to read {filename}: {err}"));
            }
        }
    }

    match fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(OsStr::to_str) == Some("ts") {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if !expected_names.contains(name_str.as_ref()) {
                        problems.push(format!("unexpected extra binding file: {name_str}"));
                    }
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            problems.push(format!(
                "bindings directory does not exist: {}",
                dir.display()
            ));
        }
        Err(err) => {
            problems.push(format!("failed to read bindings directory: {err}"));
        }
    }

    assert!(
        problems.is_empty(),
        "TypeScript bindings are out of date:\n  - {}\nRegenerate with: {REGEN_CMD}",
        problems.join("\n  - ")
    );

    Ok(())
}
