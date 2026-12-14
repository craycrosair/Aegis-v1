// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Integration: storage, scope and egress together, as the app will use them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_core::Aegis;
use aegis_model::{ErrorCode, HostKind, ProjectId, ProjectSettings, RuleAction, ScopeRuleInput};
use aegis_net::{CancellationToken, Egress, NetError, Request, SafeMethod};
use aegis_scope::{Denied, Destination};

fn include(host: &str, allow_private: bool) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private,
        note: None,
    }
}

async fn send(aegis: &Aegis, id: &ProjectId, url: &str) -> NetError {
    let egress = Egress::system().unwrap();
    let request = Request {
        destination: Destination::parse(url).unwrap(),
        method: SafeMethod::Get,
        follow_redirects: false,
    };
    egress
        .send(
            &aegis.policy(id).unwrap(),
            request,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err()
}

/// Port 1 on loopback has no listener: reaching it at all proves the scope let
/// the request through.
const CLOSED: &str = "http://127.0.0.1:1/";

#[tokio::test]
async fn each_project_authorises_only_its_own_scope() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let a = aegis.create_project("A").unwrap().id;
    let b = aegis.create_project("B").unwrap().id;

    // New projects authorise nothing.
    assert_eq!(
        send(&aegis, &a, CLOSED).await,
        NetError::Denied(Denied::NoRules)
    );

    aegis.add_rule(&a, &include("127.0.0.1", true)).unwrap();
    assert_eq!(send(&aegis, &a, CLOSED).await, NetError::Connect);
    assert_eq!(
        send(&aegis, &b, CLOSED).await,
        NetError::Denied(Denied::NoRules)
    );

    let verdict = aegis.check_scope(&a, CLOSED).unwrap();
    assert!(verdict.allowed, "{verdict:?}");
    assert!(!aegis.check_scope(&b, CLOSED).unwrap().allowed);
}

#[tokio::test]
async fn removing_archiving_and_deleting_revoke_access() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let id = aegis.create_project("A").unwrap().id;
    let detail = aegis.add_rule(&id, &include("127.0.0.1", true)).unwrap();
    // A policy taken earlier must see later changes.
    let policy = aegis.policy(&id).unwrap();
    let egress = Egress::system().unwrap();
    let request = || Request {
        destination: Destination::parse(CLOSED).unwrap(),
        method: SafeMethod::Get,
        follow_redirects: false,
    };
    let cancel = CancellationToken::new();
    let attempt = || egress.send(&policy, request(), &cancel);
    assert_eq!(attempt().await.unwrap_err(), NetError::Connect);

    aegis.set_archived(&id, true).unwrap();
    assert_eq!(attempt().await.unwrap_err(), NetError::PolicyUnavailable);
    aegis.set_archived(&id, false).unwrap();
    assert_eq!(attempt().await.unwrap_err(), NetError::Connect);

    aegis.remove_rule(&id, detail.rules[0].id).unwrap();
    assert_eq!(
        attempt().await.unwrap_err(),
        NetError::Denied(Denied::NoRules)
    );

    aegis.set_archived(&id, true).unwrap();
    aegis.delete_project(&id, "A").unwrap();
    assert_eq!(attempt().await.unwrap_err(), NetError::PolicyUnavailable);
}

#[test]
fn invalid_input_is_refused_before_it_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let id = aegis.create_project("A").unwrap().id;
    for host in ["*", "*.example.com", "http://example.com", "2130706433"] {
        let error = aegis.add_rule(&id, &include(host, false)).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput, "{host}");
    }
    let bad = ProjectSettings {
        rate_per_sec: 1000.0,
        ..ProjectSettings::default()
    };
    assert!(aegis.set_settings(&id, bad).is_err());
    assert!(aegis.project_detail(&id).unwrap().rules.is_empty());
    // Rules are stored in canonical form.
    let detail = aegis
        .add_rule(&id, &include("BÜCHER.Example.", false))
        .unwrap();
    assert_eq!(detail.rules[0].rule.host, "xn--bcher-kva.example");
}

#[test]
fn unavailable_storage_reports_and_authorises_nothing() {
    let aegis = Aegis::unavailable("disk is read only");
    assert_eq!(aegis.projects().unwrap_err().message, "disk is read only");
    let id = ProjectId::parse("00000000-0000-4000-8000-000000000000").unwrap();
    assert!(aegis.policy(&id).is_err());
    assert_eq!(aegis.agent_status().shared_project, None);
}
