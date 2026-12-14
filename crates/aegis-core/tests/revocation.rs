// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! SEC-1 at the engine: every change of permissions revokes, nothing else does,
//! and one project never revokes another's.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use aegis_core::{Aegis, ProjectPolicy};
use aegis_model::{HostKind, ProjectId, ProjectSettings, RuleAction, ScopeRuleInput};
use aegis_net::Policy;
use aegis_scope::Lease;

fn rule(action: RuleAction, host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: false,
        note: None,
    }
}

fn project(name: &str) -> (tempfile::TempDir, Aegis, ProjectId) {
    let dir = tempfile::tempdir().unwrap();
    let aegis = Aegis::open(&dir.path().join("data"));
    let id = aegis.create_project(name).unwrap().id;
    (dir, aegis, id)
}

async fn lease(policy: &ProjectPolicy) -> Lease {
    policy.current().await.unwrap().0.lease().unwrap().clone()
}

#[tokio::test]
async fn every_permission_change_revokes() {
    let (_dir, aegis, id) = project("A");
    let policy = aegis.policy(&id).unwrap();

    let before = lease(&policy).await;
    let detail = aegis
        .add_rule(&id, &rule(RuleAction::Include, "a.test"))
        .unwrap();
    assert!(!before.is_current(), "adding an include");

    let before = lease(&policy).await;
    aegis
        .add_rule(&id, &rule(RuleAction::Exclude, "a.test"))
        .unwrap();
    assert!(!before.is_current(), "adding an exclude");

    let before = lease(&policy).await;
    aegis.remove_rule(&id, detail.rules[0].id).unwrap();
    assert!(!before.is_current(), "removing a rule");

    let before = lease(&policy).await;
    aegis.set_archived(&id, true).unwrap();
    assert!(!before.is_current(), "archiving");
    assert!(policy.current().await.is_err());

    aegis.set_archived(&id, false).unwrap();
    let before = lease(&policy).await;
    aegis.set_archived(&id, true).unwrap();
    aegis.set_archived(&id, false).unwrap();
    assert!(!before.is_current(), "archiving and restoring again");

    let before = lease(&policy).await;
    aegis.set_archived(&id, true).unwrap();
    aegis.delete_project(&id, "A").unwrap();
    assert!(!before.is_current(), "deleting");
    assert!(policy.current().await.is_err());
}

#[tokio::test]
async fn other_operations_revoke_nothing() {
    let (_dir, aegis, id) = project("A");
    aegis
        .add_rule(&id, &rule(RuleAction::Include, "a.test"))
        .unwrap();
    let policy = aegis.policy(&id).unwrap();
    let before = lease(&policy).await;

    aegis.open_project(&id).unwrap();
    aegis.project_detail(&id).unwrap();
    aegis.rename_project(&id, "Renamed").unwrap();
    aegis.set_settings(&id, ProjectSettings::default()).unwrap();
    aegis.check_scope(&id, "https://a.test/").unwrap();
    aegis.verify_project(&id).unwrap();
    assert!(
        aegis
            .add_rule(&id, &rule(RuleAction::Include, "*"))
            .is_err()
    );
    assert!(before.is_current());
}

#[tokio::test]
async fn projects_are_revoked_independently() {
    let (_dir, aegis, a) = project("A");
    let b = aegis.create_project("B").unwrap().id;
    let (policy_a, policy_b) = (aegis.policy(&a).unwrap(), aegis.policy(&b).unwrap());
    let (lease_a, lease_b) = (lease(&policy_a).await, lease(&policy_b).await);

    aegis
        .add_rule(&b, &rule(RuleAction::Include, "b.test"))
        .unwrap();
    assert!(lease_a.is_current());
    assert!(!lease_b.is_current());
    // Nothing B gained shows in A.
    assert!(!aegis.check_scope(&a, "https://b.test/").unwrap().allowed);

    let lease_b = lease(&policy_b).await;
    aegis.set_archived(&a, true).unwrap();
    assert!(!lease_a.is_current());
    assert!(lease_b.is_current());
}

/// A lease that is still good must belong to the rules that were read with it.
/// This holds only if the lease is taken before the reading and the change is
/// announced before the writing.
#[tokio::test]
async fn a_current_lease_never_comes_with_old_rules() {
    struct SetOnDrop(Arc<AtomicBool>);
    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let (_dir, aegis, id) = project("A");
    let policy = aegis.policy(&id).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let aegis = aegis.clone();
        let id = id.clone();
        let done = SetOnDrop(Arc::clone(&done));
        tokio::task::spawn_blocking(move || {
            let _done = done;
            for _ in 0..150 {
                let detail = aegis
                    .add_rule(&id, &rule(RuleAction::Include, "a.test"))
                    .unwrap();
                aegis.remove_rule(&id, detail.rules[0].id).unwrap();
            }
        })
    };
    let mut good = 0;
    while !done.load(Ordering::SeqCst) || good == 0 {
        let (scope, _) = policy.current().await.unwrap();
        let stored = aegis.project_detail(&id).unwrap().scope_revision;
        if scope.lease().unwrap().is_current() {
            assert_eq!(scope.revision(), stored);
            good += 1;
        }
    }
    writer.await.unwrap();
}

/// A rule is either added and reported, or neither: archiving cannot slip in
/// between the check and the write.
#[test]
fn rule_writes_and_archiving_do_not_interleave() {
    let (_dir, aegis, id) = project("A");
    let done = AtomicBool::new(false);
    let mut added = 0;
    std::thread::scope(|threads| {
        threads.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                aegis.set_archived(&id, true).unwrap();
                aegis.set_archived(&id, false).unwrap();
            }
        });
        for i in 0..200 {
            let host = format!("h{i}.test");
            if aegis
                .add_rule(&id, &rule(RuleAction::Include, &host))
                .is_ok()
            {
                added += 1;
            }
        }
        done.store(true, Ordering::SeqCst);
    });
    assert_eq!(aegis.project_detail(&id).unwrap().rules.len(), added);
}
