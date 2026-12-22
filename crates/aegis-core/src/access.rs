// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Multi-role access testing. Requests from history are sent again as other
//! users (or as nobody) by replacing the headers that say who is asking, and
//! each answer is compared with the original one. Where a lower-privileged
//! role gets the same answer, the server may not be checking access.
//!
//! Every replay goes through Repeater's path: the project scope decides it,
//! the request limits apply, and it is recorded in history with a note
//! naming the role.

use std::collections::HashSet;

use aegis_model::{
    AccessCell, AccessHeader, AccessReport, AccessRoleView, AccessRow, AccessVerdict, ErrorCode,
    ProjectId,
};
use aegis_net::CancellationToken;
use aegis_proxy::repeater::{self, RepeaterError, RepeaterRequest};
use aegis_store::{AccessRole, RoleHeader, StoreError, StoredBody};

use crate::capture::{StoreRecorder, body_size};
use crate::live::{blocking, recorded_protocol, replay_text};
use crate::{Aegis, Result, error, from_store};

/// Most requests in one run.
pub(crate) const MAX_RUN_REQUESTS: usize = 25;
/// Most roles in one run.
pub(crate) const MAX_RUN_ROLES: usize = 8;

/// Replaces, adds or removes the role's headers in a request written as text.
/// Everything else, including the body and line ends, is kept as it was.
pub(crate) fn apply_role(text: &str, headers: &[RoleHeader]) -> String {
    let (head, sep, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], "\r\n\r\n", &text[i + 4..]),
        None => match text.find("\n\n") {
            Some(i) => (&text[..i], "\n\n", &text[i + 2..]),
            None => (text.trim_end_matches(['\r', '\n']), "\r\n\r\n", ""),
        },
    };
    let eol = if sep == "\n\n" { "\n" } else { "\r\n" };
    let mut lines: Vec<&str> = head.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let replaced = |line: &str| {
        line.split_once(':').is_some_and(|(name, _)| {
            let name = name.trim();
            !name.is_empty() && headers.iter().any(|h| h.name.eq_ignore_ascii_case(name))
        })
    };
    let first = lines.first().copied().unwrap_or_default();
    let mut kept: Vec<String> = vec![first.to_owned()];
    kept.extend(lines.drain(1..).filter(|l| !replaced(l)).map(str::to_owned));
    for h in headers.iter().filter(|h| !h.value.is_empty()) {
        kept.push(format!("{}: {}", h.name, h.value));
    }
    format!("{}{sep}{body}", kept.join(eol))
}

/// The body of a response written as text: what follows the blank line.
fn body_of(text: &[u8]) -> &[u8] {
    let at = text
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| text.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
    at.map_or(&[][..], |i| &text[i..])
}

/// The `Location` of a response head, or of a response written as text.
fn location_of(text: &[u8]) -> Option<String> {
    let head = &text[..text.len() - body_of(text).len()];
    crate::capture::header(head, "location")
        .map(|v| String::from_utf8_lossy(v.trim_ascii()).into_owned())
}

/// What the original request got, for comparison.
pub(crate) struct Original<'a> {
    pub status: Option<u16>,
    /// Where it was sent on to, when it was a redirect.
    pub location: Option<String>,
    pub body_size: Option<u64>,
    pub body: Option<&'a StoredBody>,
}

/// Compares a replay's answer with the original one.
pub(crate) fn verdict(
    original: &Original<'_>,
    status: u16,
    location: Option<&str>,
    body: &[u8],
    body_size: u64,
) -> (AccessVerdict, String) {
    if matches!(status, 401 | 403) {
        return (AccessVerdict::Enforced, format!("Refused with {status}."));
    }
    let Some(was) = original.status else {
        return (
            AccessVerdict::Different,
            format!("Got {status}; the original has no response to compare with."),
        );
    };
    if (200..300).contains(&was) && (300..500).contains(&status) {
        return (
            AccessVerdict::Enforced,
            format!("Got {status} where the original got {was}."),
        );
    }
    if status != was {
        return (
            AccessVerdict::Different,
            format!("Got {status} where the original got {was}."),
        );
    }
    // Two redirects are the same answer only when they lead to the same
    // place: one to the page and one to the login is access control at work.
    if (300..400).contains(&status) {
        let bare = |l: &str| l.split(['?', '#']).next().unwrap_or_default().to_owned();
        let (was_to, now_to) = (original.location.as_deref(), location);
        if was_to != now_to && was_to.map(bare) == now_to.map(bare) {
            return (
                AccessVerdict::Similar,
                format!("Redirected ({status}) to the same page with another query."),
            );
        }
        if was_to != now_to {
            let shown = |l: Option<&str>| {
                l.map_or_else(|| "nowhere".to_owned(), |l| crate::oob::visible(&bare(l)))
            };
            return (
                AccessVerdict::Different,
                format!(
                    "Redirected ({status}) to {} where the original was sent to {}.",
                    shown(now_to),
                    shown(was_to)
                ),
            );
        }
    }
    let was_size = original.body_size.unwrap_or(0);
    if let Some(kept) = original.body {
        let n = kept.data.len().min(body.len());
        if was_size == body_size && kept.data[..n] == body[..n] {
            return (
                AccessVerdict::Same,
                format!("Same status ({status}) and the same body as the original."),
            );
        }
    } else if was_size == 0 && body_size == 0 {
        return (
            AccessVerdict::Same,
            format!("Same status ({status}) and no body, as the original."),
        );
    }
    let tolerance = (was_size / 20).max(32);
    if was_size.abs_diff(body_size) <= tolerance {
        (
            AccessVerdict::Similar,
            format!(
                "Same status ({status}); body of {body_size} bytes against {was_size} in the original."
            ),
        )
    } else {
        (
            AccessVerdict::Different,
            format!(
                "Same status ({status}), but a body of {body_size} bytes against {was_size} in the original."
            ),
        )
    }
}

fn view(role: AccessRole) -> AccessRoleView {
    AccessRoleView {
        id: role.id,
        name: role.name,
        headers: role
            .headers
            .into_iter()
            .map(|h| AccessHeader {
                name: h.name,
                value: h.value,
            })
            .collect(),
    }
}

fn stored(role: AccessRoleView) -> Result<AccessRole> {
    AccessRole {
        id: role.id,
        name: role.name,
        headers: role
            .headers
            .into_iter()
            .map(|h| RoleHeader {
                name: h.name.trim().to_owned(),
                value: h.value,
            })
            .collect(),
    }
    .normalized()
    .map_err(|reason| error(ErrorCode::InvalidInput, reason))
}

fn dedupe(ids: &[i64]) -> Vec<i64> {
    let mut seen = HashSet::new();
    ids.iter().copied().filter(|id| seen.insert(*id)).collect()
}

impl Aegis {
    /// Every access role, by name.
    pub fn access_roles(&self, id: &ProjectId) -> Result<Vec<AccessRoleView>> {
        Ok(self
            .db(id)?
            .access_roles()
            .map_err(from_store)?
            .into_iter()
            .map(view)
            .collect())
    }

    /// Saves a role (a new one when its id is 0) with its headers.
    pub fn access_role_save(
        &self,
        id: &ProjectId,
        role: AccessRoleView,
    ) -> Result<Vec<AccessRoleView>> {
        let result = (|| {
            let role = stored(role)?;
            let db = self.db(id)?;
            if role.id == 0
                && db.access_roles().map_err(from_store)?.len() >= aegis_store::MAX_ROLES
            {
                return Err(error(
                    ErrorCode::LimitExceeded,
                    "a project can have at most 20 access roles",
                ));
            }
            db.save_access_role(role).map_err(|e| match e {
                StoreError::NameTaken => error(
                    ErrorCode::InvalidInput,
                    "another role already has that name",
                ),
                other => from_store(other),
            })?;
            self.access_roles(id)
        })();
        self.audited("access_role_save", Some(id), result)
    }

    pub fn access_role_delete(&self, id: &ProjectId, role_id: i64) -> Result<Vec<AccessRoleView>> {
        let result = self
            .db(id)
            .and_then(|db| db.delete_access_role(role_id).map_err(from_store))
            .and_then(|()| self.access_roles(id));
        self.audited("access_role_delete", Some(id), result)
    }

    /// Sends each history request again as each role and compares the answers
    /// with the original ones. A request the scope refuses, or one that
    /// cannot be resent as it was, is reported and not sent.
    pub async fn access_run(
        &self,
        id: &ProjectId,
        exchange_ids: &[i64],
        role_ids: &[i64],
    ) -> Result<AccessReport> {
        let result = self.access_run_inner(id, exchange_ids, role_ids).await;
        self.audited("access_run", Some(id), result)
    }

    async fn access_run_inner(
        &self,
        id: &ProjectId,
        exchange_ids: &[i64],
        role_ids: &[i64],
    ) -> Result<AccessReport> {
        let exchange_ids = dedupe(exchange_ids);
        let role_ids = dedupe(role_ids);
        if exchange_ids.is_empty() || role_ids.is_empty() {
            return Err(error(
                ErrorCode::InvalidInput,
                "pick at least one request and one role",
            ));
        }
        if exchange_ids.len() > MAX_RUN_REQUESTS || role_ids.len() > MAX_RUN_ROLES {
            return Err(error(
                ErrorCode::LimitExceeded,
                "one run can replay at most 25 requests as at most 8 roles",
            ));
        }
        let inner = self.inner()?.clone();
        let egress = inner
            .egress
            .clone()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        let this = self.clone();
        let owned = id.clone();
        let (db, roles) = blocking(move || {
            let db = this.db(&owned)?;
            let all = db.access_roles().map_err(from_store)?;
            let roles = role_ids
                .iter()
                .map(|rid| {
                    all.iter()
                        .find(|r| r.id == *rid)
                        .cloned()
                        .ok_or_else(|| error(ErrorCode::NotFound, "an access role was not found"))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok((db, roles))
        })
        .await?;
        let policy = self.policy(id)?;
        let recorder = StoreRecorder::new(db.clone(), inner.record_slots.clone());
        let mut rows = Vec::with_capacity(exchange_ids.len());
        for exchange_id in exchange_ids {
            let reader = db.clone();
            let detail =
                blocking(move || reader.exchange_detail(exchange_id).map_err(from_store)).await?;
            let entry = &detail.entry;
            let mut row = AccessRow {
                exchange_id,
                method: entry.method.clone(),
                host: entry.host.clone(),
                path: entry.path.clone(),
                status: entry.status,
                body_size: entry.status.map(|_| {
                    detail.response_body.as_ref().map_or_else(
                        || {
                            body_size(
                                detail.response_head.as_deref().unwrap_or_default(),
                                entry.response_size,
                            )
                        },
                        |b| b.size,
                    )
                }),
                cells: Vec::new(),
                problem: None,
            };
            let text = match replay_text(&detail) {
                Ok((text, _)) => text,
                Err(e) => {
                    row.problem = Some(e.message);
                    rows.push(row);
                    continue;
                }
            };
            let protocol = recorded_protocol(&entry.http_version);
            let original = Original {
                status: entry.status,
                location: detail.response_head.as_deref().and_then(location_of),
                body_size: row.body_size,
                body: detail.response_body.as_ref(),
            };
            for role in &roles {
                let request = RepeaterRequest {
                    scheme: entry.scheme,
                    host: entry.host.clone(),
                    port: entry.port,
                    protocol,
                    request: apply_role(&text, &role.headers).into_bytes(),
                    update_length: false,
                    note: Some(format!(
                        "Access test as \"{}\" (replay of #{exchange_id})",
                        role.name
                    )),
                };
                match repeater::send(
                    &egress,
                    &policy,
                    &recorder,
                    &request,
                    &CancellationToken::new(),
                )
                .await
                {
                    Ok(sent) => {
                        let cell = match sent.response {
                            Ok(got) if got.incomplete.is_some() => AccessCell {
                                role_id: role.id,
                                exchange_id: Some(sent.exchange_id),
                                status: Some(got.status),
                                body_size: Some(got.body_size),
                                verdict: AccessVerdict::Failed,
                                detail: format!(
                                    "Got {}, but the response stopped before its end: {}",
                                    got.status,
                                    got.incomplete.unwrap_or_default()
                                ),
                            },
                            Ok(got) => {
                                let (verdict, detail) = verdict(
                                    &original,
                                    got.status,
                                    location_of(&got.text).as_deref(),
                                    body_of(&got.text),
                                    got.body_size,
                                );
                                AccessCell {
                                    role_id: role.id,
                                    exchange_id: Some(sent.exchange_id),
                                    status: Some(got.status),
                                    body_size: Some(got.body_size),
                                    verdict,
                                    detail,
                                }
                            }
                            Err(reason) => AccessCell {
                                role_id: role.id,
                                exchange_id: Some(sent.exchange_id),
                                status: None,
                                body_size: None,
                                verdict: AccessVerdict::Failed,
                                detail: reason,
                            },
                        };
                        row.cells.push(cell);
                    }
                    Err(RepeaterError::OutOfScope(reason)) => {
                        // The destination is the same for every role.
                        row.cells.clear();
                        row.problem = Some(format!("Not sent: out of scope ({reason})."));
                        break;
                    }
                    Err(RepeaterError::Invalid(reason)) => {
                        row.cells.clear();
                        row.problem = Some(format!("Not sent: {reason}."));
                        break;
                    }
                    Err(e @ (RepeaterError::PolicyUnavailable | RepeaterError::Record(_))) => {
                        return Err(error(ErrorCode::Internal, e.to_string()));
                    }
                    Err(RepeaterError::Cancelled) => {
                        return Err(error(ErrorCode::Cancelled, "the run was cancelled"));
                    }
                }
            }
            rows.push(row);
        }
        Ok(AccessReport { rows })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, value: &str) -> RoleHeader {
        RoleHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        }
    }

    #[test]
    fn a_role_replaces_and_removes_headers_and_keeps_the_rest() {
        let text = "GET /a HTTP/1.1\r\nHost: x\r\nCookie: s=admin\r\nauthorization: Bearer A\r\n\
                    X-Keep: 1\r\n\r\nbody\r\n\r\nmore";
        let out = apply_role(text, &[h("Cookie", "s=user"), h("Authorization", "")]);
        assert_eq!(
            out,
            "GET /a HTTP/1.1\r\nHost: x\r\nX-Keep: 1\r\nCookie: s=user\r\n\r\nbody\r\n\r\nmore"
        );
        let bare = apply_role("GET / HTTP/1.1\nHost: x\n\n", &[h("X-Role", "guest")]);
        assert_eq!(bare, "GET / HTTP/1.1\nHost: x\nX-Role: guest\n\n");
        let h2 = apply_role(
            "GET / HTTP/2\r\n:authority: x\r\ncookie: a\r\n\r\n",
            &[h("Cookie", "")],
        );
        assert_eq!(h2, "GET / HTTP/2\r\n:authority: x\r\n\r\n");
    }

    #[test]
    fn answers_are_compared_with_the_original() {
        let body = StoredBody {
            data: b"{\"secret\":1}".to_vec(),
            size: 12,
            truncated: false,
        };
        let original = Original {
            status: Some(200),
            location: None,
            body_size: Some(12),
            body: Some(&body),
        };
        let v = |status, b: &[u8], size| verdict(&original, status, None, b, size).0;
        assert_eq!(v(200, b"{\"secret\":1}", 12), AccessVerdict::Same);
        assert_eq!(v(200, b"{\"secret\":2}", 12), AccessVerdict::Similar);
        assert_eq!(v(200, b"x", 5000), AccessVerdict::Different);
        assert_eq!(v(403, b"", 0), AccessVerdict::Enforced);
        assert_eq!(v(302, b"", 0), AccessVerdict::Enforced);
        assert_eq!(v(404, b"", 0), AccessVerdict::Enforced);
        assert_eq!(v(500, b"", 0), AccessVerdict::Different);
        let none = Original {
            status: None,
            location: None,
            body_size: None,
            body: None,
        };
        assert_eq!(
            verdict(&none, 200, None, b"", 0).0,
            AccessVerdict::Different
        );

        // E-13: the page for one user, the login for the other.
        let sent_on = Original {
            status: Some(302),
            location: Some("/admin/users?deleted=5".into()),
            body_size: Some(0),
            body: None,
        };
        let v = |to| verdict(&sent_on, 302, to, b"", 0);
        assert_eq!(v(Some("/admin/users?deleted=5")).0, AccessVerdict::Same);
        assert_eq!(v(Some("/admin/users?deleted=6")).0, AccessVerdict::Similar);
        let (verdict, detail) = v(Some("/login?next=%2Fadmin"));
        assert_eq!(verdict, AccessVerdict::Different);
        assert!(detail.contains("to /login where"), "{detail}");
        assert_eq!(v(None).0, AccessVerdict::Different);
        assert_eq!(body_of(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nhi"), b"hi");
        assert_eq!(dedupe(&[3, 1, 3, 2, 1]), vec![3, 1, 2]);
    }
}
