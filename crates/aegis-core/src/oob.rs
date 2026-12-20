// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The out-of-band (Collaborator) client, work package C4 under ADR-0038.
//!
//! The operator points a project at an `aegis-oob` server: its poll address,
//! the DNS name payloads are made under, and the poll secret. Aegis hands out
//! payload hosts (`<token>.<domain>`), each recorded with what it was for, and
//! pulls the callbacks the server saw, storing each before it is matched.
//!
//! The rules of ADR-0038, each kept here:
//! 1. The settings come from the operator only (these calls); off by default.
//! 2. A poll is one `GET` through `Egress::service_call`, 5 s, 256 KiB.
//! 3. The poll address must not be in the project's scope, when saved and
//!    before every poll, so the secret never goes to a target.
//! 4. The payload domain is a DNS name that is not a public suffix and not in
//!    scope, so a planted host is never itself a target.
//! 5. Polling happens only on request while the project is open and the
//!    client is on; there is no background poll to cancel.
//! 6. Payloads and callbacks are stored in the project.
//! 7. The secret is in the OS keyring, never in the project or a report.

use std::time::Duration;

use aegis_ca::KeyringError;
use aegis_model::{
    ErrorCode, OobInteractionView, OobPayloadView, OobPollReport, OobProtocol, OobSettingsInput,
    OobSettingsView, ProjectId,
};
use aegis_model::{ScanConfidence, ScanSeverity};
use aegis_net::{ServiceCall, ServiceMethod};
use aegis_scope::{Destination, Scope, is_public_suffix};
use aegis_store::{
    NewFinding, OobInteraction, OobPayload, OobProtocol as StoredProtocol, OobSettings,
    PayloadOrigin, ProjectDb,
};
use serde::Deserialize;

use crate::live::blocking;
use crate::{Aegis, Result, error, from_store};

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Where callback server secrets are kept (ADR-0038 rule 7).
pub(crate) struct Secrets(pub(crate) std::sync::Arc<dyn aegis_ca::Keyring>);

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets")
    }
}

impl std::ops::Deref for Secrets {
    type Target = dyn aegis_ca::Keyring;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

/// The deadline for one poll (ADR-0038 rule 2).
const POLL_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of a poll answer read (ADR-0038 rule 2).
const POLL_MAX_RESPONSE: usize = 256 * 1024;
/// Characters of a token: lower-case base32, safe in any DNS label.
const TOKEN_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Length of a token: 20 characters, 100 bits.
const TOKEN_LEN: usize = 20;
/// The longest secret kept.
const MAX_SECRET: usize = 512;

/// One callback as the `aegis-oob` poll API sends it.
#[derive(Debug, Deserialize)]
struct Pulled {
    id: u64,
    protocol: String,
    at_unix_ms: u64,
    source: String,
    token: Option<String>,
    detail: String,
}

fn keyring_id(id: &ProjectId) -> String {
    format!("oob-{}", id.as_str())
}

fn keyring_problem(e: &KeyringError) -> aegis_model::AegisError {
    match e {
        KeyringError::Unavailable => error(
            ErrorCode::PermissionDenied,
            "No desktop keyring (Secret Service) is running, so the callback server's secret cannot be kept safely. Start GNOME Keyring or KWallet and try again.",
        ),
        KeyringError::Locked | KeyringError::Dismissed => error(
            ErrorCode::PermissionDenied,
            "The desktop keyring is locked. Unlock it and try again.",
        ),
        other => error(ErrorCode::Internal, format!("the keyring refused: {other}")),
    }
}

/// The poll address as an absolute `http` or `https` URL with no query,
/// fragment or user part, without a trailing slash.
fn checked_poll_url(raw: &str) -> Result<String> {
    let url = raw.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| {
            error(
                ErrorCode::InvalidInput,
                "the poll address must start with http:// or https://",
            )
        })?;
    if rest.is_empty() || rest.contains(['?', '#', '@', ' ']) {
        return Err(error(
            ErrorCode::InvalidInput,
            "the poll address must be a plain address, such as http://127.0.0.1:8899",
        ));
    }
    Destination::parse(&format!("{url}/")).map_err(|e| {
        error(
            ErrorCode::InvalidInput,
            format!("the poll address is not valid ({e})"),
        )
    })?;
    Ok(url.to_owned())
}

/// ADR-0038 rule 3: the secret would go with the poll, so the poll address
/// must not be a target.
fn poll_url_outside(scope: &Scope, url: &str) -> Result<()> {
    let destination = Destination::parse(&format!("{url}/interactions")).map_err(|e| {
        error(
            ErrorCode::InvalidInput,
            format!("the poll address is not valid ({e})"),
        )
    })?;
    if scope.admit(&destination).is_ok() {
        return Err(error(
            ErrorCode::OutOfScope,
            "the poll address is in this project's scope, so polling would send the server's secret to a target; use the callback server's own address",
        ));
    }
    Ok(())
}

/// ADR-0038 rule 4: a DNS name the operator controls, not a public suffix and
/// not in scope.
fn checked_domain(scope: &Scope, raw: &str) -> Result<String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // Room for a token label and its dot under the 253-character limit.
    if domain.len() > 253 - TOKEN_LEN - 1
        || !domain.contains('.')
        || !domain.split('.').all(label_ok)
    {
        return Err(error(
            ErrorCode::InvalidInput,
            "the payload domain must be a DNS name, such as oob.example.net",
        ));
    }
    if domain
        .split('.')
        .all(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(error(
            ErrorCode::InvalidInput,
            "the payload domain must be a DNS name, not an IP address",
        ));
    }
    if is_public_suffix(&domain) {
        return Err(error(
            ErrorCode::InvalidInput,
            format!("{domain} is a public suffix; use a domain you control"),
        ));
    }
    // The domain itself and the hosts under it, where payloads go.
    for host in [domain.clone(), format!("aegis-probe.{domain}")] {
        for scheme in ["http", "https"] {
            let probe = Destination::parse(&format!("{scheme}://{host}/")).map_err(|e| {
                error(
                    ErrorCode::InvalidInput,
                    format!("the payload domain is not valid ({e})"),
                )
            })?;
            if scope.admit(&probe).is_ok() {
                return Err(error(
                    ErrorCode::OutOfScope,
                    format!(
                        "{domain} or hosts under it are in this project's scope, so a payload would be a target; use the callback server's own domain"
                    ),
                ));
            }
        }
    }
    Ok(domain)
}

pub(crate) fn new_token() -> Result<String> {
    use std::io::Read as _;
    let mut bytes = [0u8; TOKEN_LEN];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| error(ErrorCode::Internal, "no random token could be made"))?;
    Ok(bytes
        .iter()
        .map(|b| char::from(TOKEN_ALPHABET[usize::from(b & 31)]))
        .collect())
}

fn payload_view(p: OobPayload) -> OobPayloadView {
    OobPayloadView {
        host: format!("{}.{}", p.token, p.domain),
        id: p.id,
        token: p.token,
        created_at: p.created_at,
        note: p.note,
    }
}

fn interaction_view(db: &ProjectDb, i: OobInteraction) -> Result<OobInteractionView> {
    let payload = match i.payload_id {
        Some(id) => db.oob_payload(id).map_err(from_store)?.map(payload_view),
        None => None,
    };
    Ok(OobInteractionView {
        id: i.id,
        protocol: match i.protocol {
            StoredProtocol::Dns => OobProtocol::Dns,
            StoredProtocol::Http => OobProtocol::Http,
            StoredProtocol::Https => OobProtocol::Https,
        },
        at: i.at,
        source: i.source,
        token: i.token,
        detail: i.detail,
        payload,
    })
}

/// A scanner payload's callback as a finding on the exchange that carried it.
fn scanner_finding(db: &ProjectDb, callback: &OobInteraction) -> Result<Option<NewFinding>> {
    let Some(payload) = callback
        .payload_id
        .map(|id| db.oob_payload(id))
        .transpose()
        .map_err(from_store)?
        .flatten()
    else {
        return Ok(None);
    };
    let (Some(probe), Some(exchange_id)) = (payload.probe.as_deref(), payload.exchange_id) else {
        return Ok(None);
    };
    let entry = db.exchange_entry(exchange_id).map_err(from_store)?;
    let point = payload.point.as_deref().unwrap_or("a parameter");
    let how = match callback.protocol {
        StoredProtocol::Dns => "DNS lookup",
        StoredProtocol::Http => "HTTP request",
        StoredProtocol::Https => "HTTPS request",
    };
    let fetched = callback.protocol != StoredProtocol::Dns;
    let host = format!("{}.{}", payload.token, payload.domain);
    let (title, what, remediation, confidence) = match probe {
        "ssrf-oob" => (
            "Out-of-band interaction: the server requests URLs it is given (blind SSRF)",
            format!("A URL to the payload host {host} was placed in `{point}`"),
            "Fetch only URLs whose host is on an allow list, resolve and check the address before connecting (no loopback, private or metadata addresses), and do not follow redirects to other hosts.",
            // A lookup alone can come from a filter or proxy that resolves
            // names it sees; a request to the host shows it was fetched.
            if fetched {
                ScanConfidence::Certain
            } else {
                ScanConfidence::Firm
            },
        ),
        "command-injection-oob" => (
            "Out-of-band interaction: input reaches a shell (blind command injection)",
            format!(
                "A shell lookup of the payload host {host}, $(nslookup …), was placed in `{point}`"
            ),
            "Do not pass request values to a shell. Call programs with an argument list rather than a command string, and allow only expected characters.",
            ScanConfidence::Firm,
        ),
        _ => return Ok(None),
    };
    let detail = format!(
        "{what} of exchange #{exchange_id}, and the callback server then saw a {how} for that host from {} at Unix time {} ms. The payload host is unique to this probe, so the target or something acting on its input made the lookup.",
        callback.source, callback.at
    );
    Ok(Some(NewFinding {
        kind: probe.to_owned(),
        severity: ScanSeverity::High,
        confidence,
        title: title.to_owned(),
        detail,
        remediation: remediation.to_owned(),
        host: entry.host,
        path: entry.path,
        exchange_id: Some(exchange_id),
        evidence: Some(callback.detail.chars().take(500).collect()),
    }))
}

/// Records a payload host planted by a scanner probe.
pub(crate) fn plant(
    db: &ProjectDb,
    domain: &str,
    exchange_id: i64,
    probe: &str,
    point: &str,
) -> Result<String> {
    let token = new_token()?;
    db.add_oob_payload(
        &token,
        domain,
        now_ms(),
        &PayloadOrigin {
            exchange_id: Some(exchange_id),
            probe: Some(probe),
            point: Some(point),
            note: None,
        },
    )
    .map_err(from_store)?;
    Ok(format!("{token}.{domain}"))
}

impl Aegis {
    /// The payload domain when the project's out-of-band client is on and
    /// passes its checks; scans then plant payloads under it.
    pub(crate) fn oob_scan_domain(&self, id: &ProjectId) -> Option<String> {
        self.oob_ready(id).ok().map(|(_, s)| s.payload_domain)
    }

    /// The project's out-of-band client settings.
    pub async fn oob_settings(&self, id: &ProjectId) -> Result<OobSettingsView> {
        let inner = self.inner()?.clone();
        let db = self.db(id)?;
        let settings = blocking(move || db.oob_settings().map_err(from_store)).await?;
        let secret_set = inner.oob_keyring.fetch(&keyring_id(id)).await.is_ok();
        Ok(OobSettingsView {
            enabled: settings.enabled,
            poll_url: settings.poll_url,
            payload_domain: settings.payload_domain,
            secret_set,
        })
    }

    /// Saves the out-of-band client settings after the checks of ADR-0038
    /// rules 3 and 4. Turning it on needs a poll address, a payload domain
    /// and a secret.
    pub async fn oob_settings_set(
        &self,
        id: &ProjectId,
        input: OobSettingsInput,
    ) -> Result<OobSettingsView> {
        let result = async {
            let inner = self.inner()?.clone();
            let db = self.db(id)?;
            let scope = inner.scope(&db)?;
            let poll_url = if input.poll_url.trim().is_empty() {
                String::new()
            } else {
                let url = checked_poll_url(&input.poll_url)?;
                poll_url_outside(&scope, &url)?;
                url
            };
            let payload_domain = if input.payload_domain.trim().is_empty() {
                String::new()
            } else {
                checked_domain(&scope, &input.payload_domain)?
            };
            let key = keyring_id(id);
            if let Some(secret) = &input.secret {
                if secret.is_empty() || secret.len() > MAX_SECRET {
                    return Err(error(
                        ErrorCode::InvalidInput,
                        format!("the secret must be 1 to {MAX_SECRET} characters"),
                    ));
                }
                inner
                    .oob_keyring
                    .store(&key, secret.as_bytes())
                    .await
                    .map_err(|e| keyring_problem(&e))?;
            }
            let secret_set = inner.oob_keyring.fetch(&key).await.is_ok();
            if input.enabled && (poll_url.is_empty() || payload_domain.is_empty() || !secret_set) {
                return Err(error(
                    ErrorCode::InvalidInput,
                    "to turn the client on, give the poll address, the payload domain and the secret",
                ));
            }
            let settings = OobSettings {
                enabled: input.enabled,
                poll_url,
                payload_domain,
            };
            let saved = settings.clone();
            blocking(move || db.set_oob_settings(&saved).map_err(from_store)).await?;
            Ok(OobSettingsView {
                enabled: settings.enabled,
                poll_url: settings.poll_url,
                payload_domain: settings.payload_domain,
                secret_set,
            })
        }
        .await;
        self.audited("oob_settings_set", Some(id), result)
    }

    /// The project's settings when the client is on, checked again against
    /// the scope as it is now.
    fn oob_ready(&self, id: &ProjectId) -> Result<(std::sync::Arc<ProjectDb>, OobSettings)> {
        let inner = self.inner()?;
        let db = self.db(id)?;
        let settings = db.oob_settings().map_err(from_store)?;
        if !settings.enabled {
            return Err(error(
                ErrorCode::InvalidInput,
                "the out-of-band client is off for this project; turn it on in Collaborator settings",
            ));
        }
        let scope = inner.scope(&db)?;
        poll_url_outside(&scope, &settings.poll_url)?;
        checked_domain(&scope, &settings.payload_domain)?;
        Ok((db, settings))
    }

    /// Hands out a new payload host and records it with `note`.
    pub async fn oob_payload_new(
        &self,
        id: &ProjectId,
        note: Option<String>,
    ) -> Result<OobPayloadView> {
        let (db, settings) = self.oob_ready(id)?;
        let token = new_token()?;
        let note = note
            .map(|n| n.trim().chars().take(200).collect::<String>())
            .filter(|n| !n.is_empty());
        let payload = blocking(move || {
            db.add_oob_payload(
                &token,
                &settings.payload_domain,
                now_ms(),
                &PayloadOrigin {
                    note: note.as_deref(),
                    ..PayloadOrigin::default()
                },
            )
            .map_err(from_store)
        })
        .await?;
        Ok(payload_view(payload))
    }

    /// Pulls new callbacks from the server once, stores each, and returns
    /// those new to this project.
    pub async fn oob_poll(&self, id: &ProjectId) -> Result<OobPollReport> {
        let result = async {
            let inner = self.inner()?.clone();
            let egress = inner
                .egress
                .clone()
                .map_err(|reason| error(ErrorCode::Network, reason))?;
            let (db, settings) = self.oob_ready(id)?;
            let secret = inner
                .oob_keyring
                .fetch(&keyring_id(id))
                .await
                .map_err(|e| match e {
                    KeyringError::NotFound => error(
                        ErrorCode::InvalidInput,
                        "no secret is kept for the callback server; enter it in Collaborator settings",
                    ),
                    other => keyring_problem(&other),
                })?;
            let secret = std::str::from_utf8(&secret)
                .map_err(|_| error(ErrorCode::Internal, "the kept secret is not text"))?
                .to_owned();
            let url = settings.poll_url.clone();
            let reader = db.clone();
            let after = blocking(move || reader.oob_last_server_id(&url).map_err(from_store)).await?;
            let reply = egress
                .service_call(ServiceCall {
                    method: ServiceMethod::Get,
                    url: format!("{}/interactions?after={after}", settings.poll_url),
                    headers: vec![("x-aegis-secret".to_owned(), secret)],
                    body: Vec::new(),
                    timeout: POLL_TIMEOUT,
                    max_response: POLL_MAX_RESPONSE,
                })
                .await
                .map_err(|e| error(ErrorCode::Network, format!("the callback server could not be reached: {e}")))?;
            if reply.status == 401 {
                return Err(error(
                    ErrorCode::PermissionDenied,
                    "the callback server refused the secret; check it in Collaborator settings",
                ));
            }
            if reply.status != 200 {
                return Err(error(
                    ErrorCode::Network,
                    format!("the callback server answered {}", reply.status),
                ));
            }
            let pulled: Vec<Pulled> = serde_json::from_slice(&reply.body).map_err(|_| {
                error(
                    ErrorCode::Network,
                    "the callback server's answer is not the list Aegis expects; is this an aegis-oob server?",
                )
            })?;
            let url = settings.poll_url;
            blocking(move || {
                let pulled_at = now_ms();
                let mut added = Vec::new();
                let mut findings = Vec::new();
                for p in pulled {
                    let protocol = match p.protocol.as_str() {
                        "dns" => StoredProtocol::Dns,
                        "http" => StoredProtocol::Http,
                        "https" => StoredProtocol::Https,
                        _ => continue,
                    };
                    let interaction = OobInteraction {
                        id: 0,
                        server_id: i64::try_from(p.id).unwrap_or(i64::MAX),
                        protocol,
                        at: i64::try_from(p.at_unix_ms).unwrap_or(i64::MAX),
                        source: p.source.chars().take(100).collect(),
                        token: p.token.map(|t| t.chars().take(63).collect::<String>().to_ascii_lowercase()),
                        detail: p.detail,
                        payload_id: None,
                    };
                    if let Some(stored) = db
                        .add_oob_interaction(&url, &interaction, pulled_at)
                        .map_err(from_store)?
                    {
                        if let Some(finding) = scanner_finding(&db, &stored)? {
                            findings.push(finding);
                        }
                        added.push(interaction_view(&db, stored)?);
                    }
                }
                if !findings.is_empty() {
                    db.scan_upsert(&findings).map_err(from_store)?;
                }
                added.reverse();
                Ok(OobPollReport { added })
            })
            .await
        }
        .await;
        self.audited("oob_poll", Some(id), result)
    }

    /// Stored callbacks, newest first, before the id `before`.
    pub async fn oob_interactions(
        &self,
        id: &ProjectId,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<OobInteractionView>> {
        let db = self.db(id)?;
        blocking(move || {
            db.oob_interactions(before, limit)
                .map_err(from_store)?
                .into_iter()
                .map(|i| interaction_view(&db, i))
                .collect()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_dns_safe_and_differ() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_eq!(a.len(), TOKEN_LEN);
        assert!(a.bytes().all(|c| TOKEN_ALPHABET.contains(&c)));
        assert_ne!(a, b);
    }

    #[test]
    fn poll_addresses_must_be_plain_http_urls() {
        assert_eq!(
            checked_poll_url(" http://127.0.0.1:8899/ ").unwrap(),
            "http://127.0.0.1:8899"
        );
        assert!(checked_poll_url("ftp://x").is_err());
        assert!(checked_poll_url("http://user@host").is_err());
        assert!(checked_poll_url("http://host/?secret=1").is_err());
        assert!(checked_poll_url("http://").is_err());
    }
}
