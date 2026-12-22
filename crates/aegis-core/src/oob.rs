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
//! 3. The poll address must not be a target: no include rule may cover its
//!    host on its port (a rule with no port covers every port; scheme and
//!    path limits do not matter), and every address the poll connects to must
//!    be on this machine and outside every in-scope address range for that
//!    port, checked on the addresses actually dialled. A remote aegis-oob is
//!    reached through an SSH tunnel to its loopback poll port (independent
//!    review F-1, F-7; made port-aware on 21 December 2026 for F-05, since
//!    the secret never crosses the connection).
//! 4. The payload domain is a DNS name that is not a public suffix and not in
//!    scope, so a planted host is never itself a target.
//! 5. Polling happens only on request while the project is open and the
//!    client is on; there is no background poll to cancel. The scope is read
//!    after the keyring, right before the call (review F-5).
//! 6. Payloads and callbacks are stored in the project.
//! 7. The secret is in the OS keyring, never in the project or a report.

use std::time::Duration;

use aegis_ca::KeyringError;
use aegis_model::{
    ErrorCode, OobInteractionView, OobPayloadView, OobPollReport, OobProtocol, OobSettingsInput,
    OobSettingsView, ProjectId,
};
use aegis_model::{ScanConfidence, ScanSeverity};
use aegis_net::{RefuseAddress, ServiceCall, ServiceMethod};
use aegis_scope::{Destination, Host, Scope, is_public_suffix};
use aegis_store::{
    NewFinding, OobCursor, OobInteraction, OobPayload, OobProtocol as StoredProtocol, OobSettings,
    OobStored, PayloadOrigin, ProjectDb,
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
/// The shortest secret accepted, as in `aegis-oob`.
const MIN_SECRET: usize = 32;

/// Callbacks asked for in one page.
const POLL_PAGE: usize = 200;
/// Pages read in one poll before the rest waits for the next.
const MAX_PAGES: usize = 10;

/// One page of the `aegis-oob` poll API.
#[derive(Debug, Deserialize)]
struct PulledPage {
    /// Random for each start of the server.
    instance: String,
    /// The lowest id the server still holds, 0 when none.
    oldest: u64,
    more: bool,
    interactions: Vec<Pulled>,
}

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

/// Removes a deleted project's callback server secret from the keyring, in
/// the background since the keyring may wait on an unlock prompt. Outside a
/// runtime, or if the keyring refuses, the item stays as an orphan that no
/// project reads; KNOWN_GAPS records this.
pub(crate) fn forget_secret(keyring: std::sync::Arc<dyn aegis_ca::Keyring>, id: &ProjectId) {
    let key = keyring_id(id);
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            if let Err(e) = keyring.remove(&key).await
                && !matches!(e, KeyringError::NotFound)
            {
                tracing::warn!(error = %e, "a deleted project's callback secret stayed in the keyring");
            }
        });
    }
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

/// The poll address in the canonical form it is kept in: `http://` or
/// `https://`, a host, a port and no trailing slash.
///
/// Accepted as written by people and by `aegis-oob`: `host:port`,
/// `[::1]:port` (a bare address means plain HTTP, which is what aegis-oob's
/// poll API speaks on loopback), or an `http://` or `https://` URL, with or
/// without a port and a path. No user part, query or fragment. An address
/// written as an IP must be on this machine; a name is checked on the
/// addresses it resolves to when it is dialled.
pub(crate) fn checked_poll_url(raw: &str) -> Result<String> {
    let text = raw.trim();
    let lower = text.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("http://") {
        ("http", &text[7..])
    } else if lower.starts_with("https://") {
        ("https", &text[8..])
    } else if text.contains("://") {
        return Err(error(ErrorCode::InvalidInput, POLL_SCHEME));
    } else {
        ("", text)
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest.contains(['?', '#', '@', ' ', '\\']) {
        return Err(error(ErrorCode::InvalidInput, POLL_PLAIN));
    }
    let scheme = if scheme.is_empty() {
        // A bare address: exactly a host and a port, as aegis-oob prints it.
        if rest.contains('/') {
            return Err(error(ErrorCode::InvalidInput, POLL_PLAIN));
        }
        let port = if let Some(v6) = rest.strip_prefix('[') {
            v6.split_once("]:").map(|(_, port)| port)
        } else if rest.matches(':').count() > 1 {
            return Err(error(ErrorCode::InvalidInput, POLL_V6));
        } else {
            rest.split_once(':').map(|(_, port)| port)
        };
        match port {
            Some(p) if p.parse::<u16>().is_ok_and(|p| p != 0) => {}
            Some(_) => return Err(error(ErrorCode::InvalidInput, POLL_PORT)),
            None => return Err(error(ErrorCode::InvalidInput, POLL_NO_PORT)),
        }
        "http"
    } else {
        scheme
    };
    let url = format!("{scheme}://{rest}");
    let destination = poll_destination(&url)?;
    if let Host::Ip(ip) = destination.host()
        && !ip.to_canonical().is_loopback()
    {
        return Err(error(ErrorCode::InvalidInput, NOT_LOCAL));
    }
    Ok(url)
}

fn poll_destination(url: &str) -> Result<Destination> {
    Destination::parse(&format!("{url}/")).map_err(|e| {
        error(
            ErrorCode::InvalidInput,
            format!("the poll address is not valid ({e})"),
        )
    })
}

const POLL_SCHEME: &str =
    "the poll address is http:// or https://, or just host:port such as 127.0.0.1:8666";
const POLL_PLAIN: &str = "the poll address is a plain address such as 127.0.0.1:8666 or http://127.0.0.1:8666, with no user name, query or spaces";
const POLL_V6: &str = "write an IPv6 poll address in brackets with its port, such as [::1]:8666";
const POLL_PORT: &str = "the poll port is a number from 1 to 65535";
const POLL_NO_PORT: &str =
    "add the poll port that aegis-oob prints when it starts, such as 127.0.0.1:8666";

const NOT_LOCAL: &str = "the poll address must be on this machine (127.0.0.1, ::1 or localhost); reach a remote aegis-oob through an SSH tunnel to its loopback poll port";

/// ADR-0038 rule 3 on the written address (as amended 21 December 2026): no
/// include rule may cover the poll's host on the poll's port, whatever scheme
/// or path the rule is limited to. A rule for that host with no port covers
/// every port. Another port of an in-scope host is allowed: the poll never
/// sends the secret, and a program there that is not aegis-oob receives one
/// nonce request and nothing else (ADR-0038, second amendment).
fn poll_url_outside(scope: &Scope, url: &str) -> Result<()> {
    let destination = poll_destination(url)?;
    let port = destination.port();
    let named = scope.names_host_on_port(destination.host(), port)
        || matches!(destination.host(), Host::Ip(ip)
            if scope.included_addresses_on_port(port).names(*ip))
        // Every loopback address and localhost are one host here (fifth
        // amendment): a lab on loopback usually answers on all of them.
        || (is_local_host(destination.host()) && scope.names_loopback_on_port(port));
    if named {
        return Err(error(
            ErrorCode::OutOfScope,
            format!(
                "this project's scope includes {} on port {port}, so the poll would go to a target; run aegis-oob's poll API on a port the scope does not cover, or limit the scope rule to the lab's own port",
                destination.host()
            ),
        ));
    }
    Ok(())
}

/// ADR-0038 rule 3 on what the poll actually connects to: only this machine,
/// and no address an include rule covers on the poll's port.
fn refuse_for(scope: &Scope, port: u16) -> RefuseAddress {
    let named = scope.included_addresses_on_port(port);
    let loopback_named = scope.names_loopback_on_port(port);
    std::sync::Arc::new(move |ip: std::net::IpAddr| {
        let ip = ip.to_canonical();
        if !ip.is_loopback() {
            return Some(format!("{ip}, which is not on this machine"));
        }
        (loopback_named || named.names(ip)).then(|| {
            format!("{ip} port {port}, which this project's scope covers (every loopback address counts as one host)")
        })
    })
}

/// Whether a written host is this machine by its own form: a loopback
/// address, `localhost` or a name below it.
fn is_local_host(host: &Host) -> bool {
    match host {
        Host::Ip(ip) => ip.to_canonical().is_loopback(),
        Host::Domain(name) => name == "localhost" || name.ends_with(".localhost"),
    }
}

/// Resolves the poll address once, when it is saved, and applies the checks
/// a poll applies before it connects (fifth amendment, check P-2), so a name
/// that every poll would refuse is refused at Save. Each poll checks again on
/// the addresses it dials.
async fn poll_address_usable(egress: &aegis_net::Egress, url: &str, scope: &Scope) -> Result<()> {
    let port = poll_destination(url)?.port();
    let refuse = refuse_for(scope, port);
    egress
        .service_check(&format!("{url}/"), Some(&refuse), POLL_TIMEOUT)
        .await
        .map_err(|e| match e {
            aegis_net::NetError::Endpoint(reason) => error(
                ErrorCode::OutOfScope,
                format!("the poll address would be refused at every poll: {reason}"),
            ),
            aegis_net::NetError::Resolve | aegis_net::NetError::Timeout => error(
                ErrorCode::InvalidInput,
                "the poll address's name could not be resolved on this machine; check the name, or use 127.0.0.1 or [::1]",
            ),
            other => error(
                ErrorCode::Network,
                format!("the poll address could not be checked: {other}"),
            ),
        })
}

fn mac(secret: &str, message: &str, body: &[u8]) -> hmac::Hmac<sha2::Sha256> {
    use hmac::{KeyInit, Mac};
    // HMAC takes a key of any length, so this cannot fail.
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(message.as_bytes());
    mac.update(body);
    mac
}

/// HMAC-SHA256 of `message` then `body` under the secret, as hex.
fn sign(secret: &str, message: &str, body: &[u8]) -> String {
    use hmac::Mac;
    mac(secret, message, body)
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Checks a hex MAC with the crate's constant-time comparison.
fn verify(secret: &str, message: &str, body: &[u8], hex: &[u8]) -> bool {
    use hmac::Mac;
    if hex.len() != 64 {
        return false;
    }
    let bytes: Option<Vec<u8>> = hex
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|p| u8::from_str_radix(p, 16).ok())
        })
        .collect();
    bytes.is_some_and(|b| mac(secret, message, body).verify_slice(&b).is_ok())
}

/// The protocol label `aegis-oob` binds into every MAC (ADR-0037 amendment).
const AUTH_LABEL: &str = "aegis-oob/1";

const NOT_OURS: &str = "the poll address did not prove it knows the secret, so nothing was sent to it: check the secret, and that the address is your aegis-oob server and not another program on that port";

/// One GET through `service_call` under ADR-0038 rules 2 and 3.
async fn poll_get(
    egress: &aegis_net::Egress,
    url: String,
    headers: Vec<(String, String)>,
    scope: &Scope,
) -> Result<aegis_net::ServiceReply> {
    let port = Destination::parse(&url)
        .map_err(|e| {
            error(
                ErrorCode::InvalidInput,
                format!("the poll address is not valid ({e})"),
            )
        })?
        .port();
    egress
        .service_call(ServiceCall {
            method: ServiceMethod::Get,
            url,
            headers,
            body: Vec::new(),
            timeout: POLL_TIMEOUT,
            max_response: POLL_MAX_RESPONSE,
            refuse: Some(refuse_for(scope, port)),
        })
        .await
        .map_err(|e| match e {
            aegis_net::NetError::Endpoint(reason) => error(
                ErrorCode::OutOfScope,
                format!("the poll was not sent: {reason}"),
            ),
            aegis_net::NetError::ResponseTooLarge => error(
                ErrorCode::Network,
                "the callback server's answer was larger than Aegis reads at once; nothing from it was kept",
            ),
            other => error(
                ErrorCode::Network,
                format!("the callback server could not be reached: {other}"),
            ),
        })
}

/// Reads one page by challenge-response, so the secret never crosses the
/// connection (re-review RR-2): a client nonce goes out; the answer must
/// prove the secret before anything else is sent; the request carries a MAC
/// over both nonces and its exact target; the page must carry a MAC too.
async fn pull_page(
    egress: &aegis_net::Egress,
    poll_url: &str,
    target: &str,
    secret: &str,
    scope: &Scope,
) -> Result<PulledPage> {
    let client = random_hex()?;
    let challenge = poll_get(
        egress,
        format!("{poll_url}/challenge?client={client}"),
        Vec::new(),
        scope,
    )
    .await?;
    if challenge.status == 401 {
        return Err(error(ErrorCode::PermissionDenied, NOT_OURS));
    }
    #[derive(Deserialize)]
    struct Challenge {
        server: String,
        proof: String,
    }
    let challenge: Challenge = (challenge.status == 200)
        .then(|| serde_json::from_slice(&challenge.body).ok())
        .flatten()
        .filter(|c: &Challenge| {
            c.server.len() <= 64 && c.server.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .ok_or_else(|| {
            error(
                ErrorCode::Network,
                "the poll address does not answer like an aegis-oob server of this version",
            )
        })?;
    if !verify(
        secret,
        &format!("{AUTH_LABEL} server\n{client}\n{}", challenge.server),
        b"",
        challenge.proof.as_bytes(),
    ) {
        return Err(error(ErrorCode::PermissionDenied, NOT_OURS));
    }
    let answer = sign(
        secret,
        &format!(
            "{AUTH_LABEL} client\n{client}\n{}\n{target}",
            challenge.server
        ),
        b"",
    );
    let reply = poll_get(
        egress,
        format!("{poll_url}{target}"),
        vec![(
            "x-aegis-auth".to_owned(),
            format!("{} {answer}", challenge.server),
        )],
        scope,
    )
    .await?;
    if reply.status == 401 {
        return Err(error(
            ErrorCode::PermissionDenied,
            "the callback server refused the poll; check the secret in Collaborator settings",
        ));
    }
    if reply.status != 200 {
        return Err(error(
            ErrorCode::Network,
            format!("the callback server answered {}", reply.status),
        ));
    }
    let Some(split) = reply.body.iter().position(|&b| b == b'\n') else {
        return Err(error(
            ErrorCode::Network,
            "the callback server's answer is not what Aegis expects",
        ));
    };
    let (mac, page) = (&reply.body[..split], &reply.body[split + 1..]);
    if !verify(
        secret,
        &format!("{AUTH_LABEL} page\n{}\n", challenge.server),
        page,
        mac,
    ) {
        return Err(error(
            ErrorCode::PermissionDenied,
            "the callback server's answer did not carry a valid signature; nothing from it was kept",
        ));
    }
    serde_json::from_slice(page).map_err(|_| {
        error(
            ErrorCode::Network,
            "the callback server's answer is not what Aegis expects; is this an aegis-oob server of this version?",
        )
    })
}

/// ADR-0038 rule 4: a DNS name the operator controls, not a public suffix,
/// and neither it nor any name below it named by an include rule, whatever
/// port, scheme or path the rule is limited to.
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
    if scope.names_below(&domain) {
        return Err(error(
            ErrorCode::OutOfScope,
            format!(
                "{domain} or names under it are in this project's scope, so a payload would be a target; use the callback server's own domain"
            ),
        ));
    }
    Ok(domain)
}

/// What the keyring says about a project's secret: kept, missing, or a
/// problem reaching it (such as a locked keyring).
async fn secret_state(secrets: &Secrets, id: &ProjectId) -> (bool, Option<String>) {
    match secrets.fetch(&keyring_id(id)).await {
        Ok(_) => (true, None),
        Err(KeyringError::NotFound) => (false, None),
        Err(e) => (false, Some(keyring_problem(&e).message)),
    }
}

/// Visible ASCII, as `aegis-oob` takes it on its command line, and at least
/// [`MIN_SECRET`] characters: the challenge answers anyone who reaches the
/// poll port, so a short secret could be guessed offline (re-review check
/// C-2).
fn checked_secret(secret: &str) -> Result<()> {
    if secret.len() < MIN_SECRET
        || secret.len() > MAX_SECRET
        || !secret.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(error(
            ErrorCode::InvalidInput,
            format!(
                "the secret must be {MIN_SECRET} to {MAX_SECRET} visible ASCII characters, with no spaces; aegis-oob prints one when started without --secret"
            ),
        ));
    }
    Ok(())
}

/// 128 random bits as 32 lower-case hex characters.
fn random_hex() -> Result<String> {
    use std::io::Read as _;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| error(ErrorCode::Internal, "no random nonce could be made"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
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
    let payload = db
        .oob_payload(i.payload_id)
        .map_err(from_store)?
        .map(payload_view);
    Ok(OobInteractionView {
        id: i.id,
        protocol: match i.protocol {
            StoredProtocol::Dns => OobProtocol::Dns,
            StoredProtocol::Http => OobProtocol::Http,
            StoredProtocol::Https => OobProtocol::Https,
        },
        at: i.at,
        source: i.source,
        token: Some(i.token),
        detail: i.detail,
        payload,
    })
}

/// A scanner payload's callback as a finding on the exchange that carried it.
fn scanner_finding(db: &ProjectDb, callback: &OobInteraction) -> Result<Option<NewFinding>> {
    let Some(payload) = db.oob_payload(callback.payload_id).map_err(from_store)? else {
        return Ok(None);
    };
    let (Some(probe), Some(exchange_id)) = (payload.probe.as_deref(), payload.exchange_id) else {
        return Ok(None);
    };
    // The probe's exchange may have been deleted since; the callback is
    // still kept and shown, with no finding to attach.
    let entry = match db.exchange_entry(exchange_id) {
        Ok(entry) => entry,
        Err(aegis_store::StoreError::NotFound) => return Ok(None),
        Err(e) => return Err(from_store(e)),
    };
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
            // A lookup alone can come from a filter, log pipeline or link
            // scanner that resolves names it sees in the request (re-review
            // RR-4); a request to the host shows it was fetched.
            if fetched {
                ScanConfidence::Certain
            } else {
                ScanConfidence::Tentative
            },
        ),
        "command-injection-oob" => (
            "Out-of-band interaction: input reaches a shell (blind command injection)",
            format!(
                "A shell lookup of the payload host {host}, written so that only a shell joins its name, $(nslookup …$(echo …)…), was placed in `{point}`"
            ),
            "Do not pass request values to a shell. Call programs with an argument list rather than a command string, and allow only expected characters.",
            ScanConfidence::Firm,
        ),
        _ => return Ok(None),
    };
    let mut detail = format!(
        "{what} of exchange #{exchange_id}, and the callback server then saw a {how} for that host from {} at Unix time {} ms. The payload host is unique to this probe, so the target or something acting on its input made the lookup.",
        visible(&callback.source),
        callback.at
    );
    if probe == "ssrf-oob" && !fetched {
        detail.push_str(" Only a DNS lookup was seen: a filter or log system that resolves names it finds can cause one, so confirm that the target itself fetches the URL.");
    }
    Ok(Some(NewFinding {
        kind: probe.to_owned(),
        severity: ScanSeverity::High,
        confidence,
        title: title.to_owned(),
        detail,
        remediation: remediation.to_owned(),
        scheme: Some(entry.scheme),
        host: entry.host,
        port: Some(entry.port),
        path: entry.path,
        point: payload.point.as_deref().map(point_of_label),
        exchange_id: Some(exchange_id),
        evidence: Some(visible(
            &callback.detail.chars().take(500).collect::<String>(),
        )),
        evidence_exchange_id: None,
        observed_at: None,
    }))
}

/// The issue point of a planted payload, from the label the scanner stored
/// with it (`Point::label` in aegis-proxy): a parameter's bare name, or the
/// kind of input then its name.
fn point_of_label(label: &str) -> aegis_model::ScanPoint {
    use aegis_model::{ScanPoint, ScanPointKind};
    for (prefix, kind) in [
        ("header ", ScanPointKind::Header),
        ("cookie ", ScanPointKind::Cookie),
        ("JSON value ", ScanPointKind::Json),
        ("path segment ", ScanPointKind::PathSegment),
        ("XML value ", ScanPointKind::Xml),
    ] {
        if let Some(name) = label.strip_prefix(prefix) {
            return ScanPoint {
                kind,
                name: name.to_owned(),
            };
        }
    }
    ScanPoint {
        kind: ScanPointKind::Param,
        name: label.to_owned(),
    }
}

/// Shows characters that change how text reads without being seen as
/// `\u{…}` escapes (re-review RR-5): callback text is written by whoever
/// made the callback, and findings reach the screen and reports.
pub(crate) fn visible(text: &str) -> String {
    let hidden = |c: char| {
        let n = u32::from(c);
        (c.is_control() && c != '\n' && c != '\t' && c != '\r')
            || matches!(n, 0x061c | 0x180e | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2069 | 0xfeff | 0xfff9..=0xfffb | 0xe0000..=0xe007f)
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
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

/// What storing one page came to.
/// Why a page could not be stored: the store, or raising a finding.
enum PageError {
    Store(aegis_store::StoreError),
    Raise(aegis_model::AegisError),
}

impl From<aegis_store::StoreError> for PageError {
    fn from(e: aegis_store::StoreError) -> Self {
        Self::Store(e)
    }
}

struct PageStep {
    added: Vec<OobInteractionView>,
    ignored: u32,
    warnings: Vec<String>,
    full: bool,
    /// The server is a new instance: ask again from its start.
    restarted: bool,
}

/// Keeps the page's callbacks that carry a payload of this project, raises
/// findings for scanner payloads, and moves the cursor. Says when the server
/// started again or dropped callbacks before they were read (review F-3).
fn store_page(
    db: &ProjectDb,
    url: &str,
    cursor: Option<OobCursor>,
    page: PulledPage,
) -> Result<PageStep> {
    let mut step = PageStep {
        added: Vec::new(),
        ignored: 0,
        warnings: Vec::new(),
        full: false,
        restarted: false,
    };
    let mut after = match &cursor {
        Some(c) if c.instance == page.instance => c.last_id,
        Some(_) => {
            // This page was cut at the old server's position; start again
            // from the beginning of the new one with the next request.
            step.warnings.push(
                "The callback server started again since the last poll; callbacks it held before then are gone.".to_owned(),
            );
            step.restarted = true;
            db.set_oob_cursor(
                url,
                &OobCursor {
                    instance: page.instance,
                    last_id: 0,
                },
            )
            .map_err(from_store)?;
            return Ok(step);
        }
        None => 0,
    };
    let oldest = i64::try_from(page.oldest).unwrap_or(i64::MAX);
    // On a first read the server's dropped callbacks may all predate this
    // project: they matter only if the oldest one it still holds came after
    // the first payload, so a dropped one could have been ours (re-review
    // check C-4).
    let could_be_ours = after > 0
        || match (
            db.oob_first_payload_at().map_err(from_store)?,
            page.interactions.first(),
        ) {
            (None, _) => false,
            (Some(first), Some(held)) => i64::try_from(held.at_unix_ms).unwrap_or(i64::MAX) > first,
            (Some(_), None) => true,
        };
    if oldest > after.saturating_add(1) && could_be_ours {
        // Also on the first poll: payloads may have been planted by a scan
        // while nobody had the Collaborator screen open (re-review RR-7).
        step.warnings.push(format!(
            "The callback server dropped {} callbacks before {} read them (its log is full); some may have been for this project.",
            oldest - after - 1,
            if after == 0 { "this project first" } else { "they were" }
        ));
    }
    let pulled_at = now_ms();
    // Callbacks Aegis can read, in the server's order; the rest are counted.
    let mut order: Vec<(i64, bool)> = Vec::new();
    let mut readable = Vec::new();
    for p in page.interactions {
        let server_id = i64::try_from(p.id).unwrap_or(i64::MAX);
        let protocol = match p.protocol.as_str() {
            "dns" => Some(StoredProtocol::Dns),
            "http" => Some(StoredProtocol::Http),
            "https" => Some(StoredProtocol::Https),
            _ => None,
        };
        // The label next to the domain is the token. Servers before 0.12.1
        // send every label in front of the domain, `www.<token>` for one.
        let token = p.token.map(|t| {
            let label = t.rsplit('.').next().unwrap_or_default();
            label
                .chars()
                .take(63)
                .collect::<String>()
                .to_ascii_lowercase()
        });
        let (Some(protocol), Some(token)) = (protocol, token) else {
            order.push((server_id, false));
            continue;
        };
        order.push((server_id, true));
        readable.push(OobInteraction {
            id: 0,
            instance: page.instance.clone(),
            server_id,
            protocol,
            at: i64::try_from(p.at_unix_ms).unwrap_or(i64::MAX),
            source: p.source.chars().take(100).collect(),
            token,
            detail: p.detail,
            payload_id: 0,
        });
    }
    // Findings are written in the same transaction as the callbacks that
    // raise them (re-review check C-5).
    let mut outcomes = db
        .add_oob_page(url, &readable, pulled_at, |stored| {
            scanner_finding(db, stored).map_err(PageError::Raise)
        })
        .map_err(|e| match e {
            PageError::Store(e) => from_store(e),
            PageError::Raise(e) => e,
        })?
        .into_iter();
    for (server_id, read) in order {
        if !read {
            step.ignored += 1;
            after = after.max(server_id);
            continue;
        }
        match outcomes.next() {
            Some(OobStored::Added(stored)) => {
                step.added.push(interaction_view(db, stored)?);
            }
            Some(OobStored::NotOurs) => step.ignored += 1,
            Some(OobStored::Seen) => {}
            Some(OobStored::Full) | None => {
                // Not past this one: it is read again once there is room
                // (re-review RR-6).
                step.full = true;
                step.warnings.push(format!(
                    "This project already keeps {} callbacks, so new ones wait on the callback server. Clear callbacks in Collaborator to keep collecting.",
                    aegis_store::MAX_OOB_INTERACTIONS
                ));
                break;
            }
        }
        after = after.max(server_id);
    }
    db.set_oob_cursor(
        url,
        &OobCursor {
            instance: page.instance,
            last_id: after,
        },
    )
    .map_err(from_store)?;
    Ok(step)
}

impl Aegis {
    /// The payload domain when the project's out-of-band client is on and
    /// passes its checks; scans then plant payloads under it.
    pub(crate) fn oob_scan_domain(&self, id: &ProjectId) -> Option<String> {
        self.oob_ready(id).ok().map(|(_, s, _)| s.payload_domain)
    }

    /// Whether an active scan started now would plant Collaborator payloads,
    /// by the same check the scan makes, and why not when it would not.
    #[must_use]
    pub fn scan_oob_state(&self, id: &ProjectId) -> aegis_model::ScanOobState {
        match self.oob_ready(id) {
            Ok((_, settings, _)) => aegis_model::ScanOobState {
                on: true,
                payload_domain: Some(settings.payload_domain),
                reason: None,
            },
            Err(e) => aegis_model::ScanOobState {
                on: false,
                payload_domain: None,
                reason: Some(e.message),
            },
        }
    }

    /// The project's out-of-band client settings.
    pub async fn oob_settings(&self, id: &ProjectId) -> Result<OobSettingsView> {
        let inner = self.inner()?.clone();
        let db = self.db(id)?;
        let settings = blocking(move || db.oob_settings().map_err(from_store)).await?;
        let (secret_set, secret_problem) = secret_state(&inner.oob_keyring, id).await;
        Ok(OobSettingsView {
            enabled: settings.enabled,
            poll_url: settings.poll_url,
            payload_domain: settings.payload_domain,
            secret_set,
            secret_problem,
        })
    }

    /// Saves the out-of-band client settings after the checks of ADR-0038
    /// rules 3 and 4. Turning it on needs a poll address, a payload domain
    /// and a secret. An empty secret forgets the kept one.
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
                let egress = inner
                    .egress
                    .as_ref()
                    .map_err(|reason| error(ErrorCode::Network, reason))?;
                poll_address_usable(egress, &url, &scope).await?;
                url
            };
            let payload_domain = if input.payload_domain.trim().is_empty() {
                String::new()
            } else {
                checked_domain(&scope, &input.payload_domain)?
            };
            let key = keyring_id(id);
            match input.secret.as_deref() {
                None => {}
                Some("") => match inner.oob_keyring.remove(&key).await {
                    Ok(()) | Err(KeyringError::NotFound) => {}
                    Err(e) => return Err(keyring_problem(&e)),
                },
                Some(secret) => {
                    checked_secret(secret)?;
                    inner
                        .oob_keyring
                        .store(&key, secret.as_bytes())
                        .await
                        .map_err(|e| keyring_problem(&e))?;
                }
            }
            let (secret_set, secret_problem) = secret_state(&inner.oob_keyring, id).await;
            if input.enabled && (poll_url.is_empty() || payload_domain.is_empty() || !secret_set) {
                return Err(error(
                    ErrorCode::InvalidInput,
                    secret_problem.clone().unwrap_or_else(|| {
                        "to turn the client on, give the poll address, the payload domain and the secret".to_owned()
                    }),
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
                secret_problem,
            })
        }
        .await;
        self.audited("oob_settings_set", Some(id), result)
    }

    /// The project's settings and scope when the client is on, checked again
    /// against the scope as it is now.
    fn oob_ready(&self, id: &ProjectId) -> Result<(std::sync::Arc<ProjectDb>, OobSettings, Scope)> {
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
        Ok((db, settings, scope))
    }

    /// Hands out a new payload host and records it with `note`.
    pub async fn oob_payload_new(
        &self,
        id: &ProjectId,
        note: Option<String>,
    ) -> Result<OobPayloadView> {
        let (db, settings, _) = self.oob_ready(id)?;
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

    /// Pulls new callbacks from the server, a page at a time, and keeps
    /// those that carry a payload of this project; returns those new here.
    pub async fn oob_poll(&self, id: &ProjectId) -> Result<OobPollReport> {
        let result = async {
            let inner = self.inner()?.clone();
            let egress = inner
                .egress
                .clone()
                .map_err(|reason| error(ErrorCode::Network, reason))?;
            // The keyring can wait on an unlock prompt, so it comes first and
            // the scope is read after it, right before the call (review F-5).
            self.oob_ready(id)?;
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
            let mut report = OobPollReport {
                added: Vec::new(),
                ignored: 0,
                warnings: Vec::new(),
            };
            for _ in 0..MAX_PAGES {
                let (db, settings, scope) = self.oob_ready(id)?;
                let url = settings.poll_url.clone();
                let reader = db.clone();
                let cursor =
                    blocking(move || reader.oob_cursor(&url).map_err(from_store)).await?;
                let after = cursor.as_ref().map_or(0, |c| c.last_id);
                let secret = std::str::from_utf8(&secret)
                    .map_err(|_| error(ErrorCode::Internal, "the kept secret is not text"))?;
                let target = format!("/interactions?after={after}&limit={POLL_PAGE}");
                let page = pull_page(&egress, &settings.poll_url, &target, secret, &scope).await?;
                let more = page.more;
                let url = settings.poll_url;
                let step = blocking(move || store_page(&db, &url, cursor, page)).await?;
                report.ignored = report.ignored.saturating_add(step.ignored);
                report.warnings.extend(step.warnings);
                report.added.extend(step.added);
                if step.restarted {
                    continue;
                }
                if !more || step.full {
                    break;
                }
            }
            report.added.reverse();
            Ok(report)
        }
        .await;
        self.audited("oob_poll", Some(id), result)
    }

    /// Removes every callback this project keeps, so collecting can go on
    /// once the cap is reached. Payloads, findings and the poll position stay.
    pub async fn oob_clear(&self, id: &ProjectId) -> Result<u64> {
        let result = async {
            let db = self.db(id)?;
            blocking(move || db.clear_oob_interactions().map_err(from_store)).await
        }
        .await;
        self.audited("oob_clear", Some(id), result)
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
    fn hidden_characters_are_shown_as_escapes() {
        assert_eq!(visible("a\tb\r\nc"), "a\tb\r\nc");
        assert_eq!(
            visible("x\u{202e}y\u{200b}\u{1}\u{2028}\u{e0041}\u{180e}"),
            "x\\u{202E}y\\u{200B}\\u{0001}\\u{2028}\\u{E0041}\\u{180E}"
        );
        assert_eq!(visible("héllo ✓"), "héllo ✓");
    }

    #[test]
    fn hmac_matches_rfc_4231_case_2_and_checks_in_constant_time() {
        let good = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert_eq!(sign("Jefe", "what do ya want ", b"for nothing?"), good);
        assert!(verify(
            "Jefe",
            "what do ya want for nothing?",
            b"",
            good.as_bytes()
        ));
        let mut bad = good.as_bytes().to_vec();
        bad[63] = b'4';
        assert!(!verify("Jefe", "what do ya want for nothing?", b"", &bad));
        assert!(!verify("Jefe", "what do ya want for nothing?", b"", b"zz"));
        assert!(!verify(
            "Jefe",
            "what do ya want for nothing?",
            b"",
            &[b'g'; 64]
        ));
    }

    #[test]
    fn secrets_must_be_long_visible_ascii() {
        assert!(checked_secret(&"a".repeat(31)).is_err());
        assert!(checked_secret(&"a".repeat(32)).is_ok());
        assert!(checked_secret(&format!("{} b", "a".repeat(32))).is_err());
        assert!(checked_secret(&"a".repeat(513)).is_err());
    }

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

    /// F-05: the GUI took only a URL while aegis-oob prints host:port. Both
    /// forms are accepted and kept as one canonical URL; the same table is
    /// checked in the window (`pollAddressProblem`) and in aegis-oob.
    #[test]
    fn poll_addresses_are_accepted_as_aegis_oob_prints_them() {
        for (raw, kept) in [
            ("127.0.0.1:8666", "http://127.0.0.1:8666"),
            (" 127.0.0.1:8899/ ", "http://127.0.0.1:8899"),
            ("[::1]:8666", "http://[::1]:8666"),
            ("localhost:8666", "http://localhost:8666"),
            ("HTTP://127.0.0.1:8666", "http://127.0.0.1:8666"),
            ("https://127.0.0.1:8666", "https://127.0.0.1:8666"),
            ("http://[::1]:8666/", "http://[::1]:8666"),
            ("http://127.0.0.1:8666/oob", "http://127.0.0.1:8666/oob"),
        ] {
            assert_eq!(checked_poll_url(raw).unwrap(), kept, "{raw}");
        }
        for (raw, why) in [
            ("127.0.0.1", POLL_NO_PORT),
            ("localhost", POLL_NO_PORT),
            ("::1:8666", POLL_V6),
            ("127.0.0.1:0", POLL_PORT),
            ("127.0.0.1:70000", POLL_PORT),
            ("127.0.0.1:8666/x", POLL_PLAIN),
            ("tcp://127.0.0.1:8666", POLL_SCHEME),
            ("192.0.2.1:8666", NOT_LOCAL),
            ("http://10.0.0.1:8666", NOT_LOCAL),
            ("[2001:db8::1]:8666", NOT_LOCAL),
        ] {
            let e = checked_poll_url(raw).unwrap_err();
            assert_eq!(e.message, why, "{raw}");
        }
    }
}
