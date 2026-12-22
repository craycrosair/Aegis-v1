// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The Intercept queue (`docs/WP3_DESIGN.md` section 6). A held message keeps
//! its client waiting until the operator forwards, edits or drops it. Nothing
//! is held when interception is off for that direction; switching it off
//! forwards whatever of that direction is held, unchanged.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::{Semaphore, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::rewrite::{RewriteRule, Rewriter, RuleError};

/// At most this many messages are held at once; a client that would hold
/// another waits (back-pressure, never loss).
pub const MAX_HELD: usize = 100;
/// A held message not decided within this time is answered with an error.
/// Browsers give up on a request after about five minutes as well.
pub const HOLD_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
    /// A WebSocket message from the browser.
    WsToServer,
    /// A WebSocket message from the server.
    WsToClient,
}

impl Direction {
    fn is_websocket(self) -> bool {
        matches!(self, Self::WsToServer | Self::WsToClient)
    }
}

/// What the list shows for one held message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSummary {
    pub id: u64,
    pub direction: Direction,
    /// The history entry of a held response. A held request is recorded
    /// only once it is decided, as what was sent.
    pub exchange_id: Option<i64>,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub http_version: String,
    /// Milliseconds since the Unix epoch.
    pub held_at: i64,
    /// True when the body is not valid UTF-8 and so cannot be edited as text.
    pub binary_body: bool,
}

/// A held message in its editable text form.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldMessage {
    pub summary: HeldSummary,
    pub text: Vec<u8>,
}

impl fmt::Debug for HeldMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldMessage")
            .field("summary", &self.summary)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// The operator's choice for a held message.
#[derive(Clone, PartialEq, Eq)]
pub enum Decision {
    Forward,
    /// Send this text instead. With `update_length`, Content-Length is set
    /// to the body's size.
    Edited {
        text: Vec<u8>,
        update_length: bool,
    },
    Drop,
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward => f.write_str("Forward"),
            Self::Edited {
                text,
                update_length,
            } => f
                .debug_struct("Edited")
                .field("text_len", &text.len())
                .field("update_length", update_length)
                .finish(),
            Self::Drop => f.write_str("Drop"),
        }
    }
}

/// What became of a held message, as the forwarding side sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Forward,
    /// The edited message, already checked and in wire form.
    Edited(Vec<u8>),
    /// Changed by match and replace only, already checked and in wire form.
    Rewritten(Vec<u8>),
    Drop,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecideError {
    #[error("that message is no longer held")]
    NotHeld,
    #[error("the edited message cannot be sent: {0}")]
    Invalid(String),
}

/// Who needs a request read whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WantedBy {
    Operator,
    Rule,
}

impl WantedBy {
    /// Why a call whose request did not end is not sent.
    pub(crate) const fn refusal(self) -> &'static str {
        match self {
            Self::Operator => {
                "not sent: Intercept cannot hold a streaming call, whose request does not end \
                 before it is answered; switch request interception off to let it through"
            }
            Self::Rule => {
                "not sent: match and replace cannot change a streaming call, whose request does \
                 not end before it is answered; switch off the request rules to let it through"
            }
        }
    }

    /// Said in history first of a request over 32 MiB, which is passed on.
    pub(crate) const fn passed_by(self) -> &'static str {
        match self {
            Self::Operator => "not held in Intercept, because it is over 32 MiB; ",
            Self::Rule => "not changed by match and replace, because it is over 32 MiB; ",
        }
    }
}

/// Checks edited text and turns it into what will be sent.
pub(crate) type Validator =
    Box<dyn Fn(&[u8], bool) -> Result<Vec<u8>, String> + Send + Sync + 'static>;

struct Entry {
    message: HeldMessage,
    validate: Validator,
    answer: oneshot::Sender<Outcome>,
}

#[derive(Default)]
struct State {
    requests: bool,
    responses: bool,
    websockets: bool,
    next: u64,
    held: BTreeMap<u64, Entry>,
}

/// The queue shared by every proxy connection and the engine.
pub struct Intercept {
    state: Mutex<State>,
    rewriter: RwLock<Arc<Rewriter>>,
    slots: Arc<Semaphore>,
    changed: watch::Sender<u64>,
    timeout: Duration,
}

impl fmt::Debug for Intercept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("Intercept")
            .field("requests", &state.requests)
            .field("responses", &state.responses)
            .field("websockets", &state.websockets)
            .field("held", &state.held.len())
            .finish()
    }
}

impl Default for Intercept {
    fn default() -> Self {
        Self::new(HOLD_TIMEOUT)
    }
}

/// Removes the entry if the waiting side goes away (client closed, proxy
/// stopped), so nothing stays listed that can no longer be sent.
struct Unlist<'a> {
    queue: &'a Intercept,
    id: u64,
}

impl Drop for Unlist<'_> {
    fn drop(&mut self) {
        if self.queue.lock().held.remove(&self.id).is_some() {
            self.queue.bump();
        }
    }
}

impl Intercept {
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            state: Mutex::new(State::default()),
            rewriter: RwLock::new(Arc::new(Rewriter::default())),
            slots: Arc::new(Semaphore::new(MAX_HELD)),
            changed: watch::channel(0).0,
            timeout,
        }
    }

    /// Replaces the match-and-replace rules; messages already passing keep
    /// the rules they started with.
    pub fn set_rules(&self, rules: &[RewriteRule]) -> Result<(), RuleError> {
        let compiled = Arc::new(Rewriter::new(rules)?);
        *self
            .rewriter
            .write()
            .unwrap_or_else(PoisonError::into_inner) = compiled;
        Ok(())
    }

    fn rewriter(&self) -> Arc<Rewriter> {
        self.rewriter
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// True when messages going this way must be read whole and passed to
    /// [`Self::hold`]: interception is on, or a rule changes them.
    pub(crate) fn wants(&self, direction: Direction) -> bool {
        self.enabled(direction) || self.rewriter().applies_to(direction)
    }

    /// Who needs the request with this head read whole before any of it is
    /// sent: the operator, or a rule that changes it or could change its body.
    pub(crate) fn wanted_whole(&self, head: &[u8]) -> Option<WantedBy> {
        if self.enabled(Direction::Request) {
            return Some(WantedBy::Operator);
        }
        let rules = self.rewriter();
        (rules.changes_bodies(Direction::Request)
            || rules.apply_head(Direction::Request, head).is_some())
        .then_some(WantedBy::Rule)
    }

    /// True when a rule changes the bodies of messages going this way.
    pub(crate) fn changes_bodies(&self, direction: Direction) -> bool {
        self.rewriter().changes_bodies(direction)
    }

    /// A head with the head rules applied, for a message that is passed on as
    /// it arrives; None when no rule changes it.
    pub(crate) fn rewritten_head(&self, direction: Direction, head: &[u8]) -> Option<Vec<u8>> {
        self.rewriter().apply_head(direction, head)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bump(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Changes whenever the held list or the settings change.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// `(requests, responses)`.
    #[must_use]
    pub fn settings(&self) -> (bool, bool) {
        let state = self.lock();
        (state.requests, state.responses)
    }

    /// Switches interception per direction. Held messages of a direction that
    /// is switched off are forwarded unchanged.
    pub fn set(&self, requests: bool, responses: bool) {
        let mut state = self.lock();
        state.requests = requests;
        state.responses = responses;
        let release: Vec<u64> = state
            .held
            .iter()
            .filter(|(_, e)| match e.message.summary.direction {
                Direction::Request => !requests,
                Direction::Response => !responses,
                Direction::WsToServer | Direction::WsToClient => false,
            })
            .map(|(id, _)| *id)
            .collect();
        for id in release {
            if let Some(entry) = state.held.remove(&id) {
                let _ = entry.answer.send(Outcome::Forward);
            }
        }
        drop(state);
        self.bump();
    }

    /// Whether WebSocket messages are held.
    #[must_use]
    pub fn websockets(&self) -> bool {
        self.lock().websockets
    }

    /// Switches holding of WebSocket messages, both directions. Held
    /// messages are forwarded unchanged when it is switched off.
    pub fn set_websockets(&self, on: bool) {
        let mut state = self.lock();
        state.websockets = on;
        if !on {
            let release: Vec<u64> = state
                .held
                .iter()
                .filter(|(_, e)| e.message.summary.direction.is_websocket())
                .map(|(id, _)| *id)
                .collect();
            for id in release {
                if let Some(entry) = state.held.remove(&id) {
                    let _ = entry.answer.send(Outcome::Forward);
                }
            }
        }
        drop(state);
        self.bump();
    }

    /// Forwards everything held, unchanged, and switches interception off.
    /// Used when the proxy stops or the project closes.
    pub fn release_all(&self) {
        self.set_websockets(false);
        self.set(false, false);
    }

    #[must_use]
    pub fn list(&self) -> Vec<HeldSummary> {
        self.lock()
            .held
            .values()
            .map(|e| e.message.summary.clone())
            .collect()
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<HeldMessage> {
        self.lock().held.get(&id).map(|e| e.message.clone())
    }

    /// Applies the operator's decision to the message held as `id` since
    /// `held_at`. Numbers start again when the proxy does, so a number alone
    /// could name a message the operator has not seen. An edit that cannot be
    /// sent is refused and the message stays held.
    pub fn decide(&self, id: u64, held_at: i64, decision: Decision) -> Result<(), DecideError> {
        let mut state = self.lock();
        let entry = state
            .held
            .get(&id)
            .filter(|e| e.message.summary.held_at == held_at)
            .ok_or(DecideError::NotHeld)?;
        let outcome = match decision {
            Decision::Forward => Outcome::Forward,
            Decision::Drop => Outcome::Drop,
            Decision::Edited {
                text,
                update_length,
            } => Outcome::Edited(
                (entry.validate)(&text, update_length).map_err(DecideError::Invalid)?,
            ),
        };
        let entry = state.held.remove(&id).ok_or(DecideError::NotHeld)?;
        drop(state);
        let _ = entry.answer.send(outcome);
        self.bump();
        Ok(())
    }

    pub(crate) fn enabled(&self, direction: Direction) -> bool {
        let state = self.lock();
        match direction {
            Direction::Request => state.requests,
            Direction::Response => state.responses,
            Direction::WsToServer | Direction::WsToClient => state.websockets,
        }
    }

    /// Holds a message until it is decided, expires, or `cancel` fires.
    /// Returns [`Outcome::Forward`] at once if interception is off.
    pub(crate) async fn hold(
        &self,
        mut summary: HeldSummary,
        text: Vec<u8>,
        validate: Validator,
        cancel: &CancellationToken,
    ) -> Outcome {
        // Match and replace first, so Intercept shows the changed message.
        let (text, rewritten) = match self.rewriter().apply(summary.direction, &text) {
            // A rule that makes the message invalid (or names another host)
            // is not applied; the message goes as received.
            Some(changed) => match validate(&changed, true) {
                Ok(wire) => (changed, Some(wire)),
                Err(_) => (text, None),
            },
            None => (text, None),
        };
        let unchanged =
            |rewritten: Option<Vec<u8>>| rewritten.map_or(Outcome::Forward, Outcome::Rewritten);
        if !self.enabled(summary.direction) {
            return unchanged(rewritten);
        }
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return Outcome::Drop,
            permit = self.slots.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => return Outcome::Drop,
            },
        };
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut state = self.lock();
            // Switched off while this one waited for a slot.
            let on = match summary.direction {
                Direction::Request => state.requests,
                Direction::Response => state.responses,
                Direction::WsToServer | Direction::WsToClient => state.websockets,
            };
            if !on {
                return unchanged(rewritten);
            }
            state.next += 1;
            let id = state.next;
            summary.id = id;
            state.held.insert(
                id,
                Entry {
                    message: HeldMessage { summary, text },
                    validate,
                    answer: tx,
                },
            );
            id
        };
        self.bump();
        let _unlist = Unlist { queue: self, id };
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => Outcome::Drop,
            answer = tokio::time::timeout(self.timeout, rx) => match answer {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(_)) => Outcome::Drop,
                Err(_) => Outcome::Expired,
            },
        };
        drop(permit);
        match outcome {
            Outcome::Forward => unchanged(rewritten),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(direction: Direction) -> HeldSummary {
        HeldSummary {
            id: 0,
            direction,
            exchange_id: None,
            method: "GET".into(),
            url: "https://a.test/".into(),
            status: None,
            http_version: "HTTP/1.1".into(),
            held_at: 0,
            binary_body: false,
        }
    }

    fn upper() -> Validator {
        Box::new(|text: &[u8], _| {
            if text.is_empty() {
                Err("empty".into())
            } else {
                Ok(text.to_ascii_uppercase())
            }
        })
    }

    #[tokio::test]
    async fn off_forwards_without_holding() {
        let queue = Intercept::default();
        let cancel = CancellationToken::new();
        let out = queue
            .hold(summary(Direction::Request), b"x".to_vec(), upper(), &cancel)
            .await;
        assert_eq!(out, Outcome::Forward);
        assert!(queue.list().is_empty());
    }

    #[tokio::test]
    async fn held_until_decided_and_edits_are_checked() {
        let queue = Arc::new(Intercept::default());
        queue.set(true, false);
        let cancel = CancellationToken::new();
        let q = queue.clone();
        let waiter = tokio::spawn(async move {
            q.hold(
                summary(Direction::Request),
                b"get".to_vec(),
                upper(),
                &cancel,
            )
            .await
        });
        let mut changes = queue.subscribe();
        while queue.list().is_empty() {
            changes.changed().await.unwrap();
        }
        let id = queue.list()[0].id;
        assert_eq!(queue.get(id).unwrap().text, b"get");
        assert_eq!(
            queue.decide(
                id,
                0,
                Decision::Edited {
                    text: Vec::new(),
                    update_length: false
                }
            ),
            Err(DecideError::Invalid("empty".into()))
        );
        assert_eq!(queue.list().len(), 1, "a bad edit leaves it held");
        queue
            .decide(
                id,
                0,
                Decision::Edited {
                    text: b"post".to_vec(),
                    update_length: true,
                },
            )
            .unwrap();
        assert_eq!(waiter.await.unwrap(), Outcome::Edited(b"POST".to_vec()));
        assert!(queue.list().is_empty());
        assert_eq!(
            queue.decide(id, 0, Decision::Drop),
            Err(DecideError::NotHeld)
        );
    }

    /// Numbers start again when the proxy does: a decision on a message from
    /// before must not reach the one that has its number now.
    #[tokio::test]
    async fn a_decision_reaches_only_the_message_it_was_made_on() {
        let mut held = Vec::new();
        for held_at in [1_000, 1_003] {
            let queue = Arc::new(Intercept::default());
            queue.set(true, false);
            let mut changes = queue.subscribe();
            let q = queue.clone();
            let waiter = tokio::spawn(async move {
                let message = HeldSummary {
                    held_at,
                    ..summary(Direction::Request)
                };
                let cancel = CancellationToken::new();
                q.hold(message, b"get".to_vec(), upper(), &cancel).await
            });
            while queue.list().is_empty() {
                changes.changed().await.unwrap();
            }
            held.push((queue, waiter));
        }
        let (now, waiter) = held.pop().unwrap();
        let before = held[0].0.list()[0].clone();
        assert_eq!(now.list()[0].id, before.id, "the same number again");
        let edit = Decision::Edited {
            text: b"other".to_vec(),
            update_length: false,
        };
        for decision in [Decision::Forward, Decision::Drop, edit] {
            assert_eq!(
                now.decide(before.id, before.held_at, decision),
                Err(DecideError::NotHeld)
            );
        }
        assert_eq!(now.list().len(), 1, "it stays held");
        now.decide(before.id, now.list()[0].held_at, Decision::Forward)
            .unwrap();
        assert_eq!(waiter.await.unwrap(), Outcome::Forward);
    }

    #[tokio::test]
    async fn switching_off_forwards_held_and_expiry_answers() {
        let queue = Arc::new(Intercept::new(Duration::from_millis(50)));
        queue.set(true, true);
        let cancel = CancellationToken::new();
        let q = queue.clone();
        let c = cancel.clone();
        let response = tokio::spawn(async move {
            q.hold(summary(Direction::Response), b"r".to_vec(), upper(), &c)
                .await
        });
        let expired = queue
            .hold(summary(Direction::Request), b"q".to_vec(), upper(), &cancel)
            .await;
        assert_eq!(expired, Outcome::Expired);
        let out = response.await.unwrap();
        assert_eq!(out, Outcome::Expired);

        let q = queue.clone();
        let c = cancel.clone();
        let held = tokio::spawn(async move {
            q.hold(summary(Direction::Request), b"q".to_vec(), upper(), &c)
                .await
        });
        let mut changes = queue.subscribe();
        while queue.list().is_empty() {
            changes.changed().await.unwrap();
        }
        queue.set(false, true);
        assert_eq!(held.await.unwrap(), Outcome::Forward);
    }

    #[tokio::test]
    async fn a_gone_client_unlists_its_message() {
        let queue = Arc::new(Intercept::default());
        queue.set(true, false);
        let cancel = CancellationToken::new();
        let q = queue.clone();
        let c = cancel.clone();
        let task = tokio::spawn(async move {
            q.hold(summary(Direction::Request), b"q".to_vec(), upper(), &c)
                .await
        });
        let mut changes = queue.subscribe();
        while queue.list().is_empty() {
            changes.changed().await.unwrap();
        }
        task.abort();
        let _ = task.await;
        assert!(queue.list().is_empty());
        cancel.cancel();
    }
}
