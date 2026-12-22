// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Whether a probe's answer shows that a problem found before is gone.
//!
//! Not seeing it again shows nothing by itself: a session that ran out, an
//! error page sent with status 200 or a page that no longer takes the value
//! all look clean (reviews RX-1 and RX-2). An answer counts only when it shows
//! that the probe reached the code it tests: its value came back and did no
//! harm, or, for a check whose value does not come back, the page is the
//! recorded one. When in doubt the issue stays open and says why.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aegis_model::{ScanConfidence, ScanSeverity};
use aegis_proxy::{ActiveCheck, ActiveHit, ActiveProbe};
use aegis_store::{RetestOutcome, ScanPlace, ScanRetest, place_identity};

use crate::capture::header;

/// Statuses that say a probe was stopped before the code it tests, unless the
/// recorded request got the same one.
const BLOCK_STATUSES: &[u16] = &[401, 403, 407, 429];

/// Words that make a page a sign-in page when the recorded one had none.
const SIGN_IN: &[&str] = &[
    "sign in", "signin", "sign-in", "log in", "login", "log on", "logon",
];

/// Words that make a page an error or a refusal when the recorded one had
/// none.
const TROUBLE: &[&str] = &[
    "blocked",
    "captcha",
    "denied",
    "error",
    "exception",
    "expired",
    "failed",
    "failure",
    "forbidden",
    "invalid",
    "maintenance",
    "sorry",
    "unauthorised",
    "unauthorized",
    "unavailable",
    "unexpected",
    "unknown",
    "wrong",
];

/// How much of two pages' words must be the same for them to be one page, in
/// hundredths of all the words in either.
const ALIKE: usize = 90;

/// One answer, content-decoded.
#[derive(Clone, Copy)]
pub(crate) struct Answer<'a> {
    pub head: &'a [u8],
    pub body: &'a [u8],
}

impl Answer<'_> {
    fn text(&self) -> String {
        String::from_utf8_lossy(self.body).to_lowercase()
    }

    /// The media type, without its parameters.
    fn mime(&self) -> Option<String> {
        let value = header(self.head, "content-type")?;
        let value = String::from_utf8_lossy(&value).to_ascii_lowercase();
        Some(value.split(';').next().unwrap_or_default().trim().into())
    }

    fn location(&self) -> Option<String> {
        header(self.head, "location").map(|v| String::from_utf8_lossy(&v).into_owned())
    }
}

/// Why a probe's answer does not count as a re-test of its place, or `None`
/// when its status does not rule it out: it must be in the same status class
/// as the recorded answer, and not a block, rate limit or server error the
/// recorded answer did not have. With no recorded status nothing counts.
pub(crate) fn refusal(recorded: Option<u16>, got: u16) -> Option<String> {
    let Some(recorded) = recorded else {
        return Some("the recorded request has no response to compare with".to_owned());
    };
    let blocked = (BLOCK_STATUSES.contains(&got) || got >= 500) && got != recorded;
    (blocked || got / 100 != recorded / 100)
        .then(|| format!("answered {got} where the recorded request got {recorded}"))
}

/// The page's title, in lower case.
fn title(text: &str) -> Option<&str> {
    let start = text.find("<title")?;
    let from = start + text[start..].find('>')? + 1;
    let len = text[from..].find("</title")?;
    Some(text[from..from + len].trim())
}

/// A page's words, without those that look made for one answer, such as
/// numbers and tokens.
fn words(text: &str) -> BTreeSet<&str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty() && !w.contains(|c: char| c.is_ascii_digit()))
        .collect()
}

/// What makes `got` another page than the recorded one, if anything does.
/// `marker` is in the probe's value, or empty when that has none.
fn another_page(recorded: &Answer<'_>, got: &Answer<'_>, marker: &str) -> Option<&'static str> {
    if recorded.mime() != got.mime() {
        return Some("another kind of content");
    }
    let mine = |text: &str| !marker.is_empty() && text.contains(marker);
    if let (Some(was), Some(now)) = (recorded.location(), got.location()) {
        let path = |l: &str| l.split(['?', '#']).next().unwrap_or_default().to_owned();
        if path(&was) != path(&now) && !mine(&path(&now)) {
            return Some("a redirect to another place");
        }
    }
    let (was, now) = (recorded.text(), got.text());
    let password = |t: &str| {
        ["type=\"password\"", "type='password'", "type=password"]
            .iter()
            .any(|p| t.contains(p))
    };
    let new = |words: &[&str]| words.iter().any(|w| now.contains(w) && !was.contains(w));
    if (password(&now) && !password(&was)) || new(SIGN_IN) {
        return Some("a sign-in page");
    }
    if title(&was) != title(&now) && !title(&now).is_some_and(mine) {
        return Some("a page with another title");
    }
    None
}

/// Whether two pages are the same but for what changes at every request.
fn alike(recorded: &Answer<'_>, got: &Answer<'_>) -> bool {
    let (was, now) = (recorded.text(), got.text());
    let (was, now) = (words(&was), words(&now));
    if TROUBLE.iter().any(|w| now.contains(w) && !was.contains(w)) {
        return false;
    }
    let shared = was.intersection(&now).count();
    shared * 100 >= was.union(&now).count() * ALIKE
}

/// What the answer to `probe` shows about an issue found before at its place,
/// when the check raised `hit` or nothing. `recorded` is what the request got
/// before any probe.
pub(crate) fn outcome(
    probe: &ActiveProbe,
    recorded: &Answer<'_>,
    got: &Answer<'_>,
    hit: Option<&ActiveHit>,
) -> RetestOutcome {
    use ActiveCheck as Check;
    if let Some(page) = another_page(recorded, got, &probe.marker) {
        return RetestOutcome::Not(format!("it got {page}, not the recorded page"));
    }
    let came_back = |bytes: &[u8]| {
        bytes
            .windows(probe.marker.len().max(1))
            .any(|w| w == probe.marker.as_bytes())
    };
    let shown = match probe.check {
        Check::ReflectedHtml => {
            let note = hit.filter(|h| h.severity == ScanSeverity::Info);
            if note.is_some_and(|h| h.confidence == ScanConfidence::Tentative) {
                return RetestOutcome::Not(
                    "the value came back, and the answer does not show whether it is safe there"
                        .to_owned(),
                );
            }
            hit.is_some()
        }
        Check::Ssti | Check::CommandInjection => came_back(got.body),
        Check::HeaderInjection => came_back(got.head),
        Check::OpenRedirect => {
            return if got.location().is_some() && got.location() == recorded.location() {
                RetestOutcome::Clean
            } else {
                RetestOutcome::Not("it was not sent where the recorded request was".to_owned())
            };
        }
        Check::SqlError | Check::PathTraversal => {
            return if alike(recorded, got) {
                RetestOutcome::Clean
            } else {
                RetestOutcome::Not("it did not get the recorded page".to_owned())
            };
        }
        // A callback can arrive after the scan, so these are never listed.
        Check::OobSsrf | Check::OobCommand => false,
    };
    if shown {
        RetestOutcome::Clean
    } else {
        RetestOutcome::Silent("the value did not come back".to_owned())
    }
}

/// How the probes of one request stand at one place.
struct Request {
    left: u32,
    worst: RetestOutcome,
}

/// The places and checks one active scan re-tests, each issue's place once
/// over every request that reaches it.
#[derive(Default)]
pub(crate) struct Retests(HashMap<String, (ScanPlace, BTreeMap<i64, Request>)>);

impl Retests {
    /// A probe of the request recorded as `exchange_id` will be sent.
    pub(crate) fn plan(&mut self, place: ScanPlace, exchange_id: i64) {
        let (_, requests) = self
            .0
            .entry(place_identity(&place))
            .or_insert_with(|| (place, BTreeMap::new()));
        requests
            .entry(exchange_id)
            .or_insert(Request {
                left: 0,
                worst: RetestOutcome::Clean,
            })
            .left += 1;
    }

    /// What one planned probe showed.
    pub(crate) fn record(&mut self, place: &ScanPlace, exchange_id: i64, outcome: RetestOutcome) {
        let requests = self.0.get_mut(&place_identity(place));
        if let Some(r) = requests.and_then(|(_, r)| r.get_mut(&exchange_id)) {
            r.left = r.left.saturating_sub(1);
            // The first of the worst: its reason is the one shown.
            if outcome.rank() > r.worst.rank() {
                r.worst = outcome;
            }
        }
    }

    pub(crate) fn finish(self) -> Vec<ScanRetest> {
        let requests = |all: BTreeMap<i64, Request>| {
            all.into_iter()
                .map(|(id, r)| {
                    let stopped = r.left > 0 && r.worst.rank() < 2;
                    let outcome = if stopped {
                        RetestOutcome::Not("it stopped before the end".to_owned())
                    } else {
                        r.worst
                    };
                    (id, outcome)
                })
                .collect()
        };
        self.0
            .into_values()
            .map(|(place, all)| ScanRetest {
                place,
                requests: requests(all),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use aegis_model::{ScanPoint, ScanPointKind};

    use super::*;

    #[test]
    fn only_a_status_like_the_recorded_one_counts() {
        assert_eq!(refusal(Some(200), 200), None);
        assert_eq!(refusal(Some(200), 204), None);
        assert_eq!(refusal(Some(302), 301), None);
        assert_eq!(refusal(Some(404), 404), None);
        // The page was always blocked or failing: the same answer counts.
        assert_eq!(refusal(Some(403), 403), None);
        assert_eq!(refusal(Some(500), 500), None);
        for got in [301, 401, 403, 404, 407, 429, 500, 503] {
            assert!(refusal(Some(200), got).is_some(), "{got}");
        }
        assert!(refusal(Some(500), 503).is_some());
        assert!(refusal(Some(404), 429).is_some());
        assert!(refusal(None, 200).is_some());
    }

    const HTML: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    /// A shop's page: the frame every page of it has, and its own part.
    const PAGE: &str = "<title>Shop</title><nav>home shoes hats coats bags sale help cart \
        delivery returns contact about terms privacy newsletter</nav>\
        <p>three pairs of shoes found</p>";

    fn answer<'a>(head: &'a [u8], body: &'a str) -> Answer<'a> {
        Answer {
            head,
            body: body.as_bytes(),
        }
    }

    fn probe(check: ActiveCheck, marker: &str) -> ActiveProbe {
        ActiveProbe {
            check,
            point: "q".to_owned(),
            target: ScanPoint {
                kind: ScanPointKind::Param,
                name: "q".to_owned(),
            },
            request: Vec::new(),
            marker: marker.to_owned(),
        }
    }

    /// RX-2: whatever the check, a page that is not the recorded one shows
    /// nothing.
    #[test]
    fn another_page_is_no_retest_for_any_check() {
        let sign_in = PAGE.replace(
            "three pairs of shoes found",
            "Please sign in to go on <a href='/in?to=/s%3Fq%3Daegz1'>here</a>",
        );
        let form = "<title>Shop</title><form><input name=u><input type=\"password\">\
            <input type=hidden name=to value=\"aegz1\"></form>";
        let error = PAGE.replace("three pairs of shoes found", "Something went wrong");
        let titled = PAGE.replace("Shop<", "Welcome back<");
        for (check, marker) in [
            (ActiveCheck::ReflectedHtml, "aegz1"),
            (ActiveCheck::Ssti, "aegz1"),
            (ActiveCheck::CommandInjection, "aegz1"),
            (ActiveCheck::HeaderInjection, "aegz1"),
            (ActiveCheck::SqlError, ""),
            (ActiveCheck::PathTraversal, ""),
            (ActiveCheck::OpenRedirect, ""),
        ] {
            for page in [sign_in.as_str(), form, &error, &titled, "", "ok"] {
                let got = outcome(
                    &probe(check, marker),
                    &answer(HTML, PAGE),
                    &answer(HTML, page),
                    None,
                );
                assert_ne!(got, RetestOutcome::Clean, "{check:?}: {page}");
            }
        }
    }

    #[test]
    fn an_answer_that_shows_the_value_or_the_page_is_a_retest() {
        let clean = |check, marker: &str, head: &[u8], body: &str| {
            let recorded = answer(HTML, PAGE);
            outcome(&probe(check, marker), &recorded, &answer(head, body), None)
                == RetestOutcome::Clean
        };
        // The expression came back as it was sent.
        let shown = format!("{PAGE} aegz1${{73*137}}");
        assert!(clean(ActiveCheck::Ssti, "aegz1", HTML, &shown));
        assert!(clean(ActiveCheck::CommandInjection, "aegz1", HTML, &shown));
        // The value is in a header, on one line.
        let kept = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Seen: aegz1%0D%0Ax\r\n\r\n";
        assert!(clean(ActiveCheck::HeaderInjection, "aegz1", kept, PAGE));
        assert!(!clean(ActiveCheck::HeaderInjection, "aegz1", HTML, &shown));
        // The recorded page, with a number and a token of its own.
        let same = format!("{PAGE}<i>17</i><b>f3a9c1d2</b>");
        assert!(clean(ActiveCheck::SqlError, "", HTML, &same));
        assert!(clean(ActiveCheck::PathTraversal, "", HTML, PAGE));

        // An open redirect is gone when the value no longer decides.
        let to = |place: &str| format!("HTTP/1.1 302 Found\r\nLocation: {place}\r\n\r\n");
        let (home, login) = (to("/home"), to("/login"));
        let redirect = probe(ActiveCheck::OpenRedirect, "");
        let now = |head: &str| {
            let recorded = answer(home.as_bytes(), "");
            outcome(&redirect, &recorded, &answer(head.as_bytes(), ""), None)
        };
        assert_eq!(now(&home), RetestOutcome::Clean);
        assert_ne!(now(&login), RetestOutcome::Clean);
    }

    #[test]
    fn a_request_is_as_good_as_its_worst_probe() {
        let place = |name: &str| ScanPlace {
            kind: "path-traversal".to_owned(),
            scheme: None,
            host: "a.test".to_owned(),
            port: None,
            path: "/".to_owned(),
            point: Some(ScanPoint {
                kind: ScanPointKind::Param,
                name: name.to_owned(),
            }),
        };
        let mut all = Retests::default();
        for _ in 0..2 {
            all.plan(place("f"), 1);
            all.plan(place("f"), 2);
        }
        all.record(&place("f"), 1, RetestOutcome::Clean);
        all.record(&place("f"), 1, RetestOutcome::Silent("quiet".to_owned()));
        all.record(&place("f"), 2, RetestOutcome::Clean);
        all.record(&place("other"), 1, RetestOutcome::Clean);
        let done = all.finish();
        assert_eq!(done.len(), 1);
        assert_eq!(
            done[0].requests,
            [
                (1, RetestOutcome::Silent("quiet".to_owned())),
                (
                    2,
                    RetestOutcome::Not("it stopped before the end".to_owned())
                ),
            ]
        );
    }
}
