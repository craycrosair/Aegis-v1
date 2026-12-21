// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Running a Sequencer collection. The request is sent many times through the
//! scope gate as Sequencer, a token is taken from each response, and the set
//! is measured by the pure analysis in `aegis-proxy`. The run is bounded and
//! cancellable; what was sent stays in history.

use std::sync::PoisonError;

use aegis_model::{
    ErrorCode, ProjectId, SequencerConfig, SequencerReport, TokenAnalysis, TokenSource,
};
use aegis_net::CancellationToken;
use aegis_proxy::repeater::{self, RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::{Origin, TokenAnalysisRaw, TokenExtractor, analyze_tokens};

use crate::capture::{StoreRecorder, header};
use crate::{Aegis, Result, error};

/// Most responses one Sequencer run collects, so a run stays bounded.
const MAX_SEQUENCER_REQUESTS: u32 = 2_000;

/// How many collected tokens are returned for display.
const SAMPLE_TOKENS: usize = 20;

/// Largest response body a token is searched in.
const DECODE_LIMIT: usize = 4 * 1024 * 1024;

fn split_message(msg: &[u8]) -> (&[u8], &[u8]) {
    let at = msg
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| msg.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
    match at {
        Some(at) => msg.split_at(at),
        None => (msg, &[]),
    }
}

fn extractor_of(source: &TokenSource) -> Result<TokenExtractor> {
    Ok(match source {
        TokenSource::Cookie { name } => TokenExtractor::Cookie(name.clone()),
        TokenSource::Header { name } => TokenExtractor::Header(name.clone()),
        TokenSource::Delimited { after, before } => TokenExtractor::Delimited {
            after: after.clone(),
            before: before.clone(),
        },
        TokenSource::Regex { pattern, group } => TokenExtractor::regex(pattern, *group as usize)
            .map_err(|e| error(ErrorCode::InvalidInput, format!("bad token regex: {e}")))?,
    })
}

/// Fewest tokens for any reading.
const MIN_TOKENS: usize = 20;
/// Fewest tokens for a rating of strength; below it only a weakness is
/// reported, never that the tokens are good.
const RATE_TOKENS: usize = 200;

/// One honest sentence on what the sample shows. A weakness is said when the
/// sample shows one (repeats, or little variation even after the small-sample
/// correction). Strength is never claimed from a small sample, and even a
/// large one only shows an upper bound: positions are measured one at a time,
/// so a hash of a predictable value looks as varied as a random token.
fn verdict_for(analysis: &TokenAnalysisRaw) -> String {
    let n = analysis.count;
    if n < MIN_TOKENS {
        return format!(
            "Not enough tokens: {n} collected. Collect at least {MIN_TOKENS} for a first look and {RATE_TOKENS} or more to rate them."
        );
    }
    if analysis.distinct < n {
        let repeats = n - analysis.distinct;
        return format!(
            "Poor: {repeats} of the {n} tokens repeat an earlier one, so tokens are reused or drawn from a small set."
        );
    }
    let bits = analysis.corrected_bits;
    if bits < 32.0 {
        return format!(
            "Poor: the tokens vary little, about {bits:.0} bits by position across {n} tokens, and may be predictable."
        );
    }
    if n < RATE_TOKENS {
        return format!(
            "Inconclusive: no weakness shown in {n} tokens, but that is too few to rate them. Collect {RATE_TOKENS} or more."
        );
    }
    if bits < 64.0 {
        format!(
            "Weak: about {bits:.0} bits by position across {n} tokens, less than a random 128-bit token."
        )
    } else {
        format!(
            "No weakness found in {n} tokens: they vary like up to {bits:.0} bits by position. That is an upper bound; it cannot tell random tokens from a hash of a predictable value."
        )
    }
}

impl Aegis {
    /// Cancels this project's running Sequencer collection, if any.
    pub fn sequencer_cancel(&self, id: &ProjectId) {
        if let Ok(inner) = self.inner()
            && let Some(token) = inner
                .sequencer_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(id)
        {
            token.cancel();
        }
    }

    /// Sends the request `count` times, takes a token from each response, and
    /// analyses the set. Each send goes through the scope gate as Sequencer.
    pub async fn sequencer_run(
        &self,
        id: &ProjectId,
        cfg: SequencerConfig,
    ) -> Result<SequencerReport> {
        let result = self.sequencer_run_inner(id, cfg).await;
        self.audited("sequencer_run", Some(id), result)
    }

    async fn sequencer_run_inner(
        &self,
        id: &ProjectId,
        cfg: SequencerConfig,
    ) -> Result<SequencerReport> {
        if cfg.host.trim().is_empty() {
            return Err(error(ErrorCode::InvalidInput, "the target host is empty"));
        }
        if cfg.count == 0 {
            return Err(error(ErrorCode::InvalidInput, "count must be at least 1"));
        }
        let extractor = extractor_of(&cfg.source)?;
        let total = cfg.count.min(MAX_SEQUENCER_REQUESTS);

        let inner = self.inner()?.clone();
        let egress = inner
            .egress
            .clone()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        let db = self.db(id)?;
        let policy = self.policy(id)?;
        let recorder = StoreRecorder::new(db, inner.record_slots.clone());
        let protocol = if cfg.http2 {
            RepeaterProtocol::Http2
        } else {
            RepeaterProtocol::Http1
        };

        let cancel = CancellationToken::new();
        {
            let mut map = inner
                .sequencer_cancels
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(old) = map.insert(id.clone(), cancel.clone()) {
                old.cancel();
            }
        }

        let mut tokens = Vec::new();
        let mut errors = 0u32;
        for n in 0..total {
            if cancel.is_cancelled() {
                break;
            }
            let request = RepeaterRequest {
                scheme: cfg.scheme,
                host: cfg.host.clone(),
                port: cfg.port,
                protocol,
                request: cfg.request.clone().into_bytes(),
                update_length: true,
                note: Some(format!("Sequencer #{}", n + 1)),
            };
            match repeater::send_as(
                Origin::Sequencer,
                &egress,
                &policy,
                &recorder,
                &request,
                &cancel,
            )
            .await
            {
                Ok(sent) => match sent.response {
                    Ok(got) => {
                        let (head, raw) = split_message(&got.text);
                        let coding = header(head, "content-encoding");
                        let decoded =
                            aegis_http::decode_content(coding.as_deref(), raw, DECODE_LIMIT)
                                .ok()
                                .flatten();
                        let body = decoded.as_deref().unwrap_or(raw);
                        match extractor.extract(head, body) {
                            Some(tok) => tokens.push(tok),
                            None => errors += 1,
                        }
                    }
                    Err(_) => errors += 1,
                },
                Err(RepeaterError::Cancelled) => break,
                Err(_) => errors += 1,
            }
        }

        inner
            .sequencer_cancels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);

        let raw = analyze_tokens(&tokens);
        let verdict = verdict_for(&raw);
        let analysis = if tokens.is_empty() {
            None
        } else {
            Some(TokenAnalysis {
                count: raw.count as u32,
                distinct: raw.distinct as u32,
                min_len: raw.min_len as u32,
                max_len: raw.max_len as u32,
                charset_size: raw.charset_size as u32,
                per_position_bits: raw.per_position_bits,
                total_bits: raw.total_bits,
            })
        };
        let sample = tokens.iter().take(SAMPLE_TOKENS).cloned().collect();

        Ok(SequencerReport {
            collected: tokens.len() as u32,
            errors,
            sample,
            analysis,
            verdict,
            truncated: cfg.count > MAX_SEQUENCER_REQUESTS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic stream of well-mixed bytes (SplitMix64), so the tests
    /// need no randomness source.
    fn mixed(seed: u64, n: usize, len: usize) -> Vec<String> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                (0..len)
                    .map(|_| {
                        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
                        let mut z = x;
                        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                        z ^= z >> 31;
                        char::from(b"0123456789abcdef"[(z & 15) as usize])
                    })
                    .collect()
            })
            .collect()
    }

    fn verdict(tokens: &[String]) -> String {
        verdict_for(&analyze_tokens(tokens))
    }

    #[test]
    fn a_small_sample_is_never_rated_good() {
        assert!(verdict(&mixed(1, 5, 32)).starts_with("Not enough tokens: 5"));
        let twenty = verdict(&mixed(2, 20, 32));
        assert!(twenty.starts_with("Inconclusive"), "{twenty}");
        let hundred = verdict(&mixed(3, 150, 32));
        assert!(hundred.starts_with("Inconclusive"), "{hundred}");
    }

    #[test]
    fn a_large_random_sample_is_an_upper_bound_not_a_guarantee() {
        let v = verdict(&mixed(4, 400, 32));
        assert!(v.starts_with("No weakness found in 400 tokens"), "{v}");
        assert!(v.contains("upper bound"), "{v}");
    }

    #[test]
    fn a_short_random_sample_is_not_called_predictable() {
        // 20 random 12-hex-character tokens hold 48 bits each; the plain
        // per-position sum reads low on so few, the corrected one does not.
        let tokens = mixed(5, 20, 12);
        let raw = analyze_tokens(&tokens);
        assert!(raw.corrected_bits > raw.total_bits);
        assert!(raw.corrected_bits <= 12.0 * 4.0 + 1e-9);
        assert!(
            verdict(&tokens).starts_with("Inconclusive"),
            "{}",
            verdict(&tokens)
        );
    }

    #[test]
    fn repeats_and_counters_are_poor_whatever_the_sample_size() {
        let mut repeated = mixed(6, 300, 32);
        repeated[10] = repeated[3].clone();
        let v = verdict(&repeated);
        assert!(v.starts_with("Poor: 1 of the 300 tokens repeat"), "{v}");
        let counter: Vec<String> = (0..300).map(|i| format!("sess{i:08}")).collect();
        let v = verdict(&counter);
        assert!(v.starts_with("Poor: the tokens vary little"), "{v}");
    }
}
