// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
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

fn verdict_for(analysis: &TokenAnalysisRaw) -> String {
    if analysis.count < 20 {
        return "Not enough tokens for a confident estimate".to_string();
    }
    let bits = analysis.total_bits;
    if bits < 32.0 {
        "Poor: the tokens vary little and may be predictable".to_string()
    } else if bits < 64.0 {
        "Reasonable: some entropy, but weaker than a random 128-bit token".to_string()
    } else {
        "Good: the tokens carry a lot of entropy".to_string()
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
