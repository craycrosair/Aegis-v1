// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Match-and-replace rules, saved per project as one ordered list.

use aegis_model::{MatchRule, MatchTarget};
use rusqlite::TransactionBehavior;

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

pub const MAX_MATCH_RULES: usize = 100;
pub const MAX_RULE_COMMENT_CHARS: usize = 200;

fn target_text(t: MatchTarget) -> &'static str {
    match t {
        MatchTarget::RequestHead => "request_head",
        MatchTarget::RequestBody => "request_body",
        MatchTarget::ResponseHead => "response_head",
        MatchTarget::ResponseBody => "response_body",
    }
}

fn target_of(text: &str) -> Option<MatchTarget> {
    Some(match text {
        "request_head" => MatchTarget::RequestHead,
        "request_body" => MatchTarget::RequestBody,
        "response_head" => MatchTarget::ResponseHead,
        "response_body" => MatchTarget::ResponseBody,
        _ => return None,
    })
}

impl ProjectDb {
    /// The rules in the order they apply.
    pub fn match_rules(&self) -> Result<Vec<MatchRule>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT enabled, target, is_regex, pattern, replacement, comment
                   FROM match_rule ORDER BY position",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |r| {
                let target: String = r.get(1)?;
                Ok((
                    r.get::<_, bool>(0)?,
                    target,
                    r.get::<_, bool>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (enabled, target, regex, pattern, replacement, comment) =
                row.map_err(map_sqlite_err)?;
            out.push(MatchRule {
                enabled,
                target: target_of(&target).ok_or(StoreError::Corrupt)?,
                regex,
                pattern,
                replacement,
                comment,
            });
        }
        Ok(out)
    }

    /// Replaces every rule. The engine checks patterns before this.
    pub fn set_match_rules(&self, rules: &[MatchRule]) -> Result<(), StoreError> {
        if rules.len() > MAX_MATCH_RULES
            || rules
                .iter()
                .any(|r| r.comment.chars().count() > MAX_RULE_COMMENT_CHARS)
        {
            return Err(StoreError::InvalidInput);
        }
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        tx.execute("DELETE FROM match_rule", [])
            .map_err(map_sqlite_err)?;
        {
            let mut insert = tx
                .prepare_cached(
                    "INSERT INTO match_rule
                       (position, enabled, target, is_regex, pattern, replacement, comment)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(map_sqlite_err)?;
            for (i, r) in rules.iter().enumerate() {
                insert
                    .execute(rusqlite::params![
                        i64::try_from(i).unwrap_or(i64::MAX),
                        r.enabled,
                        target_text(r.target),
                        r.regex,
                        r.pattern,
                        r.replacement,
                        r.comment,
                    ])
                    .map_err(map_sqlite_err)?;
            }
        }
        tx.commit().map_err(map_sqlite_err)
    }
}
