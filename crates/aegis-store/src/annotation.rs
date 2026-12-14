// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! The operator's own marks on an exchange: a comment, a highlight colour and
//! tags. Aegis's connection notes (`note`) are separate and never edited here.

use rusqlite::TransactionBehavior;

use crate::{
    ProjectDb,
    error::{StoreError, map_sqlite_err},
};

/// Longest comment kept, in characters.
pub const MAX_COMMENT_CHARS: usize = 4000;
/// Longest tag, in characters.
pub const MAX_TAG_CHARS: usize = 40;
/// Most tags on one exchange.
pub const MAX_TAGS: usize = 20;
/// Most distinct tags listed by [`ProjectDb::tag_counts`].
const MAX_TAG_LIST: i64 = 500;

/// A row colour, as in the history table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Highlight {
    Red,
    Orange,
    Yellow,
    Green,
    Cyan,
    Blue,
    Pink,
    Gray,
}

impl Highlight {
    pub const ALL: [Self; 8] = [
        Self::Red,
        Self::Orange,
        Self::Yellow,
        Self::Green,
        Self::Cyan,
        Self::Blue,
        Self::Pink,
        Self::Gray,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Red => "red",
            Self::Orange => "orange",
            Self::Yellow => "yellow",
            Self::Green => "green",
            Self::Cyan => "cyan",
            Self::Blue => "blue",
            Self::Pink => "pink",
            Self::Gray => "gray",
        }
    }

    pub(crate) fn from_db(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.as_str() == value)
    }
}

/// Everything the operator has marked on one exchange. Saving replaces all of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Annotation {
    pub comment: Option<String>,
    pub highlight: Option<Highlight>,
    pub tags: Vec<String>,
}

impl Annotation {
    /// Trims the comment and tags, lowercases tags, drops empty values and
    /// duplicates, and sorts the tags. Refuses values over the limits or with
    /// control characters (a comment may hold line breaks and tabs).
    pub fn normalized(self) -> Result<Self, &'static str> {
        let comment = match self.comment.map(|c| c.trim().to_owned()) {
            Some(c) if c.is_empty() => None,
            Some(c) => {
                if c.chars().count() > MAX_COMMENT_CHARS {
                    return Err("a comment can be at most 4000 characters");
                }
                if c.chars()
                    .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
                {
                    return Err("a comment cannot contain control characters");
                }
                Some(c)
            }
            None => None,
        };
        let mut tags = Vec::with_capacity(self.tags.len());
        for tag in self.tags {
            let tag = tag.trim().to_lowercase();
            if tag.is_empty() {
                continue;
            }
            if tag.chars().count() > MAX_TAG_CHARS {
                return Err("a tag can be at most 40 characters");
            }
            if tag.chars().any(char::is_control) {
                return Err("a tag cannot contain control characters");
            }
            tags.push(tag);
        }
        tags.sort();
        tags.dedup();
        if tags.len() > MAX_TAGS {
            return Err("an exchange can have at most 20 tags");
        }
        Ok(Self {
            comment,
            highlight: self.highlight,
            tags,
        })
    }
}

/// A tag and how many exchanges carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagCount {
    pub tag: String,
    pub count: i64,
}

impl ProjectDb {
    /// Replaces the comment, highlight and tags of one exchange.
    pub fn set_annotation(
        &self,
        exchange_id: i64,
        annotation: Annotation,
    ) -> Result<(), StoreError> {
        let annotation = annotation
            .normalized()
            .map_err(|_| StoreError::InvalidInput)?;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let updated = tx
            .execute(
                "UPDATE exchange SET comment = ?1, highlight = ?2 WHERE id = ?3",
                rusqlite::params![
                    annotation.comment,
                    annotation.highlight.map(Highlight::as_str),
                    exchange_id
                ],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute(
            "DELETE FROM exchange_tag WHERE exchange_id = ?1",
            [exchange_id],
        )
        .map_err(map_sqlite_err)?;
        {
            let mut insert = tx
                .prepare_cached("INSERT INTO exchange_tag (exchange_id, tag) VALUES (?1, ?2)")
                .map_err(map_sqlite_err)?;
            for tag in &annotation.tags {
                insert
                    .execute(rusqlite::params![exchange_id, tag])
                    .map_err(map_sqlite_err)?;
            }
        }
        tx.commit().map_err(map_sqlite_err)
    }

    /// Every tag in the project with its count, alphabetically.
    pub fn tag_counts(&self) -> Result<Vec<TagCount>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT tag, COUNT(*) FROM exchange_tag GROUP BY tag ORDER BY tag LIMIT ?1",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([MAX_TAG_LIST], |r| {
                Ok(TagCount {
                    tag: r.get(0)?,
                    count: r.get(1)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }
}
