// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! SQLite persistence: project registry, isolated project databases, history, and audit log.

mod access;
mod annotation;
mod archive;
mod audit;
mod capture;
mod db;
mod environment;
mod error;
mod match_rule;
mod oob;
mod organizer;
mod project_db;
mod scan;
mod session;
mod sitemap;
mod store;
mod upstream;
mod ws;

pub use access::{
    AccessRole, MAX_HEADER_NAME_BYTES, MAX_HEADER_VALUE_BYTES, MAX_ROLE_HEADERS,
    MAX_ROLE_NAME_CHARS, MAX_ROLES, RoleHeader, valid_header_name,
};
pub use annotation::{Annotation, Highlight, MAX_COMMENT_CHARS, MAX_TAG_CHARS, MAX_TAGS, TagCount};
pub use archive::Staged;
pub use audit::{
    AuditArchiveSummary, AuditVerification, DEFAULT_KEEP_LIVE_AUDIT_ENTRIES, MAX_LIVE_AUDIT_ENTRIES,
};
pub use capture::{
    CapturedBody, CapturedRequest, CapturedResponse, ExchangeDetail, InterceptSettings,
    PROJECT_BODY_CAP, RepeaterProtocol, RepeaterTab, StoredBody,
};
pub use db::PROJECT_SCHEMA_VERSION;
pub use environment::{
    Environment, MAX_ENVIRONMENTS, MAX_NAME_CHARS, MAX_VALUE_BYTES, MAX_VARIABLES, Variable,
    valid_variable_name,
};
pub use error::StoreError;
pub use match_rule::{MAX_MATCH_RULES, MAX_RULE_COMMENT_CHARS};
pub use oob::{
    MAX_OOB_DETAIL, MAX_OOB_INTERACTIONS, MAX_OOB_PAGE, OobCursor, OobInteraction, OobPayload,
    OobProtocol, OobSettings, PayloadOrigin, Stored as OobStored,
};
pub use organizer::{
    MAX_ORGANIZER_NOTE_CHARS, MAX_ORGANIZER_TITLE_CHARS, NewOrganizerItem, OrganizerEdit,
};
pub use project_db::{
    ExchangeSource, HistoryCursor, HistoryEntry, HistoryFilter, HistoryPage, NewExchange, ProjectDb,
};
pub use scan::{
    Breadth, MAX_OCCURRENCES_PER_ISSUE, NewFinding, RetestOutcome, ScanPlace, ScanRetest, breadth,
    identity, normalise_path, place_identity,
};
pub use session::{
    MAX_COOKIES, MAX_MACRO_STEPS, MAX_MACROS, MAX_SESSION_RULES, MAX_STEP_EXTRACTORS,
    normalize_cookie, normalize_macro, normalize_rule,
};
pub use sitemap::MAX_SITE_MAP_ENTRIES;
pub use store::{AuditActor, AuditEntry, AuditEvent, AuditOutcome, Store};
pub use ws::{MAX_WS_PAGE, MAX_WS_PAYLOAD, StoredWsMessage, WsMessageKind};

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use tempfile::tempdir;

    use super::*;

    fn assert_connection_pragmas(conn: &Connection) {
        let fk: i64 = conn
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .expect("foreign_keys pragma");
        assert_eq!(fk, 1);

        let jm: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .expect("journal_mode pragma");
        assert_eq!(jm.to_ascii_lowercase(), "wal");

        let sync_mode: i64 = conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .expect("synchronous pragma");
        assert_eq!(sync_mode, 1); // NORMAL = 1

        let sec_del: i64 = conn
            .pragma_query_value(None, "secure_delete", |r| r.get(0))
            .expect("secure_delete pragma");
        assert_eq!(sec_del, 1);

        let trusted: i64 = conn
            .pragma_query_value(None, "trusted_schema", |r| r.get(0))
            .expect("trusted_schema pragma");
        assert_eq!(trusted, 0);

        let busy: i64 = conn
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .expect("busy_timeout pragma");
        assert_eq!(busy, 5000);
    }

    #[test]
    fn every_connection_sets_required_pragmas_and_enforces_foreign_keys() {
        let dir = tempdir().expect("tempdir");
        let store = Store::open(dir.path()).expect("open store");
        store.with_conn_for_test(assert_connection_pragmas);

        let project = store.create_project("fk-check").expect("create project");
        let db = store.open_project(&project.id).expect("open project");
        db.with_connections_for_test(|writer, reader| {
            assert_connection_pragmas(writer);
            assert_connection_pragmas(reader);

            let fk_err = writer
                .execute(
                    "INSERT INTO exchange (
                        source, redirect_of, started_at, scheme, host, port,
                        http_version, method, path, request_size, request_head, in_scope
                     ) VALUES ('proxy', 999999, 1000, 'https', 'example.test', 443,
                        'HTTP/1.1', 'GET', '/', 0, X'', 1)",
                    [],
                )
                .expect_err("dangling redirect_of must fail foreign key check");
            assert_eq!(
                fk_err.sqlite_error().map(|e| e.extended_code),
                Some(rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY)
            );
        });
    }
}
