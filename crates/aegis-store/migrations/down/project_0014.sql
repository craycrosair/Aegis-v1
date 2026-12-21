-- Takes a project database from schema 14 back to 13, for running an Aegis
-- older than 0.12.0 on it. Run with the project closed:
--
--   sqlite3 project.db < project_0014.sql
--
-- Nothing is lost: 0.12.0 keeps writing scan_finding exactly as 0.11.0 did,
-- so the older build finds every finding in the shape it expects. Only the
-- grouping into issues and occurrences goes, and the next 0.12.0 open
-- rebuilds it from scan_finding. Tested by aegis-store's `down_migration_*`.
BEGIN IMMEDIATE;
DROP TABLE scan_import;
DROP TABLE scan_occurrence;
DROP TABLE scan_issue;
PRAGMA user_version = 13;
COMMIT;
