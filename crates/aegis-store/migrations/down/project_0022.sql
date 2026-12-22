-- Takes a project database from schema 22 back to 21. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0022.sql
--
-- Only the notes on issues that a rescan could not re-test are lost. Tested by
-- aegis-store's `schema_22_goes_back_and_keeps_every_issue`.
BEGIN IMMEDIATE;
ALTER TABLE scan_issue DROP COLUMN retest_note;
PRAGMA user_version = 21;
COMMIT;
