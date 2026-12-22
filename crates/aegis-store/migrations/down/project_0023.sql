-- Takes a project database from schema 23 back to 22. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0023.sql
--
-- The issues and their history stay. What is lost is which issues the tester
-- marked as fixed: those are open again. Tested by aegis-store's
-- `schema_23_goes_back_and_keeps_every_issue`.
BEGIN IMMEDIATE;
ALTER TABLE scan_issue DROP COLUMN retest_unproven;
ALTER TABLE scan_issue DROP COLUMN fixed_at;
PRAGMA user_version = 22;
COMMIT;
