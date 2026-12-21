-- Takes a project database from schema 16 back to 15. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0016.sql
--
-- Only the "not found in last scan" time and the dismissal time of each scan
-- issue go; every issue and occurrence stays. Tested by aegis-store's
-- `down_migration_to_15_keeps_every_issue`.
BEGIN IMMEDIATE;
ALTER TABLE scan_issue DROP COLUMN dismissed_at;
ALTER TABLE scan_issue DROP COLUMN retest_clean_at;
PRAGMA user_version = 15;
COMMIT;
