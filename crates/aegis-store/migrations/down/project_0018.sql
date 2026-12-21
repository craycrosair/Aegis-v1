-- Takes a project database from schema 18 back to 17. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0018.sql
--
-- Only the link from each scan issue and occurrence to its probe exchange
-- goes; every issue, occurrence and exchange stays. Tested by aegis-store's
-- `down_migration_to_17_keeps_every_issue`.
BEGIN IMMEDIATE;
DROP TRIGGER scan_evidence_deleted;
DROP INDEX scan_occurrence_evidence;
DROP INDEX scan_issue_evidence;
ALTER TABLE scan_occurrence DROP COLUMN evidence_gone;
ALTER TABLE scan_occurrence DROP COLUMN evidence_exchange_id;
ALTER TABLE scan_issue DROP COLUMN evidence_gone;
ALTER TABLE scan_issue DROP COLUMN evidence_exchange_id;
PRAGMA user_version = 17;
COMMIT;
