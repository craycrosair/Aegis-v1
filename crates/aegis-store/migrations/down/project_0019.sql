-- Takes a project database from schema 19 back to 18. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0019.sql
--
-- Rules that were turned off are removed, because schema 18 cannot hold a
-- rule that is off and would otherwise use it. Every other rule stays, in
-- its order. Tested by aegis-store's
-- `down_migration_to_18_drops_only_the_rules_that_were_off`.
BEGIN IMMEDIATE;
DELETE FROM upstream_rule WHERE enabled = 0;
ALTER TABLE upstream_rule DROP COLUMN enabled;
PRAGMA user_version = 18;
COMMIT;
