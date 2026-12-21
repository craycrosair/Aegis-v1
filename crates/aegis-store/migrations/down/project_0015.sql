-- Takes a project database from schema 15 back to 14. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0015.sql
--
-- Only the time each exchange was held in Intercept and the index by source
-- go; every exchange and its total time stay. Tested by aegis-store's
-- `down_migration_to_14_keeps_every_exchange`.
BEGIN IMMEDIATE;
DROP INDEX exchange_source;
ALTER TABLE exchange DROP COLUMN hold_ms;
PRAGMA user_version = 14;
COMMIT;
