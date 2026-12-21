-- Takes a project database from schema 17 back to 16. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0017.sql
--
-- The upstream proxy settings and rules go, and so does the record of which
-- upstream carried each exchange; every exchange stays. Passwords were never
-- in the database: remove them from the desktop keyring (items named
-- "Aegis upstream proxy"). Tested by aegis-store's
-- `down_migration_to_16_keeps_every_exchange`.
BEGIN IMMEDIATE;
ALTER TABLE exchange DROP COLUMN upstream;
DROP TABLE upstream_rule;
DROP TABLE upstream_proxy;
PRAGMA user_version = 16;
COMMIT;
