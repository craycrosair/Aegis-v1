-- Takes a project database from schema 20 back to 19. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0020.sql
--
-- Repeater's redirect settings go; Repeater then follows no redirect on its
-- own. Every exchange, including each hop that was followed, stays. Tested by
-- aegis-store's `down_migration_to_19_keeps_every_exchange`.
BEGIN IMMEDIATE;
DROP TABLE repeater_settings;
PRAGMA user_version = 19;
COMMIT;
