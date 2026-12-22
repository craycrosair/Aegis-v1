-- Takes a project database from schema 21 back to 20. Run with the project
-- closed:
--
--   sqlite3 project.db < project_0021.sql
--
-- Schema 21 changed no table, only repaired rows, and schema 20 reads the
-- repaired rows as they are, so nothing is undone. Tested by aegis-store's
-- `schema_21_repairs_connect_rows_and_rows_left_open`.
PRAGMA user_version = 20;
