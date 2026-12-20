-- Intercept: hold WebSocket messages too (research work package B1b).
ALTER TABLE intercept_settings ADD COLUMN websockets INTEGER NOT NULL DEFAULT 0
    CHECK (websockets IN (0, 1));
