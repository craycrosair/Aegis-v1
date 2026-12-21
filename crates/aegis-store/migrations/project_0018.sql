-- The probe exchange behind a scan finding's evidence (0.12.0).
--
-- An active finding's evidence is in the response to the probe that raised
-- it, not in the recorded request the probe was built from. Each issue and
-- occurrence now keeps the id of that probe exchange beside its evidence, so
-- the tester can read the exact request sent and the answer that showed the
-- issue. NULL for passive findings (their evidence is in the occurrence's own
-- exchange) and for findings recorded before this migration.
--
-- When the probe exchange is deleted from history, the trigger below clears
-- the id and sets evidence_gone, so no id is left pointing at nothing and the
-- detail can say the evidence was deleted. Exchange ids are AUTOINCREMENT and
-- never reused.
--
-- Additive; migrations/down/project_0018.sql takes it back to 17.
ALTER TABLE scan_issue ADD COLUMN evidence_exchange_id INTEGER;
ALTER TABLE scan_issue ADD COLUMN evidence_gone INTEGER NOT NULL DEFAULT 0
    CHECK (evidence_gone IN (0, 1));
ALTER TABLE scan_occurrence ADD COLUMN evidence_exchange_id INTEGER;
ALTER TABLE scan_occurrence ADD COLUMN evidence_gone INTEGER NOT NULL DEFAULT 0
    CHECK (evidence_gone IN (0, 1));
CREATE INDEX scan_issue_evidence ON scan_issue (evidence_exchange_id);
CREATE INDEX scan_occurrence_evidence ON scan_occurrence (evidence_exchange_id);

CREATE TRIGGER scan_evidence_deleted AFTER DELETE ON exchange
BEGIN
    UPDATE scan_issue SET evidence_exchange_id = NULL, evidence_gone = 1
     WHERE evidence_exchange_id = OLD.id;
    UPDATE scan_occurrence SET evidence_exchange_id = NULL, evidence_gone = 1
     WHERE evidence_exchange_id = OLD.id;
END;
