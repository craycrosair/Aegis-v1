-- Why the last active scan did not show whether an open issue is gone, in
-- plain words, so an issue that stays open after a rescan says so (0.12.1,
-- review RX-2). Empty when the issue was seen again, marked "not found in last
-- scan", reopened, or not re-tested since.
--
-- Additive; migrations/down/project_0022.sql takes it back to 21.
ALTER TABLE scan_issue ADD COLUMN retest_note TEXT;
