-- An upstream rule can be turned off (0.12.0). A rule that is off is skipped
-- when a target's route is chosen, as if it were not in the list.
--
-- Rules read from a project archive arrive turned off, so an archive cannot
-- send the operator's traffic through an upstream of its choosing without
-- their say (ADR-0041 rule 6).
--
-- Additive; migrations/down/project_0019.sql takes it back to 18.
ALTER TABLE upstream_rule ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1));
