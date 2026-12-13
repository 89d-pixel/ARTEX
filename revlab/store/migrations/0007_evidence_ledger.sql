-- RevLab standalone schema migration 0007.
-- Adds Evidence Ledger review status, reviewer audit fields, target
-- applicability, and extensible metadata JSONB to revlab_research_entries.

ALTER TABLE revlab_research_entries
    ADD COLUMN IF NOT EXISTS ledger_status TEXT NOT NULL DEFAULT '';

ALTER TABLE revlab_research_entries
    ADD COLUMN IF NOT EXISTS reviewed_by TEXT NOT NULL DEFAULT '';

ALTER TABLE revlab_research_entries
    ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;

ALTER TABLE revlab_research_entries
    ADD COLUMN IF NOT EXISTS applicable_target_id TEXT NOT NULL DEFAULT '';

ALTER TABLE revlab_research_entries
    ADD COLUMN IF NOT EXISTS meta_json JSONB NOT NULL DEFAULT '{}'::jsonb;
