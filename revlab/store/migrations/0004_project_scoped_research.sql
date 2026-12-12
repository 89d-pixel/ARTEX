ALTER TABLE revlab_research_lines
    ADD COLUMN IF NOT EXISTS project_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_revlab_research_lines_target_project
    ON revlab_research_lines (target_id, project_id, created_at);
