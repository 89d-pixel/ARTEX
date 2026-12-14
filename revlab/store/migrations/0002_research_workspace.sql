-- RevLab standalone schema migration 0002.
-- Adds server-persisted research lines and structured evidence entries scoped
-- to each RevLab project (revlab_targets) so Web, macOS Desktop and Windows
-- Desktop share one durable research workspace.

CREATE TABLE IF NOT EXISTS revlab_research_lines (
    id         TEXT PRIMARY KEY,
    target_id  TEXT NOT NULL REFERENCES revlab_targets(id) ON DELETE CASCADE,
    title      TEXT NOT NULL DEFAULT '',
    summary    TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_revlab_research_lines_target
    ON revlab_research_lines (target_id, created_at);

CREATE TABLE IF NOT EXISTS revlab_research_entries (
    id         TEXT PRIMARY KEY,
    target_id  TEXT NOT NULL REFERENCES revlab_targets(id) ON DELETE CASCADE,
    line_id    TEXT NOT NULL REFERENCES revlab_research_lines(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL DEFAULT 'fact',
    title      TEXT NOT NULL DEFAULT '',
    body       TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    task_id    BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_revlab_research_entries_target_line
    ON revlab_research_entries (target_id, line_id, created_at);
