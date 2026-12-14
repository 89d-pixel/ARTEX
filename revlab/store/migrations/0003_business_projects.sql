-- RevLab standalone schema migration 0003.
-- Adds multi-object business project containers (R02/R03/R11) and persistent
-- human/AI symbol mappings with version inheritance support (R08).

CREATE TABLE IF NOT EXISTS revlab_projects (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    research_goal     TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'active',
    default_device_id TEXT NOT NULL DEFAULT '',
    default_host_id   TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS revlab_project_objects (
    project_id  TEXT NOT NULL REFERENCES revlab_projects(id) ON DELETE CASCADE,
    target_id   TEXT NOT NULL REFERENCES revlab_targets(id) ON DELETE CASCADE,
    role        TEXT NOT NULL DEFAULT 'primary',
    version_tag TEXT NOT NULL DEFAULT '',
    notes       TEXT NOT NULL DEFAULT '',
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, target_id)
);

CREATE INDEX IF NOT EXISTS idx_revlab_project_objects_target
    ON revlab_project_objects (target_id);

CREATE TABLE IF NOT EXISTS revlab_symbol_mappings (
    target_id     TEXT NOT NULL REFERENCES revlab_targets(id) ON DELETE CASCADE,
    symbol_id     TEXT NOT NULL,
    original_name TEXT NOT NULL DEFAULT '',
    semantic_name TEXT NOT NULL DEFAULT '',
    comment       TEXT NOT NULL DEFAULT '',
    reviewed      BOOLEAN NOT NULL DEFAULT FALSE,
    source        TEXT NOT NULL DEFAULT 'human',
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, symbol_id)
);

CREATE INDEX IF NOT EXISTS idx_revlab_symbol_mappings_target
    ON revlab_symbol_mappings (target_id);
