-- RevLab standalone schema migration 0005.
-- Adds RevLab 2.0 commercial workbench tables: memory/protocol struct layouts,
-- controlled verification plans, frozen graph baselines, monotonic per-target
-- unified timeline events, and target authorization / egress redaction policies.

CREATE TABLE IF NOT EXISTS revlab_struct_defs (
    target_id     TEXT NOT NULL,
    id            TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    base_addr     TEXT NOT NULL DEFAULT '',
    protocol_hint TEXT NOT NULL DEFAULT '',
    fields_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, id)
);

CREATE INDEX IF NOT EXISTS idx_revlab_struct_defs_target
    ON revlab_struct_defs (target_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS revlab_verification_plans (
    target_id        TEXT NOT NULL,
    id               TEXT NOT NULL,
    line_id          TEXT NOT NULL DEFAULT '',
    node_id          TEXT NOT NULL DEFAULT '',
    title            TEXT NOT NULL DEFAULT '',
    mode             TEXT NOT NULL DEFAULT 'offline_boundary',
    status           TEXT NOT NULL DEFAULT 'draft',
    approved_by      TEXT NOT NULL DEFAULT '',
    approved_at      TIMESTAMPTZ,
    approval_note    TEXT NOT NULL DEFAULT '',
    test_matrix_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    results_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    restore_status   TEXT NOT NULL DEFAULT '',
    verdict          TEXT NOT NULL DEFAULT '',
    attribution_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, id)
);

CREATE INDEX IF NOT EXISTS idx_revlab_verification_plans_target
    ON revlab_verification_plans (target_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS revlab_baselines (
    target_id     TEXT NOT NULL,
    id            TEXT NOT NULL,
    label         TEXT NOT NULL DEFAULT '',
    target_sha256 TEXT NOT NULL DEFAULT '',
    node_count    INT NOT NULL DEFAULT 0,
    edge_count    INT NOT NULL DEFAULT 0,
    snapshot_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, id)
);

CREATE INDEX IF NOT EXISTS idx_revlab_baselines_target
    ON revlab_baselines (target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS revlab_timeline_events (
    target_id    TEXT NOT NULL,
    seq          BIGINT NOT NULL,
    line_id      TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL DEFAULT '',
    summary      TEXT NOT NULL DEFAULT '',
    node_id      TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (target_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_revlab_timeline_events_target_kind_seq
    ON revlab_timeline_events (target_id, kind, seq);

CREATE TABLE IF NOT EXISTS revlab_target_policies (
    target_id          TEXT PRIMARY KEY,
    auth_mode          TEXT NOT NULL DEFAULT 'read_only',
    egress_mode        TEXT NOT NULL DEFAULT 'redacted_only',
    allowed_hosts_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    require_approval   BOOLEAN NOT NULL DEFAULT TRUE,
    notes              TEXT NOT NULL DEFAULT '',
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
