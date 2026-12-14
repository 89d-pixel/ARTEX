-- RevLab standalone schema migration 0001.
-- All tables are prefixed with revlab_ and tracked independently in
-- revlab_schema_migrations so upstream db/migrations/ numbering is never touched.

CREATE TABLE IF NOT EXISTS revlab_schema_migrations (
    version    INT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS revlab_hosts (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL DEFAULT '',
    os           TEXT NOT NULL DEFAULT '',
    arch         TEXT NOT NULL DEFAULT '',
    endpoint     TEXT NOT NULL DEFAULT '',
    online       BOOLEAN NOT NULL DEFAULT FALSE,
    tools_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    devices_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS revlab_targets (
    id               TEXT PRIMARY KEY,
    task_id          BIGINT NOT NULL DEFAULT 0,
    asset_id         BIGINT NOT NULL DEFAULT 0,
    kind             TEXT NOT NULL DEFAULT '',
    platform         TEXT NOT NULL DEFAULT '',
    sha256           TEXT NOT NULL DEFAULT '',
    label            TEXT NOT NULL DEFAULT '',
    rel_path         TEXT NOT NULL DEFAULT '',
    is_packed        BOOLEAN NOT NULL DEFAULT FALSE,
    is_obfuscated    BOOLEAN NOT NULL DEFAULT FALSE,
    obfuscation_tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    meta_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_revlab_targets_task_id
    ON revlab_targets (task_id);

CREATE INDEX IF NOT EXISTS idx_revlab_targets_sha256
    ON revlab_targets (sha256);

CREATE TABLE IF NOT EXISTS revlab_entities (
    id         TEXT PRIMARY KEY,
    target_id  TEXT NOT NULL REFERENCES revlab_targets(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL DEFAULT '',
    name       TEXT NOT NULL DEFAULT '',
    attrs_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_revlab_entities_target_kind
    ON revlab_entities (target_id, kind);

CREATE TABLE IF NOT EXISTS revlab_callgraph_nodes (
    target_id TEXT NOT NULL,
    node_id   TEXT NOT NULL,
    name      TEXT NOT NULL DEFAULT '',
    lang      TEXT NOT NULL DEFAULT '',
    pkg       TEXT NOT NULL DEFAULT '',
    addr      TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    hit_count BIGINT NOT NULL DEFAULT 0,
    meta_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (target_id, node_id)
);

CREATE TABLE IF NOT EXISTS revlab_callgraph_edges (
    target_id    TEXT NOT NULL,
    src_id       TEXT NOT NULL,
    dst_id       TEXT NOT NULL,
    kind         TEXT NOT NULL DEFAULT 'static',
    hit_count    BIGINT NOT NULL DEFAULT 0,
    first_hit_at TIMESTAMPTZ,
    sample_args  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (target_id, src_id, dst_id, kind)
);

CREATE INDEX IF NOT EXISTS idx_revlab_callgraph_edges_target_src_dst
    ON revlab_callgraph_edges (target_id, src_id, dst_id);

CREATE TABLE IF NOT EXISTS revlab_device_sessions (
    id         TEXT PRIMARY KEY,
    host_id    TEXT NOT NULL DEFAULT '',
    device_id  TEXT NOT NULL DEFAULT '',
    task_id    BIGINT NOT NULL DEFAULT 0,
    controller TEXT NOT NULL DEFAULT 'agent',
    agent_name TEXT NOT NULL DEFAULT '',
    lock_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_revlab_device_sessions_host_device
    ON revlab_device_sessions (host_id, device_id);
