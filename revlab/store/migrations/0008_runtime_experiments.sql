CREATE TABLE IF NOT EXISTS revlab_runtime_experiments (
 id TEXT PRIMARY KEY,
 target_id TEXT NOT NULL REFERENCES revlab_targets(id) ON DELETE RESTRICT,
 project_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 binding_key TEXT NOT NULL,
 spec_sha256 TEXT NOT NULL,
 execution_id TEXT UNIQUE,
 revision BIGINT NOT NULL,
 record_json JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revlab_runtime_scope ON revlab_runtime_experiments(target_id,project_id,run_id,id);
CREATE TABLE IF NOT EXISTS revlab_runtime_experiment_events (
 experiment_id TEXT NOT NULL REFERENCES revlab_runtime_experiments(id) ON DELETE RESTRICT,
 event_no BIGINT NOT NULL,
 source_event_id TEXT NOT NULL UNIQUE,
 actor TEXT NOT NULL,
 kind TEXT NOT NULL,
 payload_json JSONB NOT NULL,
 created_at TIMESTAMPTZ NOT NULL,
 timeline_delivered BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(experiment_id,event_no)
);
CREATE TABLE IF NOT EXISTS revlab_runtime_binding_locks (
 binding_key TEXT PRIMARY KEY,
 experiment_id TEXT NOT NULL UNIQUE REFERENCES revlab_runtime_experiments(id) ON DELETE RESTRICT,
 acquired_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS revlab_runtime_idempotency (
 scope_key TEXT PRIMARY KEY,
 request_sha256 TEXT NOT NULL,
 experiment_id TEXT NOT NULL REFERENCES revlab_runtime_experiments(id) ON DELETE RESTRICT,
 result_json JSONB NOT NULL
);
ALTER TABLE revlab_timeline_events ADD COLUMN IF NOT EXISTS source_event_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_revlab_timeline_source_event ON revlab_timeline_events(source_event_id) WHERE source_event_id IS NOT NULL;
