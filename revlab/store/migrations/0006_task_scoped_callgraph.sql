-- RevLab standalone schema migration 0006.
-- Adds task-scoped call-graph attribution columns and GIN indexes on nodes/edges,
-- edge metadata jsonb, and a project_id index on revlab_research_lines.

ALTER TABLE revlab_callgraph_nodes
    ADD COLUMN IF NOT EXISTS source_task_id BIGINT NOT NULL DEFAULT 0;

ALTER TABLE revlab_callgraph_nodes
    ADD COLUMN IF NOT EXISTS task_ids BIGINT[] NOT NULL DEFAULT '{}';

ALTER TABLE revlab_callgraph_nodes
    ADD COLUMN IF NOT EXISTS intent_ids BIGINT[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_revlab_cg_nodes_task_ids
    ON revlab_callgraph_nodes USING GIN (task_ids);

ALTER TABLE revlab_callgraph_edges
    ADD COLUMN IF NOT EXISTS source_task_id BIGINT NOT NULL DEFAULT 0;

ALTER TABLE revlab_callgraph_edges
    ADD COLUMN IF NOT EXISTS task_ids BIGINT[] NOT NULL DEFAULT '{}';

ALTER TABLE revlab_callgraph_edges
    ADD COLUMN IF NOT EXISTS intent_ids BIGINT[] NOT NULL DEFAULT '{}';

ALTER TABLE revlab_callgraph_edges
    ADD COLUMN IF NOT EXISTS meta_json JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_revlab_cg_edges_task_ids
    ON revlab_callgraph_edges USING GIN (task_ids);

CREATE INDEX IF NOT EXISTS idx_revlab_research_lines_project_id
    ON revlab_research_lines (project_id);
