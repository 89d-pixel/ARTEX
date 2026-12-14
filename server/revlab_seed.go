package server

import (
	"fmt"
	"log"
)

const (
	revlabReadOnlyAllowPattern   = `^(?:mcp__[^_]+(?:_[^_]+)*__)?(?:revlab_static_[a-z0-9_]+|revlab_host_probe|revlab_ida_analyze|revlab_ghidra_analyze|revlab_neverd_analyze|revlab_deobf_run|revlab_emulate_unicorn|revlab_device_read|revlab_custom_tool_run)$`
	revlabDynamicApprovalPattern = `^(?:mcp__[^_]+(?:_[^_]+)*__)?(?:revlab_device_exec|revlab_frida_run|revlab_dbg_exec)$`
)

var revlabDefaultSkillVisibility = map[string][]string{
	"revlab-hybrid-orchestrator": {"planner", "auto"},
	"revlab-mobile-static":       {"worker", "pentest", "auto"},
	"revlab-native-re":           {"worker", "pentest", "auto"},
	"revlab-deobfuscate-vm":      {"worker", "pentest", "auto"},
	"revlab-emulate":             {"worker", "pentest", "auto"},
	"revlab-dynamic-debug":       {"worker", "pentest", "auto"},
	"revlab-unpack-traffic":      {"worker", "pentest", "auto"},
}

// seedRevlabPlatformConfig idempotently seeds RevLab defaults into ARTEX's
// native platform tables without overriding operator edits or toggle-offs:
//   - agent_skill_visibility (INSERT ... ON CONFLICT DO NOTHING)
//   - tools.agents bindings for revlab_research_append / revlab_symbols_query (one-time sentinel)
//   - intercept_rules for read-only allow + mutating ask (one-time sentinels)
func (s *Server) seedRevlabPlatformConfig() error {
	if s.m == nil || s.m.PG() == nil {
		return nil
	}
	pg := s.m.PG()

	// 1. Skill visibility: insert-if-absent so an explicit enabled=false toggle-off is preserved.
	for skillName, agentKeys := range revlabDefaultSkillVisibility {
		for _, agentKey := range agentKeys {
			if _, err := pg.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, agentKey, skillName); err != nil {
				return fmt.Errorf("seed revlab skill %s -> %s: %w", skillName, agentKey, err)
			}
		}
	}

	// 2. One-time upgrade for existing DB rows of revlab_research_append / revlab_symbols_query
	// that were originally seeded with ["auto"] only.
	if _, err := pg.Exec(`
WITH first_run AS (
    INSERT INTO settings(key, value) VALUES ('revlab_tool_bindings_v1', '1')
    ON CONFLICT (key) DO NOTHING
    RETURNING key
)
UPDATE tools
SET agents = '["auto","planner","worker","pentest"]'::jsonb
WHERE key IN ('revlab_research_append', 'revlab_symbols_query')
  AND EXISTS (SELECT 1 FROM first_run)`); err != nil {
		log.Printf("[revlab] tool binding upgrade skipped: %v", err)
	}

	// 3. One-time read-only allow rule (aligns with REVLAB-DESIGN.md Section 9).
	if _, err := pg.Exec(`
WITH first_run AS (
    INSERT INTO settings(key, value) VALUES ('revlab_intercept_readonly_rules_v1', '1')
    ON CONFLICT (key) DO NOTHING
    RETURNING key
)
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action)
SELECT $1, true, 20, 'tool_name', 'regex', $2, 'allow'
FROM first_run
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		"[RevLab] 只读静态/探测工具自动放行", revlabReadOnlyAllowPattern); err != nil {
		return fmt.Errorf("seed revlab readonly intercept rule: %w", err)
	}

	// 4. One-time mutating ask rule (aligns with REVLAB-DESIGN.md Section 9).
	if _, err := pg.Exec(`
WITH first_run AS (
    INSERT INTO settings(key, value) VALUES ('revlab_intercept_default_rules_v1', '1')
    ON CONFLICT (key) DO NOTHING
    RETURNING key
)
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action)
SELECT $1, true, 25, 'tool_name', 'regex', $2, 'ask'
FROM first_run
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		"[RevLab] 动态变更工具需人工审批", revlabDynamicApprovalPattern); err != nil {
		return fmt.Errorf("seed revlab dynamic intercept rule: %w", err)
	}

	return nil
}
