package intercept

import (
	"encoding/json"
	"testing"
)

// URLs in saved research data describe evidence, not a network request.
func TestRevlabRecordToolsDoNotDeclareNetworkTargets(t *testing.T) {
	in := json.RawMessage(`{"target_id":"local-sample","name":"https://example.com/","keyword":"198.51.100.9:8443","protocol_hint":"https://example.org"}`)
	for _, name := range []string{"revlab_callgraph_summary", "revlab_callgraph_search", "revlab_node_get", "revlab_struct_upsert", "revlab_structs_query"} {
		t.Run(name, func(t *testing.T) {
			wrapped, err := json.Marshal(map[string]any{"tool_name": name, "params": in})
			if err != nil {
				t.Fatal(err)
			}
			if got := ExtractTargets(name, in); len(got) != 0 {
				t.Fatalf("record tool declared targets: %v", got)
			}
			if got := ExtractTargets(executeExtraTool, wrapped); len(got) != 0 {
				t.Fatalf("wrapped record tool declared targets: %v", got)
			}
		})
	}
}

func TestRevlabRecordClassificationDoesNotExemptRemoteTools(t *testing.T) {
	in := json.RawMessage(`{"url":"https://example.com/","command":"curl https://example.com/"}`)
	for _, name := range []string{"WebFetch", "Bash", "create_mcp", "update_mcp", "mcp_status", "revlab_new_remote_tool", "revlab_callgraph_search_remote"} {
		t.Run(name, func(t *testing.T) {
			wrapped, err := json.Marshal(map[string]any{"tool_name": name, "params": in})
			if err != nil {
				t.Fatal(err)
			}
			if len(ExtractTargets(name, in)) == 0 || len(ExtractTargets(executeExtraTool, wrapped)) == 0 {
				t.Fatal("remote or unknown tool lost target checks")
			}
		})
	}
}
