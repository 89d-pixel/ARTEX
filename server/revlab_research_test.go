package server

import (
	"encoding/json"
	"net/http"
	"testing"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabResearchWorkspaceAPI(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")

	// Upload a sample so we have a real project through the full router.
	code, body := rs.upload(t, nil, "login-sample.apk", []byte("PK\x03\x04login-research-fixture"))
	if code != http.StatusCreated {
		t.Fatalf("upload: status=%d body=%s", code, body)
	}
	targetID := revlabDecode(t, body)["id"].(string)

	// 1. Update research goal.
	code, body = rs.do(t, http.MethodPut, "/api/revlab/targets/"+targetID+"/research/goal", map[string]string{
		"goal": "还原登录接口签名与风控参数",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT goal: status=%d body=%s", code, body)
	}

	// 2. Create two research lines.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+targetID+"/research/lines", map[string]string{
		"title":   "登录协议主线",
		"summary": "定位请求组装与加密",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST line 1: status=%d body=%s", code, body)
	}
	var line1 revlabResearchLineDTO
	if err := json.Unmarshal(body, &line1); err != nil {
		t.Fatalf("decode line 1: %v", err)
	}

	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+targetID+"/research/lines", map[string]string{
		"title": "Native 签名分支",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST line 2: status=%d body=%s", code, body)
	}
	var line2 revlabResearchLineDTO
	if err := json.Unmarshal(body, &line2); err != nil {
		t.Fatalf("decode line 2: %v", err)
	}

	// 3. Create entry and move it between lines.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+targetID+"/research/lines/"+line1.ID+"/entries", map[string]any{
		"kind":   "fact",
		"title":  "定位 SignUtil.sign",
		"body":   "调用 libsign.so 中的 nativeSign",
		"source": "jadx/com/app/SignUtil.java",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST entry: status=%d body=%s", code, body)
	}
	var entry revlabstore.ResearchEntryRecord
	if err := json.Unmarshal(body, &entry); err != nil {
		t.Fatalf("decode entry: %v", err)
	}

	code, body = rs.do(t, http.MethodPatch, "/api/revlab/targets/"+targetID+"/research/entries/"+entry.ID, map[string]any{
		"line_id": line2.ID,
		"kind":    "checkpoint",
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH entry: status=%d body=%s", code, body)
	}

	// 4. Import Studio snapshot JSON.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+targetID+"/research/import", map[string]any{
		"version": 1,
		"project": map[string]any{
			"id":    "studio-1",
			"title": "登录姿势",
			"lines": []map[string]any{
				{
					"id":    "l-1",
					"title": "旧笔记主线",
					"entries": []map[string]any{
						{
							"id":        "e-1",
							"kind":      "hypothesis",
							"title":     "疑似使用设备指纹",
							"body":      "需动态验证",
							"source":    "notes/login.md",
							"createdAt": "2026-12-12T12:00:00Z",
						},
					},
				},
			},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("POST import: status=%d body=%s", code, body)
	}

	// 5. Verify GET workspace & project list summary counts.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+targetID+"/research", nil)
	if code != http.StatusOK {
		t.Fatalf("GET research: status=%d body=%s", code, body)
	}
	var ws revlabResearchWorkspaceDTO
	if err := json.Unmarshal(body, &ws); err != nil {
		t.Fatalf("decode ws: %v", err)
	}
	if ws.ResearchGoal != "还原登录接口签名与风控参数" {
		t.Fatalf("unexpected goal: %q", ws.ResearchGoal)
	}
	if len(ws.Lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(ws.Lines))
	}

	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets", nil)
	if code != http.StatusOK {
		t.Fatalf("GET targets: status=%d body=%s", code, body)
	}
	var listResp struct {
		Targets []map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("decode targets: %v", err)
	}
	if len(listResp.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(listResp.Targets))
	}
	if got := listResp.Targets[0]["research_line_count"]; got != float64(3) {
		t.Fatalf("expected research_line_count=3, got %v", got)
	}
	if got := listResp.Targets[0]["research_entry_count"]; got != float64(2) {
		t.Fatalf("expected research_entry_count=2, got %v", got)
	}
	if got := listResp.Targets[0]["research_checkpoint_count"]; got != float64(1) {
		t.Fatalf("expected research_checkpoint_count=1, got %v", got)
	}
}
