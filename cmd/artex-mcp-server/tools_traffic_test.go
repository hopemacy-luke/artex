package main

import (
	"net/http"
	"strings"
	"testing"
)

var trafficToolNames = []string{
	"artex_list_traffic",
	"artex_list_traffic_hosts",
	"artex_get_traffic_exchange",
	"artex_list_intercept_history",
	"artex_get_intercept_record",
	"artex_get_intercept_execution",
	"artex_list_pending_intercepts",
	"artex_get_pending_intercept",
	"artex_list_task_intercepts",
	"artex_get_task_pending_intercept_summary",
	"artex_list_intercept_rules",
	"artex_list_task_intercept_rules",
	"artex_get_target_gate_posture",
	"artex_list_target_gate_exemptions",
	"artex_list_target_gate_exemption_changes",
	"artex_list_audit_events",
	"artex_get_activity_history",
}

func TestTrafficToolsRegisteredReadOnly(t *testing.T) {
	s := newMCPServer(&apiClient{})
	byName := map[string]mcpTool{}
	for _, tool := range s.tools {
		byName[tool.Name] = tool
	}
	for _, name := range trafficToolNames {
		tool, ok := byName[name]
		if !ok {
			t.Errorf("tool %q not registered", name)
			continue
		}
		if !tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint {
			t.Errorf("tool %q must be read-only", name)
		}
	}
}

func TestTrafficToolsSuccess(t *testing.T) {
	cases := []struct {
		name, args, uri string
	}{
		{"artex_list_traffic", `{}`, "/api/traffic"},
		{"artex_list_traffic", `{"page":2,"size":50,"host":"api.example.com","method":"post","q":"a&b=c","body":"token","path":"/v1/users",` +
			`"status":"4XX","task_id":"7","company_id":"3","rewritten":"original","resp_min":10,"resp_max":2000,` +
			`"since":"2026-01-01T00:00:00Z","until":"2026-01-02T00:00:00+02:00","sort":"status","order":"asc"}`,
			"/api/traffic?body=token&company=3&host=api.example.com&method=POST&order=asc&page=2&path=%2Fv1%2Fusers&q=a%26b%3Dc" +
				"&resp_max=2000&resp_min=10&rewritten=original&since=2026-01-01T00%3A00%3A00Z&size=50&sort=status&status=4xx&task_id=7" +
				"&until=2026-01-02T00%3A00%3A00%2B02%3A00"},
		{"artex_list_traffic", `{"page":0}`, "/api/traffic?page=0"},
		{"artex_list_traffic_hosts", `{}`, "/api/traffic/hosts"},
		{"artex_get_traffic_exchange", `{"exchange_id":"1734500000-0042"}`, "/api/traffic/exchange?id=1734500000-0042"},
		{"artex_get_traffic_exchange", `{"exchange_id":"har-abc123"}`, "/api/traffic/exchange?id=har-abc123"},
		{"artex_list_intercept_history", `{}`, "/api/intercept/history"},
		{"artex_list_intercept_history", `{"page":3,"size":100,"status":"denied","decision_source":"target","decided_by":"turbo"}`,
			"/api/intercept/history?decided_by=turbo&decision_source=target&page=3&size=100&status=denied"},
		{"artex_get_intercept_record", `{"intercept_id":"42"}`, "/api/intercept/history/42"},
		{"artex_get_intercept_execution", `{"intercept_id":"42"}`, "/api/intercept/history/42/execution"},
		{"artex_get_intercept_execution", `{"intercept_id":"42","conversation_id":"9"}`, "/api/intercept/history/42/execution?conversation=9"},
		{"artex_list_pending_intercepts", `{}`, "/api/intercept/pending"},
		{"artex_get_pending_intercept", `{"pending_id":"5"}`, "/api/intercept/pending/5"},
		{"artex_list_task_intercepts", `{"task_id":"12"}`, "/api/intercept/task/12"},
		{"artex_list_task_intercepts", `{"task_id":"12","status":"pending","size":10}`, "/api/intercept/task/12?size=10&status=pending"},
		{"artex_get_task_pending_intercept_summary", `{"task_id":"12"}`, "/api/intercept/task/12/pending-summary"},
		{"artex_list_intercept_rules", `{}`, "/api/intercept/rules"},
		{"artex_list_task_intercept_rules", `{"task_id":"12"}`, "/api/tasks/12/intercept-rules"},
		{"artex_get_target_gate_posture", `{}`, "/api/target-gate/posture"},
		{"artex_list_target_gate_exemptions", ``, "/api/target-gate/exemptions"},
		{"artex_list_target_gate_exemption_changes", `{}`, "/api/target-gate/exemptions/history"},
		{"artex_list_audit_events", `{}`, "/api/audit"},
		{"artex_list_audit_events", `{"task_id":"12"}`, "/api/audit?task=12"},
		{"artex_get_activity_history", `{}`, "/api/exploration/activity/history"},
		{"artex_get_activity_history", `{"task_id":"12","session":"intent:77","before":900,"limit":500}`,
			"/api/exploration/activity/history?before=900&limit=500&session=intent%3A77&task=12"},
		{"artex_get_activity_history", `{"session":"main:3"}`, "/api/exploration/activity/history?session=main%3A3"},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.name] = true
		s, reqs := fakeArtex(t, nil)
		out, err := callJSON(t, s, tc.name, tc.args)
		if err != nil {
			t.Errorf("%s %s: %v", tc.name, tc.args, err)
			continue
		}
		if !strings.Contains(out, `"ok":true`) {
			t.Errorf("%s: output %q", tc.name, out)
		}
		got := reqs()
		if len(got) != 1 {
			t.Errorf("%s: %d requests, want 1", tc.name, len(got))
			continue
		}
		if got[0].Method != http.MethodGet || got[0].URI != tc.uri {
			t.Errorf("%s %s:\n got %s %s\nwant GET %s", tc.name, tc.args, got[0].Method, got[0].URI, tc.uri)
		}
		if got[0].Auth != "Bearer test-token" {
			t.Errorf("%s: auth header %q", tc.name, got[0].Auth)
		}
	}
	for _, name := range trafficToolNames {
		if !covered[name] {
			t.Errorf("no success case for %s", name)
		}
	}
}

func TestTrafficToolsRejectBadInputBeforeHTTP(t *testing.T) {
	cases := []struct {
		name, args, wantErr string
	}{
		{"artex_list_traffic", `{"unknown":1}`, "unknown field"},
		{"artex_list_traffic", `{"size":501}`, "size"},
		{"artex_list_traffic", `{"page":-1}`, "page"},
		{"artex_list_traffic", `{"page":1.5}`, "invalid arguments"},
		{"artex_list_traffic", `{"method":"GET /x"}`, "method"},
		{"artex_list_traffic", `{"status":"abc"}`, "status"},
		{"artex_list_traffic", `{"status":"600"}`, "status"},
		{"artex_list_traffic", `{"task_id":"1 OR 1=1"}`, "task_id"},
		{"artex_list_traffic", `{"company_id":"-3"}`, "company_id"},
		{"artex_list_traffic", `{"rewritten":"yes"}`, "rewritten"},
		{"artex_list_traffic", `{"since":"2026-01-01"}`, "since"},
		{"artex_list_traffic", `{"sort":"id; DROP"}`, "sort"},
		{"artex_list_traffic", `{"order":"up"}`, "order"},
		{"artex_list_traffic", `{"host":"` + strings.Repeat("a", 501) + `"}`, "host"},
		{"artex_list_traffic", `{"resp_min":-1}`, "resp_min"},
		{"artex_list_traffic_hosts", `{"host":"x"}`, "unknown field"},
		{"artex_get_traffic_exchange", `{}`, "exchange_id"},
		{"artex_get_traffic_exchange", `{"exchange_id":"../etc/passwd"}`, "exchange_id"},
		{"artex_get_traffic_exchange", `{"exchange_id":"a&id=b"}`, "exchange_id"},
		{"artex_list_intercept_history", `{"status":"approved"}`, "status"},
		{"artex_list_intercept_history", `{"decision_source":"human"}`, "decision_source"},
		{"artex_list_intercept_history", `{"decided_by":"admin"}`, "decided_by"},
		{"artex_list_intercept_history", `{"size":101}`, "size"},
		{"artex_list_intercept_history", `{"page":0}`, "page"},
		{"artex_get_intercept_record", `{"intercept_id":"0"}`, "intercept_id"},
		{"artex_get_intercept_record", `{"intercept_id":"1/decide"}`, "intercept_id"},
		{"artex_get_intercept_record", `{"intercept_id":7}`, "intercept_id"},
		{"artex_get_intercept_record", `{"intercept_id":"7","x":1}`, "unknown field"},
		{"artex_get_intercept_execution", `{"intercept_id":"abc"}`, "intercept_id"},
		{"artex_get_intercept_execution", `{"intercept_id":"1","conversation_id":"x"}`, "conversation_id"},
		{"artex_list_pending_intercepts", `{"decision":"allowed"}`, "unknown field"},
		{"artex_get_pending_intercept", `{"pending_id":""}`, "pending_id"},
		{"artex_get_pending_intercept", `{}`, "pending_id"},
		{"artex_list_task_intercepts", `{}`, "task_id"},
		{"artex_list_task_intercepts", `{"task_id":"1","status":"bogus"}`, "status"},
		{"artex_get_task_pending_intercept_summary", `{"task_id":"x"}`, "task_id"},
		{"artex_list_intercept_rules", `{"enabled":true}`, "unknown field"},
		{"artex_list_task_intercept_rules", `{"task_id":"-1"}`, "task_id"},
		{"artex_get_target_gate_posture", `{"x":1}`, "unknown field"},
		{"artex_list_target_gate_exemptions", `{"exemptions":[]}`, "unknown field"},
		{"artex_list_target_gate_exemption_changes", `{"x":1}`, "unknown field"},
		{"artex_list_audit_events", `{"task_id":"active"}`, "task_id"},
		{"artex_list_audit_events", `{"task":"1"}`, "unknown field"},
		{"artex_get_activity_history", `{"session":"worker"}`, "session"},
		{"artex_get_activity_history", `{"session":"intent:x"}`, "session"},
		{"artex_get_activity_history", `{"limit":501}`, "limit"},
		{"artex_get_activity_history", `{"before":0}`, "before"},
		{"artex_get_activity_history", `{"task_id":"1/2"}`, "task_id"},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.name] = true
		s, reqs := fakeArtex(t, nil)
		_, err := callJSON(t, s, tc.name, tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s %s: err = %v, want containing %q", tc.name, tc.args, err, tc.wantErr)
		}
		if n := len(reqs()); n != 0 {
			t.Errorf("%s %s: made %d HTTP requests, want 0", tc.name, tc.args, n)
		}
	}
	for _, name := range trafficToolNames {
		if !covered[name] {
			t.Errorf("no bad-input case for %s", name)
		}
	}
}

func TestTrafficToolsSurfaceHTTPErrors(t *testing.T) {
	valid := map[string]string{
		"artex_get_traffic_exchange":               `{"exchange_id":"1-0001"}`,
		"artex_get_intercept_record":               `{"intercept_id":"1"}`,
		"artex_get_intercept_execution":            `{"intercept_id":"1"}`,
		"artex_get_pending_intercept":              `{"pending_id":"1"}`,
		"artex_list_task_intercepts":               `{"task_id":"1"}`,
		"artex_get_task_pending_intercept_summary": `{"task_id":"1"}`,
		"artex_list_task_intercept_rules":          `{"task_id":"1"}`,
	}
	s, _ := fakeArtex(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	})
	for _, name := range trafficToolNames {
		args := valid[name]
		if args == "" {
			args = `{}`
		}
		_, err := callJSON(t, s, name, args)
		if err == nil || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "not found") {
			t.Errorf("%s: err = %v, want HTTP 404 surfaced", name, err)
		}
	}
}
