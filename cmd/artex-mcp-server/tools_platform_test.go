package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func canonJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPlatformToolsSuccess(t *testing.T) {
	cases := []struct {
		tool, args  string
		method, uri string
		body        any // nil means no body
	}{
		{"artex_list_assets", `{}`, "GET", "/api/assets", nil},
		{"artex_list_assets", `{"type":"subdomain","company_id":"7","limit":20,"offset":40}`, "GET", "/api/assets?company_id=7&limit=20&offset=40&type=subdomain", nil},
		{"artex_list_assets", `{"dsl":"domain=\"a.com\" && port=443","task_id":" 3 "}`, "GET", "/api/assets?dsl=domain%3D%22a.com%22+%26%26+port%3D443&task_id=3", nil},
		{"artex_get_asset_counts", `{}`, "GET", "/api/assets/counts", nil},
		{"artex_get_asset_counts", `{"task_id":"12"}`, "GET", "/api/assets/counts?task_id=12", nil},
		{"artex_create_assets",
			`{"task_id":"4","assets":[{"type":"root_domain","domain":" a.com ","icp":"X-1"},{"type":"ip","ip":"203.0.113.5","open_ports":[{"port":443}]},{"type":"service","url":"https://a.com","status_code":200},{"type":"endpoint","url":"https://a.com/x","method":"POST"}]}`,
			"POST", "/api/assets",
			map[string]any{"task_id": 4, "assets": []any{
				map[string]any{"type": "root_domain", "domain": "a.com", "icp": "X-1"},
				map[string]any{"type": "ip", "ip": "203.0.113.5", "open_ports": []any{map[string]any{"port": 443}}},
				map[string]any{"type": "service", "url": "https://a.com", "status_code": 200},
				map[string]any{"type": "endpoint", "url": "https://a.com/x", "method": "POST"},
			}}},
		{"artex_create_assets", `{"assets":[{"type":"service","ip":"10.0.0.1","port":22,"service_name":"ssh"}]}`, "POST", "/api/assets",
			map[string]any{"assets": []any{map[string]any{"type": "service", "ip": "10.0.0.1", "port": 22, "service_name": "ssh"}}}},
		{"artex_delete_assets", `{"asset_ids":["3","5","3"],"confirm":true}`, "DELETE", "/api/assets", map[string]any{"ids": []any{3, 5}}},
		{"artex_list_companies", `{}`, "GET", "/api/companies", nil},
		{"artex_get_company", `{"company_id":"9"}`, "GET", "/api/companies/9", nil},
		{"artex_create_company", `{"name":" Acme "}`, "POST", "/api/companies", map[string]any{"name": "Acme"}},
		{"artex_create_company", `{"name":"Acme","logo":"https://acme.test/l.png"}`, "POST", "/api/companies", map[string]any{"name": "Acme", "logo": "https://acme.test/l.png"}},
		{"artex_delete_company", `{"company_id":"9","confirm":true}`, "DELETE", "/api/companies/9", map[string]any{"delete_assets": false}},
		{"artex_delete_company", `{"company_id":"9","delete_assets":true,"confirm":true}`, "DELETE", "/api/companies/9", map[string]any{"delete_assets": true}},
		{"artex_get_stats", `{}`, "GET", "/api/stats", nil},
		{"artex_get_stats", `{"task_id":"5"}`, "GET", "/api/stats?task=5", nil},
		{"artex_get_token_usage", `{}`, "GET", "/api/tokens/usage", nil},
		{"artex_get_token_usage", `{"days":90}`, "GET", "/api/tokens/usage?days=90", nil},
		{"artex_get_token_daily", `{"days":7}`, "GET", "/api/tokens/daily?days=7", nil},
		{"artex_list_llm_records", `{}`, "GET", "/api/llm/records?size=50", nil},
		{"artex_list_llm_records", `{"model":"m-1","session":"abc","task_id":"2","page":3,"size":10}`, "GET", "/api/llm/records?model=m-1&page=3&session=abc&size=10&task=2", nil},
		{"artex_get_llm_record", `{"record_id":"77"}`, "GET", "/api/llm/records/77", nil},
		{"artex_get_task_token_usage_by_model", `{"task_id":"2"}`, "GET", "/api/llm/records/by-model?task=2", nil},
		{"artex_list_agents", `{}`, "GET", "/api/agents", nil},
		{"artex_list_skills", ``, "GET", "/api/skills", nil},
		{"artex_list_tools", `{}`, "GET", "/api/tools", nil},
		{"artex_list_conversations", `{}`, "GET", "/api/conversations", nil},
		{"artex_get_conversation_messages", `{"conversation_id":"4"}`, "GET", "/api/conversations/4/messages", nil},
		{"artex_get_conversation_messages", `{"conversation_id":"4","before":"100","limit":50}`, "GET", "/api/conversations/4/messages?before=100&limit=50", nil},
		{"artex_get_conversation_messages", `{"conversation_id":"4","since":"0"}`, "GET", "/api/conversations/4/messages?since=0", nil},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.tool] = true
		t.Run(tc.tool+" "+tc.args, func(t *testing.T) {
			srv, reqs := fakeArtex(t, nil)
			if _, err := callJSON(t, srv, tc.tool, tc.args); err != nil {
				t.Fatalf("call: %v", err)
			}
			got := reqs()
			if len(got) != 1 {
				t.Fatalf("want 1 request, got %d", len(got))
			}
			r := got[0]
			if r.Method != tc.method || r.URI != tc.uri {
				t.Errorf("request = %s %s, want %s %s", r.Method, r.URI, tc.method, tc.uri)
			}
			if r.Auth != "Bearer test-token" {
				t.Errorf("auth header = %q", r.Auth)
			}
			if tc.body == nil {
				if r.Body != nil {
					t.Errorf("unexpected body %v", r.Body)
				}
			} else if g, w := canonJSON(t, r.Body), canonJSON(t, tc.body); g != w {
				t.Errorf("body = %s, want %s", g, w)
			}
		})
	}
	// Every tool registered by this file has a success case.
	for _, tool := range newMCPServer(&apiClient{}).tools {
		if platformToolNames[tool.Name] && !covered[tool.Name] {
			t.Errorf("no success case for %s", tool.Name)
		}
	}
}

var platformToolNames = map[string]bool{
	"artex_list_assets": true, "artex_get_asset_counts": true, "artex_create_assets": true, "artex_delete_assets": true,
	"artex_list_companies": true, "artex_get_company": true, "artex_create_company": true, "artex_delete_company": true,
	"artex_get_stats": true, "artex_get_token_usage": true, "artex_get_token_daily": true, "artex_list_llm_records": true,
	"artex_get_llm_record": true, "artex_get_task_token_usage_by_model": true, "artex_list_agents": true,
	"artex_list_skills": true, "artex_list_tools": true, "artex_list_conversations": true, "artex_get_conversation_messages": true,
}

func TestPlatformToolsRegistered(t *testing.T) {
	s := newMCPServer(&apiClient{})
	byName := map[string]mcpTool{}
	for _, tool := range s.tools {
		byName[tool.Name] = tool
	}
	for name := range platformToolNames {
		tool, ok := byName[name]
		if !ok {
			t.Errorf("%s not registered", name)
			continue
		}
		destructive := strings.HasPrefix(name, "artex_delete_")
		if tool.Annotations.DestructiveHint != destructive {
			t.Errorf("%s DestructiveHint = %v", name, tool.Annotations.DestructiveHint)
		}
		readOnly := strings.HasPrefix(name, "artex_list_") || strings.HasPrefix(name, "artex_get_")
		if tool.Annotations.ReadOnlyHint != readOnly {
			t.Errorf("%s ReadOnlyHint = %v", name, tool.Annotations.ReadOnlyHint)
		}
	}
	if len(platformToolNames) != 19 {
		t.Errorf("platformToolNames has %d entries", len(platformToolNames))
	}
}

func TestPlatformToolsRejectBeforeHTTP(t *testing.T) {
	longText := strings.Repeat("x", 4097)
	manyIDs := `["` + strings.Repeat(`1","`, 500) + `1"]`
	manyAssets := `[` + strings.Repeat(`{"type":"ip","ip":"10.0.0.1"},`, 100) + `{"type":"ip","ip":"10.0.0.1"}]`
	cases := []struct{ tool, args, want string }{
		{"artex_list_assets", `{"type":"bogus"}`, "invalid type"},
		{"artex_list_assets", `{"company_id":"abc"}`, "company_id"},
		{"artex_list_assets", `{"task_id":"-1"}`, "task_id"},
		{"artex_list_assets", `{"limit":201}`, "limit"},
		{"artex_list_assets", `{"offset":-5}`, "offset"},
		{"artex_list_assets", `{"dsl":"` + strings.Repeat("a", 2001) + `"}`, "dsl is too long"},
		{"artex_list_assets", `{"typo":1}`, "unknown field"},
		{"artex_get_asset_counts", `{"task_id":"1/../2"}`, "task_id"},
		{"artex_create_assets", `{}`, "assets is required"},
		{"artex_create_assets", `{"assets":` + manyAssets + `}`, "at most 100"},
		{"artex_create_assets", `{"assets":[{"type":"host"}]}`, "type must be one of"},
		{"artex_create_assets", `{"assets":[{"type":"root_domain"}]}`, "domain is required"},
		{"artex_create_assets", `{"assets":[{"type":"ip"}]}`, "ip is required"},
		{"artex_create_assets", `{"assets":[{"type":"app"}]}`, "app_name is required"},
		{"artex_create_assets", `{"assets":[{"type":"service","port":80}]}`, "service needs url"},
		{"artex_create_assets", `{"assets":[{"type":"endpoint"}]}`, "url is required"},
		{"artex_create_assets", `{"assets":[{"type":"ip","ip":"1.1.1.1","port":70000}]}`, "port"},
		{"artex_create_assets", `{"assets":[{"type":"ip","ip":"` + longText + `"}]}`, "too long"},
		{"artex_create_assets", `{"assets":[{"type":"ip","ip":"1.1.1.1","extra":1}]}`, "unknown field"},
		{"artex_create_assets", `{"task_id":"x","assets":[{"type":"ip","ip":"1.1.1.1"}]}`, "task_id"},
		{"artex_delete_assets", `{"asset_ids":["1"]}`, "confirm"},
		{"artex_delete_assets", `{"asset_ids":["1"],"confirm":false}`, "confirm"},
		{"artex_delete_assets", `{"asset_ids":[],"confirm":true}`, "asset_ids is required"},
		{"artex_delete_assets", `{"asset_ids":["0"],"confirm":true}`, "asset_id"},
		{"artex_delete_assets", `{"asset_ids":` + manyIDs + `,"confirm":true}`, "at most 500"},
		{"artex_list_companies", `{"x":1}`, "unknown field"},
		{"artex_get_company", `{}`, "company_id"},
		{"artex_get_company", `{"company_id":"../1"}`, "company_id"},
		{"artex_create_company", `{}`, "name is required"},
		{"artex_create_company", `{"name":"   "}`, "name is required"},
		{"artex_create_company", `{"name":"` + strings.Repeat("n", 201) + `"}`, "too long"},
		{"artex_create_company", `{"name":"a","logo":"` + longText + `"}`, "too long"},
		{"artex_create_company", `{"name":"a","scope":["a.com"]}`, "unknown field"},
		{"artex_delete_company", `{"company_id":"9"}`, "confirm"},
		{"artex_delete_company", `{"company_id":"nine","confirm":true}`, "company_id"},
		{"artex_get_stats", `{"task_id":"active"}`, "task_id"},
		{"artex_get_token_usage", `{"days":0.5}`, "invalid arguments"},
		{"artex_get_token_usage", `{"days":-1}`, "days"},
		{"artex_get_token_daily", `{"days":3651}`, "days"},
		{"artex_list_llm_records", `{"size":0}`, "size"},
		{"artex_list_llm_records", `{"size":201}`, "size"},
		{"artex_list_llm_records", `{"page":-1}`, "page"},
		{"artex_list_llm_records", `{"task_id":"t1"}`, "task_id"},
		{"artex_list_llm_records", `{"model":"` + strings.Repeat("m", 201) + `"}`, "too long"},
		{"artex_get_llm_record", `{"record_id":""}`, "record_id"},
		{"artex_get_task_token_usage_by_model", `{}`, "task_id"},
		{"artex_list_agents", `{"key":"x"}`, "unknown field"},
		{"artex_list_skills", `[]`, "invalid arguments"},
		{"artex_list_tools", `{"q":"x"}`, "unknown field"},
		{"artex_list_conversations", `{"a":1}`, "unknown field"},
		{"artex_get_conversation_messages", `{}`, "conversation_id"},
		{"artex_get_conversation_messages", `{"conversation_id":"4","before":"1","since":"2"}`, "not both"},
		{"artex_get_conversation_messages", `{"conversation_id":"4","since":"-1"}`, "since"},
		{"artex_get_conversation_messages", `{"conversation_id":"4","since":"5","limit":10}`, "limit applies"},
		{"artex_get_conversation_messages", `{"conversation_id":"4","limit":201}`, "limit"},
	}
	for _, tc := range cases {
		t.Run(tc.tool+" "+tc.want, func(t *testing.T) {
			srv, reqs := fakeArtex(t, nil)
			_, err := callJSON(t, srv, tc.tool, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if n := len(reqs()); n != 0 {
				t.Errorf("%d requests reached HTTP", n)
			}
		})
	}
}

func TestPlatformToolsSurfaceHTTPErrors(t *testing.T) {
	srv, _ := fakeArtex(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"Company name already exists"}`))
	})
	for _, tc := range []struct{ tool, args string }{
		{"artex_create_company", `{"name":"Acme"}`},
		{"artex_get_company", `{"company_id":"1"}`},
		{"artex_delete_assets", `{"asset_ids":["1"],"confirm":true}`},
		{"artex_list_agents", `{}`},
		{"artex_get_token_usage", `{}`},
	} {
		_, err := callJSON(t, srv, tc.tool, tc.args)
		if err == nil || !strings.Contains(err.Error(), "HTTP 409") || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("%s: err = %v, want HTTP 409 surfaced", tc.tool, err)
		}
	}
}
