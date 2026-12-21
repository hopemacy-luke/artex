package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestFindingToolsSuccess(t *testing.T) {
	cases := []struct {
		name, tool, args string
		method, uri      string
		body             map[string]any
	}{
		{"get", "artex_get_finding", `{"finding_id":"42"}`, "GET", "/api/exploration/findings/42", nil},
		{"get context", "artex_get_finding", `{"finding_id":" 42 ","context_task_id":"7"}`, "GET", "/api/exploration/findings/42?context_task=7", nil},
		{"lineage", "artex_get_finding_lineage", `{"finding_id":"42"}`, "GET", "/api/exploration/findings/42/lineage", nil},
		{"retests", "artex_list_finding_retests", `{"finding_id":"42"}`, "GET", "/api/exploration/findings/42/retests", nil},
		{"active retests", "artex_list_active_finding_retests", `{}`, "GET", "/api/exploration/findings/retests/active", nil},
		{"stats", "artex_get_finding_stats", `{}`, "GET", "/api/exploration/findings/stats", nil},
		{"stats company", "artex_get_finding_stats", `{"company_id":"3"}`, "GET", "/api/exploration/findings/stats?company=3", nil},
		{"search defaults", "artex_search_findings", `{}`, "GET", "/api/exploration/findings?limit=20&page=1", nil},
		{"search filters", "artex_search_findings",
			`{"severity":"high","status":"confirmed","report_state":"submitted","verification_status":"verified","vulnclass":"sqli","task_id":"9","query":"login form","asset_scope":"r:example.com","company_id":"2","sort":"severity","page":3,"limit":50}`,
			"GET", "/api/exploration/findings?asset_scope=r%3Aexample.com&company=2&limit=50&page=3&q=login+form&report_state=submitted&severity=high&sort=severity&status=confirmed&task_id=9&verification_status=verified&vulnclass=sqli", nil},
		{"search unassigned", "artex_search_findings", `{"task_id":"__unassigned__","asset_scope":"__none__"}`,
			"GET", "/api/exploration/findings?asset_scope=__none__&limit=20&page=1&task_id=__unassigned__", nil},
		{"groups", "artex_list_finding_groups", `{"vulnclass":"xss","asset_scope":"a:12"}`,
			"GET", "/api/exploration/findings/groups?asset_scope=a%3A12&limit=10&page=1&vulnclass=xss", nil},
		{"asset tree", "artex_get_finding_asset_tree", `{"severity":"critical","asset_scope":"c:4"}`,
			"GET", "/api/exploration/findings/asset-tree?asset_scope=c%3A4&severity=critical", nil},
		{"asset tree bare", "artex_get_finding_asset_tree", `{}`, "GET", "/api/exploration/findings/asset-tree", nil},
		{"update", "artex_update_finding",
			`{"finding_id":"42","status":"false_positive","severity":"low","report_state":"rejected","name":" Login SQLi ","vulnclass":"sqli"}`,
			"PATCH", "/api/exploration/findings/42",
			map[string]any{"status": "false_positive", "severity": "low", "report_state": "rejected", "name": "Login SQLi", "vulnclass": "sqli"}},
		{"update status only", "artex_update_finding", `{"finding_id":"42","status":"fixed"}`,
			"PATCH", "/api/exploration/findings/42", map[string]any{"status": "fixed"}},
		{"bulk status", "artex_bulk_update_finding_status", `{"finding_ids":[3,1,3,2],"status":"ignored"}`,
			"POST", "/api/exploration/findings/bulk-status", map[string]any{"ids": []any{3.0, 1.0, 2.0}, "status": "ignored"}},
		{"bulk report", "artex_bulk_update_finding_report_state", `{"finding_ids":[5],"report_state":"accepted"}`,
			"POST", "/api/exploration/findings/bulk-report-state", map[string]any{"ids": []any{5.0}, "report_state": "accepted"}},
		{"deepen", "artex_deepen_finding", `{"finding_id":"42","description":"  try the admin panel\nwith the leaked token "}`,
			"POST", "/api/exploration/findings/42/deepen", map[string]any{"description": "try the admin panel\nwith the leaked token"}},
		{"delete", "artex_delete_finding", `{"finding_id":"42","confirm":true}`, "DELETE", "/api/exploration/findings/42", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, seen := fakeArtex(t, nil)
			out, err := callJSON(t, srv, tc.tool, tc.args)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if out != `{"ok":true}` {
				t.Errorf("output = %q", out)
			}
			reqs := seen()
			if len(reqs) != 1 {
				t.Fatalf("requests = %d, want 1", len(reqs))
			}
			r := reqs[0]
			if r.Method != tc.method || r.URI != tc.uri {
				t.Errorf("request = %s %s, want %s %s", r.Method, r.URI, tc.method, tc.uri)
			}
			if !reflect.DeepEqual(r.Body, tc.body) {
				t.Errorf("body = %#v, want %#v", r.Body, tc.body)
			}
			if r.Auth != "Bearer test-token" {
				t.Errorf("auth = %q", r.Auth)
			}
		})
	}
}

func TestFindingToolsRejectBadInput(t *testing.T) {
	ids := make([]string, 501)
	for i := range ids {
		ids[i] = fmt.Sprint(i + 1)
	}
	tooMany := `{"finding_ids":[` + strings.Join(ids, ",") + `],"status":"fixed"}`
	cases := []struct {
		name, tool, args, want string
	}{
		{"get bad id", "artex_get_finding", `{"finding_id":"../1"}`, "finding_id"},
		{"get zero id", "artex_get_finding", `{"finding_id":"0"}`, "finding_id"},
		{"get missing id", "artex_get_finding", `{}`, "finding_id"},
		{"get bad context", "artex_get_finding", `{"finding_id":"1","context_task_id":"x"}`, "context_task_id"},
		{"get unknown arg", "artex_get_finding", `{"finding_id":"1","id":"2"}`, "unknown field"},
		{"lineage bad id", "artex_get_finding_lineage", `{"finding_id":"-3"}`, "finding_id"},
		{"lineage unknown arg", "artex_get_finding_lineage", `{"finding_id":"1","x":1}`, "unknown field"},
		{"retests missing id", "artex_list_finding_retests", `{}`, "finding_id"},
		{"active retests unknown arg", "artex_list_active_finding_retests", `{"finding_id":"1"}`, "unknown field"},
		{"stats bad company", "artex_get_finding_stats", `{"company_id":"acme"}`, "company_id"},
		{"stats unknown arg", "artex_get_finding_stats", `{"company":"1"}`, "unknown field"},
		{"search bad severity", "artex_search_findings", `{"severity":"info"}`, "severity"},
		{"search all sentinel", "artex_search_findings", `{"status":"all"}`, "status"},
		{"search bad report", "artex_search_findings", `{"report_state":"done"}`, "report_state"},
		{"search bad verification", "artex_search_findings", `{"verification_status":"ok"}`, "verification_status"},
		{"search bad task", "artex_search_findings", `{"task_id":"1 OR 1=1"}`, "task_id"},
		{"search bad scope", "artex_search_findings", `{"asset_scope":"x:1"}`, "asset_scope"},
		{"search bad scope id", "artex_search_findings", `{"asset_scope":"a:abc"}`, "asset_scope"},
		{"search scope space", "artex_search_findings", `{"asset_scope":"r:a b"}`, "asset_scope"},
		{"search long query", "artex_search_findings", `{"query":"` + strings.Repeat("q", 501) + `"}`, "query"},
		{"search control query", "artex_search_findings", `{"query":"a\u0000b"}`, "control"},
		{"search bad sort", "artex_search_findings", `{"sort":"name"}`, "sort"},
		{"search big limit", "artex_search_findings", `{"limit":201}`, "limit"},
		{"search neg page", "artex_search_findings", `{"page":-1}`, "page"},
		{"search unknown arg", "artex_search_findings", `{"q":"x"}`, "unknown field"},
		{"groups big limit", "artex_list_finding_groups", `{"limit":101}`, "limit"},
		{"groups unknown arg", "artex_list_finding_groups", `{"task":"1"}`, "unknown field"},
		{"tree bad vulnclass", "artex_get_finding_asset_tree", `{"vulnclass":"` + strings.Repeat("v", 201) + `"}`, "vulnclass"},
		{"tree unknown arg", "artex_get_finding_asset_tree", `{"sort":"time"}`, "unknown field"},
		{"update bad id", "artex_update_finding", `{"finding_id":"1/2","status":"fixed"}`, "finding_id"},
		{"update nothing", "artex_update_finding", `{"finding_id":"1"}`, "nothing to update"},
		{"update blank name", "artex_update_finding", `{"finding_id":"1","name":"  "}`, "nothing to update"},
		{"update bad status", "artex_update_finding", `{"finding_id":"1","status":"closed"}`, "status"},
		{"update bad severity", "artex_update_finding", `{"finding_id":"1","severity":"info"}`, "severity"},
		{"update long name", "artex_update_finding", `{"finding_id":"1","name":"` + strings.Repeat("n", 501) + `"}`, "name"},
		{"update unknown arg", "artex_update_finding", `{"finding_id":"1","notes":"x"}`, "unknown field"},
		{"bulk empty", "artex_bulk_update_finding_status", `{"finding_ids":[],"status":"fixed"}`, "finding_ids"},
		{"bulk missing ids", "artex_bulk_update_finding_status", `{"status":"fixed"}`, "finding_ids"},
		{"bulk zero id", "artex_bulk_update_finding_status", `{"finding_ids":[1,0],"status":"fixed"}`, "finding ID"},
		{"bulk string ids", "artex_bulk_update_finding_status", `{"finding_ids":["1"],"status":"fixed"}`, "invalid arguments"},
		{"bulk too many", "artex_bulk_update_finding_status", tooMany, "at most 500"},
		{"bulk missing status", "artex_bulk_update_finding_status", `{"finding_ids":[1]}`, "status"},
		{"bulk bad status", "artex_bulk_update_finding_status", `{"finding_ids":[1],"status":"accepted"}`, "status"},
		{"bulk report bad state", "artex_bulk_update_finding_report_state", `{"finding_ids":[1],"report_state":"fixed"}`, "report_state"},
		{"bulk report missing ids", "artex_bulk_update_finding_report_state", `{"report_state":"none"}`, "finding_ids"},
		{"bulk report unknown arg", "artex_bulk_update_finding_report_state", `{"ids":[1],"report_state":"none"}`, "unknown field"},
		{"deepen bad id", "artex_deepen_finding", `{"finding_id":"abc","description":"x"}`, "finding_id"},
		{"deepen missing description", "artex_deepen_finding", `{"finding_id":"1"}`, "description is required"},
		{"deepen long description", "artex_deepen_finding", `{"finding_id":"1","description":"` + strings.Repeat("d", 4001) + `"}`, "description"},
		{"deepen unknown arg", "artex_deepen_finding", `{"finding_id":"1","description":"x","priority":1}`, "unknown field"},
		{"delete no confirm", "artex_delete_finding", `{"finding_id":"1"}`, "confirm"},
		{"delete confirm false", "artex_delete_finding", `{"finding_id":"1","confirm":false}`, "confirm"},
		{"delete bad id", "artex_delete_finding", `{"finding_id":"x","confirm":true}`, "finding_id"},
		{"delete unknown arg", "artex_delete_finding", `{"finding_id":"1","confirm":true,"force":true}`, "unknown field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, seen := fakeArtex(t, nil)
			_, err := callJSON(t, srv, tc.tool, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if n := len(seen()); n != 0 {
				t.Errorf("rejected call still made %d HTTP request(s)", n)
			}
		})
	}
}

func TestFindingToolsSurfaceHTTPErrors(t *testing.T) {
	calls := map[string]string{
		"artex_get_finding":                      `{"finding_id":"9"}`,
		"artex_get_finding_lineage":              `{"finding_id":"9"}`,
		"artex_list_finding_retests":             `{"finding_id":"9"}`,
		"artex_list_active_finding_retests":      `{}`,
		"artex_get_finding_stats":                `{}`,
		"artex_search_findings":                  `{}`,
		"artex_list_finding_groups":              `{}`,
		"artex_get_finding_asset_tree":           `{}`,
		"artex_update_finding":                   `{"finding_id":"9","status":"fixed"}`,
		"artex_bulk_update_finding_status":       `{"finding_ids":[9],"status":"fixed"}`,
		"artex_bulk_update_finding_report_state": `{"finding_ids":[9],"report_state":"none"}`,
		"artex_deepen_finding":                   `{"finding_id":"9","description":"go"}`,
		"artex_delete_finding":                   `{"finding_id":"9","confirm":true}`,
	}
	srv, seen := fakeArtex(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "finding not found"})
	})
	for tool, args := range calls {
		_, err := callJSON(t, srv, tool, args)
		if err == nil || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "finding not found") {
			t.Errorf("%s: err = %v, want HTTP 404 surfaced", tool, err)
		}
	}
	if got := len(seen()); got != len(calls) {
		t.Errorf("requests = %d, want %d", got, len(calls))
	}
}

func TestFindingToolsRegistered(t *testing.T) {
	s := newMCPServer(&apiClient{})
	ann := map[string]toolAnnotations{}
	for _, tool := range s.tools {
		ann[tool.Name] = tool.Annotations
	}
	for name, want := range map[string]toolAnnotations{
		"artex_get_finding":                      annRead,
		"artex_get_finding_lineage":              annRead,
		"artex_list_finding_retests":             annRead,
		"artex_list_active_finding_retests":      annRead,
		"artex_get_finding_stats":                annRead,
		"artex_search_findings":                  annRead,
		"artex_list_finding_groups":              annRead,
		"artex_get_finding_asset_tree":           annRead,
		"artex_update_finding":                   annWrite,
		"artex_bulk_update_finding_status":       annWrite,
		"artex_bulk_update_finding_report_state": annWrite,
		"artex_deepen_finding":                   annWrite,
		"artex_delete_finding":                   annDestructive,
	} {
		got, ok := ann[name]
		if !ok {
			t.Errorf("tool %s not registered", name)
		} else if got != want {
			t.Errorf("tool %s annotations = %+v, want %+v", name, got, want)
		}
	}
}
