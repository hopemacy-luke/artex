package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// tsNormalize round-trips v through JSON so expected bodies compare equal to
// the decoded bodies fakeArtex records (numbers become float64).
func tsNormalize(t *testing.T, v any) map[string]any {
	t.Helper()
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTaskScopeToolsSuccess(t *testing.T) {
	cases := []struct {
		name, args, method, uri string
		body                    any
	}{
		{"artex_list_task_goals", `{"task_id":"7"}`, "GET", "/api/tasks/7/goals", nil},
		{"artex_add_task_goal", `{"task_id":" 7 ","text":"  get admin  ","vulnclass":"idor"}`, "POST", "/api/tasks/7/goals",
			map[string]any{"text": "get admin", "vulnclass": "idor"}},
		{"artex_add_task_goal", `{"task_id":"7","text":"line1\nline2"}`, "POST", "/api/tasks/7/goals",
			map[string]any{"text": "line1\nline2"}},
		{"artex_update_task_goal", `{"task_id":"7","goal_id":"12","text":"new"}`, "PATCH", "/api/tasks/7/goals/12",
			map[string]any{"text": "new"}},
		{"artex_waive_task_goal", `{"task_id":"7","goal_id":"12","reason":"out of scope","confirm":true}`, "PATCH", "/api/tasks/7/goals/12",
			map[string]any{"state": "abandoned", "reason": "out of scope"}},
		{"artex_delete_task_goal", `{"task_id":"7","goal_id":"12","confirm":true}`, "DELETE", "/api/tasks/7/goals/12", nil},
		{"artex_list_task_constraints", `{"task_id":"7"}`, "GET", "/api/tasks/7/constraints", nil},
		{"artex_add_task_constraint", `{"task_id":"7","kind":"deny","text":"no DoS"}`, "POST", "/api/tasks/7/constraints",
			map[string]any{"kind": "deny", "text": "no DoS"}},
		{"artex_update_task_constraint", `{"task_id":"7","constraint_id":"3","kind":"allow","text":"only /api"}`, "PATCH", "/api/tasks/7/constraints/3",
			map[string]any{"kind": "allow", "text": "only /api"}},
		{"artex_delete_task_constraint", `{"task_id":"7","constraint_id":"3","confirm":true}`, "DELETE", "/api/tasks/7/constraints/3", nil},
		{"artex_list_task_scope", `{"task_id":"7"}`, "GET", "/api/tasks/7/scope", nil},
		{"artex_add_task_scope", `{"task_id":"7","kind":"subdomain","value":" app.example.com ","reason":"in SOW"}`, "POST", "/api/tasks/7/scope",
			map[string]any{"kind": "subdomain", "value": "app.example.com", "reason": "in SOW"}},
		{"artex_add_task_scope", `{"task_id":"7","kind":"cidr","value":"10.0.0.0/24"}`, "POST", "/api/tasks/7/scope",
			map[string]any{"kind": "cidr", "value": "10.0.0.0/24", "reason": ""}},
		{"artex_delete_task_scope", `{"task_id":"7","scope_id":"44","confirm":true}`, "DELETE", "/api/tasks/7/scope/44", nil},
		{"artex_get_task_asset_refs", `{"task_id":"7","asset_id":"99"}`, "GET", "/api/tasks/7/asset-refs?asset_id=99", nil},
		{"artex_attach_task_assets", `{"task_id":"7","asset_ids":["1"," 2 "],"source_summary":"import"}`, "POST", "/api/tasks/7/assets",
			map[string]any{"asset_ids": []int64{1, 2}, "source_summary": "import"}},
		{"artex_detach_task_asset", `{"task_id":"7","asset_id":"99","confirm":true}`, "DELETE", "/api/tasks/7/assets/99", nil},
		{"artex_get_task_coverage_graph", `{"task_id":"7"}`, "GET", "/api/tasks/7/coverage-graph", nil},
		{"artex_waive_task_coverage",
			`{"task_id":"7","cells":[{"surface":"GET /a","risk_area":"authz"},{"surface":"GET /b","risk_area":"xss","vector":"q","actor":"guest"}],"reason":"accepted risk","confirm":true}`,
			"POST", "/api/tasks/7/coverage/waive",
			map[string]any{"reason": "accepted risk", "cells": []any{
				map[string]any{"surface": "GET /a", "risk_area": "authz"},
				map[string]any{"surface": "GET /b", "risk_area": "xss", "vector": "q", "actor": "guest"},
			}}},
		{"artex_list_task_credentials", `{"task_id":"7"}`, "GET", "/api/tasks/7/credentials", nil},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.name] = true
		t.Run(tc.name, func(t *testing.T) {
			srv, reqs := fakeArtex(t, nil)
			out, err := callJSON(t, srv, tc.name, tc.args)
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if out != `{"ok":true}` {
				t.Errorf("output = %q", out)
			}
			got := reqs()
			if len(got) != 1 {
				t.Fatalf("requests = %d, want 1", len(got))
			}
			r := got[0]
			if r.Method != tc.method || r.URI != tc.uri {
				t.Errorf("request = %s %s, want %s %s", r.Method, r.URI, tc.method, tc.uri)
			}
			if r.Auth != "Bearer test-token" {
				t.Errorf("auth = %q", r.Auth)
			}
			if want := tsNormalize(t, tc.body); !reflect.DeepEqual(r.Body, want) {
				t.Errorf("body = %#v, want %#v", r.Body, want)
			}
		})
	}
	// Every tool this file registers must have a success case.
	for _, rt := range groupTools {
		if tsIsOwnTool(rt.Tool.Name) && !covered[rt.Tool.Name] {
			t.Errorf("tool %s has no success test", rt.Tool.Name)
		}
	}
}

var tsOwnTools = map[string]bool{
	"artex_list_task_goals": true, "artex_add_task_goal": true, "artex_update_task_goal": true,
	"artex_waive_task_goal": true, "artex_delete_task_goal": true,
	"artex_list_task_constraints": true, "artex_add_task_constraint": true,
	"artex_update_task_constraint": true, "artex_delete_task_constraint": true,
	"artex_list_task_scope": true, "artex_add_task_scope": true, "artex_delete_task_scope": true,
	"artex_get_task_asset_refs": true, "artex_attach_task_assets": true, "artex_detach_task_asset": true,
	"artex_get_task_coverage_graph": true, "artex_waive_task_coverage": true,
	"artex_list_task_credentials": true,
}

func tsIsOwnTool(name string) bool { return tsOwnTools[name] }

func TestTaskScopeToolsRegistered(t *testing.T) {
	s := newMCPServer(&apiClient{})
	byName := map[string]mcpTool{}
	for _, tool := range s.tools {
		byName[tool.Name] = tool
	}
	for name := range tsOwnTools {
		tool, ok := byName[name]
		if !ok {
			t.Errorf("tool %s not registered", name)
			continue
		}
		destructive := strings.HasPrefix(name, "artex_delete_") || strings.HasPrefix(name, "artex_detach_") || strings.HasPrefix(name, "artex_waive_")
		if tool.Annotations.DestructiveHint != destructive {
			t.Errorf("%s destructiveHint = %v, want %v", name, tool.Annotations.DestructiveHint, destructive)
		}
		readOnly := strings.HasPrefix(name, "artex_list_") || strings.HasPrefix(name, "artex_get_")
		if tool.Annotations.ReadOnlyHint != readOnly {
			t.Errorf("%s readOnlyHint = %v, want %v", name, tool.Annotations.ReadOnlyHint, readOnly)
		}
		if destructive {
			req, _ := tool.InputSchema["required"].([]string)
			if !tsContains(req, "confirm") {
				t.Errorf("%s does not require confirm", name)
			}
		}
	}
	for _, banned := range []string{"artex_add_task_credential", "artex_create_task_credential", "artex_delete_task_credential"} {
		if _, ok := byName[banned]; ok {
			t.Errorf("%s must not be exposed (would pass secrets through the MCP transcript)", banned)
		}
	}
}

func TestTaskScopeToolsRejectBeforeHTTP(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	cases := []struct {
		name, tool, args, want string
	}{
		// bad IDs
		{"list goals bad id", "artex_list_task_goals", `{"task_id":"abc"}`, "task_id"},
		{"list goals missing id", "artex_list_task_goals", `{}`, "task_id"},
		{"add goal neg id", "artex_add_task_goal", `{"task_id":"-1","text":"x"}`, "task_id"},
		{"update goal bad gid", "artex_update_task_goal", `{"task_id":"1","goal_id":"../2","text":"x"}`, "goal_id"},
		{"waive goal bad gid", "artex_waive_task_goal", `{"task_id":"1","goal_id":"0","reason":"r","confirm":true}`, "goal_id"},
		{"delete goal bad gid", "artex_delete_task_goal", `{"task_id":"1","goal_id":"1/2","confirm":true}`, "goal_id"},
		{"list constraints bad id", "artex_list_task_constraints", `{"task_id":"1 OR 1"}`, "task_id"},
		{"update constraint bad cid", "artex_update_task_constraint", `{"task_id":"1","constraint_id":"x","kind":"allow","text":"t"}`, "constraint_id"},
		{"delete constraint bad cid", "artex_delete_task_constraint", `{"task_id":"1","constraint_id":"","confirm":true}`, "constraint_id"},
		{"list scope bad id", "artex_list_task_scope", `{"task_id":"1.5"}`, "task_id"},
		{"delete scope bad sid", "artex_delete_task_scope", `{"task_id":"1","scope_id":"-3","confirm":true}`, "scope_id"},
		{"asset refs bad asset", "artex_get_task_asset_refs", `{"task_id":"1","asset_id":"x"}`, "asset_id"},
		{"attach bad asset", "artex_attach_task_assets", `{"task_id":"1","asset_ids":["1","two"]}`, "asset_ids[1]"},
		{"detach bad asset", "artex_detach_task_asset", `{"task_id":"1","asset_id":"0","confirm":true}`, "asset_id"},
		{"graph bad id", "artex_get_task_coverage_graph", `{"task_id":"x"}`, "task_id"},
		{"waive coverage bad id", "artex_waive_task_coverage", `{"task_id":"x","cells":[{"surface":"s","risk_area":"r"}],"reason":"r","confirm":true}`, "task_id"},
		{"credentials bad id", "artex_list_task_credentials", `{"task_id":"0"}`, "task_id"},
		// missing / invalid required fields
		{"add goal empty text", "artex_add_task_goal", `{"task_id":"1","text":"   "}`, "text is required"},
		{"add goal long text", "artex_add_task_goal", `{"task_id":"1","text":"` + long(tsMaxGoalText+1) + `"}`, "maximum"},
		{"add goal control char", "artex_add_task_goal", `{"task_id":"1","text":"a\u0000b"}`, "control"},
		{"add goal vulnclass newline", "artex_add_task_goal", `{"task_id":"1","text":"a","vulnclass":"a\nb"}`, "control"},
		{"update goal empty text", "artex_update_task_goal", `{"task_id":"1","goal_id":"2"}`, "text is required"},
		{"waive goal no reason", "artex_waive_task_goal", `{"task_id":"1","goal_id":"2","confirm":true}`, "reason is required"},
		{"waive goal long reason", "artex_waive_task_goal", `{"task_id":"1","goal_id":"2","reason":"` + long(501) + `","confirm":true}`, "maximum"},
		{"add constraint bad kind", "artex_add_task_constraint", `{"task_id":"1","kind":"maybe","text":"t"}`, "allow or deny"},
		{"add constraint no text", "artex_add_task_constraint", `{"task_id":"1","kind":"allow"}`, "text is required"},
		{"update constraint no kind", "artex_update_task_constraint", `{"task_id":"1","constraint_id":"2","text":"t"}`, "allow or deny"},
		{"add scope bad kind", "artex_add_task_scope", `{"task_id":"1","kind":"url","value":"x"}`, "kind must be one of"},
		{"add scope empty value", "artex_add_task_scope", `{"task_id":"1","kind":"ip","value":" "}`, "value is required"},
		{"add scope long value", "artex_add_task_scope", `{"task_id":"1","kind":"keyword","value":"` + long(501) + `"}`, "maximum"},
		{"add scope newline value", "artex_add_task_scope", `{"task_id":"1","kind":"subdomain","value":"a.com\nb.com"}`, "control"},
		{"attach no assets", "artex_attach_task_assets", `{"task_id":"1","asset_ids":[]}`, "at least one"},
		{"attach too many", "artex_attach_task_assets", `{"task_id":"1","asset_ids":[` + strings.TrimSuffix(strings.Repeat(`"1",`, tsMaxAssetIDs+1), ",") + `]}`, "maximum"},
		{"asset refs missing asset", "artex_get_task_asset_refs", `{"task_id":"1"}`, "asset_id"},
		{"waive coverage no cells", "artex_waive_task_coverage", `{"task_id":"1","cells":[],"reason":"r","confirm":true}`, "at least one"},
		{"waive coverage cell no surface", "artex_waive_task_coverage", `{"task_id":"1","cells":[{"risk_area":"r"}],"reason":"r","confirm":true}`, "cells[0].surface"},
		{"waive coverage long vector", "artex_waive_task_coverage", `{"task_id":"1","cells":[{"surface":"s","risk_area":"r","vector":"` + long(65) + `"}],"reason":"r","confirm":true}`, "maximum"},
		{"waive coverage no reason", "artex_waive_task_coverage", `{"task_id":"1","cells":[{"surface":"s","risk_area":"r"}],"confirm":true}`, "reason is required"},
		// missing confirm
		{"waive goal no confirm", "artex_waive_task_goal", `{"task_id":"1","goal_id":"2","reason":"r"}`, "confirm"},
		{"delete goal no confirm", "artex_delete_task_goal", `{"task_id":"1","goal_id":"2"}`, "confirm"},
		{"delete constraint confirm false", "artex_delete_task_constraint", `{"task_id":"1","constraint_id":"2","confirm":false}`, "confirm"},
		{"delete scope no confirm", "artex_delete_task_scope", `{"task_id":"1","scope_id":"2"}`, "confirm"},
		{"detach no confirm", "artex_detach_task_asset", `{"task_id":"1","asset_id":"2"}`, "confirm"},
		{"waive coverage no confirm", "artex_waive_task_coverage", `{"task_id":"1","cells":[{"surface":"s","risk_area":"r"}],"reason":"r"}`, "confirm"},
		// unknown / mistyped args
		{"list goals unknown arg", "artex_list_task_goals", `{"task_id":"1","x":1}`, "unknown field"},
		{"add scope unknown arg", "artex_add_task_scope", `{"task_id":"1","kind":"ip","value":"1.2.3.4","approved":true}`, "unknown field"},
		{"delete scope unknown arg", "artex_delete_task_scope", `{"task_id":"1","scope_id":"2","confirm":true,"force":true}`, "unknown field"},
		{"delete goal confirm string", "artex_delete_task_goal", `{"task_id":"1","goal_id":"2","confirm":"true"}`, "confirm"},
		{"waive cell unknown arg", "artex_waive_task_coverage", `{"task_id":"1","cells":[{"surface":"s","risk_area":"r","state":"x"}],"reason":"r","confirm":true}`, "unknown field"},
		{"attach ids as numbers", "artex_attach_task_assets", `{"task_id":"1","asset_ids":[1]}`, "invalid arguments"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, reqs := fakeArtex(t, nil)
			_, err := callJSON(t, srv, tc.tool, tc.args)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
			if n := len(reqs()); n != 0 {
				t.Errorf("%d HTTP requests made; validation must fail before HTTP", n)
			}
		})
	}
}

func TestTaskScopeToolsSurfaceHTTPErrors(t *testing.T) {
	srv, reqs := fakeArtex(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"target is hard-denied"}`))
	})
	calls := map[string]string{
		"artex_list_task_goals":         `{"task_id":"1"}`,
		"artex_add_task_goal":           `{"task_id":"1","text":"t"}`,
		"artex_update_task_goal":        `{"task_id":"1","goal_id":"2","text":"t"}`,
		"artex_waive_task_goal":         `{"task_id":"1","goal_id":"2","reason":"r","confirm":true}`,
		"artex_delete_task_goal":        `{"task_id":"1","goal_id":"2","confirm":true}`,
		"artex_list_task_constraints":   `{"task_id":"1"}`,
		"artex_add_task_constraint":     `{"task_id":"1","kind":"allow","text":"t"}`,
		"artex_update_task_constraint":  `{"task_id":"1","constraint_id":"2","kind":"deny","text":"t"}`,
		"artex_delete_task_constraint":  `{"task_id":"1","constraint_id":"2","confirm":true}`,
		"artex_list_task_scope":         `{"task_id":"1"}`,
		"artex_add_task_scope":          `{"task_id":"1","kind":"ip","value":"127.0.0.1"}`,
		"artex_delete_task_scope":       `{"task_id":"1","scope_id":"2","confirm":true}`,
		"artex_get_task_asset_refs":     `{"task_id":"1","asset_id":"2"}`,
		"artex_attach_task_assets":      `{"task_id":"1","asset_ids":["2"]}`,
		"artex_detach_task_asset":       `{"task_id":"1","asset_id":"2","confirm":true}`,
		"artex_get_task_coverage_graph": `{"task_id":"1"}`,
		"artex_waive_task_coverage":     `{"task_id":"1","cells":[{"surface":"s","risk_area":"r"}],"reason":"r","confirm":true}`,
		"artex_list_task_credentials":   `{"task_id":"1"}`,
	}
	if len(calls) != len(tsOwnTools) {
		t.Fatalf("HTTP-error cases cover %d tools, want %d", len(calls), len(tsOwnTools))
	}
	for name, args := range calls {
		_, err := callJSON(t, srv, name, args)
		if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "hard-denied") {
			t.Errorf("%s: error = %v, want the HTTP 400 surfaced", name, err)
		}
	}
	if n := len(reqs()); n != len(calls) {
		t.Errorf("requests = %d, want %d", n, len(calls))
	}
}
