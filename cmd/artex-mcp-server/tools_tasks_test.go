package main

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestTaskToolsSuccess(t *testing.T) {
	cases := []struct {
		tool, args, method, uri string
		body                    map[string]any // nil means no body expected
	}{
		{"artex_update_task", `{"task_id":"7","name":"  Web scan  "}`, "PATCH", "/api/tasks/7", map[string]any{"name": "Web scan"}},
		{"artex_update_task", `{"task_id":"7","pinned":false,"plan_quiet_mode":true}`, "PATCH", "/api/tasks/7", map[string]any{"pinned": false, "plan_quiet_mode": true}},
		{"artex_delete_task", `{"task_id":"7","confirm":true}`, "DELETE", "/api/tasks/7", nil},
		{"artex_delete_task", `{"task_id":"7","confirm":true,"delete_findings":true,"delete_files":false}`, "DELETE", "/api/tasks/7", map[string]any{"delete_findings": true, "delete_files": false}},
		{"artex_control_task", `{"task_id":"7","action":"resume_planning"}`, "POST", "/api/tasks/7/control", map[string]any{"action": "resume_planning"}},
		{"artex_extend_task", `{"task_id":"7","seconds":600}`, "POST", "/api/tasks/7/extend", map[string]any{"seconds": float64(600)}},
		{"artex_archive_task", `{"task_id":"7"}`, "POST", "/api/tasks/7/archive", nil},
		{"artex_get_task_outcome", `{"task_id":"7"}`, "GET", "/api/tasks/7/outcome", nil},
		{"artex_get_task_lessons", `{"task_id":"7"}`, "GET", "/api/tasks/7/lessons", nil},
		{"artex_set_task_category", `{"task_id":"7","category_id":"3"}`, "PATCH", "/api/tasks/7/category", map[string]any{"category_id": float64(3)}},
		{"artex_set_task_category", `{"task_id":"7","clear_category":true}`, "PATCH", "/api/tasks/7/category", map[string]any{"category_id": nil}},
		{"artex_list_task_archives", `{}`, "GET", "/api/task-archives", nil},
		{"artex_list_task_archives", `{"query":"acme corp","state":"ready","page":2,"size":50}`, "GET", "/api/task-archives?page=2&q=acme+corp&size=50&state=ready", nil},
		{"artex_get_task_archive", `{"archive_id":"9"}`, "GET", "/api/task-archives/9", nil},
		{"artex_restore_task_archive", `{"archive_id":"9"}`, "POST", "/api/task-archives/9/restore", nil},
		{"artex_delete_task_archive", `{"archive_id":"9","confirm":true}`, "DELETE", "/api/task-archives/9", nil},
		{"artex_list_task_templates", `{}`, "GET", "/api/task-templates", nil},
		{"artex_create_task_template", `{"name":"Web","description":"d","goal":"g"}`, "POST", "/api/task-templates", map[string]any{"name": "Web", "description": "d", "goal": "g"}},
		{"artex_create_task_template", `{"name":"Web","description":"d","goal":"g","category_id":"4"}`, "POST", "/api/task-templates", map[string]any{"name": "Web", "description": "d", "goal": "g", "category_id": float64(4)}},
		{"artex_update_task_template", `{"template_id":"5","goal":"new"}`, "PATCH", "/api/task-templates/5", map[string]any{"goal": "new"}},
		{"artex_update_task_template", `{"template_id":"5","clear_category":true}`, "PATCH", "/api/task-templates/5", map[string]any{"category_id": nil}},
		{"artex_delete_task_template", `{"template_id":"5","confirm":true}`, "DELETE", "/api/task-templates/5", nil},
		{"artex_list_task_categories", `{}`, "GET", "/api/task-categories", nil},
		{"artex_create_task_category", `{"name":" Prod "}`, "POST", "/api/task-categories", map[string]any{"name": "Prod"}},
		{"artex_rename_task_category", `{"category_id":"3","name":"Staging"}`, "PATCH", "/api/task-categories/3", map[string]any{"name": "Staging"}},
		{"artex_delete_task_category", `{"category_id":"3","confirm":true}`, "DELETE", "/api/task-categories/3", nil},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			srv, seen := fakeArtex(t, nil)
			out, err := callJSON(t, srv, tc.tool, tc.args)
			if err != nil {
				t.Fatalf("%s(%s): %v", tc.tool, tc.args, err)
			}
			if out != `{"ok":true}` {
				t.Errorf("output = %q", out)
			}
			reqs := seen()
			if len(reqs) != 1 {
				t.Fatalf("want 1 request, got %d", len(reqs))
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

func TestTaskToolsRejectBeforeHTTP(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	cases := []struct{ tool, args, want string }{
		{"artex_update_task", `{"task_id":"abc","name":"x"}`, "invalid task_id"},
		{"artex_update_task", `{"task_id":"0","name":"x"}`, "invalid task_id"},
		{"artex_update_task", `{"task_id":"7"}`, "at least one of"},
		{"artex_update_task", `{"task_id":"7","name":"  "}`, "name is required"},
		{"artex_update_task", `{"task_id":"7","name":"` + long(201) + `"}`, "at most 200"},
		{"artex_update_task", `{"task_id":"7","target_gate":false}`, "unknown field"},
		{"artex_update_task", `{"task_id":"7","turbo":true}`, "unknown field"},
		{"artex_delete_task", `{"task_id":"7"}`, "confirm"},
		{"artex_delete_task", `{"task_id":"7","confirm":false}`, "confirm"},
		{"artex_delete_task", `{"task_id":"../7","confirm":true}`, "invalid task_id"},
		{"artex_delete_task", `{"task_id":"7","confirm":true,"delete_everything":true}`, "unknown field"},
		{"artex_control_task", `{"task_id":"7","action":"stop"}`, "action must be one of"},
		{"artex_control_task", `{"task_id":"7"}`, "action must be one of"},
		{"artex_control_task", `{"task_id":"x","action":"pause"}`, "invalid task_id"},
		{"artex_extend_task", `{"task_id":"7","seconds":0}`, "between 1 and 3600"},
		{"artex_extend_task", `{"task_id":"7","seconds":3601}`, "between 1 and 3600"},
		{"artex_extend_task", `{"task_id":"7","seconds":"60"}`, "invalid arguments"},
		{"artex_archive_task", `{"task_id":"-1"}`, "invalid task_id"},
		{"artex_archive_task", `{"task_id":"7","force":"1"}`, "unknown field"},
		{"artex_archive_task", `{}`, "invalid task_id"},
		{"artex_get_task_outcome", `{"task_id":"7/../../x"}`, "invalid task_id"},
		{"artex_get_task_lessons", `{"task_id":""}`, "invalid task_id"},
		{"artex_set_task_category", `{"task_id":"7"}`, "exactly one"},
		{"artex_set_task_category", `{"task_id":"7","category_id":"3","clear_category":true}`, "exactly one"},
		{"artex_set_task_category", `{"task_id":"7","category_id":"x"}`, "invalid category_id"},
		{"artex_list_task_archives", `{"state":"gone"}`, "state must be one of"},
		{"artex_list_task_archives", `{"size":101}`, "size must be between"},
		{"artex_list_task_archives", `{"page":-1}`, "page must be between"},
		{"artex_list_task_archives", `{"query":"` + long(201) + `"}`, "at most 200"},
		{"artex_get_task_archive", `{"archive_id":"1.5"}`, "invalid archive_id"},
		{"artex_get_task_archive", `{"task_id":"1"}`, "unknown field"},
		{"artex_restore_task_archive", `{"archive_id":"x"}`, "invalid archive_id"},
		{"artex_delete_task_archive", `{"archive_id":"9"}`, "confirm"},
		{"artex_delete_task_archive", `{"archive_id":"9","confirm":"true"}`, "must be a boolean"},
		{"artex_delete_task_archive", `{"archive_id":9,"confirm":true}`, "must be a string"},
		{"artex_delete_task_archive", `{"archive_id":"x","confirm":true}`, "invalid archive_id"},
		{"artex_list_task_templates", `{"x":1}`, "unknown field"},
		{"artex_create_task_template", `{"name":"Web","description":"d"}`, "goal is required"},
		{"artex_create_task_template", `{"name":"","description":"d","goal":"g"}`, "name is required"},
		{"artex_create_task_template", `{"name":"` + long(121) + `","description":"d","goal":"g"}`, "at most 120"},
		{"artex_create_task_template", `{"name":"W","description":"d","goal":"g","category_id":"0"}`, "invalid category_id"},
		{"artex_create_task_template", `{"name":"W","description":"d","goal":"g","intercept_rules":[]}`, "unknown field"},
		{"artex_update_task_template", `{"template_id":"5"}`, "at least one of"},
		{"artex_update_task_template", `{"template_id":"5","category_id":"1","clear_category":true}`, "mutually exclusive"},
		{"artex_update_task_template", `{"template_id":"5","description":" "}`, "description is required"},
		{"artex_update_task_template", `{"template_id":"q","goal":"g"}`, "invalid template_id"},
		{"artex_delete_task_template", `{"template_id":"5","confirm":false}`, "confirm"},
		{"artex_list_task_categories", `{"x":1}`, "unknown field"},
		{"artex_create_task_category", `{}`, "name is required"},
		{"artex_create_task_category", `{"name":"` + long(81) + `"}`, "at most 80"},
		{"artex_rename_task_category", `{"category_id":"3"}`, "name is required"},
		{"artex_rename_task_category", `{"category_id":"","name":"a"}`, "invalid category_id"},
		{"artex_delete_task_category", `{"category_id":"3"}`, "confirm"},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			srv, seen := fakeArtex(t, nil)
			_, err := callJSON(t, srv, tc.tool, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s(%s) err = %v, want containing %q", tc.tool, tc.args, err, tc.want)
			}
			if n := len(seen()); n != 0 {
				t.Errorf("%s(%s) made %d HTTP requests, want 0", tc.tool, tc.args, n)
			}
		})
	}
}

func TestTaskToolsSurfaceHTTPErrors(t *testing.T) {
	srv, _ := fakeArtex(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"task must be paused or terminal before archiving"}`))
	})
	for _, c := range []struct{ tool, args string }{
		{"artex_archive_task", `{"task_id":"7"}`},
		{"artex_control_task", `{"task_id":"7","action":"pause"}`},
		{"artex_delete_task", `{"task_id":"7","confirm":true}`},
		{"artex_create_task_category", `{"name":"dup"}`},
	} {
		_, err := callJSON(t, srv, c.tool, c.args)
		if err == nil || !strings.Contains(err.Error(), "HTTP 409") {
			t.Errorf("%s: err = %v, want HTTP 409", c.tool, err)
		}
	}
}

func TestTaskToolsRegistered(t *testing.T) {
	s := newMCPServer(&apiClient{})
	ann := map[string]toolAnnotations{}
	for _, tool := range s.tools {
		ann[tool.Name] = tool.Annotations
	}
	destructive := map[string]bool{
		"artex_delete_task": true, "artex_delete_task_archive": true,
		"artex_delete_task_template": true, "artex_delete_task_category": true,
	}
	readOnly := map[string]bool{
		"artex_get_task_outcome": true, "artex_get_task_lessons": true, "artex_list_task_archives": true,
		"artex_get_task_archive": true, "artex_list_task_templates": true, "artex_list_task_categories": true,
	}
	for _, name := range []string{
		"artex_update_task", "artex_delete_task", "artex_control_task", "artex_extend_task", "artex_archive_task",
		"artex_get_task_outcome", "artex_get_task_lessons", "artex_set_task_category",
		"artex_list_task_archives", "artex_get_task_archive", "artex_restore_task_archive", "artex_delete_task_archive",
		"artex_list_task_templates", "artex_create_task_template", "artex_update_task_template", "artex_delete_task_template",
		"artex_list_task_categories", "artex_create_task_category", "artex_rename_task_category", "artex_delete_task_category",
	} {
		a, ok := ann[name]
		if !ok {
			t.Errorf("%s not registered", name)
			continue
		}
		if a.DestructiveHint != destructive[name] || a.ReadOnlyHint != readOnly[name] {
			t.Errorf("%s annotations = %+v", name, a)
		}
	}
}
