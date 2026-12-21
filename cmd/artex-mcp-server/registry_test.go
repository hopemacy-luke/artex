package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// recordedRequest is one HTTP request a tool made against the fake ARTEX API.
type recordedRequest struct {
	Method string
	URI    string
	Body   map[string]any
	Auth   string
}

// fakeArtex starts an httptest server that records requests and answers
// with respond (or 200 {"ok":true} when respond is nil).
func fakeArtex(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) (*mcpServer, func() []recordedRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []recordedRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recordedRequest{Method: r.Method, URI: r.URL.RequestURI(), Auth: r.Header.Get("Authorization")}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&rec.Body)
		}
		mu.Lock()
		seen = append(seen, rec)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if respond != nil {
			respond(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(ts.Close)
	c, err := newAPIClient(ts.URL, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	return newMCPServer(c), func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), seen...)
	}
}

// callJSON calls a tool with JSON-encoded args.
func callJSON(t *testing.T, s *mcpServer, name, args string) (string, error) {
	t.Helper()
	return s.callTool(context.Background(), name, json.RawMessage(args))
}

func TestToolNamesUniqueAndSchemasClosed(t *testing.T) {
	s := newMCPServer(&apiClient{})
	seen := map[string]bool{}
	for _, tool := range s.tools {
		if seen[tool.Name] {
			t.Errorf("duplicate tool name %q", tool.Name)
		}
		seen[tool.Name] = true
		if !strings.HasPrefix(tool.Name, "artex_") {
			t.Errorf("tool %q lacks the artex_ prefix", tool.Name)
		}
		if tool.InputSchema["additionalProperties"] != false {
			t.Errorf("tool %q schema allows additional properties", tool.Name)
		}
		if tool.Annotations.DestructiveHint {
			props, _ := tool.InputSchema["properties"].(map[string]any)
			if _, ok := props["confirm"]; !ok {
				t.Errorf("destructive tool %q has no confirm argument", tool.Name)
			}
		}
		if strings.Contains(tool.Name, "decide") || strings.Contains(tool.Name, "approv") {
			t.Errorf("tool %q looks like an approval bypass", tool.Name)
		}
	}
}

func TestRegistryHelpers(t *testing.T) {
	for _, bad := range []string{"", " ", "..", "a/b", "a\\b", "a?b", "a%2f", strings.Repeat("x", 201)} {
		if _, err := pathSegment(bad, "key"); err == nil {
			t.Errorf("pathSegment(%q) accepted", bad)
		}
	}
	if got, err := pathSegment(" web scan ", "key"); err != nil || got != "web%20scan" {
		t.Errorf("pathSegment = %q, %v", got, err)
	}
	if err := requireConfirm(false); err == nil {
		t.Error("requireConfirm(false) accepted")
	}
	var a struct{ X string `json:"x"` }
	if err := decodeArgs(json.RawMessage(`{"y":1}`), &a); err == nil {
		t.Error("decodeArgs accepted an unknown field")
	}
	if got := queryString(map[string]string{"a": " ", "b": "1 2"}); got != "?b=1+2" {
		t.Errorf("queryString = %q", got)
	}
}
