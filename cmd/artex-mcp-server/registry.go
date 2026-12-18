package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// toolHandler runs one MCP tool call against ARTEX's authenticated HTTP API.
// Handlers never touch the database directly: every call goes through the
// same HTTP handlers the Web UI uses, so authentication, role checks, scope
// and target-gate guards apply unchanged.
type toolHandler func(ctx context.Context, c *apiClient, args json.RawMessage) (string, error)

type registeredTool struct {
	Tool    mcpTool
	Handler toolHandler
}

// groupTools holds tools registered by per-domain files (tools_*.go) from
// init(). Go runs init() in file-name order, so tools/list stays stable.
var groupTools []registeredTool

func registerTools(ts ...registeredTool) { groupTools = append(groupTools, ts...) }

// Schema and annotation helpers shared by the tool groups.
func schemaObj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func schemaStr(d string) map[string]any { return map[string]any{"type": "string", "description": d} }

func schemaEnum(d string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "enum": vals, "description": d}
}

func schemaInt(d string, min, max int) map[string]any {
	return map[string]any{"type": "integer", "minimum": min, "maximum": max, "description": d}
}

func schemaBool(d string) map[string]any { return map[string]any{"type": "boolean", "description": d} }

// schemaConfirm is the required "confirm" flag on destructive tools.
func schemaConfirm() map[string]any {
	return schemaBool("must be true to perform this destructive action")
}

var (
	annRead        = toolAnnotations{ReadOnlyHint: true}
	annWrite       = toolAnnotations{}
	annDestructive = toolAnnotations{DestructiveHint: true}
)

// decodeArgs strictly decodes tool arguments: unknown fields are rejected so
// a typo never silently becomes a no-op write.
func decodeArgs(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

// requireConfirm guards destructive tools.
func requireConfirm(confirm bool) error {
	if !confirm {
		return errors.New("refused: set confirm to true to perform this destructive action")
	}
	return nil
}

// pathSegment validates a non-numeric path identifier (agent key, skill name)
// and escapes it for use as a single URL path segment.
func pathSegment(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 200 || s == "." || s == ".." || strings.ContainsAny(s, "/\\?#%\x00") {
		return "", fmt.Errorf("invalid %s", label)
	}
	return url.PathEscape(s), nil
}

// queryString builds "?k=v&..." from non-empty values, or "" when none are set.
func queryString(kv map[string]string) string {
	q := url.Values{}
	for k, v := range kv {
		if v = strings.TrimSpace(v); v != "" {
			q.Set(k, v)
		}
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// oneOf reports whether v is one of allowed.
func oneOf(v string, allowed []string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}
