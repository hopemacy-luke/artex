package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Per-task configuration tools: goals, operational constraints, scope, task
// assets, the coverage graph, coverage waivers and (read-only, masked) task
// credentials. Every call goes through ARTEX's HTTP API, so adding scope runs
// the server's own scope parsing, hard-deny and target-gate checks.
//
// Credential create/delete is deliberately not exposed: a create would put a
// plaintext password into the MCP client's transcript, and the list tool only
// returns server-masked passwords.

const (
	tsMaxGoalText       = 4000
	tsMaxVulnClass      = 200
	tsMaxConstraintText = 4000
	tsMaxWaiverReason   = 500 // matches the server's maxWaiverReasonRunes / maxWaiverReason
	tsMaxScopeValue     = 500
	tsMaxScopeReason    = 1000
	tsMaxSourceSummary  = 1000
	tsMaxAssetIDs       = 500
	tsMaxWaiveCells     = 200
	tsMaxCellField      = 200
	tsMaxCellVector     = 64 // matches db.MaxCoverageVector
)

var tsScopeKinds = []string{"company", "root_domain", "subdomain", "ip", "cidr", "icp", "keyword", "app"}

// tsText trims and validates a free-text argument: required (when set),
// rune-capped, and free of control characters other than newline and tab
// (single-line fields pass singleLine=true to reject those too).
func tsText(raw, label string, max int, required, singleLine bool) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		if required {
			return "", fmt.Errorf("%s is required", label)
		}
		return "", nil
	}
	if n := utf8.RuneCountInString(s); n > max {
		return "", fmt.Errorf("%s is %d characters; the maximum is %d", label, n, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) && (singleLine || (r != '\n' && r != '\t')) {
			return "", fmt.Errorf("%s must not contain control characters", label)
		}
	}
	return s, nil
}

// tsTaskPath validates task_id and returns "/api/tasks/{id}".
func tsTaskPath(taskID string) (string, error) {
	id, err := validateNumericID(taskID, "task_id")
	if err != nil {
		return "", err
	}
	return "/api/tasks/" + id, nil
}

// tsTaskSub validates task_id and a numeric sub-resource id and returns
// "/api/tasks/{id}/{collection}/{subID}".
func tsTaskSub(taskID, collection, subID, subLabel string) (string, error) {
	base, err := tsTaskPath(taskID)
	if err != nil {
		return "", err
	}
	sid, err := validateNumericID(subID, subLabel)
	if err != nil {
		return "", err
	}
	return base + "/" + collection + "/" + sid, nil
}

// tsTaskOnly is the handler for GET tools whose only argument is task_id.
func tsTaskOnly(suffix string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := decodeArgs(raw, &a); err != nil {
			return "", err
		}
		base, err := tsTaskPath(a.TaskID)
		if err != nil {
			return "", err
		}
		return c.do(ctx, http.MethodGet, base+suffix, nil)
	}
}

func tsTaskIDSchema() map[string]any { return schemaStr("numeric task ID") }

func init() {
	taskOnly := func() map[string]any { return schemaObj(map[string]any{"task_id": tsTaskIDSchema()}, "task_id") }
	registerTools(
		// ---- goals ----
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_goals",
				Description: "List a task's goals with their text, vulnerability class and state (open, met, abandoned).",
				InputSchema: taskOnly(),
				Annotations: annRead,
			},
			Handler: tsTaskOnly("/goals"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_add_task_goal",
				Description: "Add a goal to a task. The planner is notified and a completed or paused task is revived to pursue it.",
				InputSchema: schemaObj(map[string]any{
					"task_id":   tsTaskIDSchema(),
					"text":      schemaStr("goal text (max 4000 characters)"),
					"vulnclass": schemaStr("optional vulnerability class the goal targets (max 200 characters)"),
				}, "task_id", "text"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID    string `json:"task_id"`
					Text      string `json:"text"`
					VulnClass string `json:"vulnclass"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				base, err := tsTaskPath(a.TaskID)
				if err != nil {
					return "", err
				}
				body, err := tsGoalBody(a.Text, a.VulnClass)
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, base+"/goals", body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_update_task_goal",
				Description: "Edit an open goal's text and vulnerability class. Settled goals cannot be edited. The planner is notified and the task revived.",
				InputSchema: schemaObj(map[string]any{
					"task_id":   tsTaskIDSchema(),
					"goal_id":   schemaStr("numeric goal ID"),
					"text":      schemaStr("new goal text (max 4000 characters)"),
					"vulnclass": schemaStr("optional vulnerability class (max 200 characters); omitted clears it"),
				}, "task_id", "goal_id", "text"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID    string `json:"task_id"`
					GoalID    string `json:"goal_id"`
					Text      string `json:"text"`
					VulnClass string `json:"vulnclass"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := tsTaskSub(a.TaskID, "goals", a.GoalID, "goal_id")
				if err != nil {
					return "", err
				}
				body, err := tsGoalBody(a.Text, a.VulnClass)
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPatch, path, body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_waive_task_goal",
				Description: "Waive an open goal: an operator sign-off, recorded under your account with a reason, that settles the goal as abandoned without verified evidence. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id": tsTaskIDSchema(),
					"goal_id": schemaStr("numeric goal ID"),
					"reason":  schemaStr("why the goal is waived (single line, max 500 characters)"),
					"confirm": schemaConfirm(),
				}, "task_id", "goal_id", "reason", "confirm"),
				Annotations: annDestructive,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID  string `json:"task_id"`
					GoalID  string `json:"goal_id"`
					Reason  string `json:"reason"`
					Confirm bool   `json:"confirm"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := tsTaskSub(a.TaskID, "goals", a.GoalID, "goal_id")
				if err != nil {
					return "", err
				}
				reason, err := tsText(a.Reason, "reason", tsMaxWaiverReason, true, true)
				if err != nil {
					return "", err
				}
				if err := requireConfirm(a.Confirm); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPatch, path, map[string]any{"state": "abandoned", "reason": reason})
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task_goal",
				Description: "Permanently delete a goal (and its edges). The planner is notified; the task is not revived. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id": tsTaskIDSchema(),
					"goal_id": schemaStr("numeric goal ID"),
					"confirm": schemaConfirm(),
				}, "task_id", "goal_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: tsDeleteSub("goals", "goal_id"),
		},

		// ---- constraints ----
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_constraints",
				Description: "List a task's operational constraints (allow and deny rules given to the planner and workers).",
				InputSchema: taskOnly(),
				Annotations: annRead,
			},
			Handler: tsTaskOnly("/constraints"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_add_task_constraint",
				Description: "Add an operational constraint (allow or deny rule) to a task. Takes effect at the next planning round.",
				InputSchema: schemaObj(map[string]any{
					"task_id": tsTaskIDSchema(),
					"kind":    schemaEnum("constraint kind", "allow", "deny"),
					"text":    schemaStr("constraint text (max 4000 characters)"),
				}, "task_id", "kind", "text"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID string `json:"task_id"`
					Kind   string `json:"kind"`
					Text   string `json:"text"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				base, err := tsTaskPath(a.TaskID)
				if err != nil {
					return "", err
				}
				body, err := tsConstraintBody(a.Kind, a.Text)
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, base+"/constraints", body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_update_task_constraint",
				Description: "Replace an operational constraint's kind and text.",
				InputSchema: schemaObj(map[string]any{
					"task_id":       tsTaskIDSchema(),
					"constraint_id": schemaStr("numeric constraint ID"),
					"kind":          schemaEnum("constraint kind", "allow", "deny"),
					"text":          schemaStr("constraint text (max 4000 characters)"),
				}, "task_id", "constraint_id", "kind", "text"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID       string `json:"task_id"`
					ConstraintID string `json:"constraint_id"`
					Kind         string `json:"kind"`
					Text         string `json:"text"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := tsTaskSub(a.TaskID, "constraints", a.ConstraintID, "constraint_id")
				if err != nil {
					return "", err
				}
				body, err := tsConstraintBody(a.Kind, a.Text)
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPatch, path, body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task_constraint",
				Description: "Delete an operational constraint from a task. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id":       tsTaskIDSchema(),
					"constraint_id": schemaStr("numeric constraint ID"),
					"confirm":       schemaConfirm(),
				}, "task_id", "constraint_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: tsDeleteSub("constraints", "constraint_id"),
		},

		// ---- scope ----
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_scope",
				Description: "List a task's scope rows (coverage denominator and target-gate grants) and the egress CIDRs frozen from approved company grants.",
				InputSchema: taskOnly(),
				Annotations: annRead,
			},
			Handler: tsTaskOnly("/scope"),
		},
		registeredTool{
			Tool: mcpTool{
				Name: "artex_add_task_scope",
				Description: "Add an operator-approved scope entry to a task. This grants the task's workers network access to the target, " +
					"so only add targets you are authorized to test. The server parses and validates the value and applies its hard-deny rules.",
				InputSchema: schemaObj(map[string]any{
					"task_id": tsTaskIDSchema(),
					"kind":    schemaEnum("scope kind", tsScopeKinds...),
					"value":   schemaStr("scope value: company ID or name, domain, IP, CIDR, ICP, keyword or Android package (max 500 characters)"),
					"reason":  schemaStr("optional reason recorded with the grant (max 1000 characters)"),
				}, "task_id", "kind", "value"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID string `json:"task_id"`
					Kind   string `json:"kind"`
					Value  string `json:"value"`
					Reason string `json:"reason"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				base, err := tsTaskPath(a.TaskID)
				if err != nil {
					return "", err
				}
				kind := strings.TrimSpace(a.Kind)
				if !tsContains(tsScopeKinds, kind) {
					return "", fmt.Errorf("kind must be one of %s", strings.Join(tsScopeKinds, ", "))
				}
				value, err := tsText(a.Value, "value", tsMaxScopeValue, true, true)
				if err != nil {
					return "", err
				}
				reason, err := tsText(a.Reason, "reason", tsMaxScopeReason, false, false)
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, base+"/scope", map[string]any{"kind": kind, "value": value, "reason": reason})
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task_scope",
				Description: "Remove a scope row from a task, revoking that grant. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id":  tsTaskIDSchema(),
					"scope_id": schemaStr("numeric scope row ID"),
					"confirm":  schemaConfirm(),
				}, "task_id", "scope_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: tsDeleteSub("scope", "scope_id"),
		},

		// ---- assets ----
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_asset_refs",
				Description: "List the intents, facts and findings in a task that are anchored to one asset.",
				InputSchema: schemaObj(map[string]any{
					"task_id":  tsTaskIDSchema(),
					"asset_id": schemaStr("numeric asset ID"),
				}, "task_id", "asset_id"),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID  string `json:"task_id"`
					AssetID string `json:"asset_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				base, err := tsTaskPath(a.TaskID)
				if err != nil {
					return "", err
				}
				aid, err := validateNumericID(a.AssetID, "asset_id")
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, base+"/asset-refs"+queryString(map[string]string{"asset_id": aid}), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_attach_task_assets",
				Description: "Attach existing assets (by asset ID) to a task.",
				InputSchema: schemaObj(map[string]any{
					"task_id": tsTaskIDSchema(),
					"asset_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"minItems":    1,
						"maxItems":    tsMaxAssetIDs,
						"description": "numeric asset IDs to attach (1-500)",
					},
					"source_summary": schemaStr("optional note on where the assets came from (max 1000 characters)"),
				}, "task_id", "asset_ids"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID        string   `json:"task_id"`
					AssetIDs      []string `json:"asset_ids"`
					SourceSummary string   `json:"source_summary"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				base, err := tsTaskPath(a.TaskID)
				if err != nil {
					return "", err
				}
				if len(a.AssetIDs) == 0 {
					return "", errors.New("asset_ids must list at least one asset ID")
				}
				if len(a.AssetIDs) > tsMaxAssetIDs {
					return "", fmt.Errorf("asset_ids lists %d IDs; the maximum is %d", len(a.AssetIDs), tsMaxAssetIDs)
				}
				ids := make([]int64, 0, len(a.AssetIDs))
				for i, raw := range a.AssetIDs {
					s, err := validateNumericID(raw, fmt.Sprintf("asset_ids[%d]", i))
					if err != nil {
						return "", err
					}
					n, _ := strconv.ParseInt(s, 10, 64)
					ids = append(ids, n)
				}
				summary, err := tsText(a.SourceSummary, "source_summary", tsMaxSourceSummary, false, false)
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, base+"/assets", map[string]any{"asset_ids": ids, "source_summary": summary})
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_detach_task_asset",
				Description: "Detach an asset from a task. The asset itself is kept. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id":  tsTaskIDSchema(),
					"asset_id": schemaStr("numeric asset ID"),
					"confirm":  schemaConfirm(),
				}, "task_id", "asset_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: tsDeleteSub("assets", "asset_id"),
		},

		// ---- coverage ----
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_coverage_graph",
				Description: "Get the asset coverage graph for a task: in-scope assets and their root-domain and company nodes, each marked tested or untested.",
				InputSchema: taskOnly(),
				Annotations: annRead,
			},
			Handler: tsTaskOnly("/coverage-graph"),
		},
		registeredTool{
			Tool: mcpTool{
				Name: "artex_waive_task_coverage",
				Description: "Waive open coverage frontier cells of a coverage-mode task: an operator sign-off, recorded under your account with a reason, " +
					"that lets the task complete without probing those surfaces. Returns the count waived and the refreshed frontier. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id": tsTaskIDSchema(),
					"cells": map[string]any{
						"type":     "array",
						"minItems": 1,
						"maxItems": tsMaxWaiveCells,
						"items": schemaObj(map[string]any{
							"surface":   schemaStr("frontier cell surface, as artex_get_task_frontier reports it"),
							"risk_area": schemaStr("frontier cell risk area"),
							"vector":    schemaStr("optional frontier cell vector (max 64 characters)"),
							"actor":     schemaStr("optional frontier cell actor"),
						}, "surface", "risk_area"),
						"description": "frontier cells to waive (1-200)",
					},
					"reason":  schemaStr("why the cells are waived (single line, max 500 characters)"),
					"confirm": schemaConfirm(),
				}, "task_id", "cells", "reason", "confirm"),
				Annotations: annDestructive,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				type cell struct {
					Surface  string `json:"surface"`
					RiskArea string `json:"risk_area"`
					Vector   string `json:"vector,omitempty"`
					Actor    string `json:"actor,omitempty"`
				}
				var a struct {
					TaskID  string `json:"task_id"`
					Cells   []cell `json:"cells"`
					Reason  string `json:"reason"`
					Confirm bool   `json:"confirm"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				base, err := tsTaskPath(a.TaskID)
				if err != nil {
					return "", err
				}
				if len(a.Cells) == 0 {
					return "", errors.New("cells must list at least one frontier cell")
				}
				if len(a.Cells) > tsMaxWaiveCells {
					return "", fmt.Errorf("cells lists %d cells; the maximum is %d", len(a.Cells), tsMaxWaiveCells)
				}
				cells := make([]cell, 0, len(a.Cells))
				for i, in := range a.Cells {
					var out cell
					p := fmt.Sprintf("cells[%d].", i)
					if out.Surface, err = tsText(in.Surface, p+"surface", tsMaxCellField, true, true); err != nil {
						return "", err
					}
					if out.RiskArea, err = tsText(in.RiskArea, p+"risk_area", tsMaxCellField, true, true); err != nil {
						return "", err
					}
					if out.Vector, err = tsText(in.Vector, p+"vector", tsMaxCellVector, false, true); err != nil {
						return "", err
					}
					if out.Actor, err = tsText(in.Actor, p+"actor", tsMaxCellField, false, true); err != nil {
						return "", err
					}
					cells = append(cells, out)
				}
				reason, err := tsText(a.Reason, "reason", tsMaxWaiverReason, true, true)
				if err != nil {
					return "", err
				}
				if err := requireConfirm(a.Confirm); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, base+"/coverage/waive", map[string]any{"cells": cells, "reason": reason})
			},
		},

		// ---- credentials (read-only; passwords are masked by the server) ----
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_credentials",
				Description: "List a task's test-account credentials (domain, username, source, note). Passwords are masked by the server and never returned.",
				InputSchema: taskOnly(),
				Annotations: annRead,
			},
			Handler: tsTaskOnly("/credentials"),
		},
	)
}

func tsGoalBody(text, vulnclass string) (map[string]any, error) {
	t, err := tsText(text, "text", tsMaxGoalText, true, false)
	if err != nil {
		return nil, err
	}
	vc, err := tsText(vulnclass, "vulnclass", tsMaxVulnClass, false, true)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"text": t}
	if vc != "" {
		body["vulnclass"] = vc
	}
	return body, nil
}

func tsConstraintBody(kind, text string) (map[string]any, error) {
	k := strings.TrimSpace(kind)
	if k != "allow" && k != "deny" {
		return nil, errors.New("kind must be allow or deny")
	}
	t, err := tsText(text, "text", tsMaxConstraintText, true, false)
	if err != nil {
		return nil, err
	}
	return map[string]any{"kind": k, "text": t}, nil
}

// tsDeleteSub is the handler for DELETE /api/tasks/{id}/{collection}/{subID}
// tools taking task_id, <subArg> and confirm.
func tsDeleteSub(collection, subArg string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		var m map[string]json.RawMessage
		if err := decodeArgs(raw, &m); err != nil {
			return "", err
		}
		var a struct {
			TaskID  string
			SubID   string
			Confirm bool
		}
		for k, v := range m {
			var err error
			switch k {
			case "task_id":
				err = json.Unmarshal(v, &a.TaskID)
			case subArg:
				err = json.Unmarshal(v, &a.SubID)
			case "confirm":
				err = json.Unmarshal(v, &a.Confirm)
			default:
				return "", fmt.Errorf("invalid arguments: unknown field %q", k)
			}
			if err != nil {
				return "", fmt.Errorf("invalid arguments: %s: %w", k, err)
			}
		}
		path, err := tsTaskSub(a.TaskID, collection, a.SubID, subArg)
		if err != nil {
			return "", err
		}
		if err := requireConfirm(a.Confirm); err != nil {
			return "", err
		}
		return c.do(ctx, http.MethodDelete, path, nil)
	}
}

func tsContains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
