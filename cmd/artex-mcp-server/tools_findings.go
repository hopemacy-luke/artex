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

// Findings tools: read, search and triage standalone findings through
// /api/exploration/findings. artex_list_findings and artex_start_finding_retest
// live in main.go. Enum values mirror db.ValidFindingStatus,
// db.ValidFindingReportState and db.ValidSeverity; the server re-validates.

const (
	maxBulkFindingIDs         = 500  // server.maxBulkFindingStatus
	maxFindingDeepenRunes     = 4000 // server.maxFindingFollowUpRunes
	maxFindingQueryRunes      = 500
	maxFindingVulnClassRunes  = 200
	maxFindingNameRunes       = 500
	maxFindingAssetScopeRunes = 300
	findingsBase              = "/api/exploration/findings"
)

var (
	findingStatuses = []string{"pending", "in_progress", "confirmed", "resolved", "fixed",
		"false_positive", "ignored", "duplicate", "risk_accepted"}
	findingReportStates  = []string{"none", "submitted", "accepted", "rejected", "duplicate"}
	findingSeverities    = []string{"critical", "high", "medium", "low"}
	findingVerifications = []string{"verified", "unverified", "blocked", "not_assessed", "false_positive"}
	findingSorts         = []string{"time", "severity"}
)

func findingEnum(v, label string, allowed []string) error {
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	return fmt.Errorf("invalid %s %q: must be one of %s", label, v, strings.Join(allowed, ", "))
}

// findingText trims s and rejects it when longer than max runes or when it
// carries control characters other than newline/tab.
func findingText(s, label string, max int, multiline bool) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		return "", fmt.Errorf("%s must be at most %d characters", label, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t' || r == '\r')) {
			return "", fmt.Errorf("%s contains control characters", label)
		}
	}
	return s, nil
}

// findingFilterArgs are the shared filters of the list, group and asset-tree
// endpoints (server.findingFilterFromQuery). Empty means "no filter".
type findingFilterArgs struct {
	Severity           string `json:"severity"`
	Status             string `json:"status"`
	ReportState        string `json:"report_state"`
	VerificationStatus string `json:"verification_status"`
	VulnClass          string `json:"vulnclass"`
	TaskID             string `json:"task_id"`
	Query              string `json:"query"`
	AssetScope         string `json:"asset_scope"`
	CompanyID          string `json:"company_id"`
}

func findingFilterSchema() map[string]any {
	return map[string]any{
		"severity":            schemaEnum("optional severity filter", findingSeverities...),
		"status":              schemaEnum("optional triage status filter", findingStatuses...),
		"report_state":        schemaEnum("optional report stage filter", findingReportStates...),
		"verification_status": schemaEnum("optional verification status filter", findingVerifications...),
		"vulnclass":           schemaStr("optional exact vulnerability class filter (max 200 chars)"),
		"task_id":             schemaStr("optional numeric task ID filter, or __unassigned__ for findings whose task is gone"),
		"query":               schemaStr("optional fuzzy text search over name, class, summary, evidence and report (max 500 chars)"),
		"asset_scope":         schemaStr("optional asset-tree node key: a:<asset id>, c:<company id>, r:<root domain> or __none__ (unlinked findings); selects the whole subtree"),
		"company_id":          schemaStr("optional numeric company ID filter"),
	}
}

// query validates the filters and returns them as query parameters.
func (f findingFilterArgs) query() (map[string]string, error) {
	q := map[string]string{}
	enums := []struct {
		val, key string
		allowed  []string
	}{
		{f.Severity, "severity", findingSeverities},
		{f.Status, "status", findingStatuses},
		{f.ReportState, "report_state", findingReportStates},
		{f.VerificationStatus, "verification_status", findingVerifications},
	}
	for _, e := range enums {
		if v := strings.TrimSpace(e.val); v != "" {
			if err := findingEnum(v, e.key, e.allowed); err != nil {
				return nil, err
			}
			q[e.key] = v
		}
	}
	vc, err := findingText(f.VulnClass, "vulnclass", maxFindingVulnClassRunes, false)
	if err != nil {
		return nil, err
	}
	q["vulnclass"] = vc
	text, err := findingText(f.Query, "query", maxFindingQueryRunes, false)
	if err != nil {
		return nil, err
	}
	q["q"] = text
	if t := strings.TrimSpace(f.TaskID); t != "" {
		if t != "__unassigned__" {
			if t, err = validateNumericID(t, "task_id"); err != nil {
				return nil, err
			}
		}
		q["task_id"] = t
	}
	if c := strings.TrimSpace(f.CompanyID); c != "" {
		if q["company"], err = validateNumericID(c, "company_id"); err != nil {
			return nil, err
		}
	}
	if s := strings.TrimSpace(f.AssetScope); s != "" {
		if err := findingAssetScope(s); err != nil {
			return nil, err
		}
		q["asset_scope"] = s
	}
	return q, nil
}

func findingAssetScope(s string) error {
	bad := errors.New("invalid asset_scope: use a:<asset id>, c:<company id>, r:<root domain> or __none__")
	if s == "__none__" {
		return nil
	}
	if utf8.RuneCountInString(s) > maxFindingAssetScopeRunes || len(s) < 3 || s[1] != ':' {
		return bad
	}
	rest := s[2:]
	switch s[0] {
	case 'a', 'c':
		if _, err := validateNumericID(rest, "asset_scope"); err != nil || strings.TrimSpace(rest) != rest {
			return bad
		}
	case 'r':
		if strings.ContainsFunc(rest, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return bad
		}
	default:
		return bad
	}
	return nil
}

func findingSort(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	return s, findingEnum(s, "sort", findingSorts)
}

// findingPageArgs returns page/limit as strings with defaults; out-of-range values are
// rejected rather than clamped so the caller sees the mistake.
func findingPageArgs(page, limit, defLimit, maxLimit int) (string, string, error) {
	if page == 0 {
		page = 1
	}
	if limit == 0 {
		limit = defLimit
	}
	if page < 1 || page > 100000 {
		return "", "", errors.New("page must be between 1 and 100000")
	}
	if limit < 1 || limit > maxLimit {
		return "", "", fmt.Errorf("limit must be between 1 and %d", maxLimit)
	}
	return strconv.Itoa(page), strconv.Itoa(limit), nil
}

// findingIDList validates, dedupes and caps a bulk ID list.
func findingIDList(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, errors.New("finding_ids is required and must not be empty")
	}
	if len(ids) > maxBulkFindingIDs {
		return nil, fmt.Errorf("finding_ids accepts at most %d IDs per call", maxBulkFindingIDs)
	}
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("invalid finding ID %d: must be a positive integer", id)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func findingIDsSchema() map[string]any {
	return map[string]any{
		"type":        "array",
		"items":       map[string]any{"type": "integer", "minimum": 1},
		"minItems":    1,
		"maxItems":    maxBulkFindingIDs,
		"description": "numeric standalone finding IDs (finding_id), at most 500; duplicates are ignored",
	}
}

func findingIDPath(raw string, suffix string) (string, error) {
	id, err := validateNumericID(raw, "finding_id")
	if err != nil {
		return "", err
	}
	return findingsBase + "/" + id + suffix, nil
}

// findingIDOnly handles tools whose only argument is finding_id.
func findingIDOnly(method, suffix string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		var a struct {
			FindingID string `json:"finding_id"`
		}
		if err := decodeArgs(raw, &a); err != nil {
			return "", err
		}
		path, err := findingIDPath(a.FindingID, suffix)
		if err != nil {
			return "", err
		}
		return c.do(ctx, method, path, nil)
	}
}

func findingIDSchema() map[string]any {
	return schemaObj(map[string]any{"finding_id": schemaStr("numeric standalone finding ID (finding_id)")}, "finding_id")
}

func findingWithProps(base map[string]any, extra map[string]any) map[string]any {
	for k, v := range extra {
		base[k] = v
	}
	return base
}

func init() {
	registerTools(
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_finding",
				Description: "Get one finding by its standalone finding_id, with severity, status, report stage, verification, evidence and linked assets. Optionally resolve its provenance inside a task context (context_task_id).",
				InputSchema: schemaObj(map[string]any{
					"finding_id":      schemaStr("numeric standalone finding ID (finding_id)"),
					"context_task_id": schemaStr("optional numeric task ID; marks whether the finding is inherited in that task and 404s if it is not visible there"),
				}, "finding_id"),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					FindingID     string `json:"finding_id"`
					ContextTaskID string `json:"context_task_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := findingIDPath(a.FindingID, "")
				if err != nil {
					return "", err
				}
				q := map[string]string{}
				if strings.TrimSpace(a.ContextTaskID) != "" {
					if q["context_task"], err = validateNumericID(a.ContextTaskID, "context_task_id"); err != nil {
						return "", err
					}
				}
				return c.do(ctx, http.MethodGet, path+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_finding_lineage",
				Description: "Get the exploration-graph lineage (nodes and edges) that led to a finding. Empty when the originating task is gone.",
				InputSchema: findingIDSchema(),
				Annotations: annRead,
			},
			Handler: findingIDOnly(http.MethodGet, "/lineage"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_finding_retests",
				Description: "List the retest sessions run for one finding, newest first.",
				InputSchema: findingIDSchema(),
				Annotations: annRead,
			},
			Handler: findingIDOnly(http.MethodGet, "/retests"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_active_finding_retests",
				Description: "List finding retest sessions that are currently queued or running, across all findings.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct{}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, findingsBase+"/retests/active", nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_finding_stats",
				Description: "Get whole-table finding aggregates (counts by severity, status and vulnerability class), optionally narrowed to one company.",
				InputSchema: schemaObj(map[string]any{"company_id": schemaStr("optional numeric company ID")}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					CompanyID string `json:"company_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				q := map[string]string{}
				if strings.TrimSpace(a.CompanyID) != "" {
					var err error
					if q["company"], err = validateNumericID(a.CompanyID, "company_id"); err != nil {
						return "", err
					}
				}
				return c.do(ctx, http.MethodGet, findingsBase+"/stats"+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_search_findings",
				Description: "Search and filter findings across all tasks with paging. Returns {items, total, page, page_size}. Filters: severity, status, report_state, verification_status, vulnclass, task_id, query text, asset_scope, company_id; sort by time (default) or severity.",
				InputSchema: schemaObj(findingWithProps(findingFilterSchema(), map[string]any{
					"sort":  schemaEnum("optional order: time (newest first, default) or severity", findingSorts...),
					"page":  schemaInt("optional 1-based page (default 1)", 1, 100000),
					"limit": schemaInt("optional page size (default 20)", 1, 200),
				})),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					findingFilterArgs
					Sort  string `json:"sort"`
					Page  int    `json:"page"`
					Limit int    `json:"limit"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				q, err := a.query()
				if err != nil {
					return "", err
				}
				if q["sort"], err = findingSort(a.Sort); err != nil {
					return "", err
				}
				if q["page"], q["limit"], err = findingPageArgs(a.Page, a.Limit, 20, 200); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, findingsBase+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_finding_groups",
				Description: "List findings grouped by task with paging (the global Findings page's task view). Returns {items, total, finding_total, page, page_size}. Accepts the same filters as artex_search_findings.",
				InputSchema: schemaObj(findingWithProps(findingFilterSchema(), map[string]any{
					"sort":  schemaEnum("optional group order: time (latest finding first, default) or severity", findingSorts...),
					"page":  schemaInt("optional 1-based page (default 1)", 1, 100000),
					"limit": schemaInt("optional groups per page (default 10)", 1, 100),
				})),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					findingFilterArgs
					Sort  string `json:"sort"`
					Page  int    `json:"page"`
					Limit int    `json:"limit"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				q, err := a.query()
				if err != nil {
					return "", err
				}
				if q["sort"], err = findingSort(a.Sort); err != nil {
					return "", err
				}
				if q["page"], q["limit"], err = findingPageArgs(a.Page, a.Limit, 10, 100); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, findingsBase+"/groups"+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_finding_asset_tree",
				Description: "Get the asset tree of findings: every asset carrying at least one matching finding plus its ancestors. Node keys can be passed back as asset_scope. Accepts the same filters as artex_search_findings.",
				InputSchema: schemaObj(findingFilterSchema()),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a findingFilterArgs
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				q, err := a.query()
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, findingsBase+"/asset-tree"+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_update_finding",
				Description: "Triage one finding: set any of status, severity, report_state, name or vulnclass. Status changes trigger the usual status-change notifications. Returns the updated finding.",
				InputSchema: schemaObj(map[string]any{
					"finding_id":   schemaStr("numeric standalone finding ID (finding_id)"),
					"status":       schemaEnum("optional new triage status", findingStatuses...),
					"severity":     schemaEnum("optional new severity", findingSeverities...),
					"report_state": schemaEnum("optional new report stage", findingReportStates...),
					"name":         schemaStr("optional new display name (max 500 chars)"),
					"vulnclass":    schemaStr("optional new vulnerability class (max 200 chars)"),
				}, "finding_id"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					FindingID   string `json:"finding_id"`
					Status      string `json:"status"`
					Severity    string `json:"severity"`
					ReportState string `json:"report_state"`
					Name        string `json:"name"`
					VulnClass   string `json:"vulnclass"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := findingIDPath(a.FindingID, "")
				if err != nil {
					return "", err
				}
				body := map[string]any{}
				for _, e := range []struct {
					val, key string
					allowed  []string
				}{
					{a.Status, "status", findingStatuses},
					{a.Severity, "severity", findingSeverities},
					{a.ReportState, "report_state", findingReportStates},
				} {
					if v := strings.TrimSpace(e.val); v != "" {
						if err := findingEnum(v, e.key, e.allowed); err != nil {
							return "", err
						}
						body[e.key] = v
					}
				}
				name, err := findingText(a.Name, "name", maxFindingNameRunes, false)
				if err != nil {
					return "", err
				}
				if name != "" {
					body["name"] = name
				}
				vc, err := findingText(a.VulnClass, "vulnclass", maxFindingVulnClassRunes, false)
				if err != nil {
					return "", err
				}
				if vc != "" {
					body["vulnclass"] = vc
				}
				if len(body) == 0 {
					return "", errors.New("nothing to update: provide status, severity, report_state, name or vulnclass")
				}
				return c.do(ctx, http.MethodPatch, path, body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_bulk_update_finding_status",
				Description: "Set the same triage status on up to 500 findings in one transaction. Returns updated/missing counts and a per-ID result.",
				InputSchema: schemaObj(map[string]any{
					"finding_ids": findingIDsSchema(),
					"status":      schemaEnum("new triage status", findingStatuses...),
				}, "finding_ids", "status"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					FindingIDs []int64 `json:"finding_ids"`
					Status     string  `json:"status"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				ids, err := findingIDList(a.FindingIDs)
				if err != nil {
					return "", err
				}
				status := strings.TrimSpace(a.Status)
				if err := findingEnum(status, "status", findingStatuses); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, findingsBase+"/bulk-status", map[string]any{"ids": ids, "status": status})
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_bulk_update_finding_report_state",
				Description: "Set the same report stage (none, submitted, accepted, rejected, duplicate) on up to 500 findings in one transaction. Returns updated/missing counts and a per-ID result.",
				InputSchema: schemaObj(map[string]any{
					"finding_ids":  findingIDsSchema(),
					"report_state": schemaEnum("new report stage", findingReportStates...),
				}, "finding_ids", "report_state"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					FindingIDs  []int64 `json:"finding_ids"`
					ReportState string  `json:"report_state"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				ids, err := findingIDList(a.FindingIDs)
				if err != nil {
					return "", err
				}
				state := strings.TrimSpace(a.ReportState)
				if err := findingEnum(state, "report_state", findingReportStates); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodPost, findingsBase+"/bulk-report-state", map[string]any{"ids": ids, "report_state": state})
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_deepen_finding",
				Description: "Queue a high-priority follow-up exploitation intent for a finding in its original task, resuming or queuing that task. The task's agents then act on the description against the target in scope.",
				InputSchema: schemaObj(map[string]any{
					"finding_id":  schemaStr("numeric standalone finding ID (finding_id)"),
					"description": schemaStr("what to explore or exploit further (max 4000 chars)"),
				}, "finding_id", "description"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					FindingID   string `json:"finding_id"`
					Description string `json:"description"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := findingIDPath(a.FindingID, "/deepen")
				if err != nil {
					return "", err
				}
				desc, err := findingText(a.Description, "description", maxFindingDeepenRunes, true)
				if err != nil {
					return "", err
				}
				if desc == "" {
					return "", errors.New("description is required")
				}
				return c.do(ctx, http.MethodPost, path, map[string]any{"description": desc})
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_finding",
				Description: "Permanently delete a finding and its originating exploration node. Cannot be undone; requires confirm: true.",
				InputSchema: schemaObj(map[string]any{
					"finding_id": schemaStr("numeric standalone finding ID (finding_id)"),
					"confirm":    schemaConfirm(),
				}, "finding_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					FindingID string `json:"finding_id"`
					Confirm   bool   `json:"confirm"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				path, err := findingIDPath(a.FindingID, "")
				if err != nil {
					return "", err
				}
				if err := requireConfirm(a.Confirm); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodDelete, path, nil)
			},
		},
	)
}
