package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Traffic, intercept, target-gate and audit tools.
//
// This domain is guard policy, so every tool here is read-only on purpose.
// Nothing wraps an endpoint that decides, always-allows or batch-decides an
// intercept, edits intercept / asset-intercept / rewrite rules, traffic hooks
// or target-gate exemptions, or clears recorded traffic: approvals and guard
// policy stay human-only in the Web UI.

var (
	// Exchange IDs are "<unix>-<seq>" for captured traffic and "har-<hash>" for
	// imported HAR entries; accept that alphabet only.
	exchangeIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	httpMethodRe   = regexp.MustCompile(`^[A-Za-z]{1,16}$`)
	statusFilterRe = regexp.MustCompile(`^(?:[1-5][0-9][0-9]|[1-5]xx)$`)
)

const maxFilterLen = 500

// optInt formats an optional integer argument after a range check.
func optInt(v *int, min, max int, label string) (string, error) {
	if v == nil {
		return "", nil
	}
	if *v < min || *v > max {
		return "", fmt.Errorf("invalid %s: must be between %d and %d", label, min, max)
	}
	return strconv.Itoa(*v), nil
}

// optNumericID validates an optional numeric ID ("" when unset).
func optNumericID(raw, label string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return validateNumericID(raw, label)
}

// optFilter bounds a free-text filter value; queryString URL-escapes it.
func optFilter(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) > maxFilterLen || strings.ContainsRune(s, 0) {
		return "", fmt.Errorf("invalid %s: at most %d characters", label, maxFilterLen)
	}
	return s, nil
}

// optEnum checks an optional value against a fixed set.
func optEnum(raw, label string, vals ...string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	for _, v := range vals {
		if s == v {
			return s, nil
		}
	}
	return "", fmt.Errorf("invalid %s: must be one of %s", label, strings.Join(vals, ", "))
}

// optRFC3339 checks an optional timestamp the way the server parses it.
func optRFC3339(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		return "", fmt.Errorf("invalid %s: must be an RFC 3339 timestamp with a timezone", label)
	}
	return s, nil
}

// activitySessionRe mirrors server.parseActivitySession.
var activitySessionRe = regexp.MustCompile(`^(?:main|main:[0-9]{1,9}|plan|intent:[1-9][0-9]{0,17})$`)

var interceptStatuses = []string{"pending", "allowed", "denied", "timeout"}
var interceptSources = []string{"model", "rule", "target", "unknown"}
var interceptDeciders = []string{"human", "rule", "model", "system", "turbo"}

// interceptFilterArgs are the shared filters of the intercept history lists.
type interceptFilterArgs struct {
	Page           *int   `json:"page"`
	Size           *int   `json:"size"`
	Status         string `json:"status"`
	DecisionSource string `json:"decision_source"`
	DecidedBy      string `json:"decided_by"`
}

func interceptFilterProps(extra map[string]any) map[string]any {
	p := map[string]any{
		"page":            schemaInt("optional 1-based page; setting page, size or a filter switches to paged results", 1, 100000),
		"size":            schemaInt("optional page size (server default 20)", 1, 100),
		"status":          schemaEnum("optional status filter", interceptStatuses...),
		"decision_source": schemaEnum("optional decision source filter", interceptSources...),
		"decided_by":      schemaEnum("optional filter on who decided", interceptDeciders...),
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func (a interceptFilterArgs) query() (string, error) {
	page, err := optInt(a.Page, 1, 100000, "page")
	if err != nil {
		return "", err
	}
	size, err := optInt(a.Size, 1, 100, "size")
	if err != nil {
		return "", err
	}
	status, err := optEnum(a.Status, "status", interceptStatuses...)
	if err != nil {
		return "", err
	}
	src, err := optEnum(a.DecisionSource, "decision_source", interceptSources...)
	if err != nil {
		return "", err
	}
	by, err := optEnum(a.DecidedBy, "decided_by", interceptDeciders...)
	if err != nil {
		return "", err
	}
	return queryString(map[string]string{"page": page, "size": size, "status": status, "decision_source": src, "decided_by": by}), nil
}

// noArgs rejects any argument for tools that take none.
func noArgs(raw json.RawMessage) error {
	var a struct{}
	return decodeArgs(raw, &a)
}

// getNoArgs builds a handler for a fixed GET path.
func getNoArgs(path string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		if err := noArgs(raw); err != nil {
			return "", err
		}
		return c.do(ctx, http.MethodGet, path, nil)
	}
}

// getByNumericID builds a handler for a GET path with one numeric ID argument.
func getByNumericID(arg, label string, path func(id string) string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		var m map[string]json.RawMessage
		if err := decodeArgs(raw, &m); err != nil {
			return "", err
		}
		for k := range m {
			if k != arg {
				return "", fmt.Errorf("invalid arguments: unknown field %q", k)
			}
		}
		var s string
		if v, ok := m[arg]; ok {
			if err := json.Unmarshal(v, &s); err != nil {
				return "", fmt.Errorf("invalid arguments: %s must be a string", arg)
			}
		}
		id, err := validateNumericID(s, label)
		if err != nil {
			return "", err
		}
		return c.do(ctx, http.MethodGet, path(id), nil)
	}
}

func listTraffic(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		Page      *int   `json:"page"`
		Size      *int   `json:"size"`
		Host      string `json:"host"`
		Method    string `json:"method"`
		Query     string `json:"q"`
		Body      string `json:"body"`
		Path      string `json:"path"`
		Status    string `json:"status"`
		TaskID    string `json:"task_id"`
		CompanyID string `json:"company_id"`
		Rewritten string `json:"rewritten"`
		RespMin   *int   `json:"resp_min"`
		RespMax   *int   `json:"resp_max"`
		Since     string `json:"since"`
		Until     string `json:"until"`
		Sort      string `json:"sort"`
		Order     string `json:"order"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	kv := map[string]string{}
	var err error
	if kv["page"], err = optInt(a.Page, 0, 100000, "page"); err != nil {
		return "", err
	}
	if kv["size"], err = optInt(a.Size, 1, 500, "size"); err != nil {
		return "", err
	}
	if kv["resp_min"], err = optInt(a.RespMin, 0, 1<<30, "resp_min"); err != nil {
		return "", err
	}
	if kv["resp_max"], err = optInt(a.RespMax, 0, 1<<30, "resp_max"); err != nil {
		return "", err
	}
	for _, f := range []struct{ key, val string }{{"host", a.Host}, {"q", a.Query}, {"body", a.Body}, {"path", a.Path}} {
		if kv[f.key], err = optFilter(f.val, f.key); err != nil {
			return "", err
		}
	}
	if m := strings.TrimSpace(a.Method); m != "" {
		if !httpMethodRe.MatchString(m) {
			return "", fmt.Errorf("invalid method: must be an HTTP method name")
		}
		kv["method"] = strings.ToUpper(m)
	}
	if st := strings.ToLower(strings.TrimSpace(a.Status)); st != "" {
		if !statusFilterRe.MatchString(st) {
			return "", fmt.Errorf("invalid status: must be a code like 404 or a class like 4xx")
		}
		kv["status"] = st
	}
	if kv["task_id"], err = optNumericID(a.TaskID, "task_id"); err != nil {
		return "", err
	}
	if kv["company"], err = optNumericID(a.CompanyID, "company_id"); err != nil {
		return "", err
	}
	if kv["rewritten"], err = optEnum(a.Rewritten, "rewritten", "all", "rewritten", "original"); err != nil {
		return "", err
	}
	if kv["since"], err = optRFC3339(a.Since, "since"); err != nil {
		return "", err
	}
	if kv["until"], err = optRFC3339(a.Until, "until"); err != nil {
		return "", err
	}
	if kv["sort"], err = optEnum(a.Sort, "sort", "ts", "status", "resp_len"); err != nil {
		return "", err
	}
	if kv["order"], err = optEnum(a.Order, "order", "asc", "desc"); err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodGet, "/api/traffic"+queryString(kv), nil)
}

func getTrafficExchange(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		ExchangeID string `json:"exchange_id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id := strings.TrimSpace(a.ExchangeID)
	if !exchangeIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid exchange_id")
	}
	return c.do(ctx, http.MethodGet, "/api/traffic/exchange"+queryString(map[string]string{"id": id}), nil)
}

func listInterceptHistory(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a interceptFilterArgs
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	q, err := a.query()
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodGet, "/api/intercept/history"+q, nil)
}

func listTaskIntercepts(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID string `json:"task_id"`
		interceptFilterArgs
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	q, err := a.query()
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodGet, "/api/intercept/task/"+id+q, nil)
}

func getInterceptExecution(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		InterceptID    string `json:"intercept_id"`
		ConversationID string `json:"conversation_id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.InterceptID, "intercept_id")
	if err != nil {
		return "", err
	}
	conv, err := optNumericID(a.ConversationID, "conversation_id")
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodGet, "/api/intercept/history/"+id+"/execution"+queryString(map[string]string{"conversation": conv}), nil)
}

func listAuditEvents(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID string `json:"task_id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := optNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodGet, "/api/audit"+queryString(map[string]string{"task": id}), nil)
}

func getActivityHistory(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID  string `json:"task_id"`
		Session string `json:"session"`
		Before  *int   `json:"before"`
		Limit   *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := optNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	sess := strings.TrimSpace(a.Session)
	if sess != "" && !activitySessionRe.MatchString(sess) {
		return "", fmt.Errorf("invalid session: must be main, main:<segment>, plan or intent:<id>")
	}
	before, err := optInt(a.Before, 1, 1<<53, "before")
	if err != nil {
		return "", err
	}
	limit, err := optInt(a.Limit, 1, 500, "limit")
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodGet, "/api/exploration/activity/history"+queryString(map[string]string{
		"task": id, "session": sess, "before": before, "limit": limit,
	}), nil)
}

func init() {
	taskIDProp := map[string]any{"task_id": schemaStr("numeric task ID")}
	registerTools(
		registeredTool{
			Tool: mcpTool{
				Name: "artex_list_traffic",
				Description: "List recorded HTTP exchanges (metadata only, newest first by default) with optional filters. " +
					"Also returns the capture state, total counts and the proxy agents use (credentials masked by the server).",
				InputSchema: schemaObj(map[string]any{
					"page":       schemaInt("optional 0-based page", 0, 100000),
					"size":       schemaInt("optional page size (server default 100)", 1, 500),
					"host":       schemaStr("optional host substring filter"),
					"method":     schemaStr("optional exact HTTP method, e.g. GET"),
					"q":          schemaStr("optional broad search over metadata and captured text"),
					"body":       schemaStr("optional full-text search over captured request/response text"),
					"path":       schemaStr("optional URL path template substring"),
					"status":     schemaStr("optional status code (404) or class (4xx)"),
					"task_id":    schemaStr("optional numeric task ID that captured the traffic"),
					"company_id": schemaStr("optional numeric company ID: only hosts that company owns"),
					"rewritten":  schemaEnum("optional rewrite filter", "all", "rewritten", "original"),
					"resp_min":   schemaInt("optional minimum response length in bytes", 0, 1<<30),
					"resp_max":   schemaInt("optional maximum response length in bytes", 0, 1<<30),
					"since":      schemaStr("optional inclusive lower bound, RFC 3339 with timezone"),
					"until":      schemaStr("optional inclusive upper bound, RFC 3339 with timezone"),
					"sort":       schemaEnum("optional sort column (default ts)", "ts", "status", "resp_len"),
					"order":      schemaEnum("optional sort order (default desc)", "asc", "desc"),
				}),
				Annotations: annRead,
			},
			Handler: listTraffic,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_traffic_hosts",
				Description: "List the distinct hosts in recorded traffic with exchange counts.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: getNoArgs("/api/traffic/hosts"),
		},
		registeredTool{
			Tool: mcpTool{
				Name: "artex_get_traffic_exchange",
				Description: "Get the full raw request and response of one recorded exchange (as captured from the target, " +
					"so it may contain the target's own cookies or tokens). WebSocket/SSE messages are not included.",
				InputSchema: schemaObj(map[string]any{"exchange_id": schemaStr("exchange ID from artex_list_traffic, e.g. 1734500000-0042")}, "exchange_id"),
				Annotations: annRead,
			},
			Handler: getTrafficExchange,
		},
		registeredTool{
			Tool: mcpTool{
				Name: "artex_list_intercept_history",
				Description: "List intercepted tool calls across all tasks with their outcome. Without page, size or filters the " +
					"server returns the latest 200; any of them switches to paged results. Read-only: decisions are human-only in the Web UI.",
				InputSchema: schemaObj(interceptFilterProps(nil)),
				Annotations: annRead,
			},
			Handler: listInterceptHistory,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_intercept_record",
				Description: "Get one intercept record (pending or resolved) with its tool input and outcome.",
				InputSchema: schemaObj(map[string]any{"intercept_id": schemaStr("numeric intercept ID")}, "intercept_id"),
				Annotations: annRead,
			},
			Handler: getByNumericID("intercept_id", "intercept_id", func(id string) string { return "/api/intercept/history/" + id }),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_intercept_execution",
				Description: "Get the agent activity (the original tool call and its paired result) behind one intercept record.",
				InputSchema: schemaObj(map[string]any{
					"intercept_id":    schemaStr("numeric intercept ID"),
					"conversation_id": schemaStr("optional numeric conversation ID, for a clearer error when the record was deleted"),
				}, "intercept_id"),
				Annotations: annRead,
			},
			Handler: getInterceptExecution,
		},
		registeredTool{
			Tool: mcpTool{
				Name: "artex_list_pending_intercepts",
				Description: "List tool calls currently waiting for a human decision, with a risk score. Read-only: " +
					"allowing or denying them is human-only in the Web UI.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: getNoArgs("/api/intercept/pending"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_pending_intercept",
				Description: "Get one pending intercept with its risk score. Read-only.",
				InputSchema: schemaObj(map[string]any{"pending_id": schemaStr("numeric pending intercept ID")}, "pending_id"),
				Annotations: annRead,
			},
			Handler: getByNumericID("pending_id", "pending_id", func(id string) string { return "/api/intercept/pending/" + id }),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_intercepts",
				Description: "List intercept records of one task. Without page, size or filters the server returns all of them.",
				InputSchema: schemaObj(interceptFilterProps(taskIDProp), "task_id"),
				Annotations: annRead,
			},
			Handler: listTaskIntercepts,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_pending_intercept_summary",
				Description: "Count one task's pending intercepts per agent.",
				InputSchema: schemaObj(taskIDProp, "task_id"),
				Annotations: annRead,
			},
			Handler: getByNumericID("task_id", "task_id", func(id string) string { return "/api/intercept/task/" + id + "/pending-summary" }),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_intercept_rules",
				Description: "List the global tool-call intercept rules. Read-only.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: getNoArgs("/api/intercept/rules"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_intercept_rules",
				Description: "List the asset intercept rules scoped to one task. Read-only.",
				InputSchema: schemaObj(taskIDProp, "task_id"),
				Annotations: annRead,
			},
			Handler: getByNumericID("task_id", "task_id", func(id string) string { return "/api/tasks/" + id + "/intercept-rules" }),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_target_gate_posture",
				Description: "Get the target-gate posture: current committed task counts.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: getNoArgs("/api/target-gate/posture"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_target_gate_exemptions",
				Description: "List target-gate exemptions (host and port): the stored list with its digest, plus those derived from configuration. Read-only.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: getNoArgs("/api/target-gate/exemptions"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_target_gate_exemption_changes",
				Description: "List the latest 100 changes to the target-gate exemption list, newest first, with who made them.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: getNoArgs("/api/target-gate/exemptions/history"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_audit_events",
				Description: "List a task's guard audit entries and attributions. Without task_id the active task is used; no task gives an empty list.",
				InputSchema: schemaObj(map[string]any{"task_id": schemaStr("optional numeric task ID (default: the active task)")}),
				Annotations: annRead,
			},
			Handler: listAuditEvents,
		},
		registeredTool{
			Tool: mcpTool{
				Name: "artex_get_activity_history",
				Description: "Get one page of a task session's agent activity, newest page first. Pass the returned oldest item id " +
					"as before to page back.",
				InputSchema: schemaObj(map[string]any{
					"task_id": schemaStr("optional numeric task ID (default: the active task)"),
					"session": schemaStr("optional session: main (default, current segment), main:<segment>, plan, or intent:<id>"),
					"before":  schemaInt("optional activity id: return items older than this", 1, 1<<53),
					"limit":   schemaInt("optional page size (server default 200)", 1, 500),
				}),
				Annotations: annRead,
			},
			Handler: getActivityHistory,
		},
	)
}
