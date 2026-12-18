package main

// Asset, company, usage and platform-inventory tools.
//
// Deliberately not wrapped:
//   - POST /api/companies/{id}/scope and the "scope" field of POST
//     /api/companies: operator-entered company scope is promoted into task
//     egress, so writing it from an MCP client would widen what the sandbox
//     may reach (a security-posture change that stays with the operator UI).
//   - GET /api/mcp: env values are masked but url and args are returned in
//     clear and commonly carry tokens.
//   - GET /api/agents/{key}: returns prompt variables (global variables
//     included), which may hold operator secrets.
//   - Settings, LLM profile, auth, proxy-pool, notification and MCP writes.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxAssetsPerInsert  = 100
	maxAssetIDsPerCall  = 500
	maxDSLLen           = 2000
	maxPlatformTextLen  = 4096
	maxCompanyNameLen   = 200
	maxAssetListOffset  = 1_000_000
	maxUsageDays        = 3650
	maxLLMRecordPage    = 100_000
	maxLLMRecordSize    = 200
	maxConvMessageLimit = 200
)

var assetTypes = []string{"root_domain", "subdomain", "ip", "app", "service", "endpoint"}

// optionalID validates an optional numeric ID; "" stays "".
func optionalID(raw, label string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return validateNumericID(raw, label)
}

// textCap rejects over-long free text (counted in runes) and trims it.
func textCap(raw, label string, max int) (string, error) {
	s := strings.TrimSpace(raw)
	if utf8.RuneCountInString(s) > max {
		return "", fmt.Errorf("%s is too long: at most %d characters", label, max)
	}
	return s, nil
}

// intRange rejects an integer outside [min, max].
func intRange(v int, label string, min, max int) error {
	if v < min || v > max {
		return fmt.Errorf("invalid %s: must be between %d and %d", label, min, max)
	}
	return nil
}

func oneOf(v string, allowed []string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// assetInput mirrors the per-asset fields POST /api/assets accepts.
type assetInput struct {
	Type          string           `json:"type"`
	Domain        string           `json:"domain,omitempty"`
	ICP           string           `json:"icp,omitempty"`
	RecordType    string           `json:"record_type,omitempty"`
	RecordValue   []string         `json:"record_value,omitempty"`
	IP            string           `json:"ip,omitempty"`
	BoundDomains  []string         `json:"bound_domains,omitempty"`
	OpenPorts     []map[string]any `json:"open_ports,omitempty"`
	AppName       string           `json:"app_name,omitempty"`
	BundleID      string           `json:"bundle_id,omitempty"`
	Category      string           `json:"category,omitempty"`
	Description   string           `json:"description,omitempty"`
	AppICP        string           `json:"app_icp,omitempty"`
	URL           string           `json:"url,omitempty"`
	Technologies  []string         `json:"technologies,omitempty"`
	StatusCode    *int             `json:"status_code,omitempty"`
	ContentLength *int64           `json:"content_length,omitempty"`
	PageTitle     string           `json:"page_title,omitempty"`
	FaviconMMH3   string           `json:"favicon_mmh3,omitempty"`
	Auth          []map[string]any `json:"auth,omitempty"`
	ServiceIP     string           `json:"service_ip,omitempty"`
	Port          int              `json:"port,omitempty"`
	ServiceName   string           `json:"service_name,omitempty"`
	Method        string           `json:"method,omitempty"`
	Params        []map[string]any `json:"params,omitempty"`
}

func (a *assetInput) validate(i int) error {
	a.Type = strings.TrimSpace(a.Type)
	if !oneOf(a.Type, assetTypes) {
		return fmt.Errorf("assets[%d]: type must be one of %s", i, strings.Join(assetTypes, ", "))
	}
	for label, p := range map[string]*string{
		"domain": &a.Domain, "icp": &a.ICP, "record_type": &a.RecordType, "ip": &a.IP,
		"app_name": &a.AppName, "bundle_id": &a.BundleID, "category": &a.Category,
		"description": &a.Description, "app_icp": &a.AppICP, "url": &a.URL,
		"page_title": &a.PageTitle, "favicon_mmh3": &a.FaviconMMH3, "service_ip": &a.ServiceIP,
		"service_name": &a.ServiceName, "method": &a.Method,
	} {
		v, err := textCap(*p, fmt.Sprintf("assets[%d].%s", i, label), maxPlatformTextLen)
		if err != nil {
			return err
		}
		*p = v
	}
	for label, list := range map[string][]string{"record_value": a.RecordValue, "bound_domains": a.BoundDomains, "technologies": a.Technologies} {
		if len(list) > 200 {
			return fmt.Errorf("assets[%d].%s: at most 200 entries", i, label)
		}
	}
	if len(a.OpenPorts) > 1000 || len(a.Auth) > 100 || len(a.Params) > 500 {
		return fmt.Errorf("assets[%d]: too many open_ports, auth or params entries", i)
	}
	if a.Port < 0 || a.Port > 65535 {
		return fmt.Errorf("assets[%d].port must be between 1 and 65535", i)
	}
	missing := func(field string) error {
		return fmt.Errorf("assets[%d]: %s is required for type %s", i, field, a.Type)
	}
	switch a.Type {
	case "root_domain", "subdomain":
		if a.Domain == "" {
			return missing("domain")
		}
	case "ip":
		if a.IP == "" {
			return missing("ip")
		}
	case "app":
		if a.AppName == "" {
			return missing("app_name")
		}
	case "service":
		if a.URL == "" && (a.Port == 0 || (a.Domain == "" && a.IP == "")) {
			return fmt.Errorf("assets[%d]: service needs url, or port with domain or ip", i)
		}
	case "endpoint":
		if a.URL == "" {
			return missing("url")
		}
	}
	return nil
}

func init() {
	strList := func(d string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": d}
	}
	objList := func(d string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": d}
	}
	assetItem := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"type"},
		"properties": map[string]any{
			"type":           schemaEnum("asset type", assetTypes...),
			"domain":         schemaStr("root_domain/subdomain: the domain; service: host for a non-HTTP service"),
			"icp":            schemaStr("root_domain/subdomain: ICP filing number"),
			"record_type":    schemaStr("subdomain: DNS record type (A, CNAME, ...)"),
			"record_value":   strList("subdomain: DNS record values"),
			"ip":             schemaStr("ip: the address; service/endpoint: fallback service IP"),
			"bound_domains":  strList("ip: domains resolving to this IP"),
			"open_ports":     objList("ip: open ports as {port, service, ...} objects"),
			"app_name":       schemaStr("app: application name"),
			"bundle_id":      schemaStr("app: bundle/package id"),
			"category":       schemaStr("app: category"),
			"description":    schemaStr("app: description"),
			"app_icp":        schemaStr("app: ICP filing number"),
			"url":            schemaStr("service (HTTP) or endpoint: full URL"),
			"technologies":   strList("service: detected technologies"),
			"status_code":    schemaInt("service: HTTP status code", 100, 599),
			"content_length": map[string]any{"type": "integer", "minimum": 0, "description": "service: response size in bytes"},
			"page_title":     schemaStr("service: page title"),
			"favicon_mmh3":   schemaStr("service: favicon mmh3 hash"),
			"auth":           objList("service: observed authentication mechanisms"),
			"service_ip":     schemaStr("service/endpoint: IP serving it"),
			"port":           schemaInt("service (non-HTTP): port", 1, 65535),
			"service_name":   schemaStr("service (non-HTTP): protocol name"),
			"method":         schemaStr("endpoint: HTTP method"),
			"params":         objList("endpoint: parameters"),
		},
	}

	registerTools(
		// ---------------- assets ----------------
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_assets",
				Description: "List assets (paginated). Filter by type, company_id or task_id, or search with the asset DSL. With no filter the server lists root_domain assets.",
				InputSchema: schemaObj(map[string]any{
					"type":       schemaEnum("optional asset type filter", assetTypes...),
					"dsl":        schemaStr("optional asset search DSL query (at most 2000 characters)"),
					"company_id": schemaStr("optional numeric company ID filter"),
					"task_id":    schemaStr("optional numeric task ID filter"),
					"limit":      schemaInt("optional page size (default 50)", 1, 200),
					"offset":     schemaInt("optional row offset", 0, maxAssetListOffset),
				}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					Type      string `json:"type"`
					DSL       string `json:"dsl"`
					CompanyID string `json:"company_id"`
					TaskID    string `json:"task_id"`
					Limit     int    `json:"limit"`
					Offset    int    `json:"offset"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if a.Type != "" && !oneOf(a.Type, assetTypes) {
					return "", fmt.Errorf("invalid type: must be one of %s", strings.Join(assetTypes, ", "))
				}
				dsl, err := textCap(a.DSL, "dsl", maxDSLLen)
				if err != nil {
					return "", err
				}
				companyID, err := optionalID(a.CompanyID, "company_id")
				if err != nil {
					return "", err
				}
				taskID, err := optionalID(a.TaskID, "task_id")
				if err != nil {
					return "", err
				}
				q := map[string]string{"type": a.Type, "dsl": dsl, "company_id": companyID, "task_id": taskID}
				if a.Limit != 0 {
					if err := intRange(a.Limit, "limit", 1, 200); err != nil {
						return "", err
					}
					q["limit"] = strconv.Itoa(a.Limit)
				}
				if a.Offset != 0 {
					if err := intRange(a.Offset, "offset", 0, maxAssetListOffset); err != nil {
						return "", err
					}
					q["offset"] = strconv.Itoa(a.Offset)
				}
				return c.do(ctx, http.MethodGet, "/api/assets"+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_asset_counts",
				Description: "Count assets by type, globally or for one task.",
				InputSchema: schemaObj(map[string]any{"task_id": schemaStr("optional numeric task ID")}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID string `json:"task_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := optionalID(a.TaskID, "task_id")
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/assets/counts"+queryString(map[string]string{"task_id": id}), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_create_assets",
				Description: "Insert or update (upsert) up to 100 assets, optionally linking them to a task. Returns per-item results and errors. Does not change company scope or task egress.",
				InputSchema: schemaObj(map[string]any{
					"task_id": schemaStr("optional numeric task ID to link the assets to"),
					"assets": map[string]any{
						"type": "array", "minItems": 1, "maxItems": maxAssetsPerInsert, "items": assetItem,
						"description": "assets to upsert",
					},
				}, "assets"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID string       `json:"task_id"`
					Assets []assetInput `json:"assets"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if len(a.Assets) == 0 {
					return "", errors.New("assets is required")
				}
				if len(a.Assets) > maxAssetsPerInsert {
					return "", fmt.Errorf("at most %d assets per call", maxAssetsPerInsert)
				}
				for i := range a.Assets {
					if err := a.Assets[i].validate(i); err != nil {
						return "", err
					}
				}
				body := map[string]any{"assets": a.Assets}
				if strings.TrimSpace(a.TaskID) != "" {
					id, err := validateNumericID(a.TaskID, "task_id")
					if err != nil {
						return "", err
					}
					n, _ := strconv.ParseInt(id, 10, 64)
					body["task_id"] = n
				}
				return c.do(ctx, http.MethodPost, "/api/assets", body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_assets",
				Description: "Permanently delete assets by ID (at most 500 per call). Requires confirm: true.",
				InputSchema: schemaObj(map[string]any{
					"asset_ids": map[string]any{
						"type": "array", "minItems": 1, "maxItems": maxAssetIDsPerCall,
						"items": map[string]any{"type": "string"}, "description": "numeric asset IDs to delete",
					},
					"confirm": schemaConfirm(),
				}, "asset_ids", "confirm"),
				Annotations: annDestructive,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					AssetIDs []string `json:"asset_ids"`
					Confirm  bool     `json:"confirm"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if len(a.AssetIDs) == 0 {
					return "", errors.New("asset_ids is required")
				}
				if len(a.AssetIDs) > maxAssetIDsPerCall {
					return "", fmt.Errorf("at most %d asset_ids per call", maxAssetIDsPerCall)
				}
				ids := make([]int64, 0, len(a.AssetIDs))
				seen := map[int64]bool{}
				for _, s := range a.AssetIDs {
					v, err := validateNumericID(s, "asset_id")
					if err != nil {
						return "", err
					}
					n, _ := strconv.ParseInt(v, 10, 64)
					if !seen[n] {
						seen[n] = true
						ids = append(ids, n)
					}
				}
				if err := requireConfirm(a.Confirm); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodDelete, "/api/assets", map[string]any{"ids": ids})
			},
		},

		// ---------------- companies ----------------
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_companies",
				Description: "List companies (asset owners).",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct{}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/companies", nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_company",
				Description: "Get one company and its scope rules.",
				InputSchema: schemaObj(map[string]any{"company_id": schemaStr("numeric company ID")}, "company_id"),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					CompanyID string `json:"company_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := validateNumericID(a.CompanyID, "company_id")
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/companies/"+id, nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_create_company",
				Description: "Create a company with no scope rules. Scope rules grant task egress, so they are added by an operator in the ARTEX UI, not here.",
				InputSchema: schemaObj(map[string]any{
					"name": schemaStr("company name (unique, at most 200 characters)"),
					"logo": schemaStr("optional logo URL (at most 4096 characters)"),
				}, "name"),
				Annotations: annWrite,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					Name string `json:"name"`
					Logo string `json:"logo"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				name, err := textCap(a.Name, "name", maxCompanyNameLen)
				if err != nil {
					return "", err
				}
				if name == "" {
					return "", errors.New("name is required")
				}
				logo, err := textCap(a.Logo, "logo", maxPlatformTextLen)
				if err != nil {
					return "", err
				}
				body := map[string]any{"name": name}
				if logo != "" {
					body["logo"] = logo
				}
				return c.do(ctx, http.MethodPost, "/api/companies", body)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_company",
				Description: "Permanently delete a company and its scope rules; with delete_assets also delete the assets it owns. Requires confirm: true.",
				InputSchema: schemaObj(map[string]any{
					"company_id":    schemaStr("numeric company ID"),
					"delete_assets": schemaBool("also delete the company's assets (default false: they are kept, unattributed)"),
					"confirm":       schemaConfirm(),
				}, "company_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					CompanyID    string `json:"company_id"`
					DeleteAssets bool   `json:"delete_assets"`
					Confirm      bool   `json:"confirm"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := validateNumericID(a.CompanyID, "company_id")
				if err != nil {
					return "", err
				}
				if err := requireConfirm(a.Confirm); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodDelete, "/api/companies/"+id, map[string]any{"delete_assets": a.DeleteAssets})
			},
		},

		// ---------------- usage ----------------
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_stats",
				Description: "Get dashboard statistics: global asset and traffic counts, plus exploration and run state for a task (the active task when task_id is omitted).",
				InputSchema: schemaObj(map[string]any{"task_id": schemaStr("optional numeric task ID")}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID string `json:"task_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := optionalID(a.TaskID, "task_id")
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/stats"+queryString(map[string]string{"task": id}), nil)
			},
		},
		usageDaysTool("artex_get_token_usage",
			"Get LLM token usage from the metering ledger: all-time totals per LLM profile plus per-profile daily buckets for the last N days (server default 365).",
			"/api/tokens/usage"),
		usageDaysTool("artex_get_token_daily",
			"Get global task token consumption per UTC day for the last N days (server default 30).",
			"/api/tokens/daily"),
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_llm_records",
				Description: "List recorded LLM calls (newest first, paginated; metadata only, no bodies). Filter by model, session substring or task_id.",
				InputSchema: schemaObj(map[string]any{
					"model":   schemaStr("optional exact model name"),
					"session": schemaStr("optional session ID substring"),
					"task_id": schemaStr("optional numeric task ID"),
					"page":    schemaInt("optional zero-based page (default 0)", 0, maxLLMRecordPage),
					"size":    schemaInt("optional page size (default 50)", 1, maxLLMRecordSize),
				}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					Model   string `json:"model"`
					Session string `json:"session"`
					TaskID  string `json:"task_id"`
					Page    int    `json:"page"`
					Size    *int   `json:"size"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				model, err := textCap(a.Model, "model", 200)
				if err != nil {
					return "", err
				}
				session, err := textCap(a.Session, "session", 200)
				if err != nil {
					return "", err
				}
				task, err := optionalID(a.TaskID, "task_id")
				if err != nil {
					return "", err
				}
				if err := intRange(a.Page, "page", 0, maxLLMRecordPage); err != nil {
					return "", err
				}
				q := map[string]string{"model": model, "session": session, "task": task}
				if a.Page > 0 {
					q["page"] = strconv.Itoa(a.Page)
				}
				// The server does not cap size, so the cap is enforced here.
				size := 50
				if a.Size != nil {
					if err := intRange(*a.Size, "size", 1, maxLLMRecordSize); err != nil {
						return "", err
					}
					size = *a.Size
				}
				q["size"] = strconv.Itoa(size)
				return c.do(ctx, http.MethodGet, "/api/llm/records"+queryString(q), nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_llm_record",
				Description: "Get one recorded LLM call with its full request and response bodies (large; truncated at 512 KiB).",
				InputSchema: schemaObj(map[string]any{"record_id": schemaStr("numeric LLM record ID")}, "record_id"),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					RecordID string `json:"record_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := validateNumericID(a.RecordID, "record_id")
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/llm/records/"+id, nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_token_usage_by_model",
				Description: "Get a task's LLM calls and token usage grouped by model, from the metering ledger.",
				InputSchema: schemaObj(map[string]any{"task_id": schemaStr("numeric task ID")}, "task_id"),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					TaskID string `json:"task_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := validateNumericID(a.TaskID, "task_id")
				if err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/llm/records/by-model?task="+id, nil)
			},
		},

		// ---------------- inventory (read-only) ----------------
		listTool("artex_list_agents", "List agents with their role, enabled state, bound LLM profile ID and MCP/skill/tool binding counts.", "/api/agents"),
		listTool("artex_list_skills", "List installed skills with their metadata and usage counts.", "/api/skills"),
		listTool("artex_list_tools", "List the tool catalog (built-in and custom tools; custom tool exec details are masked) with usage counts.", "/api/tools"),
		listTool("artex_list_conversations", "List chat conversations with their agent and whether a turn is running.", "/api/conversations"),
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_conversation_messages",
				Description: "Get a chat conversation's steps: the latest page by default, older steps with before, or steps after a cursor with since. Returns a cursor and whether a turn is running.",
				InputSchema: schemaObj(map[string]any{
					"conversation_id": schemaStr("numeric conversation ID"),
					"before":          schemaStr("optional step ID: return the page of steps before it"),
					"since":           schemaStr("optional step ID cursor: return steps after it (up to 1000)"),
					"limit":           schemaInt("optional page size for history pages (default 200)", 1, maxConvMessageLimit),
				}, "conversation_id"),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				var a struct {
					ConversationID string `json:"conversation_id"`
					Before         string `json:"before"`
					Since          string `json:"since"`
					Limit          int    `json:"limit"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				id, err := validateNumericID(a.ConversationID, "conversation_id")
				if err != nil {
					return "", err
				}
				before, err := optionalID(a.Before, "before")
				if err != nil {
					return "", err
				}
				since, err := optionalCursor(a.Since, "since")
				if err != nil {
					return "", err
				}
				if before != "" && since != "" {
					return "", errors.New("use before or since, not both")
				}
				q := map[string]string{"before": before, "since": since}
				if a.Limit != 0 {
					if since != "" {
						return "", errors.New("limit applies to history pages, not to since")
					}
					if err := intRange(a.Limit, "limit", 1, maxConvMessageLimit); err != nil {
						return "", err
					}
					q["limit"] = strconv.Itoa(a.Limit)
				}
				return c.do(ctx, http.MethodGet, "/api/conversations/"+id+"/messages"+queryString(q), nil)
			},
		},
	)
}

// optionalCursor validates a non-negative integer cursor; "" stays "".
func optionalCursor(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return "", fmt.Errorf("invalid %s: must be a non-negative integer", label)
	}
	return strconv.FormatInt(n, 10), nil
}

// listTool is a no-argument read-only GET.
func listTool(name, desc, path string) registeredTool {
	return registeredTool{
		Tool: mcpTool{Name: name, Description: desc, InputSchema: schemaObj(map[string]any{}), Annotations: annRead},
		Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
			var a struct{}
			if err := decodeArgs(raw, &a); err != nil {
				return "", err
			}
			return c.do(ctx, http.MethodGet, path, nil)
		},
	}
}

// usageDaysTool is a read-only GET taking an optional ?days= window.
func usageDaysTool(name, desc, path string) registeredTool {
	return registeredTool{
		Tool: mcpTool{
			Name:        name,
			Description: desc,
			InputSchema: schemaObj(map[string]any{"days": schemaInt("optional window in days", 1, maxUsageDays)}),
			Annotations: annRead,
		},
		Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
			var a struct {
				Days int `json:"days"`
			}
			if err := decodeArgs(raw, &a); err != nil {
				return "", err
			}
			if a.Days == 0 {
				return c.do(ctx, http.MethodGet, path, nil)
			}
			if err := intRange(a.Days, "days", 1, maxUsageDays); err != nil {
				return "", err
			}
			return c.do(ctx, http.MethodGet, path+"?days="+strconv.Itoa(a.Days), nil)
		},
	}
}
