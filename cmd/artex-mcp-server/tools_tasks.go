package main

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

// Task lifecycle tools: metadata, control, archive/restore, templates and
// categories. Limits mirror the server's own validators (server/task_*.go,
// db/task_*.go) so obviously bad input is refused before any HTTP call.
//
// Deliberately not exposed: target_gate and turbo on PATCH /api/tasks/{id}
// (turbo auto-accepts approval requests and turning the target gate off removes
// an approval step, so neither belongs in an agent-callable tool), template
// intercept_rules, and the */batch endpoints.
const (
	maxTaskNameRunes         = 200   // server/task_metadata.go maxTaskNameRunes
	maxTemplateNameRunes     = 120   // db.MaxTaskTemplateNameRunes
	maxTemplateTextRunes     = 16000 // db.MaxTaskTemplateTextRunes
	maxCategoryNameRunes     = 80    // db.MaxTaskCategoryNameRunes
	maxExtendTaskSeconds     = 3600  // server maxExtendTaskSeconds
	maxArchiveSearchRunes    = 200
	maxArchivePage           = 100000
	maxArchivePageSize       = 100 // db.ListTaskArchives caps size at 100
	taskControlActionsDetail = "pause stops scheduling new work; resume re-admits a paused task (it may be queued); resume_planning clears the planner recovery state of a running task"
)

var (
	taskControlActions = []string{"pause", "resume", "resume_planning"}
	taskArchiveStates  = []string{
		"archive_queued", "archiving", "archive_failed", "ready",
		"restore_queued", "restoring", "restore_failed",
		"delete_queued", "deleting", "delete_failed",
	}
)

// cleanText trims s and enforces a non-empty value of at most max runes.
func cleanText(s, label string, max int) (string, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return "", fmt.Errorf("%s is required and cannot be empty", label)
	}
	if utf8.RuneCountInString(v) > max {
		return "", fmt.Errorf("%s must be at most %d characters", label, max)
	}
	return v, nil
}

// numericIDValue validates a numeric ID and returns it as an integer for JSON bodies.
func numericIDValue(raw, label string) (int64, error) {
	s, err := validateNumericID(raw, label)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(s, 10, 64)
}

func oneOf(v string, allowed []string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// idOnlyHandler builds a handler that takes one numeric ID argument and calls
// method on prefix+id+suffix with no body.
func idOnlyHandler(arg, method, prefix, suffix string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		var a map[string]string
		if err := decodeArgs(raw, &a); err != nil {
			return "", err
		}
		for k := range a {
			if k != arg {
				return "", fmt.Errorf("invalid arguments: unknown field %q", k)
			}
		}
		id, err := validateNumericID(a[arg], arg)
		if err != nil {
			return "", err
		}
		return c.do(ctx, method, prefix+id+suffix, nil)
	}
}

// confirmedDeleteHandler is idOnlyHandler for DELETE with a required confirm flag.
func confirmedDeleteHandler(arg, prefix string) toolHandler {
	return func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
		a := map[string]any{}
		if err := decodeArgs(raw, &a); err != nil {
			return "", err
		}
		var idRaw string
		confirm := false
		for k, v := range a {
			switch k {
			case arg:
				s, ok := v.(string)
				if !ok {
					return "", fmt.Errorf("invalid %s: must be a string", arg)
				}
				idRaw = s
			case "confirm":
				b, ok := v.(bool)
				if !ok {
					return "", errors.New("invalid confirm: must be a boolean")
				}
				confirm = b
			default:
				return "", fmt.Errorf("invalid arguments: unknown field %q", k)
			}
		}
		id, err := validateNumericID(idRaw, arg)
		if err != nil {
			return "", err
		}
		if err := requireConfirm(confirm); err != nil {
			return "", err
		}
		return c.do(ctx, http.MethodDelete, prefix+id, nil)
	}
}

func handleUpdateTask(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID        string  `json:"task_id"`
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	body := map[string]any{}
	if a.Name != nil {
		name, err := cleanText(*a.Name, "name", maxTaskNameRunes)
		if err != nil {
			return "", err
		}
		body["name"] = name
	}
	if a.Pinned != nil {
		body["pinned"] = *a.Pinned
	}
	if a.PlanQuietMode != nil {
		body["plan_quiet_mode"] = *a.PlanQuietMode
	}
	if len(body) == 0 {
		return "", errors.New("at least one of name, pinned or plan_quiet_mode is required")
	}
	return c.do(ctx, http.MethodPatch, "/api/tasks/"+id, body)
}

func handleDeleteTask(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID           string `json:"task_id"`
		Confirm          bool   `json:"confirm"`
		DeleteAssets     *bool  `json:"delete_assets"`
		DeleteTraffic    *bool  `json:"delete_traffic"`
		DeleteFiles      *bool  `json:"delete_files"`
		DeleteFindings   *bool  `json:"delete_findings"`
		DeleteLLMRecords *bool  `json:"delete_llm_records"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	if err := requireConfirm(a.Confirm); err != nil {
		return "", err
	}
	body := map[string]any{}
	for k, v := range map[string]*bool{
		"delete_assets": a.DeleteAssets, "delete_traffic": a.DeleteTraffic, "delete_files": a.DeleteFiles,
		"delete_findings": a.DeleteFindings, "delete_llm_records": a.DeleteLLMRecords,
	} {
		if v != nil {
			body[k] = *v
		}
	}
	if len(body) == 0 {
		return c.do(ctx, http.MethodDelete, "/api/tasks/"+id, nil)
	}
	return c.do(ctx, http.MethodDelete, "/api/tasks/"+id, body)
}

func handleControlTask(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID string `json:"task_id"`
		Action string `json:"action"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	action := strings.TrimSpace(a.Action)
	if !oneOf(action, taskControlActions) {
		return "", fmt.Errorf("action must be one of %s", strings.Join(taskControlActions, ", "))
	}
	return c.do(ctx, http.MethodPost, "/api/tasks/"+id+"/control", map[string]any{"action": action})
}

func handleExtendTask(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID  string `json:"task_id"`
		Seconds int    `json:"seconds"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	if a.Seconds < 1 || a.Seconds > maxExtendTaskSeconds {
		return "", fmt.Errorf("seconds must be between 1 and %d", maxExtendTaskSeconds)
	}
	return c.do(ctx, http.MethodPost, "/api/tasks/"+id+"/extend", map[string]any{"seconds": a.Seconds})
}

func handleSetTaskCategory(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TaskID        string `json:"task_id"`
		CategoryID    string `json:"category_id"`
		ClearCategory bool   `json:"clear_category"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TaskID, "task_id")
	if err != nil {
		return "", err
	}
	hasCat := strings.TrimSpace(a.CategoryID) != ""
	if hasCat == a.ClearCategory {
		return "", errors.New("set exactly one of category_id or clear_category=true")
	}
	body := map[string]any{"category_id": nil}
	if hasCat {
		cid, err := numericIDValue(a.CategoryID, "category_id")
		if err != nil {
			return "", err
		}
		body["category_id"] = cid
	}
	return c.do(ctx, http.MethodPatch, "/api/tasks/"+id+"/category", body)
}

func handleListTaskArchives(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		Query string `json:"query"`
		State string `json:"state"`
		Page  int    `json:"page"`
		Size  int    `json:"size"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	q := map[string]string{}
	if s := strings.TrimSpace(a.Query); s != "" {
		if utf8.RuneCountInString(s) > maxArchiveSearchRunes {
			return "", fmt.Errorf("query must be at most %d characters", maxArchiveSearchRunes)
		}
		q["q"] = s
	}
	if s := strings.TrimSpace(a.State); s != "" {
		if !oneOf(s, taskArchiveStates) {
			return "", fmt.Errorf("state must be one of %s", strings.Join(taskArchiveStates, ", "))
		}
		q["state"] = s
	}
	if a.Page != 0 {
		if a.Page < 1 || a.Page > maxArchivePage {
			return "", fmt.Errorf("page must be between 1 and %d", maxArchivePage)
		}
		q["page"] = strconv.Itoa(a.Page)
	}
	if a.Size != 0 {
		if a.Size < 1 || a.Size > maxArchivePageSize {
			return "", fmt.Errorf("size must be between 1 and %d", maxArchivePageSize)
		}
		q["size"] = strconv.Itoa(a.Size)
	}
	return c.do(ctx, http.MethodGet, "/api/task-archives"+queryString(q), nil)
}

func handleCreateTaskTemplate(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Goal        string `json:"goal"`
		CategoryID  string `json:"category_id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	name, err := cleanText(a.Name, "name", maxTemplateNameRunes)
	if err != nil {
		return "", err
	}
	desc, err := cleanText(a.Description, "description", maxTemplateTextRunes)
	if err != nil {
		return "", err
	}
	goal, err := cleanText(a.Goal, "goal", maxTemplateTextRunes)
	if err != nil {
		return "", err
	}
	body := map[string]any{"name": name, "description": desc, "goal": goal}
	if strings.TrimSpace(a.CategoryID) != "" {
		cid, err := numericIDValue(a.CategoryID, "category_id")
		if err != nil {
			return "", err
		}
		body["category_id"] = cid
	}
	return c.do(ctx, http.MethodPost, "/api/task-templates", body)
}

func handleUpdateTaskTemplate(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		TemplateID    string  `json:"template_id"`
		Name          *string `json:"name"`
		Description   *string `json:"description"`
		Goal          *string `json:"goal"`
		CategoryID    string  `json:"category_id"`
		ClearCategory bool    `json:"clear_category"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.TemplateID, "template_id")
	if err != nil {
		return "", err
	}
	body := map[string]any{}
	for _, f := range []struct {
		key string
		val *string
		max int
	}{{"name", a.Name, maxTemplateNameRunes}, {"description", a.Description, maxTemplateTextRunes}, {"goal", a.Goal, maxTemplateTextRunes}} {
		if f.val == nil {
			continue
		}
		v, err := cleanText(*f.val, f.key, f.max)
		if err != nil {
			return "", err
		}
		body[f.key] = v
	}
	hasCat := strings.TrimSpace(a.CategoryID) != ""
	if hasCat && a.ClearCategory {
		return "", errors.New("category_id and clear_category=true are mutually exclusive")
	}
	if hasCat {
		cid, err := numericIDValue(a.CategoryID, "category_id")
		if err != nil {
			return "", err
		}
		body["category_id"] = cid
	}
	if a.ClearCategory {
		body["category_id"] = nil
	}
	if len(body) == 0 {
		return "", errors.New("at least one of name, description, goal, category_id or clear_category is required")
	}
	return c.do(ctx, http.MethodPatch, "/api/task-templates/"+id, body)
}

func handleCreateTaskCategory(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	name, err := cleanText(a.Name, "name", maxCategoryNameRunes)
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodPost, "/api/task-categories", map[string]any{"name": name})
}

func handleRenameTaskCategory(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
	var a struct {
		CategoryID string `json:"category_id"`
		Name       string `json:"name"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id, err := validateNumericID(a.CategoryID, "category_id")
	if err != nil {
		return "", err
	}
	name, err := cleanText(a.Name, "name", maxCategoryNameRunes)
	if err != nil {
		return "", err
	}
	return c.do(ctx, http.MethodPatch, "/api/task-categories/"+id, map[string]any{"name": name})
}

func init() {
	taskID := schemaStr("numeric task ID")
	archiveID := schemaStr("numeric task archive ID (from artex_list_task_archives, not the task ID)")
	templateID := schemaStr("numeric task template ID")
	categoryID := schemaStr("numeric task category ID")

	registerTools(
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_update_task",
				Description: "Update a task's list metadata: display name, pinned flag, or plan quiet mode. Description, goal and lifecycle are immutable here. Send at least one field.",
				InputSchema: schemaObj(map[string]any{
					"task_id":         taskID,
					"name":            schemaStr("new display name (1-200 characters)"),
					"pinned":          schemaBool("pin or unpin the task in the task list"),
					"plan_quiet_mode": schemaBool("enable or disable plan quiet mode"),
				}, "task_id"),
				Annotations: annWrite,
			},
			Handler: handleUpdateTask,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task",
				Description: "Permanently delete a task: stops its agents, releases its sandbox and removes its records. Optional flags also delete linked assets, traffic, files, findings and LLM records. Cannot be undone; requires confirm=true. Prefer artex_archive_task to keep a restorable copy.",
				InputSchema: schemaObj(map[string]any{
					"task_id":            taskID,
					"confirm":            schemaConfirm(),
					"delete_assets":      schemaBool("also delete assets owned by this task"),
					"delete_traffic":     schemaBool("also delete captured traffic"),
					"delete_files":       schemaBool("also delete task files"),
					"delete_findings":    schemaBool("also delete findings"),
					"delete_llm_records": schemaBool("also delete LLM call records"),
				}, "task_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: handleDeleteTask,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_control_task",
				Description: "Pause or resume a task. " + taskControlActionsDetail + ".",
				InputSchema: schemaObj(map[string]any{
					"task_id": taskID,
					"action":  schemaEnum("control action", taskControlActions...),
				}, "task_id", "action"),
				Annotations: annWrite,
			},
			Handler: handleControlTask,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_extend_task",
				Description: "Extend a non-terminal task's time limit by 1-3600 seconds. Fails for tasks with no timeout configured.",
				InputSchema: schemaObj(map[string]any{
					"task_id": taskID,
					"seconds": schemaInt("seconds to add to the time limit", 1, maxExtendTaskSeconds),
				}, "task_id", "seconds"),
				Annotations: annWrite,
			},
			Handler: handleExtendTask,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_archive_task",
				Description: "Queue a paused or terminal task for archiving into a restorable archive package. Also retries a failed archive.",
				InputSchema: schemaObj(map[string]any{"task_id": taskID}, "task_id"),
				Annotations: annWrite,
			},
			Handler: idOnlyHandler("task_id", http.MethodPost, "/api/tasks/", "/archive"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_outcome",
				Description: "Get a task's production and cost baseline: finding and retest counts, token usage, tool calls and wall time.",
				InputSchema: schemaObj(map[string]any{"task_id": taskID}, "task_id"),
				Annotations: annRead,
			},
			Handler: idOnlyHandler("task_id", http.MethodGet, "/api/tasks/", "/outcome"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_lessons",
				Description: "Get the lessons visible to a task (up to 50) and the rendered lessons block. Read-only; never extracts.",
				InputSchema: schemaObj(map[string]any{"task_id": taskID}, "task_id"),
				Annotations: annRead,
			},
			Handler: idOnlyHandler("task_id", http.MethodGet, "/api/tasks/", "/lessons"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_set_task_category",
				Description: "Move a task into a category, or clear its category. Set exactly one of category_id or clear_category=true.",
				InputSchema: schemaObj(map[string]any{
					"task_id":        taskID,
					"category_id":    categoryID,
					"clear_category": schemaBool("true to remove the task from its category"),
				}, "task_id"),
				Annotations: annWrite,
			},
			Handler: handleSetTaskCategory,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_archives",
				Description: "List task archives, newest first, with optional search and state filter. Paged (default 20 per page).",
				InputSchema: schemaObj(map[string]any{
					"query": schemaStr("optional search over task ID, name and description"),
					"state": schemaEnum("optional archive state filter", taskArchiveStates...),
					"page":  schemaInt("optional page number (default 1)", 1, maxArchivePage),
					"size":  schemaInt("optional page size (default 20)", 1, maxArchivePageSize),
				}),
				Annotations: annRead,
			},
			Handler: handleListTaskArchives,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_get_task_archive",
				Description: "Get one task archive record by archive ID.",
				InputSchema: schemaObj(map[string]any{"archive_id": archiveID}, "archive_id"),
				Annotations: annRead,
			},
			Handler: idOnlyHandler("archive_id", http.MethodGet, "/api/task-archives/", ""),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_restore_task_archive",
				Description: "Queue a ready (or failed-restore) task archive to be restored as a live task.",
				InputSchema: schemaObj(map[string]any{"archive_id": archiveID}, "archive_id"),
				Annotations: annWrite,
			},
			Handler: idOnlyHandler("archive_id", http.MethodPost, "/api/task-archives/", "/restore"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task_archive",
				Description: "Queue permanent deletion of a task archive package. Cannot be undone; requires confirm=true.",
				InputSchema: schemaObj(map[string]any{"archive_id": archiveID, "confirm": schemaConfirm()}, "archive_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: confirmedDeleteHandler("archive_id", "/api/task-archives/"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_templates",
				Description: "List saved task templates.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/task-templates", nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_create_task_template",
				Description: "Create a task template with a name, description and goal, optionally in a category. Intercept rules are not settable here.",
				InputSchema: schemaObj(map[string]any{
					"name":        schemaStr("template name (1-120 characters, unique)"),
					"description": schemaStr("target scope and instructions (1-16000 characters)"),
					"goal":        schemaStr("security testing objective (1-16000 characters)"),
					"category_id": schemaStr("optional numeric task category ID"),
				}, "name", "description", "goal"),
				Annotations: annWrite,
			},
			Handler: handleCreateTaskTemplate,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_update_task_template",
				Description: "Update a task template's name, description, goal or category. Send at least one field; category_id and clear_category are mutually exclusive.",
				InputSchema: schemaObj(map[string]any{
					"template_id":    templateID,
					"name":           schemaStr("new name (1-120 characters)"),
					"description":    schemaStr("new description (1-16000 characters)"),
					"goal":           schemaStr("new goal (1-16000 characters)"),
					"category_id":    schemaStr("numeric task category ID to move the template into"),
					"clear_category": schemaBool("true to remove the template from its category"),
				}, "template_id"),
				Annotations: annWrite,
			},
			Handler: handleUpdateTaskTemplate,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task_template",
				Description: "Permanently delete a task template. Tasks created from it are unaffected. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{"template_id": templateID, "confirm": schemaConfirm()}, "template_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: confirmedDeleteHandler("template_id", "/api/task-templates/"),
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_list_task_categories",
				Description: "List task categories.",
				InputSchema: schemaObj(map[string]any{}),
				Annotations: annRead,
			},
			Handler: func(ctx context.Context, c *apiClient, raw json.RawMessage) (string, error) {
				if err := decodeArgs(raw, &struct{}{}); err != nil {
					return "", err
				}
				return c.do(ctx, http.MethodGet, "/api/task-categories", nil)
			},
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_create_task_category",
				Description: "Create a task category.",
				InputSchema: schemaObj(map[string]any{"name": schemaStr("category name (1-80 characters, unique)")}, "name"),
				Annotations: annWrite,
			},
			Handler: handleCreateTaskCategory,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_rename_task_category",
				Description: "Rename a task category.",
				InputSchema: schemaObj(map[string]any{"category_id": categoryID, "name": schemaStr("new category name (1-80 characters)")}, "category_id", "name"),
				Annotations: annWrite,
			},
			Handler: handleRenameTaskCategory,
		},
		registeredTool{
			Tool: mcpTool{
				Name:        "artex_delete_task_category",
				Description: "Delete a task category; its tasks become uncategorized. Requires confirm=true.",
				InputSchema: schemaObj(map[string]any{"category_id": categoryID, "confirm": schemaConfirm()}, "category_id", "confirm"),
				Annotations: annDestructive,
			},
			Handler: confirmedDeleteHandler("category_id", "/api/task-categories/"),
		},
	)
}
