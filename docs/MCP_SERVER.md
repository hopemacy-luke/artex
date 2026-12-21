# ARTEX MCP Stdio Server (`artex-mcp-server`)

`cmd/artex-mcp-server` exposes a running ARTEX instance over the Model Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs can inspect and manage tasks, task scope, findings, traffic, intercepts, assets, companies and usage via ARTEX's authenticated HTTP API.

## Build

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

## Configuration

| Environment variable | Required | Description |
| --- | --- | --- |
| `ARTEX_URL` | Yes | Base `http://` or `https://` URL of the ARTEX server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Recommended | Operator Bearer JWT sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. |

## Security Boundaries

- **No approval bypass**: target-gate and command-intercept approvals remain human-only in the ARTEX Web UI and are intentionally not exposed as MCP tools.
- **No redirect following**: HTTP redirects are refused so Bearer tokens cannot leak to another origin.
- **Strict input validation**: numeric IDs must be positive integers, string keys are checked and escaped as single path segments, and enums, ranges and lengths are checked before any HTTP request.
- **Same server-side checks**: every tool is a call to the same authenticated HTTP endpoint the Web UI uses, so login, scope and target-gate checks apply unchanged.
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB.

## Available Tools

97 tools: 10 core tools in `main.go` and 87 more registered by domain in `tools_*.go`. Every tool carries MCP `readOnlyHint` / `destructiveHint` annotations. Every destructive tool also requires `"confirm": true`, and calls that leave it out are refused before any HTTP request. The domain tools decode arguments strictly, so an unknown field is an error rather than a silent no-op.

### Core (`main.go`)

- Read-only: `artex_health`, `artex_list_tasks`, `artex_get_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`
- Write: `artex_create_task`, `artex_start_finding_retest`

### Tasks (`tools_tasks.go`)

- Read-only: `artex_get_task_outcome`, `artex_get_task_lessons`, `artex_list_task_archives`, `artex_get_task_archive`, `artex_list_task_templates`, `artex_list_task_categories`
- Write: `artex_update_task` (name, pinned, plan quiet mode), `artex_control_task` (pause, resume, resume_planning), `artex_extend_task`, `artex_archive_task`, `artex_set_task_category`, `artex_restore_task_archive`, `artex_create_task_template`, `artex_update_task_template`, `artex_create_task_category`, `artex_rename_task_category`
- Destructive: `artex_delete_task`, `artex_delete_task_archive`, `artex_delete_task_template`, `artex_delete_task_category`

### Task goals, constraints, scope and assets (`tools_task_scope.go`)

- Read-only: `artex_list_task_goals`, `artex_list_task_constraints`, `artex_list_task_scope`, `artex_get_task_asset_refs`, `artex_get_task_coverage_graph`, `artex_list_task_credentials` (passwords masked by the server)
- Write: `artex_add_task_goal`, `artex_update_task_goal`, `artex_add_task_constraint`, `artex_update_task_constraint`, `artex_add_task_scope` (the server's scope hard-deny checks apply), `artex_attach_task_assets`
- Destructive: `artex_waive_task_goal`, `artex_delete_task_goal`, `artex_delete_task_constraint`, `artex_delete_task_scope`, `artex_detach_task_asset`, `artex_waive_task_coverage`

### Findings (`tools_findings.go`)

- Read-only: `artex_get_finding`, `artex_search_findings`, `artex_get_finding_lineage`, `artex_list_finding_retests`, `artex_list_active_finding_retests`, `artex_get_finding_stats`, `artex_list_finding_groups`, `artex_get_finding_asset_tree`
- Write: `artex_update_finding`, `artex_bulk_update_finding_status`, `artex_bulk_update_finding_report_state` (bulk calls take at most 500 IDs), `artex_deepen_finding` (queues follow-up agent work in the finding's task)
- Destructive: `artex_delete_finding`

### Traffic, intercepts, target gate and audit (`tools_traffic.go`, read-only)

`artex_list_traffic`, `artex_list_traffic_hosts`, `artex_get_traffic_exchange`, `artex_list_intercept_history`, `artex_get_intercept_record`, `artex_get_intercept_execution`, `artex_list_pending_intercepts`, `artex_get_pending_intercept`, `artex_list_task_intercepts`, `artex_get_task_pending_intercept_summary`, `artex_list_intercept_rules`, `artex_list_task_intercept_rules`, `artex_get_target_gate_posture`, `artex_list_target_gate_exemptions`, `artex_list_target_gate_exemption_changes`, `artex_list_audit_events`, `artex_get_activity_history`

### Assets, companies, usage and inventory (`tools_platform.go`)

- Read-only: `artex_list_assets`, `artex_get_asset_counts`, `artex_list_companies`, `artex_get_company`, `artex_get_stats`, `artex_get_token_usage`, `artex_get_token_daily`, `artex_list_llm_records`, `artex_get_llm_record` (full stored request and response bodies), `artex_get_task_token_usage_by_model`, `artex_list_agents`, `artex_list_skills`, `artex_list_tools`, `artex_list_conversations`, `artex_get_conversation_messages`
- Write: `artex_create_assets`, `artex_create_company` (name and logo only, never scope)
- Destructive: `artex_delete_assets`, `artex_delete_company`

### Deliberately not exposed

- Deciding, batch-deciding or always-allowing intercepts; creating, toggling or deleting intercept, asset-intercept and rewrite rules; traffic hooks; target-gate exemptions; clearing traffic.
- The `turbo` and `target_gate` task fields, because turbo auto-accepts approval requests and turning the gate off removes an approval step.
- Company scope writes and the `scope` form of `POST /api/tasks/{id}/assets`, because both widen what the sandbox can reach outside `artex_add_task_scope`.
- Creating or deleting task credentials, so plaintext passwords never pass through an MCP client's transcript.
- `GET /api/mcp` and `GET /api/agents/{key}`, which can return tokens or secret prompt variables in clear.
- Settings, LLM profiles, auth, proxy pool, notification channels and MCP server writes, plus streams and file exports.

## Adding tools

Add a `tools_<domain>.go` file that calls `registerTools` from `init()`, using the schema and validation helpers in `registry.go`. Put its tests in `tools_<domain>_test.go` using `fakeArtex` and `callJSON`. `TestToolNamesUniqueAndSchemasClosed` enforces unique `artex_` names, closed schemas, `confirm` on destructive tools and no approval tools.
