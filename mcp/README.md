# DeepHunter MCP server (local stdio)

A thin [Model Context Protocol](https://modelcontextprotocol.io/) wrapper around
the DeepHunter REST API. It lets an LLM client (Claude Desktop, Claude Code, …)
read, create and update threat-hunting analytics conversationally, by exposing the
`/api/` endpoints as MCP tools.

Each tool call becomes an authenticated HTTPS request to the REST API. No logic
lives here — validation, permissions, and side effects (rule sync, stats
regeneration) all happen server-side in DeepHunter.

## Design: local stdio, per-user token

The client launches **one server process per user**, passing that user's Knox
token via an environment variable. Two users therefore connect with their own
tokens — and their own permissions and `created_by` attribution — with no
shared state. The token lives in each user's client config, protected by that
user's filesystem permissions.

## Prerequisites

1. **A token.** On the DeepHunter server, generate one for the user:

   ```bash
   source /data/venv/bin/activate
   python manage.py create_api_token <username> --grant-perms
   ```

   `--grant-perms` grants `qm.view_analytic` (needed by the `list_*` / `get_*`
   tools) and `qm.add_analytic` (needed by `create_analytic`). Add
   `--grant-change-perms` to also grant `qm.change_analytic` and
   `qm.change_analytic_status` (needed by `update_analytic`). The plaintext
   token is printed once — copy it.

2. **Python deps on the user's machine** (not the WSGI host):

   ```bash
   pip install -r mcp/requirements.txt
   ```

## Client configuration

Add an `mcpServers` entry to the client config (e.g. Claude Desktop's
`claude_desktop_config.json`). Only the token differs between users:

```json
{
  "mcpServers": {
    "deephunter": {
      "command": "/data/venv/bin/python",
      "args": ["/data/deephunter/mcp/deephunter_mcp.py"],
      "env": {
        "DEEPHUNTER_API_URL": "https://deephunter.se.com/api",
        "DEEPHUNTER_API_TOKEN": "<this user's token>"
      }
    }
  }
}
```

`command` must point to a Python interpreter that has the `mcp` requirements
installed, and `args` to this script's path, on the user's machine.

## Environment variables

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `DEEPHUNTER_API_TOKEN` | yes | — | Knox token from `create_api_token`. |
| `DEEPHUNTER_API_URL` | no | `https://deephunter.se.com/api` | Base URL of the REST API. |
| `DEEPHUNTER_VERIFY_TLS` | no | `true` | Set to `false` only for dev boxes with self-signed certs. |

## Tools

Read-only (need `qm.view_analytic`):

- `list_connectors`, `list_categories`, `list_tags`, `list_mitre_techniques`,
  `list_threats`, `list_actors`, `list_target_os`, `list_vulnerabilities`
- `list_analytics(last_time_seen_before?, never_matched?, min_distinct_endpoints?)`
- `get_analytic(analytic_id)` (includes `modified_at` / `modified_by`)
- `get_analytic_status(analytic_id)`: stats run state and match statistics
  (`last_time_seen`, `first_time_seen`, `total_hits`, `days_with_hits`,
  `distinct_endpoints`, `stats_generated_at`, `anomaly_flags`).
  `last_run_date` is the last day covered by a run, not a match date.
- `get_analytic_stats(analytic_id, start_date?, end_date?)`: per-day hits,
  endpoints and anomaly flags.
- `assess_coverage(connector, query, mitre_techniques?, …)` or
  `assess_coverage(analytic_id=…)`: does a candidate add coverage to the
  existing analytics? Technique tiers, related analytics (logic comparison
  and health) and a suggested GATES A gate (`suggested_a`,
  `suggested_action`). No query is run.
- `get_analytic_endpoints(analytic_id, start_date?, end_date?, limit=100)`
  (needs `qm.view_endpoint`): matched endpoints with `days_matched`,
  `first_seen` and `last_seen`.

Write:

- `create_analytic(name, connector, query, …)` (needs `qm.add_analytic`) — `name`, `connector`, and
  `query` are required; relations are natural keys and must already exist
  (discover valid values with the `list_*` tools). **Exception:** any `tags`
  that do not yet exist are created automatically before the analytic is saved
  (passing `tags` needs `qm.view_tag`, plus `qm.add_tag` when a tag must be
  created), so an unknown tag never fails the call. Display pipes (e.g.
  SentinelOne `| columns …`) go in the separate `columns` argument; `query`
  must be the filter logic only (the API rejects a SentinelOne query containing
  `| columns`). Besides the descriptive fields and relations, the tool accepts
  `run_daily`, `run_daily_lock`, `expiration_date`, `create_rule`,
  `dynamic_query`, `anomaly_threshold_count` and `anomaly_threshold_endpoints`
  (also accepted by `update_analytic`).
- `update_analytic(analytic_id, …)` (needs `qm.change_analytic`) — modify an
  existing analytic; only the arguments passed are changed, and list relations
  replace the current list. Changing `status` also needs
  `qm.change_analytic_status` and must follow the status workflow. Pass
  `clear_expiration_date=True` / `clear_category=True` to remove the
  expiration date / category.
- `create_tag(name)` (needs `qm.add_tag`) — explicitly create a tag. Usually
  not needed, since `create_analytic` auto-creates missing tags.

## Example prompts

- "List the DeepHunter connectors."
- "Show me analytic 42."
- "Add the tag 'lolbin' to analytic 42 and raise its confidence to High."
- "Create a DRAFT analytic named 'Suspicious rundll32 network activity' on the
  sentinelone connector with query …"
