"""
DeepHunter MCP server (local stdio).

Exposes the DeepHunter REST API (mounted at /api/) as MCP tools so an LLM
client (Claude Desktop, Claude Code, ...) can read, create and update
threat-hunting analytics conversationally.

This is a thin wrapper: each tool translates a call into an HTTPS request
against the existing REST API, authenticating with a Knox token. No business
logic lives here -- validation, permissions, and side effects (rule sync,
stats regeneration) all happen server-side in DeepHunter.

Design: local stdio. The client launches one process per user, supplying that
user's token via the DEEPHUNTER_API_TOKEN env var, so two users connect with
their own tokens (and their own permissions / created_by attribution).

Auth: obtain a token out-of-band with `python manage.py create_api_token
<username>` on the DeepHunter server, then pass it via DEEPHUNTER_API_TOKEN.
The token's user needs `qm.view_analytic` (read tools), `qm.add_analytic`
(create_analytic) and `qm.change_analytic` (update_analytic; plus
`qm.change_analytic_status` to change an analytic's status).

Run:
    DEEPHUNTER_API_URL=https://deephunter.se.com/api \
    DEEPHUNTER_API_TOKEN=<token> \
    python deephunter_mcp.py
"""
import os
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

# --- Configuration (from environment) --------------------------------------

BASE_URL = os.environ.get("DEEPHUNTER_API_URL", "https://deephunter.se.com/api")
TOKEN = os.environ.get("DEEPHUNTER_API_TOKEN")
if not TOKEN:
    raise RuntimeError(
        "DEEPHUNTER_API_TOKEN is not set. Generate one on the server with "
        "`python manage.py create_api_token <username>`."
    )

# Verify TLS by default; allow opt-out only for dev boxes with self-signed certs.
VERIFY_TLS = os.environ.get("DEEPHUNTER_VERIFY_TLS", "true").lower() != "false"

mcp = MCPServer(name="deephunter")

client = httpx.Client(
    base_url=BASE_URL.rstrip("/"),
    headers={
        "Authorization": f"Token {TOKEN}",
        "Content-Type": "application/json",
    },
    timeout=30.0,
    verify=VERIFY_TLS,
)


# --- Helpers ---------------------------------------------------------------

def _get(path: str, params: dict | None = None) -> Any:
    """GET a path and return parsed JSON, surfacing API errors as text.

    Optional query-string parameters are passed via ``params`` so httpx handles
    URL-encoding (e.g. saved-search names containing spaces).
    """
    return _handle(client.get(path, params=params))


def _post(path: str, payload: dict) -> Any:
    return _handle(client.post(path, json=payload))


def _patch(path: str, payload: dict) -> Any:
    return _handle(client.patch(path, json=payload))


def _handle(r: httpx.Response) -> Any:
    """Raise a readable error on failure; otherwise return parsed JSON.

    DeepHunter returns DRF-style error bodies (e.g.
    {"connector": ["Object with name=x does not exist."]}); we pass those
    through so the model can correct itself (e.g. call a ref/* tool first).
    """
    if r.is_success:
        return r.json()
    try:
        detail = r.json()
    except ValueError:
        detail = r.text
    raise RuntimeError(f"DeepHunter API {r.status_code}: {detail}")


# --- Reference data (read-only) --------------------------------------------
# These let the model discover valid natural-key values (connector names,
# categories, MITRE IDs, ...) before creating an analytic, avoiding
# validation errors. They require the `qm.view_analytic` permission.

@mcp.tool()
def list_connectors() -> list[dict]:
    """List enabled 'analytics' connectors that can be referenced when
    creating an analytic. Returns [{name, description}]."""
    return _get("/ref/connectors/")


@mcp.tool()
def list_categories() -> list[dict]:
    """List analytic categories. Returns [{name, short_name, description}]."""
    return _get("/ref/categories/")


@mcp.tool()
def list_tags() -> list[dict]:
    """List available tags. Returns [{name}]."""
    return _get("/ref/tags/")


@mcp.tool()
def list_mitre_techniques() -> list[dict]:
    """List MITRE ATT&CK techniques. Reference them by `mitre_id`
    (e.g. 'T1059.001'). Returns [{mitre_id, name, is_subtechnique}]."""
    return _get("/ref/mitre-techniques/")


@mcp.tool()
def list_threats() -> list[dict]:
    """List known threat names. Returns [{name, aka_name}]."""
    return _get("/ref/threats/")


@mcp.tool()
def list_actors() -> list[dict]:
    """List known threat actors. Returns [{name, aka_name}]."""
    return _get("/ref/actors/")


@mcp.tool()
def list_target_os() -> list[dict]:
    """List target operating systems. Returns [{name}]."""
    return _get("/ref/target-os/")


@mcp.tool()
def list_vulnerabilities() -> list[dict]:
    """List vulnerabilities. Reference them by CVE id (e.g. 'CVE-2024-1234').
    Returns [{name, base_score, description}]."""
    return _get("/ref/vulnerabilities/")


# --- Analytics -------------------------------------------------------------

@mcp.tool()
def list_analytics() -> list[dict]:
    """List all analytics, except archived ones (status ARCH). Each item has
    the same shape as get_analytic."""
    return _get("/analytics/")


@mcp.tool()
def get_analytic(analytic_id: int) -> dict:
    """Retrieve a single analytic by its numeric id. Relations are returned
    as natural keys (connector name, category name, MITRE ids, ...).
    Archived analytics (status ARCH) are not exposed and return a 404."""
    return _get(f"/analytics/{analytic_id}/")


@mcp.tool()
def get_analytic_status(analytic_id: int) -> dict:
    """Report whether an analytic's stats run has completed and, once complete,
    how many distinct endpoints it matched.

    When an analytic is created (or its query changes), DeepHunter runs its
    query over the retention window as a background task. Use this tool to check
    that run's progress and, on completion, learn how prevalent the analytic is
    (its distinct-endpoint count). Returns:
      - state: 'running' | 'complete' | 'never_run'.
      - progress: percentage 0-100 while running, 100 when complete, null when
        never run.
      - last_run_date: date of the most recent run, or null.
      - distinct_endpoints: number of distinct endpoints (hostnames) matched
        across all runs; populated only when state is 'complete' (null while
        running or never run).

    To wait for a freshly created analytic to finish, poll this tool until
    `state` is 'complete', then read `distinct_endpoints`. Requires the
    `qm.view_analytic` permission.
    """
    return _get(f"/analytics/{analytic_id}/status/")


@mcp.tool()
def create_analytic(
    name: str,
    connector: str,
    query: str,
    columns: str = "",
    description: str = "",
    status: str = "DRAFT",
    confidence: int | None = None,
    relevance: int | None = None,
    category: str | None = None,
    tags: list[str] | None = None,
    mitre_techniques: list[str] | None = None,
    threats: list[str] | None = None,
    actors: list[str] | None = None,
    target_os: list[str] | None = None,
    vulnerabilities: list[str] | None = None,
    references: list[str] | None = None,
    notes: str | None = None,
    emulation_validation: str | None = None,
    run_daily: bool | None = None,
    run_daily_lock: bool | None = None,
    expiration_date: str | None = None,
    create_rule: bool | None = None,
    dynamic_query: bool | None = None,
    anomaly_threshold_count: int | None = None,
    anomaly_threshold_endpoints: int | None = None,
) -> dict:
    """Create a new analytic.

    Required: name, connector, query.
    - connector: name of an enabled 'analytics' connector (see list_connectors,
      e.g. 'sentinelone').
    - query vs columns: DeepHunter appends its own aggregation to `query` when
      it runs the analytic (SentinelOne: `| group ... by endpoint.name,
      site.name`; Defender: `| summarize count() by Computer`), so `query` must
      be the filter logic only. Any display-only pipe (SentinelOne
      `| columns ...`, Defender `| project ...` for display) goes in `columns`,
      written as the full pipe statement (exception: a Defender
      `| project Computer = ...` transformation must stay in `query`), e.g.
        query:   src.process.name = 'oops.exe'
        columns: | columns event.time, src.process.name, src.process.cmdline
      `columns` is only used to build the "open in console" link. If the user
      gives a single query that ends with such a pipe, split it into the two
      fields. For SentinelOne the API rejects a `query` containing
      `| columns`.
    - status: only 'DRAFT' or 'PUB' are accepted at creation (default 'DRAFT').
    - Relations (category, mitre_techniques, threats, actors, target_os,
      vulnerabilities) are natural keys and must already exist -- discover valid
      values with the corresponding list_* tools first.
    - tags: any tag that does not already exist is created automatically before
      the analytic is saved (so an unknown tag does not fail the request). Other
      relations are NOT auto-created.
    - references: list of sources (typically URLs: blog posts, threat reports,
      MITRE pages, ...), one per item, e.g.
      ["https://attack.mitre.org/techniques/T1218/011/", "https://example.com/report"].
    - notes: free-text analyst notes (e.g. triage / investigation guidance).
    - emulation_validation: how to emulate the behavior and validate that the
      analytic fires (Markdown syntax).
    - run_daily: include the analytic in the daily campaigns.
    - run_daily_lock: protect the analytic from being automatically removed
      from campaigns (max-hosts threshold). Setting it forces run_daily=True.
    - expiration_date: optional last day of detection, 'YYYY-MM-DD',
      inclusive (events of that day are still hunted), e.g. for IOC-based
      analytics. It must be today or later. Once expired, the analytic is
      automatically unlocked, removed from campaigns (run_daily unset) and its
      status is updated (ARCH by default, which also deletes its remote rule
      and hides it from the API). Locking an analytic with an expiration date
      is allowed: the expiration overrides the lock.
    - create_rule: synchronize the analytic's `query` as a remote detection
      rule (e.g. a SentinelOne STAR rule) on connectors that support it. The
      remote rule is created, updated or deleted server-side, following the
      analytic's flag, query and status (no remote rule while ARCH).
    - dynamic_query: informational flag marking an analytic whose query is
      generated by a script (e.g. the LOLDrivers example) and should not be
      edited manually. No control is associated with it.
    - anomaly_threshold_count / anomaly_threshold_endpoints: z-score thresholds
      used to flag anomalies in the number of hits / of distinct endpoints of
      the daily runs. Value range 0 to 3; the higher, the less sensitive.
      Server defaults: run_daily=True, run_daily_lock=False, no expiration date,
      create_rule=False, dynamic_query=False, both anomaly thresholds 2.

    Requires the `qm.add_analytic` permission (plus `qm.view_tag` when `tags`
    is given, and `qm.add_tag` if any new tag needs to be created). Creating an analytic triggers the same server-side
    behaviour as the web UI (AnalyticMeta creation, optional remote rule sync,
    automatic stats regeneration). Returns the full created analytic including
    its server-assigned id.
    """
    if tags:
        _ensure_tags_exist(tags)
    payload: dict[str, Any] = {
        "name": name,
        "connector": connector,
        "query": query,
        "columns": columns,
        "description": description,
        "status": status,
    }
    # Only include optional fields when provided, so the server applies its
    # own defaults otherwise.
    for key, value in (
        ("confidence", confidence),
        ("relevance", relevance),
        ("category", category),
        ("tags", tags),
        ("mitre_techniques", mitre_techniques),
        ("threats", threats),
        ("actors", actors),
        ("target_os", target_os),
        ("vulnerabilities", vulnerabilities),
        ("references", "\n".join(references) if references is not None else None),
        ("notes", notes),
        ("emulation_validation", emulation_validation),
        ("run_daily", run_daily),
        ("run_daily_lock", run_daily_lock),
        ("expiration_date", expiration_date),
        ("create_rule", create_rule),
        ("dynamic_query", dynamic_query),
        ("anomaly_threshold_count", anomaly_threshold_count),
        ("anomaly_threshold_endpoints", anomaly_threshold_endpoints),
    ):
        if value is not None:
            payload[key] = value
    return _post("/analytics/", payload)


@mcp.tool()
def update_analytic(
    analytic_id: int,
    name: str | None = None,
    connector: str | None = None,
    query: str | None = None,
    columns: str | None = None,
    description: str | None = None,
    notes: str | None = None,
    status: str | None = None,
    confidence: int | None = None,
    relevance: int | None = None,
    category: str | None = None,
    tags: list[str] | None = None,
    mitre_techniques: list[str] | None = None,
    threats: list[str] | None = None,
    actors: list[str] | None = None,
    target_os: list[str] | None = None,
    vulnerabilities: list[str] | None = None,
    references: list[str] | None = None,
    emulation_validation: str | None = None,
    run_daily: bool | None = None,
    run_daily_lock: bool | None = None,
    expiration_date: str | None = None,
    clear_expiration_date: bool = False,
    create_rule: bool | None = None,
    dynamic_query: bool | None = None,
    anomaly_threshold_count: int | None = None,
    anomaly_threshold_endpoints: int | None = None,
    clear_category: bool = False,
) -> dict:
    """Modify an existing analytic, identified by its numeric id.

    Partial update: only the arguments you pass are changed; omitted arguments
    keep their current value. Call get_analytic first to see the current values.
    - query / columns: same split as in create_analytic -- `query` is the
      filter logic only, display pipes (e.g. `| columns ...`) go in `columns`.
      Pass columns="" to clear it.
    - List fields (tags, mitre_techniques, threats, actors, target_os,
      vulnerabilities, references) REPLACE the current list: to add an item,
      pass the existing items plus the new one. Pass [] to clear a list.
    - Relations are natural keys and must already exist (see the list_* tools),
      except tags: missing tags are created automatically, as in create_analytic.
    - status: must follow DeepHunter's status workflow (e.g. a DRAFT analytic
      can go to PUB or ARCH; an analytic in REVIEW cannot change status here).
      The API rejects disallowed transitions and lists the allowed ones.
    - run_daily: include the analytic in the daily campaigns.
    - run_daily_lock: protect the analytic from being automatically removed
      from campaigns (max-hosts threshold). Setting it forces run_daily=True.
    - expiration_date: optional last day of detection, 'YYYY-MM-DD',
      inclusive (events of that day are still hunted), e.g. for IOC-based
      analytics. It must be today or later. Once expired, the analytic is
      automatically unlocked, removed from campaigns (run_daily unset) and its
      status is updated (ARCH by default, which also deletes its remote rule
      and hides it from the API). Locking an analytic with an expiration date
      is allowed: the expiration overrides the lock.
      An expired analytic cannot be restored (status change) until its
      expiration_date is moved to today or later.
    - clear_expiration_date: pass True to remove the expiration date (cannot be
      combined with expiration_date).
    - create_rule: synchronize the analytic's `query` as a remote detection
      rule (e.g. a SentinelOne STAR rule) on connectors that support it. The
      remote rule is created, updated or deleted server-side, following the
      analytic's flag, query and status (no remote rule while ARCH).
    - dynamic_query: informational flag marking an analytic whose query is
      generated by a script (e.g. the LOLDrivers example) and should not be
      edited manually. No control is associated with it.
    - anomaly_threshold_count / anomaly_threshold_endpoints: z-score thresholds
      used to flag anomalies in the number of hits / of distinct endpoints of
      the daily runs. Value range 0 to 3; the higher, the less sensitive.
      Changing a threshold resets the analytic's counters and regenerates its
      stats, like a query change.
    - clear_category: pass True to remove the category (cannot be combined
      with category).

    Requires the `qm.change_analytic` permission; changing `status` also
    requires `qm.change_analytic_status` (plus `qm.view_tag` / `qm.add_tag`
    when `tags` is given). Without them the API returns a 403 error. Changing
    the query triggers the same server-side behaviour as the web UI (remote
    rule sync, automatic stats regeneration -- poll get_analytic_status).
    Returns the full updated analytic.
    """
    payload: dict[str, Any] = {
        key: value
        for key, value in (
            ("name", name),
            ("connector", connector),
            ("query", query),
            ("columns", columns),
            ("description", description),
            ("notes", notes),
            ("status", status),
            ("confidence", confidence),
            ("relevance", relevance),
            ("category", category),
            ("tags", tags),
            ("mitre_techniques", mitre_techniques),
            ("threats", threats),
            ("actors", actors),
            ("target_os", target_os),
            ("vulnerabilities", vulnerabilities),
            ("references", "\n".join(references) if references is not None else None),
            ("emulation_validation", emulation_validation),
            ("run_daily", run_daily),
            ("run_daily_lock", run_daily_lock),
            ("expiration_date", expiration_date),
            ("create_rule", create_rule),
            ("dynamic_query", dynamic_query),
            ("anomaly_threshold_count", anomaly_threshold_count),
            ("anomaly_threshold_endpoints", anomaly_threshold_endpoints),
        )
        if value is not None
    }
    if clear_expiration_date:
        if expiration_date is not None:
            raise ValueError("Pass either expiration_date or clear_expiration_date, not both.")
        # None values are dropped above, so clearing is sent explicitly as null
        payload["expiration_date"] = None
    if clear_category:
        if category is not None:
            raise ValueError("Pass either category or clear_category, not both.")
        # FR #373 - same as clear_expiration_date: None values are dropped above
        payload["category"] = None
    if not payload:
        raise ValueError("Nothing to update: pass at least one field to change.")
    if tags:
        _ensure_tags_exist(tags)
    return _patch(f"/analytics/{analytic_id}/", payload)


# --- Hunting packages (saved searches) -------------------------------------

@mcp.tool()
def list_saved_searches() -> list[dict]:
    """List hunting packages (a.k.a. saved searches). Returns
    [{name, description, is_public}]. Use this to discover the exact name to
    pass to get_saved_search_endpoints.

    Only saved searches with "public" visibility are listed (plus any created by
    this token's own service account); private searches owned by other users are
    not returned. Requires the `qm.view_savedsearch` permission."""
    return _get("/saved-searches/")


@mcp.tool()
def get_saved_search_endpoints(name: str) -> dict:
    """Given a hunting package (saved search) name, report how many distinct
    endpoints match its filters and list those endpoints.

    A hunting package bundles a set of filters (threat name, category, tags,
    MITRE techniques, connectors, ...). This resolves those filters to the
    matching analytics and aggregates the distinct endpoints their runs hit.
    Returns:
      - name: the resolved saved-search name.
      - analytics_count: number of analytics matching the package filters.
      - endpoints_count: number of distinct endpoints (hostname/site pairs).
      - endpoints: list of {hostname, site, analytics_count}, where
        analytics_count is how many of the matching analytics hit that endpoint
        (ordered by that count descending, then hostname).

    Look up the exact name with list_saved_searches first if unsure. Requires
    the `qm.view_endpoint` permission."""
    return _get("/saved-searches/endpoints/", params={"name": name})


# --- Tags ------------------------------------------------------------------

def _ensure_tags_exist(tags: list[str]) -> None:
    """Create any of `tags` that do not already exist.

    Called before creating an analytic so an unknown tag does not fail the
    request. Existing tags are left untouched; only missing ones are POSTed to
    /tags/. Requires the `qm.add_tag` permission when a tag must be created.
    """
    existing = {t["name"] for t in _get("/tags/")}
    for name in tags:
        if name not in existing:
            _post("/tags/", {"name": name})


@mcp.tool()
def create_tag(name: str) -> dict:
    """Create a new tag.

    Usually not needed: create_analytic automatically creates any tag in its
    `tags` argument that does not already exist. Use this tool to create a tag
    on its own (e.g. ahead of time, without creating an analytic).

    - name: the tag name (max 20 characters, must be unique).

    Requires the `qm.add_tag` permission. Returns the created tag, e.g.
    {"name": "lolbin"}. If a tag with the same name already exists, the API
    returns a validation error.
    """
    return _post("/tags/", {"name": name})


if __name__ == "__main__":
    # Default stdio transport (suits a local Claude Desktop/Code config).
    mcp.run()
