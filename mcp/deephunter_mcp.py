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
from mcp.server.mcpserver.exceptions import ToolError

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
    return _request("GET", path, params=params)


def _drop_none(params: dict) -> dict:
    """Remove the parameters that were not set (None), so they are not sent."""
    return {k: v for k, v in params.items() if v is not None}


def _post(path: str, payload: dict) -> Any:
    return _request("POST", path, json=payload)


def _patch(path: str, payload: dict) -> Any:
    return _request("PATCH", path, json=payload)


def _request(method: str, path: str, **kwargs) -> Any:
    try:
        response = client.request(method, path, **kwargs)
    except httpx.HTTPError as e:
        raise ToolError(f"DeepHunter API unreachable ({type(e).__name__}): {e}") from e
    return _handle(response)


def _handle(r: httpx.Response) -> Any:
    """Raise a readable error on failure; otherwise return parsed JSON.

    DeepHunter returns DRF-style error bodies (e.g.
    {"connector": ["Unknown connector 'x'; valid: ..."]}); we pass those
    through so the model can correct itself (e.g. call a ref/* tool first).

    The error must be a ToolError: the MCP SDK treats any other exception as a
    crash and only sends "Error executing tool <name>" to the client, without
    the message.
    """
    if r.is_success:
        return r.json()
    try:
        detail = r.json()
    except ValueError:
        detail = r.text
    raise ToolError(f"DeepHunter API {r.status_code}: {detail}")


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
def list_analytics(
    last_time_seen_before: str | None = None,
    never_matched: bool | None = None,
    min_distinct_endpoints: int | None = None,
) -> list[dict]:
    """List all analytics, except archived ones (status ARCH). Each item has
    the same shape as get_analytic.

    Optional filters (combined with AND), useful for hygiene reviews without
    fetching the stats of every analytic:
      - last_time_seen_before: date (YYYY-MM-DD). Only analytics whose last
        match ("last time seen") is strictly before this date. Analytics that
        never matched are excluded; use never_matched=True for those.
      - never_matched: True for analytics that never matched (no last time
        seen), False for analytics that matched at least once.
      - min_distinct_endpoints: only analytics that matched at least this many
        distinct endpoints (hostnames) over the retention window.
    """
    params = {
        "last_time_seen_before": last_time_seen_before,
        "never_matched": never_matched,
        "min_distinct_endpoints": min_distinct_endpoints,
    }
    return _get("/analytics/", params=_drop_none(params) or None)


@mcp.tool()
def get_analytic(analytic_id: int) -> dict:
    """Retrieve a single analytic by its numeric id. Relations are returned
    as natural keys (connector name, category name, MITRE ids, ...).
    Archived analytics (status ARCH) are not exposed and return a 404.

    Also returns modified_at / modified_by: the date and author (username) of
    the latest change to the analytic. modified_by is null for automated
    changes (daily campaigns, expiration, ...). Check them before updating an
    analytic, to spot recent changes made by someone else."""
    return _get(f"/analytics/{analytic_id}/")


@mcp.tool()
def get_analytic_status(analytic_id: int) -> dict:
    """Report whether an analytic's stats run has completed and, once complete,
    its match statistics over the retention window (90 days by default).

    When an analytic is created (or its query changes), DeepHunter runs its
    query over the retention window as a background task. Use this tool to check
    that run's progress and, on completion, learn whether, when and how much the
    analytic matched. Returns:
      - state: 'running' | 'complete' | 'error' | 'partial' | 'never_run'.
        'error': the analytic has a query error (from the stats run or a daily
        campaign): its stats stop at the failing day, so total_hits: 0 does NOT
        mean "no match". 'partial': the stats rebuild stopped before the end of
        the window without a query error (e.g. max hosts threshold reached).
      - stopped_reason: null | 'query_error' | 'max_hosts_threshold' |
        'stopped_early'.
      - query_error, query_error_message, query_error_date: the analytic's
        query error, if any (e.g. a timeout message).
      - progress: percentage 0-100 while running, 100 once the run is over,
        null when never run.
      - last_run_date: detection date (day covered) of the most recent run, or
        null. This is NOT a match date: a run is recorded for every day the
        analytic runs, even with no hits. A stats rebuild simulates all daily
        runs of the retention window, so this is usually yesterday. Use
        last_time_seen for the last match.
      - last_time_seen: last day the analytic matched (the "last time seen"
        field of the UI), or null if it never matched. Reset when the query
        changes.
      - first_time_seen: first day with hits within the retention window.
      - total_hits: total number of hits over the retention window.
      - days_with_hits: number of days with at least one hit.
      - distinct_endpoints: number of distinct endpoints (hostnames) matched
        across all runs.
      - stats_days, stats_first_date: number of days with stats, and the
        first of them (compare with the retention window to spot gaps).
      - stats_generated_at: when the latest stats were computed (stats
        rebuild or daily campaign).
      - anomaly_flags: anomaly detection of the latest day:
        {date, hits_count: {zscore, threshold, anomaly},
        endpoints: {zscore, threshold, anomaly}}. zscore is null when it could
        not be computed; anomaly is true when zscore exceeds the threshold.

    The stats fields are populated once the run is over ('complete', 'error'
    or 'partial'; null while running, as the stats are being rebuilt, or when
    never run, except last_time_seen which can be set even if the stats were
    deleted).

    To wait for a freshly created analytic to finish, poll this tool until
    `state` is no longer 'running', then read the stats. Only 'complete'
    stats are a clean baseline. For the per-day trend, use
    get_analytic_stats; for the matched hosts, get_analytic_endpoints.
    Requires the `qm.view_analytic` permission.
    """
    return _get(f"/analytics/{analytic_id}/status/")


@mcp.tool()
def get_analytic_stats(
    analytic_id: int,
    start_date: str | None = None,
    end_date: str | None = None,
) -> dict:
    """Return the per-day statistics of an analytic, as computed by DeepHunter
    (the data behind the trend graph and anomaly detection of the UI), without
    running the query again in the source EDR.

    - start_date, end_date: optional, inclusive (YYYY-MM-DD, detection dates).
      Defaults to the whole retention window (90 days by default).

    Returns {analytic_id, name, state, start_date, end_date, days}, where days
    is a list ordered by date of {date, hits, endpoints, zscore_count,
    zscore_endpoints, anomaly_count, anomaly_endpoints}:
      - hits: number of hits that day; endpoints: number of distinct endpoints.
      - zscore_*: z-score against the previous days (null if not computable);
        anomaly_*: true if the z-score exceeded the analytic's threshold.

    A missing day means the analytic did not run that day (e.g. run_daily
    unset, query error, or not created yet); it is NOT the same as a day with 0
    hits. If state is 'running', the stats are being rebuilt and days is
    partial: wait for get_analytic_status to report 'complete'.

    Use it e.g. to check a soak period, a volume spike, or that a query change
    removed false positives. Requires the `qm.view_analytic` permission.
    """
    params = _drop_none({"start_date": start_date, "end_date": end_date})
    return _get(f"/analytics/{analytic_id}/stats/", params=params or None)


@mcp.tool()
def get_analytic_endpoints(
    analytic_id: int,
    start_date: str | None = None,
    end_date: str | None = None,
    limit: int | None = 100,
) -> dict:
    """List the endpoints (hosts) matched by an analytic, with the number of
    days each one matched.

    - start_date, end_date: optional, inclusive (YYYY-MM-DD, detection dates).
      Defaults to the whole retention window (90 days by default).
    - limit: maximum number of endpoints returned (default 100, None for all).
      endpoints_count is always the total, and truncated tells whether the
      list was cut.

    Returns {analytic_id, name, state, start_date, end_date, endpoints_count,
    truncated, endpoints}, where endpoints is a list of {hostname, site,
    days_matched, first_seen, last_seen}, ordered by days_matched descending,
    then last_seen descending.

    DeepHunter does not store the number of hits per endpoint (only the daily
    total, see get_analytic_stats), so endpoints are ranked by the number of
    days they matched. If state is 'running', the stats are being rebuilt and
    the list is partial. Requires the `qm.view_endpoint` permission.
    """
    params = _drop_none({"start_date": start_date, "end_date": end_date, "limit": limit})
    return _get(f"/analytics/{analytic_id}/endpoints/", params=params or None)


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
            raise ToolError("Pass either expiration_date or clear_expiration_date, not both.")
        # None values are dropped above, so clearing is sent explicitly as null
        payload["expiration_date"] = None
    if clear_category:
        if category is not None:
            raise ToolError("Pass either category or clear_category, not both.")
        # FR #373 - same as clear_expiration_date: None values are dropped above
        payload["category"] = None
    if not payload:
        raise ToolError("Nothing to update: pass at least one field to change.")
    if tags:
        _ensure_tags_exist(tags)
    return _patch(f"/analytics/{analytic_id}/", payload)


# --- Coverage assessment (FR #375) ----------------------------------------

@mcp.tool()
def assess_coverage(
    connector: str | None = None,
    query: str | None = None,
    mitre_techniques: list[str] | None = None,
    target_os: list[str] | None = None,
    threats: list[str] | None = None,
    actors: list[str] | None = None,
    analytic_id: int | None = None,
    candidate_id: str | None = None,
    hunt_id: str | None = None,
    window_start: str | None = None,
    window_end: str | None = None,
    include_non_standing: bool | None = None,
    max_related: int | None = None,
) -> dict:
    """Assess whether a candidate detection adds coverage to the existing
    DeepHunter analytics: use it to score the A (Additive) gate of GATES, or
    before create_analytic, to avoid creating a duplicate.

    No query is run: DeepHunter only compares the candidate with the existing
    analytics' metadata (MITRE, threats, actors, target OS), their query text,
    and uses their stored statistics to tell whether they actually work. These
    statistics come from the daily campaigns (and stats rebuilds), not from
    live data: the default window ends yesterday (the last detection date).
    The call is synchronous and changes nothing.

    Candidate (give either these, or analytic_id):
      - connector, query: required. The query in the connector's language
        (e.g. SentinelOne PowerQuery, KQL).
      - mitre_techniques: MITRE IDs (e.g. ["T1003.006"]). Strongly recommended:
        technique tiers and most related analytics come from them.
      - target_os, threats, actors: optional names (e.g. ["Linux"], ["Impacket"]).
    Or:
      - analytic_id: assess an existing analytic against the other ones. The
        result then has assessed_analytic (its own standing, coverage grade,
        health and not_standing_reasons, e.g. query_error), and technique tiers
        are computed without it.
    Optional:
      - candidate_id, hunt_id: your references, echoed in the result.
      - window_start, window_end (YYYY-MM-DD): period for the health statistics
        of the existing analytics (default: the retention window).
      - include_non_standing (default True): also return related analytics
        that are not actual coverage (run_daily unset, expired, query error).
      - max_related (default 20, max 100): number of related analytics returned.

    Standing analytics (run daily, not expired, no query error) are graded
    strong (PUB, not Triage / Threat Hunting, not noisy) or weak (DRAFT,
    REVIEW, PENDING, weak category, noisy: max hosts threshold reached
    repeatedly or many endpoints per day, broad_mitre_mapping: more than 5
    distinct parent techniques, sub-techniques of one parent counting once,
    e.g. "broad_mitre_mapping:6 (9 entries)", or target_os:unknown in an OS
    scope).

    Tiers are scoped to the candidate's platform (scope: {target_os, source}):
    the target_os given, that of analytic_id, else inferred from an
    endpoint.os / OSPlatform condition of the query, else all platforms (with
    a warning). Give target_os for a reliable A gate. Analytics on other OSes
    are listed in excluded_analytics (os_mismatch) and not counted; analytics
    without target OS count as weak. With several OSes, per_os has one entry
    per OS and tier is the weakest. by_connector shows the tier per connector
    (connectors are not filtered).

    Returns:
      - technique_coverage: per technique, tier BLIND (no standing analytic),
        FRAGILE (standing analytics, but fewer than 2 strong ones or only Low
        confidence strong ones) or SOLID, with the standing analytic ids, the
        strong / weak counts, weak_analytics, noisy_analytics, never_matched,
        by_status, by_category, by_connector, excluded_analytics and per_os.
      - related_analytics: analytics on the same technique (or its parent /
        sub-techniques), threats, actors, or sharing distinctive query values
        (matched_on; values common to many analytics, such as OS names or
        event types, are ignored). Each has standing, not_standing_reasons,
        coverage (strong | weak | none) with weak_reasons, health
        (last_time_seen, window_hits, days_with_hits, query_error, ...) and
        logic {type, method, similarity, reasoning}, where type is, from the
        candidate's point of view: duplicate, contained_in (the existing
        analytic already matches everything the candidate matches), contains
        (the candidate is broader), complementary, or unassessed (containment
        not assessed: different query language, method null, or a query that
        could not be read as conditions and was compared as text only, method
        'similarity').
      - related_total, related_truncated: total number of related analytics,
        and whether max_related cut the list (ask for more if true).
      - summary: duplicates, contained_in, contains, unassessed (ids),
        suggested_a (PASS | PARTIAL | FAIL), suggested_action (create | keep |
        fix:<id> | drop | merge_into:<id> | update:<id>; keep and fix:<id>
        are for an analytic_id: fix:<id> when it has a query error) and a
        rationale.
      - warnings.

    Errors name the invalid argument (e.g. an unknown connector lists the
    valid ones; a malformed MITRE ID is rejected). Well-formed but unknown
    MITRE IDs are only reported in warnings.

    How much to trust it: FAIL is only given on exact or structural evidence
    (identical logic, or all conditions of a standing analytic in the
    candidate), so it is reliable. PASS is weaker: a duplicate worded
    differently, written in another query language, or in a query that could
    not be read as conditions, can be missed. Check summary.unassessed and the
    analytics listed as "related through query values only" in the rationale
    before relying on a PASS.

    Requires the `qm.view_analytic` permission.
    """
    payload = _drop_none({
        "connector": connector,
        "query": query,
        "mitre_techniques": mitre_techniques,
        "target_os": target_os,
        "threats": threats,
        "actors": actors,
        "analytic_id": analytic_id,
        "candidate_id": candidate_id,
        "hunt_id": hunt_id,
    })
    window = _drop_none({"start": window_start, "end": window_end})
    if window:
        payload["window"] = window
    options = _drop_none({"include_non_standing": include_non_standing, "max_related": max_related})
    if options:
        payload["options"] = options
    return _post("/coverage/assess/", payload)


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
