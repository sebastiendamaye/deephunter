MCP server
##########

DeepHunter ships a `Model Context Protocol <https://modelcontextprotocol.io/>`_
(MCP) server that exposes the `REST API <api.html>`_ as tools an LLM client
(Claude Desktop, Claude Code, ...) can call conversationally. It is a thin
wrapper: each tool translates into an authenticated HTTPS request against
``/api/``, so all validation, permissions and side effects happen server-side
in DeepHunter.

The code lives in ``mcp/deephunter_mcp.py``, with its dependencies pinned in
``mcp/requirements.txt``.

Design: local stdio
*******************

The server uses the **local stdio** transport: the MCP client launches one
server process per user, passing that user's Knox token via an environment
variable. Two users therefore connect with their own tokens -- and their own
permissions and ``created_by`` attribution -- with no shared state.

Because the client spawns the process locally, the Python environment and the
dependencies must be installed **on the machine where the MCP client runs**
(this may or may not be the DeepHunter server itself).

Installation
************

1. Generate a token
===================

On the DeepHunter server, generate a Knox token for the user (see the
`REST API documentation <api.html>`_ for details on ``create_api_token``)::

    source /data/venv/bin/activate
    python manage.py create_api_token <username> --grant-perms

``--grant-perms`` grants ``qm.view_analytic`` (needed by the read tools),
``qm.add_analytic`` (needed by ``create_analytic``) and ``qm.view_tag`` /
``qm.add_tag`` (needed by ``create_tag``, and by ``create_analytic`` to
auto-create missing tags). The plaintext token is printed once -- copy it.

To also allow the user to modify existing analytics with ``update_analytic``,
add ``--grant-change-perms`` (grants ``qm.change_analytic`` and
``qm.change_analytic_status``). It is opt-in: without it, the MCP can create
analytics but not modify existing ones.

2. Create a Python environment
=============================

On the machine that runs the MCP client, create a dedicated virtual environment
in your home directory (kept separate from the DeepHunter ``/data/venv`` so it
does not interfere with the server)::

    python3 -m venv ~/deephunter-mcp-venv

3. Install the dependencies
==========================

Install the MCP server requirements (the MCP SDK and ``httpx``) into that
environment::

    ~/deephunter-mcp-venv/bin/pip install -r /data/deephunter/mcp/requirements.txt

.. note::

   These dependencies (``mcp`` and ``httpx``) are **client-side only**. They are
   intentionally kept out of the project's top-level ``requirements.txt`` so the
   Django/WSGI host does not install packages it never uses. The MCP SDK must be
   version ``2.0.0`` or later (the high-level server class is
   ``mcp.server.mcpserver.MCPServer``).

4. Configure the MCP client
==========================

Add an ``mcpServers`` entry to the client configuration (for Claude Code,
``~/.claude.json``; for Claude Desktop, ``claude_desktop_config.json``). Only
the token differs between users:

.. code-block:: json

    {
      "mcpServers": {
        "deephunter": {
          "command": "/home/<user>/deephunter-mcp-venv/bin/python",
          "args": ["/data/deephunter/mcp/deephunter_mcp.py"],
          "env": {
            "DEEPHUNTER_API_URL": "https://deephunter.domain.tld/api",
            "DEEPHUNTER_API_TOKEN": "<the user's token>"
          }
        }
      }
    }

.. warning::

   Use **absolute paths** for both ``command`` and ``args`` (MCP clients do not
   reliably expand ``~`` or resolve ``$PATH``). ``command`` must point to the
   interpreter of the virtual environment created above -- pointing it at a
   Python that lacks the dependencies, or at a path that does not exist on the
   client machine, results in a spawn failure (``ENOENT``).

Restart / reconnect the client. It should now list the DeepHunter tools.

Environment variables
*********************

============================  ========  =======================================  =====================================================
Variable                      Required  Default                                  Purpose
============================  ========  =======================================  =====================================================
``DEEPHUNTER_API_TOKEN``      yes       --                                       Knox token from ``create_api_token``.
``DEEPHUNTER_API_URL``        no        ``https://deephunter.domain.tld/api``    Base URL of the REST API.
``DEEPHUNTER_VERIFY_TLS``     no        ``true``                                 Set to ``false`` to disable TLS certificate verification.
============================  ========  =======================================  =====================================================

Development servers (self-signed certificates)
**********************************************

If the DeepHunter server presents a self-signed or otherwise untrusted
certificate, tool calls fail with ``SSL: CERTIFICATE_VERIFY_FAILED``. For a
development server, disable certificate verification by adding
``DEEPHUNTER_VERIFY_TLS`` to the ``env`` block:

.. code-block:: json

    "env": {
        "DEEPHUNTER_API_URL": "https://deephunter.domain.tld/api",
        "DEEPHUNTER_API_TOKEN": "<the user's token>",
        "DEEPHUNTER_VERIFY_TLS": "false"
    }

.. warning::

   Disabling verification removes protection against man-in-the-middle attacks
   on the connection. Use it only for development servers, and remove the
   variable (or set it back to ``true``) once a trusted certificate is in place.

Tools
*****

Read-only (require ``qm.view_analytic``):

- ``list_connectors``, ``list_categories``, ``list_tags``,
  ``list_mitre_techniques``, ``list_threats``, ``list_actors``,
  ``list_target_os``, ``list_vulnerabilities``
- ``list_analytics`` -- optional filters ``last_time_seen_before``
  (``YYYY-MM-DD``), ``never_matched`` and ``min_distinct_endpoints``, e.g. to
  list analytics that have not matched in N days without pulling the stats of
  every analytic.
- ``get_analytic`` -- also returns ``modified_at`` / ``modified_by`` (date and
  author of the latest change; ``modified_by`` is ``null`` for automated
  changes), to spot recent changes before updating an analytic.
- ``get_analytic_status`` -- report whether an analytic's stats run has
  completed (``state`` is ``running`` / ``complete`` / ``error`` /
  ``partial`` / ``never_run``, with a ``progress`` percentage; ``error`` means
  a query error, with ``query_error_message``, and ``partial`` a stats rebuild
  that stopped before the end of the window) and, once over, its match
  statistics (only a clean baseline when ``complete``):
  ``last_time_seen`` (same value as the *last time seen* field of the UI),
  ``first_time_seen``, ``total_hits``, ``days_with_hits``,
  ``distinct_endpoints``, ``stats_generated_at`` and ``anomaly_flags``. Poll it
  after ``create_analytic`` to wait for the run and learn how prevalent the
  analytic is. Note that ``last_run_date`` is the last day covered by a run,
  **not** a match date: use ``last_time_seen`` for the last match.
- ``get_analytic_stats`` -- per-day statistics (``hits``, ``endpoints``,
  z-scores and anomaly flags) for an optional ``start_date`` / ``end_date``
  range, e.g. to review a soak period or a volume spike without running the
  query again in the EDR. A missing day means the analytic did not run that
  day, not that it had no hits.
- ``get_analytic_endpoints`` (requires ``qm.view_endpoint``) -- endpoints
  matched by an analytic, with ``days_matched``, ``first_seen`` and
  ``last_seen``, for an optional date range (``limit`` defaults to 100;
  ``endpoints_count`` is always the total). The number of hits per endpoint
  is not stored, so endpoints are ranked by the number of days they matched.
- ``assess_coverage`` -- assess whether a candidate detection adds coverage
  to the existing analytics, e.g. to score the A (Additive) gate of the ATHF
  GATES skill, or before ``create_analytic``. Pass the candidate
  (``connector``, ``query``, ``mitre_techniques`` and optionally
  ``target_os``, ``threats``, ``actors``), or an existing ``analytic_id``. It
  returns technique tiers (``BLIND`` / ``FRAGILE`` / ``SOLID``), the related
  analytics with their logic comparison (``duplicate``, ``contained_in``,
  ``contains``, ``complementary``, ``unassessed``) and health, and a summary
  with ``suggested_a`` (``PASS`` / ``PARTIAL`` / ``FAIL``) and
  ``suggested_action``. **No query is run**: only metadata, query text and
  stored statistics (from the daily campaigns, not live data) are used, and
  nothing is changed. ``FAIL`` is reliable (exact or structural evidence);
  ``PASS`` can miss a duplicate worded differently, in another query
  language, or in a query compared as text only (listed in
  ``summary.unassessed``). See
  `Assess the coverage of a candidate <api.html#assess-the-coverage-of-a-candidate>`_.
- ``list_saved_searches`` (requires ``qm.view_savedsearch``) -- list hunting
  packages (saved searches), to discover the exact name to pass to
  ``get_saved_search_endpoints``. **Only saved searches with "public"
  visibility are listed by the MCP service** (plus any created by the token's
  own service account). Private searches owned by other users are not returned;
  to expose one, its owner must mark it public.
- ``get_saved_search_endpoints`` (requires ``qm.view_endpoint``) -- given a
  hunting package name, report how many distinct endpoints match its filters
  (``endpoints_count``) and list them (``endpoints`` with ``hostname``,
  ``site`` and per-endpoint ``analytics_count``).

Write:

- ``create_analytic`` (requires ``qm.add_analytic``) -- ``name``, ``connector``
  and ``query`` are required; relations are natural keys and must already exist
  (discover valid values with the ``list_*`` tools). **Exception:** any ``tags``
  that do not yet exist are created automatically before the analytic is saved
  (passing ``tags`` needs ``qm.view_tag``, and ``qm.add_tag`` when a tag must
  be created), so an unknown tag never fails the call. All other relations
  must already exist. Display pipes (e.g. SentinelOne ``| columns ...``) go in
  the separate ``columns`` argument, not in ``query``: if you give the client a
  query ending with ``| columns ...``, it splits it into the two fields (see
  `Query and columns <api.html#query-and-columns>`_).
  Sources go in ``references``, a list of strings (typically URLs), e.g.
  ``["https://attack.mitre.org/techniques/T1218/011/", "https://example.com/report"]``.
  Optional ``notes`` (analyst notes) and ``emulation_validation`` (how to
  emulate and validate the detection, Markdown) can also be set.
  Scheduling is controlled with ``run_daily``, ``run_daily_lock`` and
  ``expiration_date`` (``YYYY-MM-DD``, last day of detection, inclusive, today
  or later), e.g. for time-boxed IOC-based analytics. See
  `Scheduling and expiration <api.html#scheduling-and-expiration>`_.
  ``create_rule`` (remote detection rule sync), ``dynamic_query`` and the
  ``anomaly_threshold_count`` / ``anomaly_threshold_endpoints`` z-score
  thresholds (0 to 3) can also be set. See
  `Remote rule and anomaly detection <api.html#remote-rule-and-anomaly-detection>`_.
- ``update_analytic`` (requires ``qm.change_analytic``) -- modify an existing
  analytic by ``analytic_id``. Only the arguments passed are changed. List
  fields (``tags``, ``mitre_techniques``, ``references``, ...) **replace** the
  current list, so pass the existing items plus any new one. Missing ``tags`` are
  auto-created, as with ``create_analytic``. Changing ``status`` additionally
  requires ``qm.change_analytic_status`` and must follow the status workflow
  (disallowed transitions are rejected). A user without these permissions gets
  a ``403`` error and the analytic is left unchanged. ``run_daily``,
  ``run_daily_lock`` and ``expiration_date`` can be updated as well; pass
  ``clear_expiration_date=True`` to remove the expiration date. An expired
  analytic cannot change back to an active status until its
  ``expiration_date`` is updated. ``create_rule``, ``dynamic_query`` and the
  anomaly thresholds can be updated too, and ``clear_category=True`` removes
  the category.
- ``create_tag`` (requires ``qm.add_tag``) -- explicitly create a tag by name.
  Usually not needed, since ``create_analytic`` auto-creates missing tags; use
  it to create a tag on its own.

Example prompts
***************

Once the server is connected, you interact with it in plain language: you do
**not** call tools by name. Describe what you want and the LLM client selects
the appropriate tool(s). A few examples:

Discover reference values and list analytics::

    "Which connectors can I use in DeepHunter?"
    "List all analytics."
    "Show me analytic 42."

Create an analytic (the client resolves relations via the ``list_*`` tools and
calls ``create_analytic``)::

    "Create a DeepHunter analytic named 'Suspicious rundll32 network activity'
     for the sentinelone connector that detects rundll32.exe making network
     connections. Tag it 'lolbin' and 'network', map it to T1218.011, and add
     https://attack.mitre.org/techniques/T1218/011/ and
     https://lolbas-project.github.io/lolbas/Binaries/Rundll32/ as references."

Modify an existing analytic (the client typically calls ``get_analytic``
first, then ``update_analytic``)::

    "Add the tag 'credential-access' to analytic 42."
    "Raise the confidence of analytic 42 to High and publish it."
    "Fix the query of analytic 42 to also exclude svchost.exe."

Check an analytic's run status and its distinct-endpoint count
(``get_analytic_status``)::

    "Has analytic 42 finished running? If so, how many distinct endpoints did
     it match?"
    "What's the status of the analytic I just created?"

Review an analytic's matches (``get_analytic_status``,
``get_analytic_stats``, ``get_analytic_endpoints``, ``list_analytics``)::

    "When did analytic 42 last match, and on how many hosts?"
    "Show the daily hits of analytic 42 over the last two weeks. Any spike?"
    "Which hosts does analytic 42 match? Is host01 still matching since the
     query change?"
    "List the analytics that have not matched since November 1st."

Check the coverage of a candidate detection (``assess_coverage``)::

    "Before I create it, does this query duplicate an existing DeepHunter
     analytic? Score the GATES A gate for it."
    "Is analytic 42 redundant with another analytic?"

Query a hunting package / saved search (``list_saved_searches`` then
``get_saved_search_endpoints``)::

    "Which hunting packages are available?"
    "How many endpoints match the 'Emotet hunting' package, and list them."
    "For the saved search named 'Ransomware TTPs', how many distinct endpoints
     are affected and which hosts are they?"

Chain creation and status in one request (the client creates the analytic, then
polls ``get_analytic_status`` until the run completes)::

    "Create an analytic for rundll32 network connections, then wait until it
     finishes running and tell me how many endpoints it matched."

.. note::

   The client polls ``get_analytic_status`` by calling it again; it does not
   refresh on its own between your messages. If a run is still ``running``, ask
   it to "check again" and it will re-poll.
