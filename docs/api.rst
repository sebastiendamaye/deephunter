REST API
########

DeepHunter exposes a REST API for creating, reading and updating
threat-hunting analytics programmatically. It is intended for automation clients such as an
external AI assistant running on a separate server.

The API is built with `Django REST Framework <https://www.django-rest-framework.org/>`_
and uses `django-rest-knox <https://jazzband.github.io/django-rest-knox/>`_ for
token authentication.

Installation
============

The API requires two extra Python packages (already listed in
``requirements.txt``)::

    djangorestframework
    django-rest-knox

Install them in the virtual environment and run migrations to create the Knox
token table::

    source /data/venv/bin/activate
    pip install -r requirements.txt
    python manage.py migrate

Apache configuration
--------------------

DeepHunter runs under Apache with mod_wsgi. By default, mod_wsgi **strips the
HTTP** ``Authorization`` **header**, so the API's token authentication
(``Authorization: Token <token>``) never reaches Django and every request fails
with ``{"detail": "Authentication credentials were not provided."}``.

Add the following directive to the ``<VirtualHost>`` of the DeepHunter site
(alongside the other ``WSGI*`` directives)::

    WSGIPassAuthorization On

.. note::

   The template shipped in
   ``install/etc/apache2/sites-available/deephunter-ssl.conf`` already includes
   this directive. If you deployed before it was added, edit your live vhost
   under ``/etc/apache2/sites-available/`` and add it manually.

Then reload Apache so the WSGI workers pick up the new code and settings::

    sudo systemctl reload apache2

Authentication
==============

Authentication is token-based. A client sends a Knox token on every request.

There is **no password login endpoint**. DeepHunter authenticates users through
an external provider (PingID / EntraID), so accounts have no local password to
exchange for a token. Tokens are instead issued out-of-band by an administrator
using a management command, then handed to the client.

Obtain a token
--------------

On the server, with the virtual environment active, run the
``create_api_token`` management command for an existing user::

    source /data/venv/bin/activate
    python manage.py create_api_token <username>

The plaintext token is printed once::

    API token for '<username>' (valid for 90 day(s)):

        9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b...

Options:

* ``--days N`` — token lifetime in days (default: ``90``). Overrides the global
  ``REST_KNOX['TOKEN_TTL']`` for this token only.
* ``--no-expiry`` — mint a non-expiring token (rotate/revoke manually); suited
  to headless service accounts.
* ``--grant-perms`` — also grant the model permissions the API requires
  (``qm.view_analytic``, ``qm.add_analytic``, ``qm.view_tag``, ``qm.add_tag``).
* ``--grant-change-perms`` — also grant the permissions needed to modify
  existing analytics (``qm.change_analytic``, ``qm.change_analytic_status``).
  Kept separate from ``--grant-perms`` so a token can create analytics without
  being able to modify (e.g. unpublish or archive) existing ones.

Only a hash of the token is stored server-side; the plaintext value is shown
only once, at creation, and cannot be retrieved again. If it is lost, generate
a new token (and revoke the old one — see `Revoke a token`_).

Use the token
-------------

.. code-block:: bash

    curl https://deephunter.domain.tld/api/analytics/ \
         -H "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b..."

Revoke a token
--------------

* ``POST /api/auth/logout/`` — invalidate the token used for the request.
* ``POST /api/auth/logoutall/`` — invalidate all of the user's tokens.

An administrator can also revoke tokens by deleting the corresponding
``knox.AuthToken`` rows (e.g. from the Django admin or shell).

Renew a token
-------------

To renew a token before it expires, simply run ``create_api_token`` again for
the same user::

    python manage.py create_api_token <username>

Each run mints a **new, independent token** — it does not reuse or overwrite the
previous one (Knox stores only a hash and cannot reproduce an existing token).
Because there is no per-user token limit
(``REST_KNOX['TOKEN_LIMIT_PER_USER']`` is ``None``), the old token remains valid
until its own expiry, so the two coexist during the changeover.

The recommended renewal procedure is therefore:

#. Generate the new token and deploy it to the client.
#. Once the client is using the new token, revoke the old one (see
   `Revoke a token`_) so it does not linger until expiry.

Authorization
=============

The API reuses DeepHunter's existing Django model permissions. The user tied
to the token must hold the relevant permissions:

* ``qm.view_analytic`` — to list/retrieve analytics, read their run status
  and per-day statistics, and assess the coverage of a candidate analytic.
* ``qm.add_analytic`` — to create analytics.
* ``qm.change_analytic`` — to update analytics (``PATCH`` / ``PUT``).
* ``qm.change_analytic_status`` — additionally required when an update changes
  an analytic's ``status``.
* ``qm.view_tag`` — to list tags.
* ``qm.add_tag`` — to create tags.
* ``qm.view_savedsearch`` — to list hunting packages (saved searches).
* ``qm.view_endpoint`` — to read the endpoints matched by an analytic or a
  hunting package.

It is recommended to create a dedicated service account for the AI assistant,
grant it only these permissions, and use its token.

Endpoints
=========

Analytics
---------

``GET /api/analytics/``
    List all analytics, except archived ones (status ``ARCH``). Optional
    filters are available, see `List analytics`_ below.

``POST /api/analytics/``
    Create a new analytic. ``created_by`` is set automatically to the
    authenticated user. Only ``DRAFT`` and ``PUB`` status values are accepted
    at creation, matching the web UI. Creating an analytic triggers the same
    server-side behaviour as the UI (``AnalyticMeta`` creation, optional remote
    detection-rule sync, and automatic stats regeneration).

``GET /api/analytics/<id>/``
    Retrieve a single analytic. The read-only ``modified_at`` and
    ``modified_by`` fields give the date and author of its latest change
    (``modified_by`` is ``null`` for automated changes, e.g. by the daily
    campaign or the expiration script).

.. note::

    Archived analytics (status ``ARCH``) are not exposed by the API: they are
    omitted from the list, and retrieving, updating or querying the run status
    of an archived analytic returns ``404 Not Found``. Archiving an analytic
    through ``PATCH`` is allowed, after which it is no longer visible.

``PATCH /api/analytics/<id>/``
    Partially update an analytic: only the fields sent are changed. ``PUT``
    performs a full update (``name``, ``connector`` and ``query`` required).
    See `Update an analytic`_ below. Requires ``qm.change_analytic``.

``GET /api/analytics/<id>/status/``
    Report the run/completion status of the analytic's stats regeneration and,
    once complete, its match statistics (last time seen, hits, distinct
    endpoints, anomalies). See `Analytic run status`_ below.

``GET /api/analytics/<id>/stats/``
    Per-day statistics of the analytic (hits, endpoints, anomaly detection).
    See `Analytic statistics`_ below.

``GET /api/analytics/<id>/endpoints/``
    Endpoints matched by the analytic, with the number of days each one
    matched. See `Analytic endpoints`_ below. Requires ``qm.view_endpoint``.

Related objects are referenced by their **natural keys**, not database IDs:

============================  ===========================================
Field                         Reference value
============================  ===========================================
``connector``                 Connector name (enabled ``analytics`` connector)
``category``                  Category name
``tags``                      Tag names
``mitre_techniques``          MITRE technique IDs (e.g. ``T1059.001``)
``threats``                   Threat names
``actors``                    Threat actor names
``target_os``                 Target OS names
``vulnerabilities``           CVE identifiers (e.g. ``CVE-2024-1234``)
============================  ===========================================

Referenced objects must already exist; unknown values return a validation
error. Tags are the exception: a missing tag can be created first via the
``/api/tags/`` endpoint (see below), then referenced by name.

References
~~~~~~~~~~

``references`` is a **list of strings** (typically URLs), one source per item::

    "references": [
        "https://attack.mitre.org/techniques/T1218/011/",
        "https://lolbas-project.github.io/lolbas/Binaries/Rundll32/"
    ]

It is always returned as a list (``[]`` when empty). Blank items are ignored.
On update, the list **replaces** the current references; send ``[]`` to clear
them. For backward compatibility, a single string is still accepted on input
and is split on newlines (one reference per line).

Query and columns
~~~~~~~~~~~~~~~~~

An analytic's query is split across two fields:

``query``
    The filter logic only. When DeepHunter runs the analytic (daily campaign,
    stats regeneration), it appends its own aggregation to this field, e.g.
    ``| group nb=count(), ... by endpoint.name, site.name`` for SentinelOne or
    ``| summarize count() by Computer`` for Microsoft Defender. It is also the
    query synced as a remote detection rule (``create_rule``).

``columns``
    Optional display-only pipe, appended to ``query`` (on a new line) **only**
    to build the "open in console" link. Write the full pipe statement, as you
    would type it in the console.

For example, the SentinelOne query
``src.process.name='oops.exe' | columns event.time, src.process.name, src.process.cmdline``
must be sent as::

    "query":   "src.process.name='oops.exe'",
    "columns": "| columns event.time, src.process.name, src.process.cmdline"

Leaving ``| columns`` in ``query`` would drop ``endpoint.name`` and
``site.name`` before DeepHunter's aggregation, breaking the run and the stats.
For the ``sentinelone`` connector, the API therefore **rejects** (``400``) a
``query`` containing a ``| columns`` pipe, on both creation and update.

.. note::

   For Microsoft Defender, a ``| project Computer = ...`` transformation needed
   to define the ``Computer`` column must stay in ``query``; only display
   projections belong in ``columns``.

Scheduling and expiration
~~~~~~~~~~~~~~~~~~~~~~~~~

``run_daily``
    Boolean. Include the analytic in the daily campaigns (default ``true``).

``run_daily_lock``
    Boolean. Protect the analytic from being automatically removed from the
    campaigns (max-hosts threshold). Setting it forces ``run_daily`` to
    ``true`` (default ``false``).

``expiration_date``
    Optional date (``YYYY-MM-DD``) or ``null``. Last day of detection,
    **inclusive**, for time-boxed analytics (e.g. IOC-based). See
    `Expiration date <intro.html#expiration-date>`_. Send ``null`` to remove
    it. Once expired, the analytic is automatically unlocked, removed from the
    campaigns and moved to the status defined by ``ON_ANALYTIC_EXPIRATION``
    (``ARCH`` by default, after which it is no longer exposed by the API).

The API rejects (``400``) an ``expiration_date`` in the past, on both creation
and update. A status change that would make an expired analytic active again
(``DRAFT``, ``PUB`` or ``REVIEW``) is also rejected, until ``expiration_date``
is updated to today or later (both fields can be sent in the same request).
Locking an analytic with an expiration date is allowed: the expiration
overrides the lock.

Remote rule and anomaly detection
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``create_rule``
    Boolean. Synchronize ``query`` as a remote detection rule (e.g.
    SentinelOne STAR rule) on connectors that support it (default ``false``).
    See `Rules synchronization <intro.html#rules-synchronization>`_.

``dynamic_query``
    Boolean. Informational flag for analytics whose query is generated by a
    script and should not be edited manually (default ``false``). See
    `Static vs Dynamic analytics <intro.html#static-vs-dynamic-analytics>`_.

``anomaly_threshold_count`` / ``anomaly_threshold_endpoints``
    Integers. Z-score thresholds used to flag anomalies in the number of hits
    and of distinct endpoints of the daily runs. Value range 0 to 3; the
    higher, the less sensitive (default ``2``). Changing a threshold resets the
    analytic's counters and regenerates its stats, like a query change.

Tags
----

``GET /api/tags/``
    List all tags. Returns the same data as ``GET /api/ref/tags/``.

``POST /api/tags/``
    Create a new tag. The body is a single ``name`` field (max 20 characters,
    must be unique). This lets a client create a missing tag before referencing
    it from a new analytic, instead of the analytic creation failing on an
    unknown tag.

Requires ``qm.view_tag`` (list) / ``qm.add_tag`` (create).

.. code-block:: bash

    curl -X POST https://deephunter.domain.tld/api/tags/ \
         -H "Authorization: Token $TOKEN" \
         -H "Content-Type: application/json" \
         -d '{"name": "lolbin"}'

Response (``201 Created``)::

    {"name": "lolbin"}

Posting a name that already exists returns a ``400`` validation error.

Coverage assessment
-------------------

``POST /api/coverage/assess/``
    Assess whether a candidate analytic adds coverage to the existing
    analytics (technique tiers, related analytics, suggested A gate for
    GATES). No query is run. See `Assess the coverage of a candidate`_ below. Requires
    ``qm.view_analytic``.

Hunting packages (saved searches)
---------------------------------

A *hunting package* (saved search) bundles a set of analytic filters (free-text
search, connectors, categories, tags, MITRE techniques, threats, actors, ...)
under a unique name. These endpoints let a client find how many endpoints match
a package and list them.

``GET /api/saved-searches/``
    List hunting packages. **Only saved searches with "public" visibility are
    listed** (plus any created by the authenticated user's own account) —
    private searches owned by other users are not returned. Since the MCP
    connects as a dedicated service account that typically owns no searches,
    this effectively lists only public packages; to expose a private search,
    its owner must mark it public. Returns ``[{name, description, is_public}]``.
    Requires ``qm.view_savedsearch``.

``GET /api/saved-searches/endpoints/?name=<name>``
    Report the distinct endpoints matching a hunting package's filters. The
    package is identified by its ``name`` query parameter (names may contain
    spaces, so URL-encode it). Requires ``qm.view_endpoint``.

    The package's filters are resolved to the matching analytics (the same
    logic as the web UI), then the distinct endpoints across those analytics'
    runs are aggregated.

.. code-block:: bash

    curl -G https://deephunter.domain.tld/api/saved-searches/endpoints/ \
         --data-urlencode "name=Emotet hunting" \
         -H "Authorization: Token $TOKEN"

Response::

    {
        "name": "Emotet hunting",
        "analytics_count": 7,
        "endpoints_count": 3,
        "endpoints": [
            {"hostname": "WKS-001", "site": "HQ", "analytics_count": 4},
            {"hostname": "WKS-042", "site": "HQ", "analytics_count": 2},
            {"hostname": "SRV-DC1", "site": "DC", "analytics_count": 1}
        ]
    }

* ``analytics_count`` (top level) — number of analytics matching the package.
* ``endpoints_count`` — number of distinct endpoints (hostname/site pairs).
* ``endpoints[].analytics_count`` — how many of the matching analytics hit that
  endpoint (the list is ordered by this count descending, then hostname).

An unknown or non-visible package name returns ``404 Not Found``; omitting
``name`` returns ``400``.

Reference data (read-only)
--------------------------

To discover the valid natural-key values a client can reference, use the
read-only reference endpoints:

* ``GET /api/ref/connectors/``
* ``GET /api/ref/categories/``
* ``GET /api/ref/tags/``
* ``GET /api/ref/mitre-techniques/``
* ``GET /api/ref/threats/``
* ``GET /api/ref/actors/``
* ``GET /api/ref/target-os/``
* ``GET /api/ref/vulnerabilities/``

Examples
========

All requests send the token in the ``Authorization`` header. In the examples
below it is stored in a shell variable for brevity::

    TOKEN=9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b...

List available connectors
--------------------------

Discover the connector names you can reference when creating an analytic:

.. code-block:: bash

    curl https://deephunter.domain.tld/api/ref/connectors/ \
         -H "Authorization: Token $TOKEN"

Response::

    [
        {"name": "sentinelone", "description": "SentinelOne Deep Visibility"},
        {"name": "defender", "description": "Microsoft Defender for Endpoint"}
    ]

The other reference endpoints work the same way. For example, list categories::

    curl https://deephunter.domain.tld/api/ref/categories/ \
         -H "Authorization: Token $TOKEN"

Response::

    [
        {"name": "Execution", "short_name": "exec", "description": "..."},
        {"name": "Persistence", "short_name": "persist", "description": "..."}
    ]

or MITRE techniques (referenced by ``mitre_id``)::

    curl https://deephunter.domain.tld/api/ref/mitre-techniques/ \
         -H "Authorization: Token $TOKEN"

Response::

    [
        {"mitre_id": "T1059.001", "name": "PowerShell", "is_subtechnique": true},
        {"mitre_id": "T1218.011", "name": "Rundll32", "is_subtechnique": true}
    ]

List analytics
--------------

.. code-block:: bash

    curl https://deephunter.domain.tld/api/analytics/ \
         -H "Authorization: Token $TOKEN"

Returns a JSON array of analytics (archived ones excluded), each in the same
shape as a single retrieve (see below).

Optional query-string filters (combined with ``AND``), e.g. for hygiene
reviews:

* ``last_time_seen_before=YYYY-MM-DD`` — analytics whose last match is strictly
  before this date. Analytics that never matched are excluded (use
  ``never_matched``).
* ``never_matched=true|false`` — analytics that never matched / that matched at
  least once.
* ``min_distinct_endpoints=N`` — analytics that matched at least ``N`` distinct
  endpoints (hostnames) over the retention window.

.. code-block:: bash

    # Analytics that have not matched since November 1st
    curl "https://deephunter.domain.tld/api/analytics/?last_time_seen_before=2026-11-01" \
         -H "Authorization: Token $TOKEN"

An invalid filter value returns ``400 Bad Request``.

Read a single analytic
----------------------

Retrieve one analytic by its numeric ``id``:

.. code-block:: bash

    curl https://deephunter.domain.tld/api/analytics/42/ \
         -H "Authorization: Token $TOKEN"

Response (relations are returned as natural keys, not database IDs)::

    {
        "id": 42,
        "name": "Suspicious rundll32 network activity",
        "description": "Detects rundll32.exe making network connections.",
        "notes": "",
        "created_by": "svc-ai-assistant",
        "pub_date": "2026-08-03T09:15:00Z",
        "status": "PUB",
        "confidence": 2,
        "relevance": 3,
        "weighted_relevance": 6,
        "category": "Execution",
        "connector": "sentinelone",
        "query": "...",
        "columns": "...",
        "tags": ["network", "lolbin"],
        "mitre_techniques": ["T1218.011"],
        "threats": [],
        "actors": [],
        "target_os": ["Windows"],
        "vulnerabilities": [],
        "emulation_validation": "",
        "references": [
            "https://attack.mitre.org/techniques/T1218/011/"
        ],
        "create_rule": false,
        "run_daily": true,
        "run_daily_lock": false,
        "dynamic_query": false,
        "anomaly_threshold_count": null,
        "anomaly_threshold_endpoints": null,
        "expiration_date": null,
        "modified_at": "2026-12-07T16:12:45.123456+01:00",
        "modified_by": "svc-ai-assistant"
    }

A request for an unknown or archived ``id`` returns ``404 Not Found``.

Analytic run status
-------------------

When an analytic is created (or its query changes), DeepHunter runs its query
over the retention window as a background Celery task (``regenerate_stats``).
This endpoint lets a client poll that run to completion and, once complete,
read the analytic's match statistics: whether, when and how much it matched,
and how many distinct endpoints — a measure of the analytic's
prevalence/noisiness.

.. code-block:: bash

    curl https://deephunter.domain.tld/api/analytics/42/status/ \
         -H "Authorization: Token $TOKEN"

While the run is in progress (``state`` is ``running``)::

    {
        "id": 42,
        "name": "Suspicious rundll32 network activity",
        "state": "running",
        "progress": 63.3,
        "last_run_date": null,
        "distinct_endpoints": null,
        "last_time_seen": null,
        "first_time_seen": null,
        "total_hits": null,
        "days_with_hits": null,
        "stats_generated_at": null,
        "anomaly_flags": null
    }

Once the run has completed (``state`` is ``complete``)::

    {
        "id": 42,
        "name": "Suspicious rundll32 network activity",
        "state": "complete",
        "progress": 100.0,
        "last_run_date": "2026-08-17",
        "distinct_endpoints": 128,
        "last_time_seen": "2026-08-16",
        "first_time_seen": "2026-05-21",
        "total_hits": 9271,
        "days_with_hits": 37,
        "stats_generated_at": "2026-08-18T02:14:09.512301+02:00",
        "anomaly_flags": {
            "date": "2026-08-17",
            "hits_count": {"zscore": -0.42, "threshold": 2, "anomaly": false},
            "endpoints": {"zscore": null, "threshold": 2, "anomaly": false}
        }
    }

If the analytic has never been run, ``state`` is ``never_run`` and all the
stats fields are ``null``, except ``last_time_seen``, which may still be set
(e.g. if the stats were deleted after the last match).

Fields:

* ``state`` — ``running`` (a run is in progress), ``complete`` (a previous run
  finished and results are available), ``error`` (the analytic has a query
  error, set by the stats run or by a daily campaign: the stats stop at the
  failing day, so ``total_hits: 0`` does **not** mean "no match"), ``partial``
  (the last stats rebuild stopped before the end of the window without a query
  error, e.g. when the max hosts threshold was reached), or ``never_run`` (no
  snapshot exists).
* ``stopped_reason`` — ``null``, ``query_error``, ``max_hosts_threshold`` or
  ``stopped_early`` (``error`` and ``partial`` states).
* ``query_error``, ``query_error_message``, ``query_error_date`` — the query
  error of the analytic, as in the *query error* report of the web UI (e.g. a
  timeout message).
* ``progress`` — completion percentage ``0``–``100`` while ``running``,
  ``100`` once the run is over, ``null`` when ``never_run``.
* ``stats_days``, ``stats_first_date`` — number of days with stats (snapshots),
  and the first of them: compare with the retention window to spot gaps.
* ``last_run_date`` — detection date (day covered) of the most recent
  snapshot, or ``null``. This is **not** a match date: a snapshot is recorded
  for every day the analytic runs, even without hits, and a stats rebuild
  simulates all the daily runs of the retention window. Use
  ``last_time_seen`` for the last match.
* ``distinct_endpoints`` — number of distinct endpoints (hostnames) matched
  across all of the analytic's runs.
* ``last_time_seen`` — last day the analytic matched (the *last time seen*
  field of the web UI), or ``null`` if it never matched. Reset when the query
  changes.
* ``first_time_seen`` — first day with hits within the retention window.
* ``total_hits`` — total number of hits over the retention window.
* ``days_with_hits`` — number of days with at least one hit.
* ``stats_generated_at`` — when the latest snapshot was computed (end of the
  stats rebuild, or of the daily campaign).
* ``anomaly_flags`` — anomaly detection of the latest snapshot, for the hit
  count and the endpoint count: z-score (``null`` when it cannot be computed),
  the analytic's threshold, and whether the z-score exceeds it.

The stats fields are populated once the run is over (``complete``, ``error``
or ``partial``): while ``running``, the stats are being rebuilt and would be
partial.

Typical usage from a client that just created an analytic: poll this endpoint
(e.g. every few seconds) until ``state`` is no longer ``running``, then read
the stats. Only ``complete`` stats are a clean baseline.
Requires ``qm.view_analytic``.

When a regeneration is triggered, all existing stats of the analytic are
deleted first, so the run starts from a pristine state (the trend graph never
mixes old and recomputed stats). If the analytic's query is changed again while
a run is still in progress (e.g. through ``PATCH /api/analytics/<id>/``), the
running regeneration is cancelled and a new run starts from scratch with the
new query. ``progress`` therefore restarts from ``0``. Only one regeneration runs at a time for a given analytic, and renaming
an analytic during a run does not lose track of it.

Analytic statistics
-------------------

Per-day statistics of an analytic, one entry per snapshot (the data behind the
trend graph and anomaly detection of the web UI). ``start_date`` and
``end_date`` are optional and inclusive (detection dates); by default, the
whole retention window is returned.

.. code-block:: bash

    curl "https://deephunter.domain.tld/api/analytics/42/stats/?start_date=2026-12-04&end_date=2026-12-05" \
         -H "Authorization: Token $TOKEN"

Response::

    {
        "analytic_id": 42,
        "name": "Suspicious rundll32 network activity",
        "state": "complete",
        "start_date": "2026-12-04",
        "end_date": "2026-12-05",
        "days": [
            {"date": "2026-12-04", "hits": 9271, "endpoints": 21,
             "zscore_count": 3.4, "zscore_endpoints": 2.8,
             "anomaly_count": true, "anomaly_endpoints": true},
            {"date": "2026-12-05", "hits": 0, "endpoints": 0,
             "zscore_count": -0.3, "zscore_endpoints": -0.4,
             "anomaly_count": false, "anomaly_endpoints": false}
        ]
    }

Days without an entry are days the analytic did not run (e.g. ``run_daily``
unset or query error): they are not filled with zeros, so "not run" can be told
apart from "run, no hits". While ``state`` is ``running``, the stats are being
rebuilt and ``days`` is partial. Requires ``qm.view_analytic``.

Analytic endpoints
------------------

Endpoints matched by an analytic, with ``days_matched`` (number of days the
endpoint matched), ``first_seen`` and ``last_seen``. ``start_date`` and
``end_date`` are optional and inclusive (detection dates; whole retention
window by default). ``limit`` optionally caps the number of endpoints returned;
``endpoints_count`` is always the total, and ``truncated`` tells whether the
list was cut.

.. code-block:: bash

    curl "https://deephunter.domain.tld/api/analytics/42/endpoints/?limit=2" \
         -H "Authorization: Token $TOKEN"

Response::

    {
        "analytic_id": 42,
        "name": "Suspicious rundll32 network activity",
        "state": "complete",
        "start_date": null,
        "end_date": null,
        "endpoints_count": 21,
        "truncated": true,
        "endpoints": [
            {"hostname": "host01", "site": "Paris", "days_matched": 12,
             "first_seen": "2026-11-20", "last_seen": "2026-12-04"},
            {"hostname": "host02", "site": "Paris", "days_matched": 1,
             "first_seen": "2026-12-03", "last_seen": "2026-12-03"}
        ]
    }

Endpoints are ordered by ``days_matched`` (descending), then ``last_seen``
(descending), then hostname. DeepHunter does not store the number of hits per
endpoint (only the daily total, see `Analytic statistics`_). Requires
``qm.view_endpoint``.

Assess the coverage of a candidate
----------------------------------

``POST /api/coverage/assess/`` tells whether a candidate analytic (a query not
created yet, or an existing analytic) adds coverage to the existing analytics:
whether it duplicates, is contained in, contains or complements them, and how
well its MITRE techniques are already covered. It is designed to score the A
(Additive) gate of the ATHF GATES skill, and to check a candidate before
creating it.

**No query is run.** The assessment only uses the metadata of the existing
analytics (MITRE, threats, actors, target OS, connector, status, ``run_daily``,
expiration, confidence), their query text, and their stored statistics, which
tell whether each related analytic is actual, working coverage. The call is
synchronous, changes nothing, and requires ``qm.view_analytic``.

.. code-block:: bash

    curl -X POST https://deephunter.domain.tld/api/coverage/assess/ \
         -H "Authorization: Token $TOKEN" \
         -H "Content-Type: application/json" \
         -d '{
               "candidate_id": "linux-ad-attack-tooling-behavioral",
               "hunt_id": "H-0001",
               "connector": "sentinelone",
               "query": "endpoint.os = '\''linux'\'' and event.type = '\''Process Creation'\'' and tgt.process.name in ('\''secretsdump.py'\'', '\''getuserspns.py'\'')",
               "mitre_techniques": ["T1003.006", "T1558.003"],
               "target_os": ["Linux"],
               "threats": ["Impacket"]
             }'

Input fields:

.. list-table::
   :header-rows: 1
   :widths: 25 10 65

   * - Field
     - Required
     - Description
   * - ``connector``, ``query``
     - yes [1]_
     - Candidate logic, in the connector's query language
   * - ``mitre_techniques``
     - no
     - MITRE IDs. Strongly recommended: technique tiers and most related
       analytics come from them.
   * - ``target_os``, ``threats``, ``actors``
     - no
     - Names. Threats and actors also select related analytics; target OS is
       used for ``os_overlap``.
   * - ``analytic_id``
     - no [1]_
     - Assess an existing (non-archived) analytic against the others. It is
       excluded from the comparison (and from the technique tiers); its own
       standing and health are returned in ``assessed_analytic``.
   * - ``candidate_id``, ``hunt_id``
     - no
     - Caller references, echoed in the result
   * - ``window``
     - no
     - ``{"start", "end"}`` (``YYYY-MM-DD``, ISO datetimes accepted): period of
       the health statistics. Defaults to the retention window.
   * - ``options``
     - no
     - ``include_non_standing`` (default ``true``): also return related
       analytics that are not actual coverage. ``max_related`` (default 20,
       max 100): number of related analytics returned.

.. [1] Give either ``connector`` + ``query`` (plus the optional metadata), or
   ``analytic_id``, not both. Well-formed but unknown MITRE techniques, threats
   or actors are not rejected: they are reported in ``warnings``. Malformed
   MITRE IDs (not ``T1234`` or ``T1234.001``) and unknown connectors are
   rejected with a ``400`` error naming the invalid value (and, for a
   connector, the valid ones).

Response (abridged)::

    {
        "candidate_id": "linux-ad-attack-tooling-behavioral",
        "hunt_id": "H-0001",
        "analytic_id": null,
        "assessed_analytic": null,
        "assessed_at": "2026-12-09T10:00:00Z",
        "connector": "sentinelone",
        "query_language": "powerquery",
        "window": {"start": "2026-09-10", "end": "2026-12-08"},
        "scope": {"target_os": ["Linux"], "source": "candidate"},
        "technique_coverage": [
            {"technique": "T1003.006", "tier": "FRAGILE", "standing_analytics": 1,
             "strong_standing": 1, "weak_standing": 0, "analytics": [459],
             "weak_analytics": [], "noisy_analytics": [], "never_matched": 0,
             "by_status": {"PUB": 1}, "by_category": {"Detect": 1},
             "connectors": ["sentinelone"], "target_os": ["Linux"],
             "by_connector": {"sentinelone": {"tier": "FRAGILE", "standing_analytics": 1,
                                              "strong_standing": 1, "analytics": [459]}},
             "excluded_analytics": [{"id": 544, "reason": "os_mismatch", "target_os": ["Windows"]}],
             "per_os": [{"os": "Linux", "tier": "FRAGILE", "standing_analytics": 1, "...": "...",
                         "excluded_analytics": [{"id": 544, "reason": "os_mismatch",
                                                 "target_os": ["Windows"]}]}]},
            {"technique": "T1558.003", "tier": "BLIND", "standing_analytics": 0,
             "strong_standing": 0, "weak_standing": 0, "analytics": [],
             "weak_analytics": [], "noisy_analytics": [], "never_matched": 0,
             "by_status": {}, "by_category": {}, "connectors": [], "target_os": [],
             "by_connector": {}, "excluded_analytics": [], "per_os": [{"os": "Linux", "tier": "BLIND", "...": "..."}]}
        ],
        "related_total": 1,
        "related_truncated": false,
        "related_analytics": [
            {
                "id": 459, "name": "impacket_secretsdump_module_load", "status": "PUB",
                "category": "Detect", "connector": "sentinelone", "run_daily": true,
                "expiration_date": null, "standing": true, "confidence": 3,
                "matched_on": ["mitre:T1003.006", "threat:Impacket"],
                "same_connector": true, "os_overlap": false,
                "logic": {"type": "complementary", "method": "predicate", "similarity": 0.12,
                          "reasoning": "Distinct detection logic: 1 of 8 conditions shared."},
                "weak_reasons": [], "coverage": "strong", "not_standing_reasons": [],
                "health": {"last_time_seen": "2026-12-02", "window_hits": 3, "days_with_hits": 2,
                           "distinct_endpoints": 2, "avg_daily_endpoints": 0.1,
                           "stats_days_in_window": 90, "query_error": false, "maxhosts_count": 0}
            }
        ],
        "summary": {
            "duplicates": [], "contained_in": [], "contains": [], "unassessed": [],
            "suggested_a": "PASS", "suggested_action": "create",
            "rationale": "T1003.006 FRAGILE on Linux (1 standing analytic(s), 1 strong; excluded (other OS): #544); T1558.003 BLIND on Linux (no standing analytic); no duplicate or containment found among existing analytics; based on metadata and query comparison only (no query was run)."
        },
        "warnings": []
    }

Technique coverage
~~~~~~~~~~~~~~~~~~

For each candidate technique, the *standing* analytics mapped to that exact
technique are counted. An analytic is **standing** when it is actual coverage:
not archived, ``run_daily`` set, not expired, and without a query error (else
``not_standing_reasons`` lists ``query_error``, ``run_daily_unset``,
``expired``).

Standing analytics are graded (``coverage``, with ``weak_reasons``):

* ``strong``: published (``PUB``), not in a weak category, and not noisy.
* ``weak``: ``DRAFT``, ``REVIEW`` or ``PENDING``; category ``Triage``,
  ``Threat Hunting`` or ``Manual Threat Hunting``; noisy: max hosts threshold
  reached 3 times or more (``maxhosts_count``), or 100 endpoints or more
  matched per day on average over the window; mapped to more than 5 distinct
  parent MITRE techniques (``broad_mitre_mapping``); or without target OS when
  the tiers are scoped to an OS (``target_os:unknown``).

  The breadth counts parent techniques: the ``.NNN`` suffix of each
  sub-technique is stripped and duplicates are removed, so a parent and its
  sub-techniques (e.g. ``T1552``, ``T1552.001``, ``T1552.004``) count once. An
  analytic mapping 7 entries over 5 parents is not broad. The weak reason gives
  the parent count, followed by the entry count when they differ, e.g.
  ``broad_mitre_mapping:6 (9 entries)``.

Tiers:

* ``BLIND``: no standing analytic.
* ``FRAGILE``: standing analytics, but fewer than two strong ones, or only
  ``Low`` confidence strong ones.
* ``SOLID``: at least two strong standing analytics, at least one of
  ``Medium`` confidence or higher.

**Platform scope.** The question is whether the technique is covered *where the
candidate would run*, so the tiers are scoped to its OSes (``scope``):

* ``source``: ``candidate`` (its ``target_os``), ``assessed_analytic`` (the
  target OS of ``analytic_id``), ``inferred`` (from an ``endpoint.os`` /
  ``OSPlatform`` condition of a pure AND query, with a warning) or ``all`` (no
  OS known: tiers across all platforms, with a warning).
* Analytics targeting other OSes only are not counted: they are listed in
  ``excluded_analytics`` (``reason``: ``os_mismatch``). Analytics without
  target OS may apply: they are counted, but as weak coverage
  (``target_os:unknown``).
* With several OSes, ``per_os`` gives the coverage of each one (with its own
  ``excluded_analytics``), and ``tier`` is the weakest: a candidate covering
  two platforms adds coverage unless both are covered. The counts and
  ``analytics`` are over the analytics counted for at least one OS.
* Connectors are not filtered (an analytic in another EDR on the same hosts is
  real coverage); ``by_connector`` gives the tier per connector, to see whether
  the coverage only exists in another tool.

``summary.suggested_a`` and the rationale use the scoped tiers (e.g.
``T1558.003 BLIND on Windows (no standing analytic; excluded (other OS):
#780)``).

Each entry also gives ``strong_standing`` / ``weak_standing``,
``weak_analytics``, ``noisy_analytics``, ``never_matched`` (standing analytics
without a *last time seen*), ``by_status`` and ``by_category``.

With ``analytic_id``, the tiers are computed without the assessed analytic, and
``assessed_analytic`` gives its own ``standing``, ``not_standing_reasons``,
``coverage`` and ``health``. A query error of the assessed analytic is reported
in ``warnings``, and the rationale tells, for each of its techniques, whether
it is standing coverage itself.

Related analytics
~~~~~~~~~~~~~~~~~

Non-archived analytics are related to the candidate when they share
(``matched_on``):

* ``mitre:<id>``: the same technique, its parent or its sub-techniques (not
  sibling sub-techniques).
* ``threat:<name>`` / ``actor:<name>``.
* ``query_value:<value>``: distinctive literals of the candidate's query (e.g.
  a process name or a domain), i.e. values found in few analytics. At least two
  shared values are needed, or one value found in at most 3 analytics. Values
  of common fields (OS, event type, data source, ...) are ignored, and regex
  escapes (``\b``, ``\s``, ...) are removed from regex values. A file name
  also matches its stem (``secretsdump.py`` matches ``secretsdump``; both count
  as one value). When both analytics have target OSes and none overlap
  (``os_overlap: false``), plain words (e.g. ``security``, from a path) don't
  count: only values such as file names, domains or hashes do. This finds
  analytics with a missing or wrong MITRE mapping, including in another query
  language.
* ``query_logic``: their logic is a duplicate of the candidate, or contains or
  is contained in it, whatever their metadata.

They are ordered by logic type (``duplicate`` first), then analytics related
through MITRE, threats or actors before those related through query values
only, then standing first. ``related_total`` is the number before
``max_related`` is applied, and ``related_truncated`` tells whether the list was
cut (ask for more with ``max_related``). ``health``
comes from the stored statistics over ``window``; ``stats_days_in_window`` tells
how many days have statistics, so that an analytic without statistics is not
mistaken for one that never matches.

Logic comparison
~~~~~~~~~~~~~~~~

The query text is compared, never run, for SentinelOne PowerQuery and KQL
(Microsoft Defender, Microsoft Sentinel). Other connectors are compared as
normalized text, with the same connector only. Only the filter part counts:
display stages (``| columns``, ``| project``, ``| sort``, ...) are ignored. The
query is read as conditions (``field operator value``) joined by
``and``/``or``/``not`` (``!(...)`` in PowerQuery); in PowerQuery, conditions
separated by spaces only are joined by an implicit ``and``. Values are only
lowercased for case-insensitive operators (e.g. ``contains:anycase``,
``in:anycase``).

``logic.type``, from the candidate's point of view:

* ``duplicate``: same conditions, in any order or form (``method``: ``exact``
  or ``predicate``). Never decided from a similarity score.
* ``contained_in``: the existing analytic has a subset of the candidate's
  conditions (or a broader ``in`` / ``contains`` list): it already matches
  everything the candidate matches.
* ``contains``: the reverse; the candidate is broader.
* ``complementary``: anything else, with a ``similarity`` (share of conditions).
* ``unassessed``: containment not assessed. Either different query languages
  (``method``: ``null``, no score), or one of the queries could not be read as
  conditions and was compared as text only (``method``: ``similarity``, with a
  text similarity). Identical texts are still a ``duplicate``.

Containment is only claimed for queries that are pure ANDs of conditions, on the
same connector, without processing stages (``| group``, ``| summarize``,
``let``, ``join``, ...).

Suggested A gate
~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 60 15 25

   * - Condition (first match)
     - ``suggested_a``
     - ``suggested_action``
   * - A standing analytic is a ``duplicate``
     - ``FAIL``
     - ``drop``
   * - The candidate is ``contained_in`` a standing analytic
     - ``FAIL``
     - ``merge_into:<id>``
   * - Same, but the analytic isn't standing (pending, not run daily, expired,
       query error)
     - ``PARTIAL``
     - ``update:<id>`` (fix or reactivate it)
   * - The candidate ``contains`` a standing analytic
     - ``PASS``
     - ``update:<id>`` (extend it, or retire the narrower rule)
   * - A ``SOLID`` technique and a standing ``complementary`` analytic with a
       similarity of 0.6 or more
     - ``PARTIAL``
     - ``create``
   * - Otherwise
     - ``PASS``
     - ``create``

With ``analytic_id``, ``create`` is replaced by ``keep``, or by ``fix:<id>``
when the assessed analytic has a query error. ``drop`` then means retiring the
assessed analytic.

``FAIL`` is only given on exact or structural evidence, so it is reliable.
``PASS`` is weaker: an analytic detecting the same behavior with other fields or
values, in another query language, or in a query that could not be read as
conditions, can be missed. ``summary.unassessed`` and the rationale list the
``unassessed`` analytics (other query language, or compared as text only) and
those related through query values only, which should be checked before relying
on a ``PASS``. Health comes from the stored statistics of the daily campaigns
(and stats rebuilds), not from live data: the default window ends yesterday. Thresholds and the connector
query languages can be changed with the ``COVERAGE_ASSESSMENT`` setting.

Create an analytic (minimal)
----------------------------

Only three fields are required: ``name``, ``connector``, and ``query``. Every
other field falls back to its default (``status`` → ``DRAFT``, ``confidence``
→ ``1``, ``relevance`` → ``1``, ``run_daily`` → ``true``, and so on):

.. code-block:: bash

    curl -X POST https://deephunter.domain.tld/api/analytics/ \
         -H "Authorization: Token $TOKEN" \
         -H "Content-Type: application/json" \
         -d '{
               "name": "Suspicious rundll32 network activity",
               "connector": "sentinelone",
               "query": "..."
             }'

Create an analytic (full)
-------------------------

The same request with every writable field populated (descriptive, scoring,
relation, behaviour and anomaly-threshold fields):

.. code-block:: bash

    curl -X POST https://deephunter.domain.tld/api/analytics/ \
         -H "Authorization: Token $TOKEN" \
         -H "Content-Type: application/json" \
         -d '{
               "name": "Suspicious rundll32 network activity",
               "description": "Detects rundll32.exe making network connections.",
               "notes": "Investigate the parent process and destination host.",
               "connector": "sentinelone",
               "query": "...",
               "columns": "| columns event.time, endpoint.name, src.process.cmdline",
               "status": "DRAFT",
               "confidence": 2,
               "relevance": 3,
               "category": "Execution",
               "tags": ["network", "lolbin"],
               "mitre_techniques": ["T1218.011"],
               "threats": [],
               "actors": [],
               "target_os": ["Windows"],
               "vulnerabilities": [],
               "emulation_validation": "Run rundll32 with a URL argument.",
               "references": [
                 "https://attack.mitre.org/techniques/T1218/011/",
                 "https://lolbas-project.github.io/lolbas/Binaries/Rundll32/"
               ],
               "create_rule": false,
               "run_daily": true,
               "run_daily_lock": false,
               "dynamic_query": false,
               "anomaly_threshold_count": 2,
               "anomaly_threshold_endpoints": 2,
               "expiration_date": "2026-12-31"
             }'

In both cases the response is ``201 Created`` with the full analytic (same
shape as the retrieve example above), including the server-assigned ``id``,
``created_by``, ``pub_date``, and ``weighted_relevance``.

.. note::

   Every field other than ``name``, ``connector`` and ``query`` is optional and
   falls back to its default. Relations (``category``, ``tags``,
   ``mitre_techniques``, ``threats``, ``actors``, ``target_os``,
   ``vulnerabilities``) are referenced by natural key and — with the exception
   of ``tags`` when created through the MCP server (see below) — must already
   exist, otherwise the request returns a ``400`` validation error. To create a
   missing tag through the REST API, ``POST`` it to ``/api/tags/`` first.

Update an analytic
------------------

Send only the fields to change with ``PATCH``; every other field keeps its
current value:

.. code-block:: bash

    curl -X PATCH https://deephunter.domain.tld/api/analytics/42/ \
         -H "Authorization: Token $TOKEN" \
         -H "Content-Type: application/json" \
         -d '{
               "query": "...",
               "confidence": 3,
               "tags": ["network", "lolbin", "rundll32"]
             }'

The response is ``200 OK`` with the full updated analytic (same shape as the
retrieve example above).

Rules:

* **Permissions.** The token's user needs ``qm.change_analytic``, otherwise the
  request returns ``403 Forbidden``. If the update changes ``status``, the user
  also needs ``qm.change_analytic_status`` (``403`` otherwise). Sending the
  current status unchanged does not require it.
* **Status workflow.** A status change must be allowed by the same workflow as
  the web UI edit form (e.g. ``DRAFT`` → ``PUB`` / ``ARCH``; an analytic in
  ``REVIEW`` cannot change status through an edit). A disallowed transition
  returns a ``400`` validation error listing the allowed statuses.
* **List relations are replaced**, not merged: ``tags``, ``mitre_techniques``,
  ``threats``, ``actors``, ``target_os`` and ``vulnerabilities`` are set to
  exactly the list sent (``[]`` clears it). Referenced objects must already
  exist, as for creation.
* ``id``, ``created_by``, ``pub_date`` and ``weighted_relevance`` are read-only
  and cannot be modified.
* **Expiration date.** An ``expiration_date`` in the past is rejected, and an
  expired analytic cannot be restored to ``DRAFT`` / ``PUB`` / ``REVIEW``
  until its ``expiration_date`` is updated (see
  `Scheduling and expiration`_).
* Saving goes through the same model logic as the web UI: changing the
  ``query`` resets the analytic's error flag, triggers the optional remote
  rule sync, and regenerates its stats (poll `Analytic run status`_), and a
  ``PENDING`` analytic whose query changes moves back to ``DRAFT``.
