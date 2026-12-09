"""
REST API views for DeepHunter.

Exposes a programmatic interface to create and read threat-hunting analytics,
intended for use by external clients such as an AI assistant running on a
separate server.

Authentication uses django-rest-knox token auth. Tokens are issued out-of-band
with the `create_api_token` management command (there is no password login
endpoint, as users authenticate through an external provider such as PingID and
have no local password). Send the token as:

    Authorization: Token <token>

Authorization reuses Django's per-model permissions: the authenticated user
must hold 'qm.view_analytic' to read, 'qm.add_analytic' to create and
'qm.change_analytic' to update (see StrictDjangoModelPermissions below).
Changing an analytic's status additionally requires 'qm.change_analytic_status'.
"""
from datetime import date, timedelta

from django.conf import settings
from django.db.models import Count, Max, Min, OuterRef, Q, Subquery, Sum
from django.http import QueryDict
from django.shortcuts import get_object_or_404
from django.utils import timezone

from rest_framework import generics, permissions, status, viewsets
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from connectors.models import Connector
from .models import (
    Analytic, Category, Tag, MitreTechnique, ThreatName, ThreatActor,
    TargetOs, Vulnerability, Snapshot, Endpoint, TasksStatus, SavedSearch,
)
from .serializers import (
    AnalyticSerializer, ConnectorSerializer, CategorySerializer, TagSerializer,
    MitreTechniqueSerializer, ThreatNameSerializer, ThreatActorSerializer,
    TargetOsSerializer, VulnerabilitySerializer, SavedSearchSerializer,
    CoverageAssessmentInputSerializer,
)


class StrictDjangoModelPermissions(permissions.DjangoModelPermissions):
    """
    Like DjangoModelPermissions, but also requires the 'view' permission for
    read (GET/HEAD/OPTIONS) requests. Stock DjangoModelPermissions allows any
    authenticated user to read; for a security tool we require an explicit
    'qm.view_analytic' permission so read access is opt-in per user.
    """
    perms_map = dict(permissions.DjangoModelPermissions.perms_map)
    perms_map['GET'] = ['%(app_label)s.view_%(model_name)s']
    perms_map['HEAD'] = ['%(app_label)s.view_%(model_name)s']
    perms_map['OPTIONS'] = ['%(app_label)s.view_%(model_name)s']


# --- Helpers ---------------------------------------------------------------

# Value stored in Snapshot.zscore_* when the z-score could not be computed
# (NaN, e.g. all values identical). See regenerate_stats() in qm/tasks.py.
ZSCORE_UNDEFINED = -9999


def _parse_date_param(request, name):
    """Return the ``name`` query parameter as a date (YYYY-MM-DD), or None if absent."""
    value = request.query_params.get(name)
    if value in (None, ''):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValidationError({name: f"Invalid date '{value}'. Expected format: YYYY-MM-DD."})


def _parse_date_range(request):
    """Return the (start_date, end_date) query parameters, validated (both optional, inclusive)."""
    start_date = _parse_date_param(request, 'start_date')
    end_date = _parse_date_param(request, 'end_date')
    if start_date and end_date and start_date > end_date:
        raise ValidationError({'start_date': 'start_date must be earlier than or equal to end_date.'})
    return start_date, end_date


def _parse_bool_param(request, name):
    """Return the ``name`` query parameter as a boolean, or None if absent."""
    value = request.query_params.get(name)
    if value in (None, ''):
        return None
    if value.lower() in ('true', '1', 'yes'):
        return True
    if value.lower() in ('false', '0', 'no'):
        return False
    raise ValidationError({name: f"Invalid boolean '{value}'. Expected 'true' or 'false'."})


def _parse_int_param(request, name, min_value=0):
    """Return the ``name`` query parameter as an integer (>= min_value), or None if absent."""
    value = request.query_params.get(name)
    if value in (None, ''):
        return None
    try:
        value = int(value)
    except ValueError:
        raise ValidationError({name: f"Invalid integer '{value}'."})
    if value < min_value:
        raise ValidationError({name: f"Must be greater than or equal to {min_value}."})
    return value


def _run_state(analytic):
    """
    Return the stats run state of an analytic: 'running' (a regenerate_stats
    task is in progress), 'never_run' (no snapshot) or 'complete'.

    A TasksStatus row keyed on the analytic name means a run is in progress; it
    is deleted by regenerate_stats() once the run completes. While running, the
    analytic's snapshots are being rebuilt, so its stats are partial.
    """
    if TasksStatus.objects.filter(taskname=analytic.name).exists():
        return 'running'
    if not Snapshot.objects.filter(analytic=analytic).exists():
        return 'never_run'
    return 'complete'


def _zscore(value):
    """Map the 'undefined' z-score sentinel to None."""
    return None if value == ZSCORE_UNDEFINED else value


def _with_audit_fields(queryset):
    """
    Annotate analytics with the date and author of their latest change, taken
    from django-simple-history (read by AnalyticSerializer as modified_at /
    modified_by). Done in SQL to avoid one history query per analytic in lists.
    """
    latest_history = (
        Analytic.history.model.objects
        .filter(id=OuterRef('pk'))
        .order_by('-history_date', '-history_id')
    )
    return queryset.annotate(
        _modified_at=Subquery(latest_history.values('history_date')[:1]),
        _modified_by=Subquery(latest_history.values('history_user__username')[:1]),
    )


class AnalyticListCreateView(generics.ListCreateAPIView):
    """
    GET  /api/analytics/       List analytics (archived ones are excluded).
    POST /api/analytics/       Create a new analytic.

    Creation mirrors the web UI: created_by is set to the authenticated user,
    only DRAFT/PUB status is accepted, and the model's save()/signals handle
    AnalyticMeta creation, optional remote rule sync, and stats regeneration.

    FR #374 - Optional filters on the list (query-string parameters):
      - ``last_time_seen_before=YYYY-MM-DD``: analytics whose last match is
        strictly before this date (analytics that never matched are excluded;
        use ``never_matched`` for those).
      - ``never_matched=true|false``: analytics that never matched (no
        last_time_seen) / that matched at least once.
      - ``min_distinct_endpoints=N``: analytics that matched at least N
        distinct endpoints (hostnames) over the retention window.
    """
    queryset = Analytic.objects.exclude(status='ARCH').order_by('name')
    serializer_class = AnalyticSerializer
    permission_classes = [StrictDjangoModelPermissions]

    def get_queryset(self):
        queryset = super().get_queryset()
        # Only annotate and filter on reads: a POST response is serialized
        # from the new instance (audit fields read from its history).
        if self.request.method != 'GET':
            return queryset
        queryset = _with_audit_fields(queryset)

        last_time_seen_before = _parse_date_param(self.request, 'last_time_seen_before')
        if last_time_seen_before is not None:
            queryset = queryset.filter(analyticmeta__last_time_seen__lt=last_time_seen_before)

        never_matched = _parse_bool_param(self.request, 'never_matched')
        if never_matched is not None:
            queryset = queryset.filter(analyticmeta__last_time_seen__isnull=never_matched)

        min_distinct_endpoints = _parse_int_param(self.request, 'min_distinct_endpoints')
        if min_distinct_endpoints is not None:
            # Same computation as distinct_endpoints in the status endpoint
            queryset = queryset.annotate(
                _distinct_endpoints=Count('snapshot__endpoint__hostname', distinct=True)
            ).filter(_distinct_endpoints__gte=min_distinct_endpoints)

        return queryset

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user)


class AnalyticRetrieveUpdateView(generics.RetrieveUpdateAPIView):
    """
    GET   /api/analytics/<id>/   Retrieve a single analytic.
    PATCH /api/analytics/<id>/   Partially update an analytic (only the fields sent).
    PUT   /api/analytics/<id>/   Fully update an analytic.

    Updating requires 'qm.change_analytic' (enforced by
    StrictDjangoModelPermissions for PUT/PATCH), like the web UI edit form.
    Changing the status additionally requires 'qm.change_analytic_status' and
    must follow the status workflow (see AnalyticSerializer.validate_status).
    created_by and pub_date are never modified. Saving goes through the model's
    save()/signals, so a query change triggers the same side effects as the web
    UI (remote rule sync, stats regeneration).

    Archived analytics are not exposed (404), like in the list endpoint.
    """
    queryset = Analytic.objects.exclude(status='ARCH')
    serializer_class = AnalyticSerializer
    permission_classes = [StrictDjangoModelPermissions]

    def get_queryset(self):
        queryset = super().get_queryset()
        # Only annotate on reads: after an update, the annotation would hold the
        # pre-update values, so the serializer reads the history instead.
        if self.request.method == 'GET':
            queryset = _with_audit_fields(queryset)
        return queryset


class AnalyticRunStatusView(APIView):
    """
    GET /api/analytics/<id>/status/

    Report the completion status of an analytic's stats run and, once the run
    has completed, its match statistics over the retention window.

    DeepHunter runs an analytic's query over the retention window as a Celery
    task (``regenerate_stats``), which is triggered automatically when an
    analytic is created or its query changes (including via ``POST
    /api/analytics/``). While that task runs, a ``TasksStatus`` row exists whose
    ``progress`` climbs from 0 to 100; the row is deleted on completion. A
    programmatic client (e.g. the AI assistant) can therefore create an analytic
    and poll this endpoint until it reports ``complete`` to learn how prevalent
    the analytic is (its distinct-endpoint count).

    Response fields:
      - ``state``: one of ``running`` | ``complete`` | ``error`` | ``partial`` |
        ``never_run``. ``error``: the analytic has a query error (set by the
        stats run or by a daily campaign): its stats stop at the failing day
        and are incomplete. ``partial``: the last stats rebuild stopped before
        the end of the window without a query error (e.g. the max hosts
        threshold was reached). ``complete``, ``error`` and ``partial`` all
        mean the run is over (stop polling).
      - ``progress``: percentage 0-100 while ``running``; 100 when the run is
        over; null when ``never_run``.
      - ``stopped_reason``: null, ``query_error``, ``max_hosts_threshold`` or
        ``stopped_early`` (``error`` / ``partial`` states).
      - ``query_error``, ``query_error_message``, ``query_error_date``: the
        query error of the analytic (as in the "query error" report of the UI).
      - ``stats_days``: number of days with stats (snapshots) stored;
        ``stats_first_date``: first of them.
      - ``last_run_date``: detection date (day covered) of the most recent
        snapshot, or null. This is NOT a match date: a snapshot is recorded for
        every day the analytic runs, even with no hits.
      - ``distinct_endpoints``: number of distinct endpoints (hostnames) matched
        across all of the analytic's runs.
      - FR #374 - ``last_time_seen``: last day the analytic matched (the "last
        time seen" field of the UI). Also returned when ``never_run`` (e.g.
        stats deleted after the last match).
      - FR #374 - ``first_time_seen``: first day with hits in the retention window.
      - FR #374 - ``total_hits``: total number of hits over the retention window.
      - FR #374 - ``days_with_hits``: number of days with at least one hit.
      - FR #374 - ``stats_generated_at``: when the latest snapshot was
        computed (end of the stats rebuild or of the daily campaign).
      - FR #374 - ``anomaly_flags``: z-score and anomaly flag of the latest
        snapshot, for the hit count and the endpoint count.

    Stats fields are populated once the run is over (``complete``, ``error``
    or ``partial``; null while ``running``, as the stats are being rebuilt, or
    when ``never_run``).

    Read access requires the ``qm.view_analytic`` permission, like the other
    read endpoints.
    """
    # DjangoModelPermissions resolves the required permission from this queryset,
    # so a GET here maps to 'qm.view_analytic'.
    queryset = Analytic.objects.exclude(status='ARCH')
    permission_classes = [StrictDjangoModelPermissions]

    def get(self, request, pk):
        analytic = get_object_or_404(self.queryset.select_related('analyticmeta'), pk=pk)

        response = {
            'id': analytic.id,
            'name': analytic.name,
            'state': None,
            'progress': None,
            'stopped_reason': None,
            'query_error': False,
            'query_error_message': '',
            'query_error_date': None,
            'last_run_date': None,
            'stats_days': None,
            'stats_first_date': None,
            'distinct_endpoints': None,
            'last_time_seen': None,
            'first_time_seen': None,
            'total_hits': None,
            'days_with_hits': None,
            'stats_generated_at': None,
            'anomaly_flags': None,
        }

        # A TasksStatus row keyed on the analytic name means a run is in
        # progress; it is deleted by regenerate_stats() once the run completes.
        task = TasksStatus.objects.filter(taskname=analytic.name).first()
        if task is not None:
            response.update(state='running', progress=round(task.progress, 1))
            return Response(response)

        # last_time_seen is kept in AnalyticMeta (same field as the UI)
        meta = analytic.analyticmeta
        response.update(
            last_time_seen=meta.last_time_seen,
            query_error=meta.query_error,
            query_error_message=meta.query_error_message,
            query_error_date=meta.query_error_date,
        )

        # No task row: the run is not in progress. If there is no snapshot at
        # all, the analytic has never been run.
        snapshots = Snapshot.objects.filter(analytic=analytic)
        last_snapshot = snapshots.select_related('campaign').order_by('-date', '-id').first()
        if last_snapshot is None:
            response['state'] = 'never_run'
            return Response(response)

        # Completed run: count distinct endpoints (hostnames) across all of the
        # analytic's snapshots (same computation as the web trend view).
        distinct_endpoints = (
            Endpoint.objects
            .filter(snapshot__analytic=analytic)
            .values('hostname')
            .distinct()
            .count()
        )
        hits = snapshots.filter(hits_count__gt=0).aggregate(
            first_time_seen=Min('date'),
            total_hits=Sum('hits_count'),
            days_with_hits=Count('date', distinct=True),
        )
        campaign = last_snapshot.campaign
        # A run can end before the last day of the window: on a query error
        # (the connector returns an error), or when the max hosts threshold is
        # reached. regenerate_stats then closes its campaign early, so its last
        # snapshot is older than the day before the campaign started.
        state, stopped_reason = 'complete', None
        # Snapshot dates are local dates: compare with the local start date
        started = campaign.date_start
        if timezone.is_aware(started):
            started = timezone.localtime(started)
        rebuild_stopped_early = (
            campaign.name.startswith('regenerate_stats_')
            and last_snapshot.date < started.date() - timedelta(days=1)
        )
        if meta.query_error:
            state, stopped_reason = 'error', 'query_error'
        elif rebuild_stopped_early:
            state = 'partial'
            threshold = getattr(settings, 'ON_MAXHOSTS_REACHED', {}).get('THRESHOLD')
            stopped_reason = ('max_hosts_threshold' if threshold and meta.maxhosts_count >= threshold
                              else 'stopped_early')
        response.update(
            state=state,
            stopped_reason=stopped_reason,
            stats_days=snapshots.count(),
            stats_first_date=snapshots.aggregate(first=Min('date'))['first'],
            progress=100.0,
            last_run_date=last_snapshot.date,
            distinct_endpoints=distinct_endpoints,
            first_time_seen=hits['first_time_seen'],
            total_hits=hits['total_hits'] or 0,
            days_with_hits=hits['days_with_hits'],
            # date_end is not set yet while the daily campaign is still running
            stats_generated_at=campaign.date_end or campaign.date_start,
            anomaly_flags={
                'date': last_snapshot.date,
                'hits_count': {
                    'zscore': _zscore(last_snapshot.zscore_count),
                    'threshold': analytic.anomaly_threshold_count,
                    'anomaly': last_snapshot.anomaly_alert_count,
                },
                'endpoints': {
                    'zscore': _zscore(last_snapshot.zscore_endpoints),
                    'threshold': analytic.anomaly_threshold_endpoints,
                    'anomaly': last_snapshot.anomaly_alert_endpoints,
                },
            },
        )
        return Response(response)


class AnalyticStatsView(APIView):
    """
    GET /api/analytics/<id>/stats/?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD

    FR #374 - Per-day statistics of an analytic (one entry per snapshot), as
    used by the trend graph and the anomaly detection of the web UI.

    ``start_date`` and ``end_date`` are optional and inclusive (detection
    dates). By default, all stored snapshots are returned, i.e. the whole
    retention window.

    Days without an entry are days the analytic did not run (e.g. run_daily
    unset, query error, or before its creation): they are NOT filled with
    zeros, so that "not run" can be told apart from "run, no hits".

    Response fields:
      - ``analytic_id``, ``name``.
      - ``state``: ``running`` | ``complete`` | ``never_run``. While
        ``running``, the stats are being rebuilt and ``days`` is partial.
      - ``start_date``, ``end_date``: the requested range (null if not set).
      - ``days``: list of ``{date, hits, endpoints, zscore_count,
        zscore_endpoints, anomaly_count, anomaly_endpoints}``, ordered by date.
        ``zscore_*`` is null when it could not be computed.

    Requires the ``qm.view_analytic`` permission.
    """
    queryset = Analytic.objects.exclude(status='ARCH')
    permission_classes = [StrictDjangoModelPermissions]

    def get(self, request, pk):
        analytic = get_object_or_404(self.queryset, pk=pk)
        start_date, end_date = _parse_date_range(request)

        snapshots = Snapshot.objects.filter(analytic=analytic)
        if start_date:
            snapshots = snapshots.filter(date__gte=start_date)
        if end_date:
            snapshots = snapshots.filter(date__lte=end_date)

        days = [
            {
                'date': s.date,
                'hits': s.hits_count,
                'endpoints': s.hits_endpoints,
                'zscore_count': _zscore(s.zscore_count),
                'zscore_endpoints': _zscore(s.zscore_endpoints),
                'anomaly_count': s.anomaly_alert_count,
                'anomaly_endpoints': s.anomaly_alert_endpoints,
            }
            for s in snapshots.order_by('date', 'id')
        ]

        return Response({
            'analytic_id': analytic.id,
            'name': analytic.name,
            'state': _run_state(analytic),
            'start_date': start_date,
            'end_date': end_date,
            'days': days,
        })


class AnalyticEndpointsView(APIView):
    """
    GET /api/analytics/<id>/endpoints/?start_date=&end_date=&limit=

    FR #374 - Endpoints matched by an analytic, with the number of days each
    endpoint matched.

    ``start_date`` and ``end_date`` are optional and inclusive (detection
    dates); by default, the whole retention window. ``limit`` optionally caps
    the number of endpoints returned (``endpoints_count`` is always the total).

    The number of hits per endpoint is not stored by DeepHunter (only the total
    per day is, see the stats endpoint), so endpoints are ranked by the number
    of days they matched.

    Response fields:
      - ``analytic_id``, ``name``.
      - ``state``: ``running`` | ``complete`` | ``never_run``. While
        ``running``, the stats are being rebuilt and the list is partial.
      - ``start_date``, ``end_date``: the requested range (null if not set).
      - ``endpoints_count``: number of distinct endpoints (hostname/site pairs).
      - ``truncated``: true if ``limit`` cut the list.
      - ``endpoints``: list of ``{hostname, site, days_matched, first_seen,
        last_seen}``, ordered by ``days_matched`` descending, then
        ``last_seen`` descending, then hostname.

    Requires 'qm.view_endpoint' (matching the web endpoints report).
    """
    # DjangoModelPermissions resolves the required perm from this model, so a
    # GET here maps to 'qm.view_endpoint'.
    queryset = Endpoint.objects.all()
    permission_classes = [StrictDjangoModelPermissions]

    def get(self, request, pk):
        analytic = get_object_or_404(Analytic.objects.exclude(status='ARCH'), pk=pk)
        start_date, end_date = _parse_date_range(request)
        limit = _parse_int_param(request, 'limit', min_value=1)

        endpoints = Endpoint.objects.filter(snapshot__analytic=analytic)
        if start_date:
            endpoints = endpoints.filter(snapshot__date__gte=start_date)
        if end_date:
            endpoints = endpoints.filter(snapshot__date__lte=end_date)
        endpoints = list(
            endpoints
            .values('hostname', 'site')
            .annotate(
                days_matched=Count('snapshot__date', distinct=True),
                first_seen=Min('snapshot__date'),
                last_seen=Max('snapshot__date'),
            )
            .order_by('-days_matched', '-last_seen', 'hostname')
        )

        endpoints_count = len(endpoints)
        if limit is not None:
            endpoints = endpoints[:limit]

        return Response({
            'analytic_id': analytic.id,
            'name': analytic.name,
            'state': _run_state(analytic),
            'start_date': start_date,
            'end_date': end_date,
            'endpoints_count': endpoints_count,
            'truncated': len(endpoints) < endpoints_count,
            'endpoints': endpoints,
        })


class CoverageAssessPermission(permissions.BasePermission):
    """
    FR #375 - The coverage assessment only reads analytics and their stats, so
    it requires 'qm.view_analytic', even though it is a POST (with
    StrictDjangoModelPermissions, a POST would require 'qm.add_analytic').
    """
    def has_permission(self, request, view):
        user = request.user
        return bool(user and user.is_authenticated and user.has_perm('qm.view_analytic'))


class CoverageAssessView(APIView):
    """
    POST /api/coverage/assess/

    FR #375 - Assess the coverage of a candidate analytic against the existing
    analytics: technique coverage tiers, related analytics (with the logic
    comparison and their health) and a suggested A (Additive) gate for the ATHF
    GATES skill. No query is run: the assessment only uses the analytics'
    metadata, their query text and their stored statistics (see qm/coverage.py).

    The body is either a candidate (``connector`` + ``query``, plus
    ``mitre_techniques``, ``target_os``, ``threats``, ``actors``) or an existing
    ``analytic_id``; ``window`` and ``options`` are optional. The call is
    synchronous and changes nothing. Requires 'qm.view_analytic'.
    """
    permission_classes = [CoverageAssessPermission]

    def post(self, request):
        serializer = CoverageAssessmentInputSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        # Imported lazily, like the views helper used by the saved-search endpoints
        from .coverage import assess_coverage
        return Response(assess_coverage(serializer.validated_data))


class _FilterQueryRequest:
    """Minimal stand-in for a Django request exposing only ``.GET``.

    The shared ``filter_analytics()`` view helper reads its filters exclusively
    from ``request.GET`` (a ``QueryDict``). A hunting package (``SavedSearch``)
    stores its whole filter set as a URL-encoded query string in its ``search``
    field, so wrapping that string in a ``QueryDict`` lets us reuse the exact
    same filtering logic the web UI uses, without duplicating it.
    """
    def __init__(self, query_string):
        self.GET = QueryDict((query_string or '').lstrip('?'))


def _visible_saved_searches(user):
    """Saved searches a user may see: public ones plus their own.

    Mirrors the visibility rule enforced in the web UI so the API does not
    expose another user's private hunting packages.
    """
    return SavedSearch.objects.filter(Q(is_public=True) | Q(created_by=user))


class SavedSearchListView(generics.ListAPIView):
    """
    GET /api/saved-searches/   List hunting packages (saved searches).

    Returns the packages visible to the authenticated user (public ones plus
    their own), so a client can discover the exact name to pass to the
    endpoints report below. Requires 'qm.view_savedsearch'.
    """
    serializer_class = SavedSearchSerializer
    permission_classes = [StrictDjangoModelPermissions]
    # DjangoModelPermissions resolves the required perm from this model.
    queryset = SavedSearch.objects.all()

    def get_queryset(self):
        return _visible_saved_searches(self.request.user).order_by('name')


class SavedSearchEndpointsView(APIView):
    """
    GET /api/saved-searches/endpoints/?name=<name>

    Given a hunting package (saved search) name, report how many distinct
    endpoints match its filters and list those endpoints.

    A hunting package stores a set of filters (free-text search, connectors,
    categories, tags, MITRE techniques, threats, actors, ...). Those filters
    select a set of analytics; each analytic's runs record the endpoints
    (hostnames) it matched. This endpoint resolves the package's filters to the
    matching analytics (reusing the same logic as the web UI), then aggregates
    the distinct endpoints across those analytics' runs.

    Response fields:
      - ``name``: the resolved saved-search name.
      - ``analytics_count``: number of analytics matching the package filters.
      - ``endpoints_count``: number of distinct endpoints (hostname/site pairs).
      - ``endpoints``: list of ``{hostname, site, analytics_count}`` where
        ``analytics_count`` is how many of the matching analytics hit that
        endpoint, ordered by that count descending then hostname.

    Requires 'qm.view_endpoint' (matching the web endpoints report).
    """
    # DjangoModelPermissions resolves the required perm from this model, so a
    # GET here maps to 'qm.view_endpoint'.
    queryset = Endpoint.objects.all()
    permission_classes = [StrictDjangoModelPermissions]

    def get(self, request):
        name = request.query_params.get('name')
        if not name:
            return Response(
                {'detail': "Query parameter 'name' is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        saved_search = get_object_or_404(
            _visible_saved_searches(request.user), name=name
        )

        # Reuse the web UI's filtering logic. Imported lazily to avoid coupling
        # the API module's import to the (heavier) views module at load time.
        from .views import filter_analytics
        analytics, _, _ = filter_analytics(_FilterQueryRequest(saved_search.search))

        endpoints = list(
            Endpoint.objects
            .filter(snapshot__analytic__in=analytics)
            .values('hostname', 'site')
            .annotate(analytics_count=Count('snapshot__analytic', distinct=True))
            .order_by('-analytics_count', 'hostname')
        )

        return Response({
            'name': saved_search.name,
            'analytics_count': analytics.count(),
            'endpoints_count': len(endpoints),
            'endpoints': endpoints,
        })


class TagListCreateView(generics.ListCreateAPIView):
    """
    GET  /api/tags/       List tags.
    POST /api/tags/       Create a new tag.

    Tags are otherwise expected to already exist when referenced from an
    analytic. This endpoint lets a client (e.g. the AI assistant) create a
    missing tag first, so analytic creation does not fail on an unknown tag.
    Creating requires the 'qm.add_tag' permission (listing 'qm.view_tag').
    """
    queryset = Tag.objects.all().order_by('name')
    serializer_class = TagSerializer
    permission_classes = [StrictDjangoModelPermissions]


# --- Read-only reference endpoints -----------------------------------------
# These let a client discover the valid natural-key values (connector names,
# category names, MITRE IDs, ...) it can reference when creating an analytic.

class _ReadOnlyModelViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [permissions.IsAuthenticated]


class ConnectorRefViewSet(_ReadOnlyModelViewSet):
    """Enabled 'analytics' connectors available for new analytics."""
    queryset = Connector.objects.filter(domain='analytics', enabled=True).order_by('name')
    serializer_class = ConnectorSerializer


class CategoryRefViewSet(_ReadOnlyModelViewSet):
    queryset = Category.objects.all().order_by('name')
    serializer_class = CategorySerializer


class TagRefViewSet(_ReadOnlyModelViewSet):
    queryset = Tag.objects.all().order_by('name')
    serializer_class = TagSerializer


class MitreTechniqueRefViewSet(_ReadOnlyModelViewSet):
    queryset = MitreTechnique.objects.all().order_by('mitre_id')
    serializer_class = MitreTechniqueSerializer


class ThreatNameRefViewSet(_ReadOnlyModelViewSet):
    queryset = ThreatName.objects.all().order_by('name')
    serializer_class = ThreatNameSerializer


class ThreatActorRefViewSet(_ReadOnlyModelViewSet):
    queryset = ThreatActor.objects.all().order_by('name')
    serializer_class = ThreatActorSerializer


class TargetOsRefViewSet(_ReadOnlyModelViewSet):
    queryset = TargetOs.objects.all().order_by('name')
    serializer_class = TargetOsSerializer


class VulnerabilityRefViewSet(_ReadOnlyModelViewSet):
    queryset = Vulnerability.objects.all().order_by('name')
    serializer_class = VulnerabilitySerializer
