"""
FR #375 - Coverage assessment of a candidate analytic.

Tells whether a candidate analytic (a query not yet created, or an existing
analytic) duplicates, is contained in, contains or complements existing
analytics, and how well its MITRE techniques are already covered. Used by the
REST API (POST /api/coverage/assess/) and the MCP server, e.g. to score the A
(Additive) gate of the ATHF GATES skill.

The assessment never runs a query. It only uses:
  - the metadata of existing analytics (MITRE, threats, actors, target OS,
    connector, status, run_daily, expiration, confidence),
  - their query text, compared with the candidate's (see qm/coverage_logic.py),
  - their stored statistics, to tell whether each related analytic is working
    coverage (health). Statistics are never used to measure an overlap.

Thresholds and the connector -> query language mapping can be changed with the
COVERAGE_ASSESSMENT setting (see docs/settings.rst).
"""
import math
from datetime import date, timedelta

from django.conf import settings
from django.db.models import Avg, Count, Q, Sum
from django.utils import timezone

from .coverage_logic import KQL, POWERQUERY, classify, parse_query
from .models import Analytic, Endpoint, MitreTechnique, Snapshot

DEFAULT_CONFIG = {
    # Query language of each connector (connector name -> 'powerquery' | 'kql').
    # Queries of other connectors are compared as text, with the same connector only.
    'QUERY_LANGUAGES': {
        'sentinelone': POWERQUERY,
        'microsoftdefender': KQL,
        'microsoftsentinel': KQL,
    },
    # A technique is SOLID with at least this many standing analytics...
    'SOLID_MIN_STANDING': 2,
    # ...and at least one of them with this confidence or higher (1 = Low, 2 = Medium, ...)
    'SOLID_MIN_CONFIDENCE': 2,
    # Similarity (share of conditions) from which a complementary analytic on a
    # SOLID technique makes the A gate PARTIAL
    'SIMILARITY_PARTIAL': 0.6,
    # A query value is distinctive (used to find related analytics) if it appears
    # in at most this share of the analytics (or in at most VALUE_MIN_DF analytics)
    'VALUE_MAX_SHARE': 0.05,
    'VALUE_MIN_DF': 2,
    # Default and maximum number of related analytics returned
    'MAX_RELATED': 20,
    'MAX_RELATED_LIMIT': 100,
}

# Order of the logic types in the results (most significant first)
_TYPE_ORDER = {'duplicate': 0, 'contained_in': 1, 'contains': 2, 'complementary': 3, 'unassessed': 4}
_MAX_VALUES_LISTED = 3


def get_config():
    """COVERAGE_ASSESSMENT setting merged over the defaults (the setting is optional)."""
    custom = getattr(settings, 'COVERAGE_ASSESSMENT', {}) or {}
    config = {**DEFAULT_CONFIG, **custom}
    config['QUERY_LANGUAGES'] = {**DEFAULT_CONFIG['QUERY_LANGUAGES'], **custom.get('QUERY_LANGUAGES', {})}
    return config


def _language(connector_name, config):
    return config['QUERY_LANGUAGES'].get(connector_name, f'other:{connector_name}')


def _parent(technique_id):
    return technique_id.split('.', 1)[0]


def _is_related_technique(a, b):
    """Same technique, or one is the parent of the other (sibling sub-techniques are not related)."""
    return a == b or _parent(a) == b or _parent(b) == a


def _is_standing(analytic):
    """True if the analytic is actual coverage: runs daily, not expired, no query error (archived excluded upstream)."""
    meta = getattr(analytic, 'analyticmeta', None)
    query_error = bool(meta and meta.query_error)
    return analytic.run_daily and not analytic.is_expired() and not query_error


def _default_window():
    """Default window: the retention window, up to yesterday (the last detection date)."""
    end = date.today() - timedelta(days=1)
    return end - timedelta(days=settings.DB_DATA_RETENTION - 1), end


def _candidate(params):
    """Normalize the candidate from the validated input (or from an existing analytic)."""
    analytic = params.get('analytic')
    if analytic is not None:
        return {
            'connector': analytic.connector.name,
            'query': analytic.query,
            'mitre_techniques': [m.mitre_id for m in analytic.mitre_techniques.all()],
            'target_os': [o.name for o in analytic.target_os.all()],
            'threats': [t.name for t in analytic.threats.all()],
            'actors': [a.name for a in analytic.actors.all()],
            'exclude_id': analytic.id,
        }
    return {
        'connector': params['connector'].name,
        'query': params['query'],
        'mitre_techniques': params.get('mitre_techniques') or [],
        'target_os': params.get('target_os') or [],
        'threats': params.get('threats') or [],
        'actors': params.get('actors') or [],
        'exclude_id': None,
    }


def _unique_upper(values):
    seen = []
    for value in values:
        value = value.strip().upper()
        if value and value not in seen:
            seen.append(value)
    return seen


def _health(analytic_ids, start, end):
    """Health of each analytic over the window, from its stored statistics."""
    snapshots = (
        Snapshot.objects
        .filter(analytic_id__in=analytic_ids, date__gte=start, date__lte=end)
        .values('analytic_id')
        .annotate(
            stats_days=Count('date', distinct=True),
            window_hits=Sum('hits_count'),
            days_with_hits=Count('date', distinct=True, filter=Q(hits_count__gt=0)),
            avg_daily_endpoints=Avg('hits_endpoints'),
        )
    )
    endpoints = (
        Endpoint.objects
        .filter(snapshot__analytic_id__in=analytic_ids, snapshot__date__gte=start, snapshot__date__lte=end)
        .values('snapshot__analytic_id')
        .annotate(distinct_endpoints=Count('hostname', distinct=True))
    )
    stats = {row['analytic_id']: row for row in snapshots}
    distinct = {row['snapshot__analytic_id']: row['distinct_endpoints'] for row in endpoints}
    return stats, distinct


def _ids(ids, limit=10):
    listed = ', '.join(f'#{i}' for i in ids[:limit])
    return listed + (f' (+{len(ids) - limit} more)' if len(ids) > limit else '')


def _rationale(technique_coverage, summary_reason, related, unknown_techniques):
    parts = []
    for tc in technique_coverage:
        if tc['tier'] is None:
            continue
        detail = '' if tc['tier'] == 'BLIND' else f" ({tc['standing_analytics']} standing analytic(s))"
        parts.append(f"{tc['technique']} {tc['tier']}{detail}")
    if unknown_techniques:
        parts.append(f"unknown technique(s): {', '.join(unknown_techniques)}")
    parts.append(summary_reason)
    unassessed = [r['id'] for r in related if r['logic']['type'] == 'unassessed']
    if unassessed:
        parts.append('logic not compared (other query language) with: ' + _ids(unassessed))
    values_only = [
        r['id'] for r in related
        if all(reason.startswith('query_value:') for reason in r['matched_on'])
        and r['logic']['type'] in ('complementary', 'unassessed')
    ]
    if values_only:
        parts.append('related through query values only (check their MITRE mapping): ' + _ids(values_only))
    parts.append('based on metadata and query comparison only (no query was run)')
    return '; '.join(parts) + '.'


def _pick(analytics):
    """Most significant analytic of a list: highest confidence, then lowest id."""
    return sorted(analytics, key=lambda r: (-r['confidence'], r['id']))[0]


def _summary(related, technique_coverage, config):
    """Suggested A (Additive) gate and action, from the related analytics and technique tiers."""
    def of_type(types, standing):
        return [r for r in related if r['logic']['type'] in types and r['standing'] is standing]

    standing_duplicates = of_type(('duplicate',), True)
    standing_contained_in = of_type(('contained_in',), True)
    non_standing_matches = of_type(('duplicate', 'contained_in'), False)
    standing_contains = of_type(('contains',), True)
    solid = [tc['technique'] for tc in technique_coverage if tc['tier'] == 'SOLID']
    similar = [
        r for r in related
        if r['logic']['type'] == 'complementary' and r['standing']
        and (r['logic']['similarity'] or 0) >= config['SIMILARITY_PARTIAL']
    ]

    if standing_duplicates:
        target = _pick(standing_duplicates)
        return 'FAIL', 'drop', f"duplicate of standing analytic #{target['id']} ({target['name']})"
    if standing_contained_in:
        target = _pick(standing_contained_in)
        return ('FAIL', f"merge_into:{target['id']}",
                f"contained in standing analytic #{target['id']} ({target['name']}), which already matches "
                "everything the candidate matches")
    if non_standing_matches:
        target = _pick(non_standing_matches)
        return ('PARTIAL', f"update:{target['id']}",
                f"{target['logic']['type'].replace('_', ' ')} non-standing analytic #{target['id']} "
                f"({target['name']}, status {target['status']}): fix or reactivate it rather than creating a new one")
    if standing_contains:
        target = _pick(standing_contains)
        return ('PASS', f"update:{target['id']}",
                f"broader than standing analytic #{target['id']} ({target['name']}): extend it or retire the "
                "narrower rule")
    if solid and similar:
        return ('PARTIAL', 'create',
                f"{', '.join(solid)} already SOLID and similar complementary analytics exist "
                f"({_ids([r['id'] for r in similar])})")
    return 'PASS', 'create', 'no duplicate or containment found among existing analytics'


def assess_coverage(params):
    """Run the coverage assessment. ``params`` is the validated input of CoverageAssessmentInputSerializer
    (with ``analytic`` resolved to an Analytic instance, or None). Returns the result as a dict."""
    config = get_config()
    options = params.get('options') or {}
    include_non_standing = options.get('include_non_standing', True)
    max_related = min(options.get('max_related') or config['MAX_RELATED'], config['MAX_RELATED_LIMIT'])
    window = params.get('window') or {}
    default_start, default_end = _default_window()
    start, end = window.get('start') or default_start, window.get('end') or default_end
    warnings = []

    candidate = _candidate(params)
    language = _language(candidate['connector'], config)
    parsed_candidate = parse_query(candidate['query'], language)
    if not parsed_candidate.ok:
        warnings.append(f"Candidate query could not be read as a list of conditions ({parsed_candidate.error}): "
                        "it is compared as text only, and containment is not assessed.")

    # Candidate techniques: known ones get a tier, unknown ones a warning
    techniques = _unique_upper(candidate['mitre_techniques'])
    known = set(MitreTechnique.objects.filter(mitre_id__in=techniques).values_list('mitre_id', flat=True))
    unknown_techniques = [t for t in techniques if t not in known]
    if not techniques:
        warnings.append('The candidate has no MITRE technique: technique coverage is not assessed, and related '
                        'analytics are only found through threats, actors and query values.')
    if unknown_techniques:
        warnings.append(f"Unknown MITRE technique(s): {', '.join(unknown_techniques)}.")
    if start < date.today() - timedelta(days=settings.DB_DATA_RETENTION):
        warnings.append(f"The window starts before the retention period ({settings.DB_DATA_RETENTION} days): "
                        "no statistics are available before that.")

    threats = {t.strip().lower() for t in candidate['threats'] if t.strip()}
    actors = {a.strip().lower() for a in candidate['actors'] if a.strip()}
    target_os = {o.strip().lower() for o in candidate['target_os'] if o.strip()}

    # All non-archived analytics (the comparison set)
    corpus = list(
        Analytic.objects.exclude(status='ARCH')
        .exclude(pk=candidate['exclude_id'])
        .select_related('connector', 'category', 'analyticmeta')
        .prefetch_related('mitre_techniques', 'threats', 'actors', 'target_os')
    )
    entries = []
    for analytic in corpus:
        entries.append({
            'analytic': analytic,
            'mitre': {m.mitre_id.upper() for m in analytic.mitre_techniques.all()},
            'threats': {t.name.lower(): t.name for t in analytic.threats.all()},
            'actors': {a.name.lower(): a.name for a in analytic.actors.all()},
            'target_os': {o.name.lower(): o.name for o in analytic.target_os.all()},
            'parsed': parse_query(analytic.query, _language(analytic.connector.name, config)),
            'standing': _is_standing(analytic),
        })

    # Distinctive query values: rare across the analytics (document frequency)
    df = {}
    for entry in entries:
        for value in entry['parsed'].values:
            df[value] = df.get(value, 0) + 1
    max_df = max(config['VALUE_MIN_DF'], config['VALUE_MAX_SHARE'] * len(entries))
    distinctive = {v for v in parsed_candidate.values if df.get(v, 0) <= max_df}

    # Technique coverage tiers (exact technique, standing analytics only)
    technique_coverage = []
    for technique in techniques:
        if technique not in known:
            technique_coverage.append({'technique': technique, 'tier': None, 'standing_analytics': 0,
                                       'analytics': [], 'connectors': [], 'target_os': []})
            continue
        standing = [e for e in entries if technique in e['mitre'] and e['standing']]
        if len(standing) >= config['SOLID_MIN_STANDING'] and any(
                e['analytic'].confidence >= config['SOLID_MIN_CONFIDENCE'] for e in standing):
            tier = 'SOLID'
        elif standing:
            tier = 'FRAGILE'
        else:
            tier = 'BLIND'
        technique_coverage.append({
            'technique': technique,
            'tier': tier,
            'standing_analytics': len(standing),
            'analytics': sorted(e['analytic'].id for e in standing),
            'connectors': sorted({e['analytic'].connector.name for e in standing}),
            'target_os': sorted({name for e in standing for name in e['target_os'].values()}),
        })

    # Related analytics, with the reasons they were selected
    related = []
    for entry in entries:
        analytic = entry['analytic']
        matched_on = [f"mitre:{m}" for m in sorted(entry['mitre'])
                      if any(_is_related_technique(t, m) for t in techniques)]
        matched_on += [f"threat:{entry['threats'][t]}" for t in sorted(threats & entry['threats'].keys())]
        matched_on += [f"actor:{entry['actors'][a]}" for a in sorted(actors & entry['actors'].keys())]
        shared_values = sorted(distinctive & entry['parsed'].values, key=lambda v: (df.get(v, 0), v))
        matched_on += [f"query_value:{v}" for v in shared_values[:_MAX_VALUES_LISTED]]
        same_connector = analytic.connector.name == candidate['connector']
        # The logic is compared with every analytic (text only, cheap), so that a
        # duplicate or containment is found even without MITRE mapping or shared value
        logic = classify(parsed_candidate, entry['parsed'], same_connector)
        if logic['type'] in ('duplicate', 'contained_in', 'contains'):
            matched_on.append('query_logic')
        if not matched_on or (not include_non_standing and not entry['standing']):
            continue
        os_names = set(entry['target_os'].keys())
        related.append({
            'id': analytic.id,
            'name': analytic.name,
            'status': analytic.status,
            'category': analytic.category.name if analytic.category else None,
            'connector': analytic.connector.name,
            'run_daily': analytic.run_daily,
            'expiration_date': analytic.expiration_date,
            'standing': entry['standing'],
            'confidence': analytic.confidence,
            'matched_on': matched_on,
            'same_connector': same_connector,
            'os_overlap': bool(target_os & os_names) if target_os and os_names else None,
            'logic': logic,
            '_score': sum(math.log(1 + len(entries) / df.get(v, 1)) for v in shared_values),
        })

    related.sort(key=lambda r: (
        _TYPE_ORDER[r['logic']['type']],
        not r['standing'],
        -sum(1 for m in r['matched_on'] if not m.startswith('query_value:')),
        -(r['logic']['similarity'] or 0),
        -r['_score'],
        r['id'],
    ))
    suggested_a, suggested_action, reason = _summary(related, technique_coverage, config)
    related_total = len(related)
    rationale = _rationale(technique_coverage, reason, related, unknown_techniques)
    summary = {
        'duplicates': [r['id'] for r in related if r['logic']['type'] == 'duplicate'],
        'contained_in': [r['id'] for r in related if r['logic']['type'] == 'contained_in'],
        'contains': [r['id'] for r in related if r['logic']['type'] == 'contains'],
        'suggested_a': suggested_a,
        'suggested_action': suggested_action,
        'rationale': rationale,
    }
    related = related[:max_related]

    # Health of the returned related analytics, from their stored statistics
    stats, distinct = _health([r['id'] for r in related], start, end)
    by_id = {e['analytic'].id: e['analytic'] for e in entries}
    for r in related:
        r.pop('_score')
        meta = getattr(by_id[r['id']], 'analyticmeta', None)
        row = stats.get(r['id'], {})
        avg = row.get('avg_daily_endpoints')
        r['health'] = {
            'last_time_seen': meta.last_time_seen if meta else None,
            'window_hits': row.get('window_hits') or 0,
            'days_with_hits': row.get('days_with_hits', 0),
            'distinct_endpoints': distinct.get(r['id'], 0),
            'avg_daily_endpoints': None if avg is None else round(avg, 1),
            'stats_days_in_window': row.get('stats_days', 0),
            'query_error': bool(meta and meta.query_error),
            'maxhosts_count': meta.maxhosts_count if meta else 0,
        }

    return {
        'candidate_id': params.get('candidate_id') or None,
        'hunt_id': params.get('hunt_id') or None,
        'analytic_id': candidate['exclude_id'],
        'assessed_at': timezone.now(),
        'connector': candidate['connector'],
        'query_language': language,
        'window': {'start': start, 'end': end},
        'technique_coverage': technique_coverage,
        'related_total': related_total,
        'related_analytics': related,
        'summary': summary,
        'warnings': warnings,
    }
