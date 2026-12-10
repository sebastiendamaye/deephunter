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
    coverage (health). Statistics are never used to measure an overlap. They
    come from the daily campaigns (and stats rebuilds), not from live data: the
    default window ends yesterday, the last detection date.

Standing analytics (run daily, not expired, no query error) are graded:
  - strong: published (PUB), not in a weak category (Triage, Threat Hunting...)
    and not noisy (max hosts threshold reached several times, or many endpoints
    matched per day);
  - weak: any other standing analytic (DRAFT, REVIEW, PENDING, weak category
    or noisy, or mapped to more than 5 distinct parent MITRE techniques).
    Weak analytics make a technique FRAGILE at most, never SOLID.

Thresholds and the connector -> query language mapping can be changed with the
COVERAGE_ASSESSMENT setting (see docs/settings.rst).
"""
import math
from datetime import date, timedelta

from django.conf import settings
from django.db.models import Avg, Count, Q, Sum
from django.utils import timezone

from .coverage_logic import KQL, POWERQUERY, classify, is_plain_word, parse_query, term_stem
from .models import Analytic, Endpoint, MitreTechnique, Snapshot, TargetOs

DEFAULT_CONFIG = {
    # Query language of each connector (connector name -> 'powerquery' | 'kql').
    # Queries of other connectors are compared as text, with the same connector only.
    'QUERY_LANGUAGES': {
        'sentinelone': POWERQUERY,
        'microsoftdefender': KQL,
        'microsoftsentinel': KQL,
    },
    # A technique is SOLID with at least this many strong standing analytics...
    'SOLID_MIN_STANDING': 2,
    # ...and at least one of them with this confidence or higher (1 = Low, 2 = Medium, ...)
    'SOLID_MIN_CONFIDENCE': 2,
    # A standing analytic is weak coverage (not strong) if its status or category
    # is one of these (category names are compared case-insensitively)...
    'WEAK_STATUSES': ['DRAFT', 'REVIEW', 'PENDING'],
    'WEAK_CATEGORIES': ['Triage', 'Threat Hunting', 'Manual Threat Hunting'],
    # ...or if it is noisy: max hosts threshold reached at least this many times
    # (AnalyticMeta.maxhosts_count), or at least this many endpoints matched per
    # day on average over the window
    'NOISY_MAXHOSTS_COUNT': 3,
    'NOISY_AVG_DAILY_ENDPOINTS': 100,
    # ...or if it is mapped to more than this many distinct parent MITRE techniques
    # (broad mapping, e.g. an IOC rule mapped to every technique of a campaign).
    # Sub-techniques count as their parent: T1552, T1552.001 and T1552.004 count once.
    'BROAD_MITRE_MAPPING': 5,
    # Similarity (share of conditions) from which a complementary analytic on a
    # SOLID technique makes the A gate PARTIAL
    'SIMILARITY_PARTIAL': 0.6,
    # A query value is distinctive (used to find related analytics) if it appears
    # in at most this share of the analytics (or in at most VALUE_MIN_DF analytics)
    'VALUE_MAX_SHARE': 0.05,
    'VALUE_MIN_DF': 2,
    # An analytic is related through query values only if it shares at least
    # VALUE_MIN_SHARED distinctive values with the candidate, or one value found
    # in at most VALUE_RARE_DF analytics
    'VALUE_MIN_SHARED': 2,
    'VALUE_RARE_DF': 3,
    # Fields whose values are common to many analytics (OS, event type, data
    # source...): their values are never distinctive (compared lowercased)
    'VALUE_IGNORED_FIELDS': [
        'endpoint.os', 'endpoint.type', 'event.type', 'event.category', 'datasource.name',
        'datasource.vendor', 'datasource.category', 'os.name', 'site.name',
        'ActionType', 'OSPlatform', 'DeviceCategory',
    ],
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
    config['_ignored_value_fields'] = frozenset(f.lower() for f in config['VALUE_IGNORED_FIELDS'])
    config['_weak_categories'] = {c.lower() for c in config['WEAK_CATEGORIES']}
    return config


def _language(connector_name, config):
    return config['QUERY_LANGUAGES'].get(connector_name, f'other:{connector_name}')


def _parent(technique_id):
    return technique_id.split('.', 1)[0]


def _is_related_technique(a, b):
    """Same technique, or one is the parent of the other (sibling sub-techniques are not related)."""
    return a == b or _parent(a) == b or _parent(b) == a


def _not_standing_reasons(analytic):
    """Why the analytic is not actual coverage (empty list: standing). Archived analytics are excluded upstream."""
    meta = getattr(analytic, 'analyticmeta', None)
    reasons = []
    if meta and meta.query_error:
        reasons.append('query_error')
    if not analytic.run_daily:
        reasons.append('run_daily_unset')
    if analytic.is_expired():
        reasons.append('expired')
    return reasons


def _is_standing(analytic):
    """True if the analytic is actual coverage: runs daily, not expired, no query error (archived excluded upstream)."""
    return not _not_standing_reasons(analytic)


def _weak_reasons(analytic, stats_row, config):
    """Why a standing analytic is weak coverage (empty list: strong)."""
    reasons = []
    if analytic.status in config['WEAK_STATUSES']:
        reasons.append(f'status:{analytic.status}')
    if analytic.category and analytic.category.name.lower() in config['_weak_categories']:
        reasons.append(f'category:{analytic.category.name}')
    meta = getattr(analytic, 'analyticmeta', None)
    if meta and meta.maxhosts_count >= config['NOISY_MAXHOSTS_COUNT']:
        reasons.append(f'noisy:maxhosts_count={meta.maxhosts_count}')
    avg = (stats_row or {}).get('avg_daily_endpoints')
    if avg is not None and avg >= config['NOISY_AVG_DAILY_ENDPOINTS']:
        reasons.append(f'noisy:avg_daily_endpoints={round(avg, 1)}')
    # FR #376 - breadth = distinct parent techniques: sub-techniques of the same
    # parent (and the parent itself) count once, as they detect one behavior
    entries = {m.mitre_id.upper() for m in analytic.mitre_techniques.all()}
    parents = len({_parent(m) for m in entries})
    if parents > config['BROAD_MITRE_MAPPING']:
        detail = f' ({len(entries)} entries)' if len(entries) != parents else ''
        reasons.append(f'broad_mitre_mapping:{parents}{detail}')
    return reasons


# --- Platform scope ------------------------------------------------------------

_OS_ALIASES = {'osx': 'macos', 'mac': 'macos', 'darwin': 'macos', 'win': 'windows'}
# Fields giving the OS in a query (lowercased): used to infer the scope
_OS_FIELDS = frozenset({'endpoint.os', 'osplatform'})
_OS_OPERATORS = frozenset({'=', '==', '=~', 'in', 'in:anycase', 'in:matchcase', 'in~'})
_TIER_RANK = {'BLIND': 0, 'FRAGILE': 1, 'SOLID': 2}


def _norm_os(name):
    name = name.strip().lower()
    return _OS_ALIASES.get(name, name)


def _infer_os(parsed):
    """OS values of the query's OS conditions (pure AND queries only: with OR / NOT, the OS can't be told)."""
    if not (parsed.ok and parsed.conjunctive):
        return []
    found = []
    for predicate in parsed.predicates:
        if predicate.field.lower() in _OS_FIELDS and predicate.op in _OS_OPERATORS:
            found += [v for v in predicate.values if v not in found]
    return found


def _scope(candidate, assessed_analytic, parsed_candidate):
    """Platform scope of the technique tiers: {'target_os': [display names], 'source', '_norms': [...]}."""
    display = {_norm_os(name): name for name in TargetOs.objects.values_list('name', flat=True)}
    names = [n for n in candidate['target_os'] if n.strip()]
    source = 'assessed_analytic' if assessed_analytic is not None else 'candidate'
    if not names:
        names = _infer_os(parsed_candidate)
        source = 'inferred' if names else 'all'
    norms = []
    for name in names:
        if _norm_os(name) not in norms:
            norms.append(_norm_os(name))
    return {
        'target_os': [display.get(n, n) for n in norms],
        'source': source,
        '_norms': norms,
        '_display': display,
    }


def _tier(included, weak, config):
    strong = [e for e in included if not weak[e['analytic'].id]]
    if len(strong) >= config['SOLID_MIN_STANDING'] and any(
            e['analytic'].confidence >= config['SOLID_MIN_CONFIDENCE'] for e in strong):
        return 'SOLID', strong
    return ('FRAGILE' if included else 'BLIND'), strong


def _coverage_block(included, weak, config):
    """Tier and breakdown of a set of standing analytics (``weak``: weak reasons by analytic id)."""
    tier, strong = _tier(included, weak, config)
    by_status, by_category = {}, {}
    for e in included:
        a = e['analytic']
        by_status[a.status] = by_status.get(a.status, 0) + 1
        category = a.category.name if a.category else 'none'
        by_category[category] = by_category.get(category, 0) + 1
    ids = sorted(e['analytic'].id for e in included)
    return {
        'tier': tier,
        'standing_analytics': len(included),
        'strong_standing': len(strong),
        'weak_standing': len(included) - len(strong),
        'analytics': ids,
        'weak_analytics': [i for i in ids if weak[i]],
        'noisy_analytics': [i for i in ids if any(r.startswith('noisy:') for r in weak[i])],
        'never_matched': sum(1 for e in included
                             if not getattr(getattr(e['analytic'], 'analyticmeta', None), 'last_time_seen', None)),
        'by_status': dict(sorted(by_status.items())),
        'by_category': dict(sorted(by_category.items())),
        'connectors': sorted({e['analytic'].connector.name for e in included}),
        'target_os': sorted({name for e in included for name in e['target_os'].values()}),
    }


def _technique_coverage(technique, standing, base_weak, scope, config):
    """Coverage of a technique, scoped to the candidate's OSes (or across all platforms)."""
    norms = scope['_norms']
    entry = {'technique': technique}
    if not norms:
        weak = base_weak
        included = standing
        per_os, excluded = None, []
    else:
        # Analytics without target OS may apply: counted, but as weak coverage
        weak = {e['analytic'].id: base_weak[e['analytic'].id] + ([] if e['os_norms'] else ['target_os:unknown'])
                for e in standing}
        per_os, included_ids = [], set()
        for norm in norms:
            os_included = [e for e in standing if not e['os_norms'] or norm in e['os_norms']]
            included_ids |= {e['analytic'].id for e in os_included}
            block = {'os': scope['_display'].get(norm, norm), **_coverage_block(os_included, weak, config)}
            block['excluded_analytics'] = [
                {'id': e['analytic'].id, 'reason': 'os_mismatch', 'target_os': sorted(e['target_os'].values())}
                for e in sorted(standing, key=lambda e: e['analytic'].id) if e['analytic'].id not in
                {x['analytic'].id for x in os_included}
            ]
            per_os.append(block)
        included = [e for e in standing if e['analytic'].id in included_ids]
        excluded = [
            {'id': e['analytic'].id, 'reason': 'os_mismatch', 'target_os': sorted(e['target_os'].values())}
            for e in sorted(standing, key=lambda e: e['analytic'].id) if e['analytic'].id not in included_ids
        ]
    entry.update(_coverage_block(included, weak, config))
    if per_os:
        # Several OSes: the weakest one (a candidate adds nothing only if every OS is covered)
        entry['tier'] = min((b['tier'] for b in per_os), key=_TIER_RANK.get)
    by_connector = {}
    for name in sorted({e['analytic'].connector.name for e in included}):
        block = _coverage_block([e for e in included if e['analytic'].connector.name == name], weak, config)
        by_connector[name] = {k: block[k] for k in ('tier', 'standing_analytics', 'strong_standing', 'analytics')}
    entry['by_connector'] = by_connector
    entry['excluded_analytics'] = excluded
    entry['per_os'] = per_os
    return entry, weak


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


def _window_stats(analytic_ids, start, end):
    """Statistics of each analytic over the window (snapshot aggregates), by analytic id."""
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
    return {row['analytic_id']: row for row in snapshots}


def _distinct_endpoints(analytic_ids, start, end):
    """Number of distinct endpoints (hostnames) matched by each analytic over the window."""
    endpoints = (
        Endpoint.objects
        .filter(snapshot__analytic_id__in=analytic_ids, snapshot__date__gte=start, snapshot__date__lte=end)
        .values('snapshot__analytic_id')
        .annotate(distinct_endpoints=Count('hostname', distinct=True))
    )
    return {row['snapshot__analytic_id']: row['distinct_endpoints'] for row in endpoints}


def _health(analytic, stats_row, distinct_endpoints):
    """Health block of an analytic, from its stored statistics over the window."""
    meta = getattr(analytic, 'analyticmeta', None)
    row = stats_row or {}
    avg = row.get('avg_daily_endpoints')
    return {
        'last_time_seen': meta.last_time_seen if meta else None,
        'window_hits': row.get('window_hits') or 0,
        'days_with_hits': row.get('days_with_hits', 0),
        'distinct_endpoints': distinct_endpoints,
        'avg_daily_endpoints': None if avg is None else round(avg, 1),
        'stats_days_in_window': row.get('stats_days', 0),
        'query_error': bool(meta and meta.query_error),
        'maxhosts_count': meta.maxhosts_count if meta else 0,
    }


def _ids(ids, limit=10):
    listed = ', '.join(f'#{i}' for i in ids[:limit])
    return listed + (f' (+{len(ids) - limit} more)' if len(ids) > limit else '')


def _rationale(technique_coverage, summary_reason, related, unknown_techniques, assessed):
    parts = []
    def counts(block):
        if block['tier'] == 'BLIND':
            return 'no standing analytic'
        return f"{block['standing_analytics']} standing analytic(s), {block['strong_standing']} strong"

    for tc in technique_coverage:
        if tc['tier'] is None:
            continue
        per_os = tc.get('per_os')
        if per_os and len(per_os) == 1:
            detail = f" on {per_os[0]['os']} ({counts(tc)}"
        elif per_os:
            detail = (" (weakest of " + ', '.join(f"{b['os']} {b['tier']}" for b in per_os)
                      + f"; {counts(tc)}")
        else:
            detail = f" ({counts(tc)}"
        if tc.get('excluded_analytics'):
            detail += '; excluded (other OS): ' + _ids([x['id'] for x in tc['excluded_analytics']])
        detail += ')'
        if assessed is not None and tc['technique'] in assessed['mitre_techniques']:
            own = ('it is standing coverage itself' if assessed['standing']
                   else f"it is not standing itself: {', '.join(assessed['not_standing_reasons'])}")
            detail += f" without the assessed analytic #{assessed['id']} ({own})"
        parts.append(f"{tc['technique']} {tc['tier']}{detail}")
    if unknown_techniques:
        parts.append(f"unknown technique(s): {', '.join(unknown_techniques)}")
    parts.append(summary_reason)
    other_language = [r['id'] for r in related if r['logic']['type'] == 'unassessed' and r['logic']['method'] is None]
    if other_language:
        parts.append('logic not compared (other query language) with: ' + _ids(other_language))
    text_only = [r['id'] for r in related
                 if r['logic']['type'] == 'unassessed' and r['logic']['method'] == 'similarity']
    if text_only:
        parts.append('logic compared as text only (query not readable as conditions, containment not assessed) '
                     'with: ' + _ids(text_only))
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


def _related_values(shared_values, df, config, os_mismatch):
    """Shared distinctive values that relate two analytics (empty list if they are not enough).

    A file name and its stem (``secretsdump.py``, ``secretsdump``) count as one
    value. When the two analytics target different OSes (``os_mismatch``), plain
    words (e.g. ``security``, from a path) don't count: only values such as file
    names, domains or hashes do.
    """
    if os_mismatch:
        shared_values = [v for v in shared_values if not is_plain_word(v)]
    if not shared_values:
        return []
    enough = (
        len({term_stem(v) for v in shared_values}) >= config['VALUE_MIN_SHARED']
        or any(df.get(v, 0) <= config['VALUE_RARE_DF'] for v in shared_values)
    )
    if not enough:
        return []
    # One value listed per stem (the rarest, then the longest form, e.g. secretsdump.py)
    listed, stems = [], set()
    for v in shared_values:
        if term_stem(v) not in stems:
            stems.add(term_stem(v))
            listed.append(v)
    return listed


def _assessed_action(action, assessed):
    """Suggested action for an existing analytic: 'keep' (or 'fix:<id>') instead of 'create'."""
    if assessed is None or action != 'create':
        return action
    return f"fix:{assessed['id']}" if 'query_error' in assessed['not_standing_reasons'] else 'keep'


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
    ignored_fields = config['_ignored_value_fields']

    candidate = _candidate(params)
    language = _language(candidate['connector'], config)
    parsed_candidate = parse_query(candidate['query'], language, ignored_fields)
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
    # Platform scope of the technique tiers (and of os_overlap)
    scope = _scope(candidate, params.get('analytic'), parsed_candidate)
    target_os = set(scope['_norms'])
    if scope['source'] == 'all':
        warnings.append('target_os not given (and no OS condition found in the query): technique tiers are '
                        'computed across all platforms.')
    elif scope['source'] == 'inferred':
        warnings.append(f"target_os not given: inferred from the query's OS condition "
                        f"({', '.join(scope['target_os'])}); technique tiers are scoped to it.")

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
            'os_norms': {_norm_os(o.name) for o in analytic.target_os.all()},
            'parsed': parse_query(analytic.query, _language(analytic.connector.name, config), ignored_fields),
            'standing': _is_standing(analytic),
        })

    # Distinctive query values: rare across the analytics (document frequency)
    df = {}
    for entry in entries:
        for value in entry['parsed'].values:
            df[value] = df.get(value, 0) + 1
    max_df = max(config['VALUE_MIN_DF'], config['VALUE_MAX_SHARE'] * len(entries))
    distinctive = {v for v in parsed_candidate.values if df.get(v, 0) <= max_df}

    # Related analytics, with the reasons they were selected
    related = []
    for entry in entries:
        analytic = entry['analytic']
        matched_on = [f"mitre:{m}" for m in sorted(entry['mitre'])
                      if any(_is_related_technique(t, m) for t in techniques)]
        matched_on += [f"threat:{entry['threats'][t]}" for t in sorted(threats & entry['threats'].keys())]
        matched_on += [f"actor:{entry['actors'][a]}" for a in sorted(actors & entry['actors'].keys())]
        os_names = entry['os_norms']
        os_overlap = bool(target_os & os_names) if target_os and os_names else None
        shared_values = sorted(distinctive & entry['parsed'].values, key=lambda v: (df.get(v, 0), -len(v), v))
        shared_values = _related_values(shared_values, df, config, os_mismatch=os_overlap is False)
        matched_on += [f"query_value:{v}" for v in shared_values[:_MAX_VALUES_LISTED]]
        same_connector = analytic.connector.name == candidate['connector']
        # The logic is compared with every analytic (text only, cheap), so that a
        # duplicate or containment is found even without MITRE mapping or shared value
        logic = classify(parsed_candidate, entry['parsed'], same_connector)
        if logic['type'] in ('duplicate', 'contained_in', 'contains'):
            matched_on.append('query_logic')
        if not matched_on or (not include_non_standing and not entry['standing']):
            continue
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
            'os_overlap': os_overlap,
            'logic': logic,
            '_score': sum(math.log(1 + len(entries) / df.get(v, 1)) for v in shared_values),
        })

    # Window statistics of the analytics that are graded or returned
    by_id = {e['analytic'].id: e['analytic'] for e in entries}
    technique_standing = {
        technique: [e for e in entries if technique in e['mitre'] and e['standing']]
        for technique in techniques if technique in known
    }
    graded_ids = {r['id'] for r in related} | {e['analytic'].id for es in technique_standing.values() for e in es}
    assessed_analytic = params.get('analytic')
    if assessed_analytic is not None:
        graded_ids.add(assessed_analytic.id)
    stats = _window_stats(graded_ids, start, end)

    # Technique coverage tiers (exact technique, standing analytics only, graded strong / weak,
    # scoped to the candidate's OSes)
    technique_coverage = []
    for technique in techniques:
        if technique not in known:
            technique_coverage.append({
                'technique': technique, 'tier': None, 'standing_analytics': 0, 'strong_standing': 0,
                'weak_standing': 0, 'analytics': [], 'weak_analytics': [], 'noisy_analytics': [],
                'never_matched': 0, 'by_status': {}, 'by_category': {}, 'connectors': [], 'target_os': [],
                'by_connector': {}, 'excluded_analytics': [], 'per_os': None,
            })
            continue
        standing = technique_standing[technique]
        base_weak = {e['analytic'].id: _weak_reasons(e['analytic'], stats.get(e['analytic'].id), config)
                     for e in standing}
        entry, _ = _technique_coverage(technique, standing, base_weak, scope, config)
        technique_coverage.append(entry)

    # The assessed analytic itself (analytic_id given): its own standing and health
    assessed = None
    if assessed_analytic is not None:
        not_standing = _not_standing_reasons(assessed_analytic)
        own_stats = stats.get(assessed_analytic.id)
        assessed = {
            'id': assessed_analytic.id,
            'name': assessed_analytic.name,
            'status': assessed_analytic.status,
            'category': assessed_analytic.category.name if assessed_analytic.category else None,
            'mitre_techniques': techniques,
            'standing': not not_standing,
            'not_standing_reasons': not_standing,
            'coverage': ('none' if not_standing
                         else 'weak' if _weak_reasons(assessed_analytic, own_stats, config) else 'strong'),
            'weak_reasons': [] if not_standing else _weak_reasons(assessed_analytic, own_stats, config),
            'health': _health(assessed_analytic, own_stats,
                              _distinct_endpoints([assessed_analytic.id], start, end).get(assessed_analytic.id, 0)),
        }
        meta = getattr(assessed_analytic, 'analyticmeta', None)
        if 'query_error' in not_standing:
            message = (meta.query_error_message or '').strip()
            message = f" ({message[:300]}{'...' if len(message) > 300 else ''})" if message else ''
            when = f" on {meta.query_error_date:%Y-%m-%d}" if meta.query_error_date else ''
            warnings.append(
                f"The assessed analytic #{assessed_analytic.id} has a query error{when}{message}: it is not standing "
                f"coverage, and its statistics may stop early ({assessed['health']['stats_days_in_window']} day(s) "
                "of statistics in the window). Fix its query: until then, it detects nothing.")
        elif not_standing:
            warnings.append(
                f"The assessed analytic #{assessed_analytic.id} is not standing coverage "
                f"({', '.join(not_standing)}): it does not run daily, so it detects nothing until it is reactivated.")
        warnings.append(
            f"Technique tiers are computed without the assessed analytic #{assessed_analytic.id} (coverage by the "
            "other analytics only).")

    related.sort(key=lambda r: (
        _TYPE_ORDER[r['logic']['type']],
        # Analytics related through MITRE / threats / actors before those related through query values only
        -sum(1 for m in r['matched_on'] if not m.startswith('query_value:')),
        not r['standing'],
        -(r['logic']['similarity'] or 0),
        -r['_score'],
        r['id'],
    ))
    suggested_a, suggested_action, reason = _summary(related, technique_coverage, config)
    suggested_action = _assessed_action(suggested_action, assessed)
    related_total = len(related)
    rationale = _rationale(technique_coverage, reason, related, unknown_techniques, assessed)
    summary = {
        'duplicates': [r['id'] for r in related if r['logic']['type'] == 'duplicate'],
        'contained_in': [r['id'] for r in related if r['logic']['type'] == 'contained_in'],
        'contains': [r['id'] for r in related if r['logic']['type'] == 'contains'],
        'unassessed': [r['id'] for r in related if r['logic']['type'] == 'unassessed'],
        'suggested_a': suggested_a,
        'suggested_action': suggested_action,
        'rationale': rationale,
    }
    related = related[:max_related]

    # Health and coverage grade of the returned related analytics, from their stored statistics
    distinct = _distinct_endpoints([r['id'] for r in related], start, end)
    for r in related:
        r.pop('_score')
        analytic = by_id[r['id']]
        row = stats.get(r['id'])
        if r['standing']:
            r['weak_reasons'] = _weak_reasons(analytic, row, config)
            if target_os and not analytic.target_os.all():
                r['weak_reasons'].append('target_os:unknown')
            r['coverage'] = 'weak' if r['weak_reasons'] else 'strong'
        else:
            r['weak_reasons'] = []
            r['coverage'] = 'none'
        r['not_standing_reasons'] = _not_standing_reasons(analytic)
        r['health'] = _health(analytic, row, distinct.get(r['id'], 0))

    return {
        'candidate_id': params.get('candidate_id') or None,
        'hunt_id': params.get('hunt_id') or None,
        'analytic_id': candidate['exclude_id'],
        'assessed_analytic': assessed,
        'assessed_at': timezone.now(),
        'connector': candidate['connector'],
        'query_language': language,
        'window': {'start': start, 'end': end},
        'scope': {'target_os': scope['target_os'], 'source': scope['source']},
        'technique_coverage': technique_coverage,
        'related_total': related_total,
        'related_truncated': related_total > len(related),
        'related_analytics': related,
        'summary': summary,
        'warnings': warnings,
    }
