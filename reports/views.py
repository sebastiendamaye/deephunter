from django.conf import settings
import json
from django.shortcuts import get_object_or_404, render
from django.contrib.auth.decorators import login_required, permission_required
from django.views.decorators.http import require_POST
from django.utils import timezone
from django.db.models import Q, Sum, Count, F
from django.core.paginator import Paginator
from datetime import datetime, timedelta
from qm.models import Analytic, Snapshot, Campaign, MitreTactic, MitreTechnique, Endpoint, Connector, CampaignCompletion
from notifications.utils import add_debug_notification
from collections import defaultdict
import time

# Dynamically import all connectors
import importlib
import pkgutil
import plugins
all_connectors = {}
for loader, module_name, is_pkg in pkgutil.iter_modules(plugins.__path__):
    module = importlib.import_module(f"plugins.{module_name}")
    all_connectors[module_name] = module


# Params for MITRE JSON file
STATIC_PATH = settings.STATIC_ROOT
# DB retention
DB_DATA_RETENTION = settings.DB_DATA_RETENTION
# max hosts threshold
ON_MAXHOSTS_REACHED = settings.ON_MAXHOSTS_REACHED
# threshold for rare occurrences
RARE_OCCURRENCES_THRESHOLD = settings.RARE_OCCURRENCES_THRESHOLD

ANALYTICS_PER_PAGE = settings.ANALYTICS_PER_PAGE

@login_required
@permission_required('qm.view_campaign', raise_exception=True)
def campaigns_stats(request):
    start_time = time.time()
    stats = []
    seconds_in_day = 24 * 60 * 60
    
    connectors = Connector.objects.filter(domain="analytics", enabled=True).order_by('name')
    
    # initialize connector stats with empty lists
    connector_stats = {}
    for connector in connectors:
        connector_stats[connector.name] = []

    for i in reversed(range(DB_DATA_RETENTION)):
        #d=datetime.combine(datetime.today(), datetime.min.time()) - timedelta(days=i)
        d=datetime.today() - timedelta(days=i)
        
        try:
            campaign = get_object_or_404(Campaign, name=f"daily_cron_{d.strftime('%Y-%m-%d')}")
            difference = campaign.date_end - campaign.date_start
            dur = divmod(difference.days * seconds_in_day + difference.seconds, 60)
            duration = round(dur[0]+dur[1]*5/3/100, 1)
            
            # Recursily count endpoints per connector
            for connector in connectors:
                connector_stats[connector.name].append({
                    'date': d,
                    'count': CampaignCompletion.objects.get(campaign=campaign, connector=connector).nb_queries_complete
                    })

            stats.append({
                'date':d,
                'count_analytics':campaign.nb_queries,
                'duration':duration,
                'count_endpoints_total':campaign.nb_endpoints,
                })
        except:
            stats.append({
                'date':d,
                'count_analytics':0,
                'duration':0,
                'count_endpoints_total':0
                })
    
    elapsed_time = time.time() - start_time
    context = {
        'stats': stats,
        'connector_stats': connector_stats,
        'db_retention': DB_DATA_RETENTION,
        'elapsed_time': elapsed_time,
        }
    
    return render(request, 'stats.html', context)

@login_required
@permission_required('qm.view_analytic', raise_exception=True)
def mitre(request):
    start_time = time.time()
    max_score = 0
    json = """
{
    "name": "layer",
    "versions": {
        "attack": "13",
        "navigator": "4.8.2",
        "layer": "4.4"
    },
    "domain": "enterprise-attack",
    "description": "",
    "filters": {
        "platforms": [
            "Linux",
            "macOS",
            "Windows",
            "Network",
            "PRE",
            "Containers",
            "Office 365",
            "SaaS",
            "Google Workspace",
            "IaaS",
            "Azure AD"
        ]
    },
    "sorting": 0,
    "layout": {
        "layout": "side",
        "aggregateFunction": "average",
        "showID": false,
        "showName": true,
        "showAggregateScores": true,
        "countUnscored": false
    },
    "hideDisabled": false,
    "techniques": [
"""
    
    t = []
    for technique in MitreTechnique.objects.all():
        score = Analytic.objects.filter(mitre_techniques=technique).count()
        t.append({
            "techniqueID": technique.mitre_id,
            "score": score
        })
        if score > max_score:
            max_score = score
    
    json += ',\n'.join([str(i).replace('\'', '"') for i in t])
    
    json += """
    ],
    "gradient": {
        "colors": [
            "#ff6666ff",
            "#ffe766ff",
            "#8ec843ff"
        ],
        "minValue": 0,
        "maxValue": """
    json += str(max_score)
    json += """
    },
    "legendItems": [],
    "metadata": [],
    "links": [],
    "showTacticRowBackground": false,
    "tacticRowBackground": "#dddddd",
    "selectTechniquesAcrossTactics": true,
    "selectSubtechniquesWithParent": false
}
"""
    # Write JSON file to static
    with open('{}/mitre.json'.format(STATIC_PATH), 'w') as mitrejsonfile:
        mitrejsonfile.write(json)
    
    # Build MITRE coverage
    ttp = []
    tactics = MitreTactic.objects.all()
    for tactic in tactics:
        techniques = MitreTechnique.objects.filter(mitre_tactic=tactic, is_subtechnique=False)
        print("Tactic: {} {} techniques".format(tactic.mitre_id, techniques.count()))
        
        tmp = []
        for technique in techniques:
            # how many analytics are using each technique or subtechniques related to the technique
            numanalytics = Analytic.objects.filter(
                Q(mitre_techniques__mitre_id = technique.mitre_id)
                | Q(mitre_techniques__mitre_technique__mitre_id = technique.mitre_id)
            ).exclude(status='ARCH').distinct().count()
            tmp.append({
                'id': technique.id,
                'mitre_id': technique.mitre_id,
                'name': technique.name,
                'numanalytics': numanalytics
                })
            
        ttp.append({
            'mitre_id': tactic.mitre_id,
            'name': tactic.name,
            'techniques': tmp
            })

    elapsed_time = time.time() - start_time
    context = {
        'ttp': ttp,
        'elapsed_time': elapsed_time,
        }
    
    return render(request, 'mitre.html', context)

@login_required
@permission_required('qm.view_endpoint', raise_exception=True)
def endpoints(request):
    start_time = time.time()
    campaigns = Campaign.objects.filter(name__startswith='daily_cron_').order_by('-name')

    if request.method == 'POST':
        selected_campaign_id = request.POST.get('campaign')
    else:
        selected_campaign = campaigns.first()
        selected_campaign_id = selected_campaign.id

    campaign = get_object_or_404(Campaign, id=selected_campaign_id)

    # Get top endpoints
    endpoints_qs = (
        Endpoint.objects
        .filter(snapshot__campaign=campaign)
        .values('hostname', 'site')
        .annotate(total=Sum('snapshot__analytic__weighted_relevance'))
        .order_by('-total')[:300]
    )

    # Get all analytics for these endpoints in one query
    hostnames = [e['hostname'] for e in endpoints_qs]
    analytics_qs = (
        Endpoint.objects
        .filter(snapshot__campaign=campaign, hostname__in=hostnames)
        .select_related(
            'snapshot__analytic__connector',
            'snapshot__analytic__category'
        )
        .order_by('-snapshot__analytic__weighted_relevance')
    )

    # Group analytics by hostname
    analytics_by_hostname = defaultdict(list)
    for analytic in analytics_qs:
        a = analytic.snapshot.analytic
        startdate = analytic.snapshot.date.strftime('%Y-%m-%d')
        connector_name = a.connector.name
        xdrlink = all_connectors.get(connector_name).get_redirect_analytic_link(a, filter_date=startdate, endpoint_name=analytic.hostname)
        analytics_by_hostname[analytic.hostname].append({
            "analyticid": a.id,
            "name": a.name,
            "connector": connector_name,
            "status": a.status,
            "category": a.category,
            "confidence": a.confidence,
            "relevance": a.relevance,
            "xdrlink": xdrlink
        })

    # Build data for template
    data = []
    for endpoint in endpoints_qs:
        hostname = endpoint['hostname']
        site = endpoint['site']
        data.append({
            "hostname": hostname,
            "site": site,
            "total": endpoint['total'],
            "analytics": analytics_by_hostname.get(hostname, [])
        })

    paginator = Paginator(data, ANALYTICS_PER_PAGE)
    page_number = int(request.GET.get('page', 1))
    page_obj = paginator.get_page(page_number)

    elapsed_time = time.time() - start_time
    context = {
        'campaigns': campaigns,
        'selected_campaign_id': selected_campaign_id,
        'endpoints': page_obj,
        'elapsed_time': elapsed_time,
    }
    return render(request, 'endpoints.html', context)

@login_required
@permission_required('qm.view_campaign', raise_exception=True)
def analytics_perfs(request):
    start_time = time.time()
    yesterday = datetime.now() - timedelta(days=1)
    snapshots = Snapshot.objects.filter(date=yesterday).order_by('-runtime')
    analytics = []
    
    for snapshot in snapshots:
        analytic_snapshots = Snapshot.objects.filter(analytic=snapshot.analytic, date__gt=datetime.today()-timedelta(days=20)).order_by('date')
        analytics.append({
                'id': snapshot.analytic.id,
                'name': snapshot.analytic.name,
                'connector': snapshot.analytic.connector.name,
                'runtime': snapshot.runtime,
                'status': snapshot.analytic.status,
                'sparkline': [analytic_snapshot.runtime for analytic_snapshot in analytic_snapshots]
            })

    paginator = Paginator(analytics, ANALYTICS_PER_PAGE)
    page_number = int(request.GET.get('page', 1))
    page_obj = paginator.get_page(page_number)

    elapsed_time = time.time() - start_time
    context = {
        'analytics': page_obj,
        'elapsed_time': elapsed_time,
        }
    
    return render(request, 'perfs.html', context)

@login_required
@permission_required('qm.view_analytic', raise_exception=True)
def query_error(request):
    context = {}
    return render(request, 'query_error.html', context)

def get_analytics_with_errors(include_info):
    """Return (analytic, error_is_info) tuples for non-archived analytics flagged with a query error.
    INFO messages are only included if include_info is True."""
    analytics_with_errors = Analytic.objects.filter(analyticmeta__query_error = True).exclude(status='ARCH').order_by('-analyticmeta__query_error_date')
    result = []
    for analytic in analytics_with_errors:
        error_is_info = all_connectors.get(analytic.connector.name).error_is_info(analytic.analyticmeta.query_error_message)
        if (not error_is_info) or include_info:
            result.append((analytic, error_is_info))
    return result

def clear_analytic_error(analytic):
    """Reset maxhosts count, remove error flag/message and re-enable run_daily for an analytic"""
    analytic.analyticmeta.maxhosts_count = 0
    analytic.analyticmeta.query_error = False
    analytic.analyticmeta.query_error_message = ''
    analytic.analyticmeta.query_error_date = None
    analytic.analyticmeta.save()
    # Errors and max hosts threshold move the analytic to PENDING, which forces run_daily to False (pre_save signal).
    # Restore the status the analytic had before it was set to PENDING (fallback to PUB)
    if analytic.status == 'PENDING':
        previous = analytic.history.exclude(status__in=['PENDING', 'ARCH']).order_by('-history_date').first()
        analytic.status = previous.status if previous else 'PUB'
    if not analytic.run_daily:
        analytic.run_daily = True
    analytic.save()

@login_required
@permission_required('qm.change_analytic', raise_exception=True)
@require_POST
def query_error_clear(request, analytic_id):
    analytic = get_object_or_404(Analytic, pk=analytic_id)
    clear_analytic_error(analytic)
    return query_error_table(request)

@login_required
@permission_required('qm.change_analytic', raise_exception=True)
@require_POST
def query_error_clear_all(request):
    include_info = request.POST.get('include_info', 'off') == 'on'
    for analytic, _ in get_analytics_with_errors(include_info):
        clear_analytic_error(analytic)
    return query_error_table(request)

@login_required
@permission_required('qm.view_analytic', raise_exception=True)
def query_error_table(request):
    start_time = time.time()
    include_info = request.GET.get('include_info', request.POST.get('include_info', 'off')) == 'on'  # Get checkbox value
    
    analytics = []
    for analytic, error_is_info in get_analytics_with_errors(include_info):
        analytics.append({
            'id': analytic.id,
            'name': analytic.name,
            'description': analytic.description,
            'query': analytic.query,
            'status': analytic.status,
            'maxhosts_count': analytic.analyticmeta.maxhosts_count,
            'connector_name': analytic.connector.name,
            'run_daily': analytic.run_daily,
            'error': analytic.analyticmeta.query_error,
            'error_is_info': error_is_info,
            'query_error_message': analytic.analyticmeta.query_error_message,
            'query_error_date': analytic.analyticmeta.query_error_date,
        })

    paginator = Paginator(analytics, ANALYTICS_PER_PAGE)
    page_number = int(request.GET.get('page', 1))
    page_obj = paginator.get_page(page_number)

    elapsed_time = time.time() - start_time
    context = {
        'analytics': page_obj,
        'elapsed_time': elapsed_time,
        }
    
    return render(request, 'partials/query_error_table.html', context)


@login_required
@permission_required('qm.view_analytic', raise_exception=True)
def rare_occurrences(request):
    start_time = time.time()
    # Get analytics with rare occurrences
    analytics_qs = (
        Endpoint.objects
        .values(
            'snapshot__analytic__id',
            'snapshot__analytic__name',
            'snapshot__analytic__connector__name',
            'snapshot__analytic__status',
            'snapshot__analytic__category__short_name',
            'snapshot__analytic__confidence',
            'snapshot__analytic__relevance',
            'snapshot__analytic__description',
            'snapshot__analytic__query',
            'snapshot__analytic__analyticmeta__last_time_seen',
            'hostname'
        )
        .exclude(snapshot__analytic__status='ARCH')
    )

    # Group hostnames by analytic
    analytic_data = defaultdict(lambda: {
        'id': None,
        'name': None,
        'connector': None,
        'status': None,
        'category': None,
        'confidence': None,
        'relevance': None,
        'description': None,
        'query': None,
        'last_time_seen': None,
        'hostnames': set()
    })

    for row in analytics_qs:
        aid = row['snapshot__analytic__id']
        analytic = analytic_data[aid]
        analytic['id'] = aid
        analytic['name'] = row['snapshot__analytic__name']
        analytic['connector'] = row['snapshot__analytic__connector__name']
        analytic['status'] = row['snapshot__analytic__status']
        analytic['category'] = row['snapshot__analytic__category__short_name']
        analytic['confidence'] = row['snapshot__analytic__confidence']
        analytic['relevance'] = row['snapshot__analytic__relevance']
        analytic['description'] = row['snapshot__analytic__description']
        analytic['query'] = row['snapshot__analytic__query']
        analytic['last_time_seen'] = row['snapshot__analytic__analyticmeta__last_time_seen']
        analytic['hostnames'].add(row['hostname'])

    # Filter analytics with rare occurrences
    data = []
    for analytic in analytic_data.values():
        distinct_hostnames = len(analytic['hostnames'])
        if distinct_hostnames < RARE_OCCURRENCES_THRESHOLD:
            data.append({
                'id': analytic['id'],
                'name': analytic['name'],
                'connector': analytic['connector'],
                'status': analytic['status'],
                'category': analytic['category'],
                'confidence': analytic['confidence'],
                'relevance': analytic['relevance'],
                'description': analytic['description'],
                'query': analytic['query'],
                'last_time_seen': analytic['last_time_seen'],
                'distinct_hostnames': distinct_hostnames,
                'endpoints': list(analytic['hostnames'])
            })

    # Sort by distinct_hostnames
    data.sort(key=lambda x: x['distinct_hostnames'])

    paginator = Paginator(data, ANALYTICS_PER_PAGE)
    page_number = int(request.GET.get('page', 1))
    page_obj = paginator.get_page(page_number)

    elapsed_time = time.time() - start_time
    context = {
        'analytics': page_obj,
        'elapsed_time': elapsed_time,
    }
    return render(request, 'rare_occurrences.html', context)


@login_required
@permission_required('qm.view_endpoint', raise_exception=True)
def endpoints_most_analytics(request):
    start_time = time.time()

    # Limited to first 300 endpoints with the most analytics
    top_endpoints = (
        Endpoint.objects
        .values('hostname', 'site')
        .annotate(analytics_count=Count('snapshot__analytic', distinct=True))
        .order_by('-analytics_count')[:300]
    )

    paginator = Paginator(top_endpoints, ANALYTICS_PER_PAGE)
    page_number = int(request.GET.get('page', 1))
    page_obj = paginator.get_page(page_number)

    elapsed_time = time.time() - start_time

    context = {
        'top_endpoints': page_obj,
        'elapsed_time': elapsed_time,
    }
    return render(request, 'endpoints_most_analytics.html', context)

@login_required
@permission_required('qm.view_review', raise_exception=True)
def upcoming_analytic_reviews(request):
    start_time = time.time()
    analytics = (
        Analytic.objects
        .filter(analyticmeta__next_review_date__isnull=False)
        .exclude(status='ARCH')
        .values('analyticmeta__next_review_date')
        .annotate(count=Count('id'))
        .order_by('analyticmeta__next_review_date')
    )
    elapsed_time = time.time() - start_time
    context = {
        'analytics': analytics,
        'elapsed_time': elapsed_time,
    }
    return render(request, 'upcoming_analytic_reviews.html', context)

@login_required
@permission_required('qm.view_campaign', raise_exception=True)
def highest_weighted_score(request):
    start_time = time.time()
    results = []
    highest_score = 0
    campaigns = Campaign.objects.filter(name__startswith='daily_cron_').order_by('date_start')
    for campaign in campaigns:
        qs = Endpoint.objects.filter(
            snapshot__campaign=campaign
        ).values('hostname').annotate(
            total_weighted_score=Sum(F('snapshot__analytic__weighted_relevance'))
        ).order_by('-total_weighted_score')
        highestweightedscore = qs.first()
        if highestweightedscore:
            highest_weighted_relevance = highestweightedscore['total_weighted_score']
            hostname = highestweightedscore['hostname']
        else:
            highest_weighted_relevance = 0
            hostname = ''
        results.append({
            "date": campaign.date_start,
            "hostname": hostname,
            "highest_weighted_relevance": highest_weighted_relevance,
            "color": "#4661EE"  # Default color (light blue)
            })

    # Find the item with the highest score and give them the red color
    max_score = max(int(item["highest_weighted_relevance"]) for item in results)
    for item in results:
        if int(item["highest_weighted_relevance"]) == max_score:
            item["color"] = "#FF6961"  # Red color for the highest score

    elapsed_time = time.time() - start_time
    context = {
        'results': results,
        'elapsed_time': elapsed_time,
    }
    return render(request, 'highest_weighted_score.html', context)
