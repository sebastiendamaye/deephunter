from django.urls import path
from . import views

urlpatterns = [
    path('listanalytics/', views.list_analytics, name='list_analytics'),
    path('endpoints/', views.endpoints_from_analytics, name='endpoints_from_analytics'),
    path('<int:analytic_id>/trend/', views.trend, name='trend'),
    path('<int:analytic_id>/trend/<int:tab>/', views.trend, name='trend'),
    path('<int:analytic_id>/trend-graph/<int:tab>/', views.trend_graph, name='trend_graph'),
    path('events/<int:analytic_id>/<str:eventdate>/<str:endpointname>/', views.events, name='events'),
    path('events/<int:analytic_id>/<str:eventdate>/', views.events, name='events'),
    path('events/<int:analytic_id>/', views.events, name='events'),
    path('threats/<str:connector>/<str:endpointname>/<str:date>/', views.threats, name='threats'),
    path('storyline/<str:storylineids>/<str:eventdate>/', views.storyline, name='storyline'),
    path('<int:analytic_id>/detail/', views.analyticdetail, name='analyticdetail'),
    path('saved_searches/', views.saved_searches, name='saved_searches'),
    path('saved_searches_table/', views.saved_searches_table, name='saved_searches_table'),
    path('saved_searches/add/', views.saved_search_form, name='saved_search_form'),
    path('saved_searches/<int:search_id>/change/', views.saved_search_form, name='saved_search_form'),
    path('saved_searches/<int:search_id>/delete/', views.delete_saved_search, name='delete_saved_search'),
    path('search-in-admin/', views.search_in_admin, name='search_in_admin'),

    path('timeline/', views.timeline, name='timeline'),

    path('tl_timeline/<str:hostname>/', views.tl_timeline, name='tl_timeline'),
    path('tl_host/<str:hostname>/', views.tl_host, name='tl_host'),
    path('tl_ad/<str:hostname>/', views.tl_ad, name='tl_ad'),
    path('tl_apps/<str:hostname>/', views.tl_apps, name='tl_apps'),

    path('<int:analytic_id>/regen/', views.regen, name='regen'),
    path('cancelregen/<str:taskid>/', views.cancelregen, name='cancelregen'),
    path('<int:analytic_id>/progress/', views.progress, name='progress'),
    path('<int:analytic_id>/trendcell/', views.trend_cell, name='trend_cell'),
    path('<int:analytic_id>/deletestats/', views.deletestats, name='deletestats'),
    path('netview/', views.netview, name='netview'),
    path('about/', views.about, name='about'),
    path('managecampaigns/', views.managecampaigns, name='managecampaigns'),
    path('regencampaign/<str:campaign_name>/', views.regencampaign, name='regencampaign'),
    path('regencampaignstatus/<str:campaign_name>/', views.regencampaignstatus, name='regencampaignstatus'),

    path('edit_description_initial/<int:analytic_id>/', views.edit_description_initial, name='edit_description_initial'),
    path('edit_description_form/<int:analytic_id>/', views.edit_description_form, name='edit_description_form'),
    path('edit_description_submit/<int:analytic_id>/', views.edit_description_submit, name='edit_description_submit'),

    path('edit_notes_initial/<int:analytic_id>/', views.edit_notes_initial, name='edit_notes_initial'),
    path('edit_notes_form/<int:analytic_id>/', views.edit_notes_form, name='edit_notes_form'),
    path('edit_notes_submit/<int:analytic_id>/', views.edit_notes_submit, name='edit_notes_submit'),

    path('edit_query_initial/<int:analytic_id>/', views.edit_query_initial, name='edit_query_initial'),
    path('edit_query_form/<int:analytic_id>/', views.edit_query_form, name='edit_query_form'),
    path('edit_query_submit/<int:analytic_id>/', views.edit_query_submit, name='edit_query_submit'),
    
    path('statusbutton/<int:analytic_id>/', views.status_button, name='status_button'),
    path('changestatus/<int:analytic_id>/<str:updated_status>/', views.change_status, name='change_status'),
    path('deleteanalytic/<int:analytic_id>/', views.delete_analytic, name='delete_analytic'),
    path('rundailycheckbox/<int:analytic_id>/', views.rundailycheckbox, name='rundailycheckbox'),
    path('confidencebutton/<int:analytic_id>/', views.confidence_button, name='confidence_button'),
    path('changeconfidence/<int:analytic_id>/<str:updated_confidence>/', views.change_confidence, name='change_confidence'),
    path('relevancebutton/<int:analytic_id>/', views.relevance_button, name='relevance_button'),
    path('changerelevance/<int:analytic_id>/<str:updated_relevance>/', views.change_relevance, name='change_relevance'),
    path('categorybutton/<int:analytic_id>/', views.category_button, name='category_button'),
    path('changecategory/<int:analytic_id>/<int:updated_category_id>/', views.change_category, name='change_category'),

    path('review_page/<int:analytic_id>/', views.review_page, name='review_page'),
    path('submit_review/<int:analytic_id>/', views.submit_review, name='submit_review'),
    path('reviews_table/<int:analytic_id>/', views.reviews_table, name='reviews_table'),

    path('analytic/add/', views.add_analytic, name='add_analytic'),
    path('analytic/<int:analytic_id>/change/', views.edit_analytic, name='edit_analytic'),
    path('analytic/<int:analytic_id>/clone/', views.clone_analytic, name='clone_analytic'),
    path('suggest-mitre-with-ai/', views.suggest_mitre_with_ai, name='suggest_mitre_with_ai'),

    path('add-tag/', views.add_tag, name='add_tag'),
    path('add-threat/', views.add_threat, name='add_threat'),
    path('add-actor/', views.add_actor, name='add_actor'),
    path('add-vulnerability/', views.add_vulnerability, name='add_vulnerability'),

    path('test-query/', views.test_query, name='test_query'),
    path('query-ai-assistant/', views.query_ai_assistant, name='query_ai_assistant'),
]
