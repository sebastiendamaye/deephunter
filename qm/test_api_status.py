"""
Tests of GET /api/analytics/<id>/status/ (AnalyticRunStatusView): a stats run
that stopped early must not be reported as 'complete'.
"""
from datetime import date, timedelta

from django.contrib.auth.models import Permission, User
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from qm.models import AnalyticMeta, Campaign, Snapshot
from qm.tests import AnalyticSignalsTestCase


@override_settings(ON_MAXHOSTS_REACHED={'THRESHOLD': 3, 'DISABLE_RUN_DAILY': True, 'DELETE_STATS': True})
class AnalyticRunStatusTests(AnalyticSignalsTestCase):

    def setUp(self):
        super().setUp()
        user = User.objects.create_user('svc')
        user.user_permissions.add(Permission.objects.get(codename='view_analytic'))
        self.client = APIClient()
        self.client.force_authenticate(user)
        self.analytic = self._create_analytic()

    def _rebuild(self, last_date, days=3):
        """Stats rebuild started today, whose last snapshot is last_date."""
        campaign = Campaign.objects.create(name=f'regenerate_stats_{self.analytic.name}_x', date_start=timezone.now(),
                                           date_end=timezone.now())
        for n in range(days):
            Snapshot.objects.create(campaign=campaign, analytic=self.analytic, date=last_date - timedelta(days=n),
                                    runtime=1)

    def _status(self):
        response = self.client.get(f'/api/analytics/{self.analytic.id}/status/')
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()

    def _meta(self, **fields):
        AnalyticMeta.objects.update_or_create(analytic=self.analytic, defaults=fields)

    def test_complete_rebuild(self):
        self._rebuild(date.today() - timedelta(days=1))
        status = self._status()
        self.assertEqual(status['state'], 'complete')
        self.assertIsNone(status['stopped_reason'])
        self.assertEqual(status['stats_days'], 3)
        self.assertFalse(status['query_error'])

    def test_query_error_is_reported_as_error(self):
        self._rebuild(date.today() - timedelta(days=80))
        self._meta(query_error=True, query_error_message='Query timed out')
        status = self._status()
        self.assertEqual(status['state'], 'error')
        self.assertEqual(status['stopped_reason'], 'query_error')
        self.assertEqual(status['query_error_message'], 'Query timed out')
        self.assertEqual(status['total_hits'], 0)

    def test_rebuild_stopped_early_is_partial(self):
        self._rebuild(date.today() - timedelta(days=80))
        self.assertEqual(self._status()['state'], 'partial')
        self.assertEqual(self._status()['stopped_reason'], 'stopped_early')
        self._meta(maxhosts_count=3)
        self.assertEqual(self._status()['stopped_reason'], 'max_hosts_threshold')
