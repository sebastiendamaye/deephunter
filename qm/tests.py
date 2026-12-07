from unittest import mock

from django.test import TestCase

from connectors.models import Connector
from qm.models import Analytic


class AnalyticSignalsTestCase(TestCase):
    """Base class: fake connector plugin (no remote calls) and no stats regeneration"""

    def setUp(self):
        self.connector = Connector.objects.create(name='testconnector', domain='analytics', installed=True, enabled=True)
        # Fake connector plugin: rule sync enabled, calls recorded
        self.plugin = mock.Mock()
        self.plugin.need_to_sync_rule.return_value = True
        patchers = [
            mock.patch.dict('qm.signals.all_connectors', {'testconnector': self.plugin}),
            # No stats regeneration (celery) during tests
            mock.patch('qm.signals.regenerate_analytic_stats'),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _create_analytic(self, status='PUB', create_rule=True, **fields):
        analytic = Analytic.objects.create(
            name='test_analytic', connector=self.connector, query="src.process.name = 'test.exe'",
            status=status, create_rule=create_rule, **fields,
        )
        self.plugin.reset_mock()
        return analytic

    def _set_status(self, analytic, status, **fields):
        analytic = Analytic.objects.get(pk=analytic.pk)
        analytic.status = status
        for field, value in fields.items():
            setattr(analytic, field, value)
        analytic.save()
        return Analytic.objects.get(pk=analytic.pk)


class ArchivedAnalyticRemoteRuleTests(AnalyticSignalsTestCase):
    """Bug #371 - Remote detection rule is not deleted when an analytic is archived"""

    def test_archiving_deletes_remote_rule_and_keeps_flag(self):
        analytic = self._create_analytic()
        analytic = self._set_status(analytic, 'ARCH')
        self.plugin.delete_rule.assert_called_once()
        self.plugin.create_rule.assert_not_called()
        self.plugin.update_rule.assert_not_called()
        self.assertTrue(Analytic.objects.get(pk=analytic.pk).create_rule)

    def test_archiving_without_create_rule_does_nothing(self):
        analytic = self._create_analytic(create_rule=False)
        self._set_status(analytic, 'ARCH')
        self.plugin.delete_rule.assert_not_called()

    def test_archived_analytic_is_not_synced_on_update(self):
        analytic = self._create_analytic()
        self._set_status(analytic, 'ARCH')
        self.plugin.reset_mock()
        analytic = Analytic.objects.get(pk=analytic.pk)
        analytic.query = "src.process.name = 'other.exe'"
        analytic.save()
        self.plugin.update_rule.assert_not_called()
        self.plugin.create_rule.assert_not_called()
        self.plugin.delete_rule.assert_not_called()

    def test_restoring_recreates_remote_rule(self):
        analytic = self._create_analytic()
        self._set_status(analytic, 'ARCH')
        self.plugin.reset_mock()
        self._set_status(analytic, 'PUB')
        self.plugin.create_rule.assert_called_once()
        self.plugin.delete_rule.assert_not_called()

    def test_pending_does_not_affect_remote_rule(self):
        analytic = self._create_analytic()
        self._set_status(analytic, 'PENDING')
        self.plugin.delete_rule.assert_not_called()
        self.plugin.create_rule.assert_not_called()

    def test_deleting_archived_analytic_does_not_call_delete_rule(self):
        analytic = self._create_analytic()
        self._set_status(analytic, 'ARCH')
        self.plugin.reset_mock()
        Analytic.objects.get(pk=analytic.pk).delete()
        self.plugin.delete_rule.assert_not_called()

    def test_deleting_published_analytic_calls_delete_rule(self):
        analytic = self._create_analytic()
        analytic.delete()
        self.plugin.delete_rule.assert_called_once()


class LockedAnalyticStatusTests(AnalyticSignalsTestCase):
    """Bug #372 - Locked analytics keep run_daily and the lock when set to PENDING or ARCH"""

    def _create_locked_analytic(self):
        analytic = self._create_analytic(create_rule=False, run_daily=True, run_daily_lock=True)
        self.assertTrue(analytic.run_daily_lock)
        return analytic

    def test_locked_analytic_set_to_pending_is_unlocked(self):
        analytic = self._set_status(self._create_locked_analytic(), 'PENDING')
        self.assertFalse(analytic.run_daily_lock)
        self.assertFalse(analytic.run_daily)

    def test_locked_analytic_set_to_archive_is_unlocked(self):
        analytic = self._set_status(self._create_locked_analytic(), 'ARCH')
        self.assertFalse(analytic.run_daily_lock)
        self.assertFalse(analytic.run_daily)

    def test_restore_without_run_daily_keeps_run_daily_unset(self):
        # Status button "Publish (run daily unset)" on an archived analytic
        analytic = self._set_status(self._create_locked_analytic(), 'ARCH')
        analytic = self._set_status(analytic, 'PUB', run_daily=False)
        self.assertFalse(analytic.run_daily)
        self.assertFalse(analytic.run_daily_lock)
        # Unlocked published analytic gets a next review date again
        self.assertIsNotNone(analytic.analyticmeta.next_review_date)

    def test_locked_published_analytic_keeps_run_daily(self):
        # The lock still forces run_daily for other statuses
        analytic = self._set_status(self._create_locked_analytic(), 'PUB', run_daily=False)
        self.assertTrue(analytic.run_daily)
        self.assertTrue(analytic.run_daily_lock)
