from datetime import date, timedelta
from unittest import mock

from django.test import TestCase, override_settings

from connectors.models import Connector
from qm.models import (Analytic, get_expiration_error, get_expiration_status,
                       EXPIRATION_WARNING_DAYS, EXPIRED_RESTORE_MESSAGE)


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


class AnalyticExpirationTests(AnalyticSignalsTestCase):
    """FR #369 - Add an optional expiration date to analytics"""

    def setUp(self):
        super().setUp()
        self.today = date.today()
        patcher = mock.patch('qm.scripts.expiration.add_info_notification')
        self.notification = patcher.start()
        self.addCleanup(patcher.stop)

    def _run_expiration(self):
        from qm.scripts.expiration import run
        run()

    def _days(self, n):
        return self.today + timedelta(days=n)

    # --- Model helpers ---

    def test_expiration_date_is_inclusive(self):
        analytic = self._create_analytic(expiration_date=self._days(-1))
        # Today's campaign covers yesterday = expiration date: still hunted
        self.assertFalse(analytic.is_expired())
        self.assertTrue(analytic.is_expired(detection_date=self.today))
        self.assertTrue(analytic.is_expiration_date_past)

    def test_expiration_state(self):
        analytic = self._create_analytic()
        self.assertIsNone(analytic.expiration_state)
        for days, state in [(-1, 'expired'), (0, 'soon'), (EXPIRATION_WARNING_DAYS, 'soon'), (EXPIRATION_WARNING_DAYS + 1, 'ok')]:
            analytic.expiration_date = self._days(days)
            self.assertEqual(analytic.expiration_state, state)

    def test_get_expiration_error(self):
        analytic = self._create_analytic(status='ARCH', expiration_date=self._days(-3))
        # New analytic or changed date in the past
        self.assertIsNotNone(get_expiration_error(None, self._days(-1), 'DRAFT'))
        self.assertIsNotNone(get_expiration_error(analytic, self._days(-1), 'ARCH'))
        # Today or future, or no date: valid
        self.assertIsNone(get_expiration_error(None, self.today, 'PUB'))
        self.assertIsNone(get_expiration_error(analytic, None, 'PUB'))
        self.assertIsNone(get_expiration_error(analytic, self._days(10), 'PUB'))
        # Unchanged date in the past: restore blocked, other changes allowed
        self.assertEqual(get_expiration_error(analytic, self._days(-3), 'PUB'), EXPIRED_RESTORE_MESSAGE)
        self.assertEqual(get_expiration_error(analytic, self._days(-3), 'DRAFT'), EXPIRED_RESTORE_MESSAGE)
        self.assertIsNone(get_expiration_error(analytic, self._days(-3), 'ARCH'))
        self.assertIsNone(get_expiration_error(analytic, self._days(-3), 'PENDING'))

    def test_automated_save_of_expired_analytic_does_not_fail(self):
        # Analytic.clean() must not validate the expiration date (save() calls full_clean())
        analytic = self._create_analytic(expiration_date=self._days(-5))
        analytic.description = 'updated by a script'
        analytic.save()
        self.assertEqual(Analytic.objects.get(pk=analytic.pk).description, 'updated by a script')

    # --- Expiration script ---

    def test_locked_analytic_expires_to_archive(self):
        analytic = self._create_analytic(run_daily=True, run_daily_lock=True, expiration_date=self._days(-2))
        self._run_expiration()
        analytic = Analytic.objects.get(pk=analytic.pk)
        self.assertEqual(analytic.status, 'ARCH')
        self.assertFalse(analytic.run_daily_lock)
        self.assertFalse(analytic.run_daily)
        # Bug #371 - archived: remote rule deleted
        self.plugin.delete_rule.assert_called_once()
        self.notification.assert_called_once()

    def test_analytic_not_expired_on_the_day_after_expiration_date(self):
        analytic = self._create_analytic(run_daily=True, expiration_date=self._days(-1))
        self._run_expiration()
        analytic = Analytic.objects.get(pk=analytic.pk)
        self.assertEqual(analytic.status, 'PUB')
        self.assertTrue(analytic.run_daily)
        self.notification.assert_not_called()

    @override_settings(ON_ANALYTIC_EXPIRATION={'STATUS': 'PENDING'})
    def test_expires_to_pending_keeps_remote_rule(self):
        analytic = self._create_analytic(run_daily=True, run_daily_lock=True, expiration_date=self._days(-2))
        self._run_expiration()
        analytic = Analytic.objects.get(pk=analytic.pk)
        self.assertEqual(analytic.status, 'PENDING')
        self.assertFalse(analytic.run_daily_lock)
        self.assertFalse(analytic.run_daily)
        self.plugin.delete_rule.assert_not_called()

    @override_settings(ON_ANALYTIC_EXPIRATION={'STATUS': 'REVIEW'})
    def test_expires_to_review_unsets_lock_and_run_daily(self):
        analytic = self._create_analytic(run_daily=True, run_daily_lock=True, expiration_date=self._days(-2))
        self._run_expiration()
        analytic = Analytic.objects.get(pk=analytic.pk)
        self.assertEqual(analytic.status, 'REVIEW')
        self.assertFalse(analytic.run_daily_lock)
        self.assertFalse(analytic.run_daily)

    @override_settings(ON_ANALYTIC_EXPIRATION={'STATUS': 'PUB'})
    def test_invalid_target_status_falls_back_to_archive(self):
        self.assertEqual(get_expiration_status(), 'ARCH')

    def test_expired_pending_analytic_keeps_its_status(self):
        analytic = self._create_analytic(status='PENDING', expiration_date=self._days(-2))
        self._run_expiration()
        self.assertEqual(Analytic.objects.get(pk=analytic.pk).status, 'PENDING')
        self.notification.assert_not_called()

    # --- Restore blocked ---

    def test_status_button_hides_restore_options_for_expired_analytic(self):
        from qm.utils import get_available_statuses
        analytic = self._create_analytic(status='ARCH', expiration_date=self._days(-2))
        self.assertEqual(get_available_statuses(analytic), {})
        # Not expired: restore options available
        analytic.expiration_date = self._days(5)
        self.assertIn('PUB_RUNDAILY', get_available_statuses(analytic))

    def test_query_change_keeps_expired_pending_analytic_pending(self):
        analytic = self._create_analytic(status='PENDING', expiration_date=self._days(-2))
        analytic = Analytic.objects.get(pk=analytic.pk)
        analytic.query = "src.process.name = 'other.exe'"
        analytic.save()
        self.assertEqual(Analytic.objects.get(pk=analytic.pk).status, 'PENDING')

    def test_query_change_moves_pending_analytic_to_draft_when_not_expired(self):
        analytic = self._create_analytic(status='PENDING', expiration_date=self._days(5))
        analytic = Analytic.objects.get(pk=analytic.pk)
        analytic.query = "src.process.name = 'other.exe'"
        analytic.save()
        self.assertEqual(Analytic.objects.get(pk=analytic.pk).status, 'DRAFT')
