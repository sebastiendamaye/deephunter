"""
FR #369 - Expiration date of analytics

Applies the ON_ANALYTIC_EXPIRATION settings to analytics whose expiration date is reached.
Must run before the campaign (see orchestrator.sh).

The expiration date is inclusive: the campaign that covers the expiration date (i.e., the campaign
that runs the day after) still runs the analytic. An analytic is therefore expired when the detection
date of the campaign about to run (yesterday) is after its expiration date.

For each expired analytic:
- run_daily_lock and run_daily flags are unset (expiration overrides the lock),
- the status is set to ON_ANALYTIC_EXPIRATION['STATUS'] (ARCH by default), if the analytic is active
  (DRAFT, PUB or REVIEW). Archived and pending analytics keep their status.
Signals apply the related actions (e.g., remote rule deleted when archived).
"""

from datetime import date, timedelta
from qm.models import Analytic, get_expiration_status, EXPIRATION_RESTORE_STATUSES
from notifications.utils import add_info_notification

DEBUG = False

def run():

    target_status = get_expiration_status()
    # Detection date covered by today's campaign
    detection_date = date.today() - timedelta(days=1)

    expired_analytics = []
    for analytic in Analytic.objects.filter(expiration_date__lt=detection_date).exclude(status='ARCH'):

        if analytic.status in EXPIRATION_RESTORE_STATUSES:
            analytic.status = target_status
        # ARCH and PENDING statuses already unset both flags (signals), but REVIEW doesn't
        analytic.run_daily_lock = False
        analytic.run_daily = False

        # Only save (and log in history) if something changed
        if analytic.has_changed():
            analytic._change_reason = f"Expired (expiration date: {analytic.expiration_date})"
            analytic.save()
            expired_analytics.append(analytic.name)
            if DEBUG:
                print(f"{analytic.name} expired: status set to {analytic.status}, run_daily and run_daily_lock unset")

    if expired_analytics:
        add_info_notification(f"{len(expired_analytics)} analytics expired (status set to '{target_status}'): {', '.join(expired_analytics)}")
