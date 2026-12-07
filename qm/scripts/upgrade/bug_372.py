"""
Bug #372 - Locked analytics keep run_daily and the lock when set to PENDING or ARCH
This script removes the run_daily and run_daily_lock flags from analytics with the PENDING or ARCH status.
"""

from qm.models import Analytic

def run():
    for analytic in Analytic.objects.filter(status__in=['ARCH', 'PENDING']).exclude(run_daily=False, run_daily_lock=False):
        try:
            # the pre_save signal removes both flags for ARCH and PENDING analytics
            analytic.run_daily_lock = False
            analytic.run_daily = False
            analytic.save()
            print(f" - Removed run_daily and run_daily_lock flags for {analytic.status} Analytic ID {analytic.id}")
        except Exception as e:
            print(f" - Failed to update {analytic.status} Analytic ID {analytic.id}: {e}")
