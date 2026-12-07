"""
Bug #371 - Remote detection rule is not deleted when an analytic is archived
This script deletes the remote rules of analytics that are already archived with the create_rule flag set.
The create_rule flag is kept unchanged, so that the rule is re-created if the analytic is restored.
"""

import importlib
import pkgutil
import plugins
from qm.models import Analytic

# Dynamically import all connectors
all_connectors = {}
for loader, module_name, is_pkg in pkgutil.iter_modules(plugins.__path__):
    all_connectors[module_name] = importlib.import_module(f"plugins.{module_name}")

def run():
    for analytic in Analytic.objects.filter(status='ARCH', create_rule=True):
        connector = all_connectors.get(analytic.connector.name)
        if connector is None or not hasattr(connector, 'delete_rule'):
            continue
        try:
            if connector.need_to_sync_rule():
                connector.delete_rule(analytic)
                print(f" - Deleted remote rule for archived Analytic ID {analytic.id}")
        except Exception as e:
            print(f" - Failed to delete remote rule for archived Analytic ID {analytic.id}: {e}")
