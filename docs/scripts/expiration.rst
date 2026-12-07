expiration.py
#############

Description
***********

The ``expiration.py`` script applies the `expiration date <../intro.html#expiration-date>`_ of analytics.

The expiration date is inclusive (last day of detection). As each daily campaign covers the previous day, an analytic is expired when the day covered by the campaign about to run (yesterday) is after its expiration date.

For each expired analytic, the script:

- unsets the ``run_daily_lock`` and ``run_daily`` flags (the expiration overrides the lock),
- sets the status defined by the `ON_ANALYTIC_EXPIRATION <../settings.html#on-analytic-expiration>`_ setting (``ARCH`` by default), if the analytic is active (``DRAFT``, ``PUB`` or ``REVIEW``). Archived and pending analytics keep their status.

Changes are saved in the analytic history (with the "Expired" change reason), and a notification lists the expired analytics.

.. note::

	The campaigns also skip expired analytics, as a safety net if this script is not scheduled.

Parameters
**********

You can set the ``DEBUG`` flag to `True` to see more detailed output during execution. This is useful for debugging purposes.

Execution
*********

This script is automatically started by the `orchestrator.sh <orchestrator.html>`_ script, **before** the campaign. It relies on the ``runscript`` command of the ``django-extensions`` package to be executed.
