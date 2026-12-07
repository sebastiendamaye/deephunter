Archived Analytics
##################

This report is a shortcut to the backend (admin), pointing to the list of analytics filtered with the ``ARCH`` status.

Note that archived analytics are not included in the Threat Hunting campaigns, and not shown in any reports.

When an analytic is archived, the ``run_daily`` and ``run_daily_lock`` flags are automatically set to ``False``.

If the analytic has the ``create_rule`` flag set, the associated remote rule (e.g., SentinelOne STAR rule) is deleted when the analytic is archived. The ``create_rule`` flag itself is kept unchanged, so that the remote rule is automatically re-created if the analytic is restored. While an analytic is archived, its remote rule is neither created nor updated.

To restore an archived analytic, open it and change the status to ``PUB``.