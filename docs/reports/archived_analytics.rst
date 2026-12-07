Archived Analytics
##################

This report is a shortcut to the backend (admin), pointing to the list of analytics filtered with the ``ARCH`` status.

Note that archived analytics are not included in the Threat Hunting campaigns, and not shown in any reports.

When an analytic is archived, the ``run_daily`` and ``run_daily_lock`` flags are automatically set to ``False``.

If the analytic has the ``create_rule`` flag set, the associated remote rule (e.g., SentinelOne STAR rule) is deleted when the analytic is archived. The ``create_rule`` flag itself is kept unchanged, so that the remote rule is automatically re-created if the analytic is restored. While an analytic is archived, its remote rule is neither created nor updated.

Analytics are also automatically archived when their `expiration date <../intro.html#expiration-date>`_ is reached (default value of the `ON_ANALYTIC_EXPIRATION <../settings.html#on-analytic-expiration>`_ setting).

To restore an archived analytic, open it and change the status to ``PUB``. If the analytic has expired, update its expiration date first (edit the analytic): the status dropdown does not offer restore options for expired analytics.