Create or modify threat hunting analytics
#########################################

To create a new threat hunting analytic, go to the **Aalytics > Create analytic** menu.

.. image:: ../img/create_analytic.png
  :width: 1500
  :alt: create threat hunting analytic

The optional **Expiration date** field (below the "Run daily lock" flag) defines the last day of detection (inclusive) for time-boxed analytics, for example analytics based on IOCs. It uses the date picker of your browser. Once expired, the analytic is automatically unlocked, removed from the campaigns and its status is updated. See `Expiration date <../intro.html#expiration-date>`_. The expiration date cannot be set in the past, and an expired analytic cannot be published again until its expiration date is updated.

You can also create a threat hunting analytic by cloning an existing one. To do this, go to the **Analytics** page, expand the threat hunting analytic you want to clone, and click on the **Clone analytic** button. This will open the threat hunting analytic form pre-filled, without a name. You can then modify it as needed and save it.

.. image:: ../img/clone_analytic.png
  :alt: clone threat hunting analytic
