from pathlib import Path
from datetime import timedelta

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = '*****************************************************************'

DEBUG = False

# Update settings
UPDATE_ON = "release" # Possible values: commit|release
TEMP_FOLDER = "/data/tmp"
VENV_PATH = "/data/venv"

# Should the login form be displayed?
# It can be disabled if you are using an external authentication provider (PingID, EntraID)
SHOW_LOGIN_FORM = True

ALLOWED_HOSTS = ['deephunter.domain.com']

# Which auth provider are you using (pingid|entraid).
# Set to an empty string for local authentication
AUTH_PROVIDER = 'entraid'

# USER and GROUP. Used by deployment script to apply correct permissions
USER_GROUP = "user:group"
SERVER_USER = "www-data"

# GitHub URL used by the deploy.sh script to clone the repo
GITHUB_URL = "https://github.com/sebastiendamaye/deephunter.git"
GITHUB_LATEST_RELEASE_URL = 'https://api.github.com/repos/sebastiendamaye/deephunter/releases/latest'
GITHUB_COMMIT_URL = 'https://raw.githubusercontent.com/sebastiendamaye/deephunter/refs/heads/main/static/commit_id.txt'

# Max retention (in days). By default 90 days (3 months)
DB_DATA_RETENTION = 90

# Max number of distinct hostnames to consider an analytic as rare
RARE_OCCURRENCES_THRESHOLD = 10

# Threshold for max number of hosts saved to DB for a given analytic (campaigns).
# By default 1000
CAMPAIGN_MAX_HOSTS_THRESHOLD = 1000

# Actions applied to analytics if CAMPAIGN_MAX_HOSTS_THRESHOLD is reached several times
ON_MAXHOSTS_REACHED = {
    "THRESHOLD": 3,
    "DISABLE_RUN_DAILY": True,
    "DELETE_STATS": True
}

# Analytics per page in the list view
ANALYTICS_PER_PAGE = 50

# Workflow settings
DAYS_BEFORE_REVIEW = 30  # Number of days before an analytic is considered for review
DISABLE_ANALYTIC_ON_REVIEW = False  # Disable analytics with status 'REVIEW'

# Actions applied to analytics once their (optional) expiration date is reached.
# Expired analytics are always unlocked and removed from campaigns (run_daily unset).
# STATUS: status applied to expired analytics ('ARCH', 'PENDING' or 'REVIEW')
ON_ANALYTIC_EXPIRATION = {
    "STATUS": "ARCH"
}

# Automatically regenerate stats when analytic query field is changed
AUTO_STATS_REGENERATION = True

# Coverage assessment (POST /api/coverage/assess/ and the assess_coverage MCP tool).
# Optional: missing keys use these default values. See docs/settings.rst.
COVERAGE_ASSESSMENT = {
    # Query language of each connector ('powerquery' or 'kql'), merged with the defaults
    'QUERY_LANGUAGES': {
        'sentinelone': 'powerquery',
        'microsoftdefender': 'kql',
        'microsoftsentinel': 'kql',
    },
    # SOLID: at least this many strong standing analytics, one of them at least this confidence
    'SOLID_MIN_STANDING': 2,
    'SOLID_MIN_CONFIDENCE': 2,
    # Standing analytics with these statuses / categories are weak coverage (never SOLID)
    'WEAK_STATUSES': ['DRAFT', 'REVIEW', 'PENDING'],
    'WEAK_CATEGORIES': ['Triage', 'Threat Hunting', 'Manual Threat Hunting'],
    # Noisy (weak): max hosts threshold reached this many times, or this many endpoints per day on average
    'NOISY_MAXHOSTS_COUNT': 3,
    'NOISY_AVG_DAILY_ENDPOINTS': 100,
    # Weak: mapped to more than this many distinct parent MITRE techniques (broad mapping;
    # sub-techniques count as their parent)
    'BROAD_MITRE_MAPPING': 5,
    # Similarity from which a complementary analytic on a SOLID technique makes the A gate PARTIAL
    'SIMILARITY_PARTIAL': 0.6,
    # Distinctive query values: in at most this share of the analytics (or at most VALUE_MIN_DF analytics)
    'VALUE_MAX_SHARE': 0.05,
    'VALUE_MIN_DF': 2,
    # Related through values only: at least VALUE_MIN_SHARED values, or one in at most VALUE_RARE_DF analytics
    'VALUE_MIN_SHARED': 2,
    'VALUE_RARE_DF': 3,
    # Fields whose values are never distinctive (replaces the default list)
    'VALUE_IGNORED_FIELDS': [
        'endpoint.os', 'endpoint.type', 'event.type', 'event.category', 'datasource.name',
        'datasource.vendor', 'datasource.category', 'os.name', 'site.name',
        'ActionType', 'OSPlatform', 'DeviceCategory',
    ],
    # Default and maximum number of related analytics returned
    'MAX_RELATED': 20,
    'MAX_RELATED_LIMIT': 100,
}

# For repo import when FK/M2M fields don't exist in your DB, should the missing relation be created
# target_os and mitre_techniques won't be automatically created. If not in your database, analytic will be created without empty values
# Vulnerabilities base score will default to 0
REPO_IMPORT_CREATE_FIELD_IF_NOT_EXIST = {
    "category": "false",
    "threats": "false",
    "actors": "false",
    "vulnerabilities": "false",
}
# Default values when analytics are imported from a repo
REPO_IMPORT_DEFAULT_STATUS = "DRAFT"
REPO_IMPORT_DEFAULT_RUN_DAILY = False

# List of users and groups to send notifications to for each notification level
NOTIFICATIONS_RECIPIENTS = {
    'debug':   {'users': ['admin'], 'groups': []},
    'info':    {'users': ['admin'], 'groups': ['manager', 'viewer']},
    'success': {'users': [''], 'groups': ['manager']},
    'warning': {'users': [''], 'groups': ['']},
    'error':   {'users': [''], 'groups': ['']},
}
# Notifications auto deleted after x days for each notification level
AUTO_DELETE_NOTIFICATIONS_AFTER = {
    'debug':   1,
    'info':    7,
    'success': 7,
    'warning': 30,
    'error':   30,
}

# Choose AI connector. Leave empty string to disable AI features
AI_CONNECTOR = "gemini"

# Proxy settings
PROXY = {
    'http': 'http://proxy:port',
    'https': 'http://proxy:port'
}

# Keep ModelBackend around for per-user permissions and local superuser (admin)
AUTHENTICATION_BACKENDS = [
    'django.contrib.auth.backends.ModelBackend',
]

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    
    # Django plugins
    'django_extensions',
    'django.contrib.humanize',
    'dbbackup',
    'django_markup',
    'simple_history',
    'rest_framework',
    'knox',

    # DeepHunter apps
    'qm',
    'extensions',
    'reports',
    'connectors',
    'repos',
    'notifications',
    'dashboard',
    'config',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'simple_history.middleware.HistoryRequestMiddleware',
    'django_auto_logout.middleware.auto_logout',
]

ROOT_URLCONF = 'deephunter.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'django_auto_logout.context_processors.auto_logout_client',
            ],
        },
    },
]

WSGI_APPLICATION = 'deephunter.wsgi.application'

# Database
# https://docs.djangoproject.com/en/4.1/ref/settings/#databases

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': 'deephunter',
        'USER': 'deephunter',
        'PASSWORD': '**********************',
        'HOST': '127.0.0.1',
        'PORT': '3306'
    }
}

# Password validation
# https://docs.djangoproject.com/en/4.1/ref/settings/#auth-password-validators

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

# Internationalization
# https://docs.djangoproject.com/en/4.1/topics/i18n/

LANGUAGE_CODE = 'en-us'

TIME_ZONE = 'Europe/Paris'

USE_I18N = True

USE_TZ = True


# Static files (CSS, JavaScript, Images)
# https://docs.djangoproject.com/en/4.1/howto/static-files/

STATIC_URL = 'static/'
STATIC_ROOT = '{}/static'.format(BASE_DIR)

# Default primary key field type
# https://docs.djangoproject.com/en/4.1/ref/settings/#default-auto-field

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


LOGIN_URL = '/admin/login/'

### dbbackup settings (encrypted backups)
# django-dbbackup >= 4.1 configures storage via Django's STORAGES setting
# (the old DBBACKUP_STORAGE / DBBACKUP_STORAGE_OPTIONS were removed in 5.x).
# Defining STORAGES replaces Django's defaults wholesale (they are NOT merged),
# so the "default" and "staticfiles" backends must be redeclared alongside
# "dbbackup", otherwise Django raises staticfiles.E005.
STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
    "dbbackup": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
        "OPTIONS": {"location": "/data/backups/"},
    },
}
DBBACKUP_GPG_RECIPIENT = 'email@domain.com'
DBBACKUP_GPG_ALWAYS_TRUST = True

# Logout automatically after 1 hour
AUTO_LOGOUT = {
    'IDLE_TIME': timedelta(minutes=60),
    'REDIRECT_TO_LOGIN_IMMEDIATELY': True,
}

CELERY_BROKER_URL = "redis://localhost:6379"
CELERY_RESULT_BACKEND = "redis://localhost:6379"

### REST API settings (Django REST Framework + django-rest-knox)
REST_FRAMEWORK = {
    # Knox token auth is the default for the API. SessionAuthentication is kept
    # so the browsable API works for logged-in users during development.
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'knox.auth.TokenAuthentication',
        'rest_framework.authentication.SessionAuthentication',
    ),
    'DEFAULT_PERMISSION_CLASSES': (
        'rest_framework.permissions.IsAuthenticated',
    ),
}

REST_KNOX = {
    # Tokens expire after 12 hours of issuance. Set to None to disable expiry.
    'TOKEN_TTL': timedelta(hours=12),
    'TOKEN_LIMIT_PER_USER': None,
    'AUTO_REFRESH': False,
}
