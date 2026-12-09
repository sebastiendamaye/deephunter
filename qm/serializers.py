"""
Serializers for the DeepHunter REST API.

These serializers are designed to be friendly to programmatic clients (e.g. an
external AI assistant creating analytics). Related objects are referenced by
their human-readable natural keys (names / MITRE IDs) rather than by database
primary keys, so callers don't need to know internal IDs.
"""
import re

from rest_framework import exceptions, serializers

from connectors.models import Connector
from .models import (
    Analytic, Category, Tag, MitreTechnique, ThreatName, ThreatActor,
    TargetOs, Vulnerability, SavedSearch, get_expiration_error,
)


# Matches a PowerQuery "| columns" pipe (any spacing / case).
S1_COLUMNS_PIPE = re.compile(r'\|\s*columns\b', re.IGNORECASE)


class ReferencesField(serializers.ListField):
    """
    Exposes a "one source per line" TextField (e.g. Analytic.references) as a
    list of strings. Blank entries are dropped. For backward compatibility, a
    plain newline-separated string is also accepted as input.
    """
    child = serializers.CharField(allow_blank=True)

    def to_internal_value(self, data):
        if isinstance(data, str):
            data = data.splitlines()
        values = super().to_internal_value(data)
        lines = [line.strip() for value in values for line in value.splitlines()]
        return '\n'.join(line for line in lines if line)

    def to_representation(self, value):
        return [line.strip() for line in (value or '').splitlines() if line.strip()]


class AnalyticSerializer(serializers.ModelSerializer):
    """
    Serializer for creating, reading and updating Analytic objects.

    Relations are exposed as natural keys:
      - connector            -> Connector.name (must be an enabled 'analytics' connector)
      - category             -> Category.name
      - tags                 -> Tag.name
      - mitre_techniques     -> MitreTechnique.mitre_id (e.g. "T1059.001")
      - threats              -> ThreatName.name
      - actors               -> ThreatActor.name
      - target_os            -> TargetOs.name
      - vulnerabilities      -> Vulnerability.name (e.g. "CVE-2024-1234")

    Referenced objects must already exist; unknown values raise a validation
    error rather than being created implicitly.

    `references` is exposed as a list of strings (stored one per line).
    """
    # Only enabled analytics connectors are selectable, matching the web UI.
    connector = serializers.SlugRelatedField(
        slug_field='name',
        queryset=Connector.objects.filter(domain='analytics', enabled=True),
        help_text="Name of an enabled 'analytics' connector.",
    )
    category = serializers.SlugRelatedField(
        slug_field='name',
        queryset=Category.objects.all(),
        required=False, allow_null=True,
    )
    tags = serializers.SlugRelatedField(
        slug_field='name', queryset=Tag.objects.all(),
        many=True, required=False,
    )
    mitre_techniques = serializers.SlugRelatedField(
        slug_field='mitre_id', queryset=MitreTechnique.objects.all(),
        many=True, required=False,
    )
    threats = serializers.SlugRelatedField(
        slug_field='name', queryset=ThreatName.objects.all(),
        many=True, required=False,
    )
    actors = serializers.SlugRelatedField(
        slug_field='name', queryset=ThreatActor.objects.all(),
        many=True, required=False,
    )
    target_os = serializers.SlugRelatedField(
        slug_field='name', queryset=TargetOs.objects.all(),
        many=True, required=False,
    )
    vulnerabilities = serializers.SlugRelatedField(
        slug_field='name', queryset=Vulnerability.objects.all(),
        many=True, required=False,
    )
    references = ReferencesField(
        required=False,
        help_text="List of sources (e.g. URLs), one per item.",
    )
    created_by = serializers.StringRelatedField(read_only=True)
    # FR #374 - Date and author of the latest change (django-simple-history)
    modified_at = serializers.SerializerMethodField()
    modified_by = serializers.SerializerMethodField()

    class Meta:
        model = Analytic
        fields = [
            'id', 'name', 'description', 'notes', 'created_by', 'pub_date',
            'status', 'confidence', 'relevance', 'category',
            'weighted_relevance', 'connector', 'query', 'columns', 'tags',
            'mitre_techniques', 'threats', 'actors', 'target_os',
            'vulnerabilities', 'emulation_validation', 'references',
            'create_rule', 'run_daily', 'run_daily_lock', 'dynamic_query',
            'anomaly_threshold_count', 'anomaly_threshold_endpoints',
            'expiration_date', 'modified_at', 'modified_by',
        ]
        # repo is editable=False; created_by / pub_date / weighted_relevance
        # are managed by the server.
        read_only_fields = ['id', 'created_by', 'pub_date', 'weighted_relevance']

    def _latest_history(self, obj):
        # Cached per instance, as both modified_at and modified_by need it
        if not hasattr(obj, '_latest_history'):
            obj._latest_history = (
                obj.history.select_related('history_user')
                .order_by('-history_date', '-history_id').first()
            )
        return obj._latest_history

    def get_modified_at(self, obj):
        # The list/retrieve views annotate the value (see _with_audit_fields in
        # qm/api.py) to avoid one query per analytic. Otherwise (e.g. the
        # response of a create/update), it is read from the history.
        if hasattr(obj, '_modified_at'):
            return obj._modified_at
        history = self._latest_history(obj)
        return history.history_date if history else None

    def get_modified_by(self, obj):
        # null for automated changes (campaigns, expiration, max hosts, ...)
        if hasattr(obj, '_modified_by'):
            return obj._modified_by
        history = self._latest_history(obj)
        return history.history_user.username if history and history.history_user else None

    def validate_status(self, value):
        # Mirror the web UI: only DRAFT and PUB are allowed at creation time.
        if self.instance is None:
            if value not in ('DRAFT', 'PUB'):
                raise serializers.ValidationError(
                    "Only 'DRAFT' or 'PUB' status is allowed when creating an analytic."
                )
            return value

        # Update: an unchanged status is always accepted.
        if value == self.instance.status:
            return value

        # Changing the status of an existing analytic additionally requires the
        # dedicated 'qm.change_analytic_status' permission (as the web UI's
        # status button does).
        request = self.context.get('request')
        if request is None or not request.user.has_perm('qm.change_analytic_status'):
            raise exceptions.PermissionDenied(
                "Changing the status of an analytic requires the "
                "'qm.change_analytic_status' permission."
            )

        # Only transitions allowed by the status workflow are accepted (same
        # rule as the web UI edit form). Imported lazily: qm.utils loads every
        # connector plugin at import time.
        from .utils import get_available_statuses
        allowed = get_available_statuses(self.instance, edit=True)
        if value not in allowed:
            raise serializers.ValidationError(
                f"Cannot change status from '{self.instance.status}' to "
                f"'{value}'. Allowed: {', '.join(allowed) or 'none'}."
            )
        return value

    def validate_query(self, value):
        if not value or not value.strip():
            raise serializers.ValidationError("Query cannot be empty.")
        return value

    def validate(self, attrs):
        # SentinelOne: the scheduled run appends its own
        # "| group ... by endpoint.name, site.name" to the query, and a
        # "| columns" pipe would drop those fields first (breaking the run and
        # the stats). Display columns belong in the separate "columns" field,
        # which is only used to build the console link.
        # Only checked when query or connector is being set, so a PATCH of
        # unrelated fields is not blocked by a pre-existing query.
        if 'query' in attrs or 'connector' in attrs:
            connector = attrs.get('connector') or getattr(self.instance, 'connector', None)
            query = attrs.get('query', getattr(self.instance, 'query', ''))
            if (connector is not None and connector.name == 'sentinelone'
                    and S1_COLUMNS_PIPE.search(query or '')):
                raise serializers.ValidationError({'query': (
                    "The query must not contain a '| columns' pipe. Keep the "
                    "query filter-only and put the '| columns ...' statement in "
                    "the 'columns' field instead."
                )})

        # FR #369 - Expiration date: same validation as the web UI. Unsent fields keep their current value.
        # Not enforced by the model (Analytic.clean), as automated saves must not fail for expired analytics.
        expiration_date = attrs.get('expiration_date', getattr(self.instance, 'expiration_date', None))
        status = attrs.get('status', getattr(self.instance, 'status', 'DRAFT'))
        error = get_expiration_error(self.instance, expiration_date, status)
        if error:
            raise serializers.ValidationError({'expiration_date': error})
        return attrs


class ConnectorSerializer(serializers.ModelSerializer):
    class Meta:
        model = Connector
        fields = ['name', 'description']


class CategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Category
        fields = ['name', 'short_name', 'description']


class TagSerializer(serializers.ModelSerializer):
    class Meta:
        model = Tag
        fields = ['name']


class MitreTechniqueSerializer(serializers.ModelSerializer):
    class Meta:
        model = MitreTechnique
        fields = ['mitre_id', 'name', 'is_subtechnique']


class ThreatNameSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatName
        fields = ['name', 'aka_name']


class ThreatActorSerializer(serializers.ModelSerializer):
    class Meta:
        model = ThreatActor
        fields = ['name', 'aka_name']


class TargetOsSerializer(serializers.ModelSerializer):
    class Meta:
        model = TargetOs
        fields = ['name']


class VulnerabilitySerializer(serializers.ModelSerializer):
    class Meta:
        model = Vulnerability
        fields = ['name', 'base_score', 'description']


class SavedSearchSerializer(serializers.ModelSerializer):
    """Read-only view of a hunting package (saved search)."""
    class Meta:
        model = SavedSearch
        fields = ['name', 'description', 'is_public']


# --- FR #375 - Coverage assessment input -------------------------------------

# Accept plain dates and ISO datetimes (only the date part is used)
_COVERAGE_DATE_FORMATS = ['iso-8601', '%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%S%z']


class CoverageWindowSerializer(serializers.Serializer):
    start = serializers.DateField(required=False, input_formats=_COVERAGE_DATE_FORMATS)
    end = serializers.DateField(required=False, input_formats=_COVERAGE_DATE_FORMATS)

    def validate(self, attrs):
        if attrs.get('start') and attrs.get('end') and attrs['start'] > attrs['end']:
            raise serializers.ValidationError({'start': 'start must be earlier than or equal to end.'})
        return attrs


class CoverageOptionsSerializer(serializers.Serializer):
    include_non_standing = serializers.BooleanField(required=False, default=True)
    max_related = serializers.IntegerField(required=False, min_value=1, max_value=100)


_MITRE_ID_RE = re.compile(r'^T\d{4}(\.\d{3})?$', re.IGNORECASE)


class _CoverageConnectorField(serializers.SlugRelatedField):
    """Connector by name, with an error message listing the valid names (for API / MCP clients)."""

    def to_internal_value(self, data):
        try:
            return super().to_internal_value(data)
        except serializers.ValidationError:
            valid = ', '.join(sorted(self.get_queryset().values_list('name', flat=True)))
            raise serializers.ValidationError(f"Unknown connector '{data}'; valid: {valid}.")


class CoverageAssessmentInputSerializer(serializers.Serializer):
    """
    Input of POST /api/coverage/assess/ (see qm/coverage.py).

    Either a candidate (``connector`` + ``query``, plus MITRE techniques and
    other metadata) or an existing ``analytic_id`` must be given, not both.
    Unknown MITRE techniques, threats or actors are not rejected (a candidate
    may reference values DeepHunter doesn't have yet): they are reported as
    warnings in the result.
    """
    candidate_id = serializers.CharField(required=False, allow_blank=True, max_length=200)
    hunt_id = serializers.CharField(required=False, allow_blank=True, max_length=200)
    analytic_id = serializers.IntegerField(required=False, allow_null=True)
    connector = _CoverageConnectorField(
        slug_field='name', queryset=Connector.objects.filter(domain='analytics'),
        required=False, allow_null=True,
    )
    query = serializers.CharField(required=False, allow_blank=True)
    mitre_techniques = serializers.ListField(child=serializers.CharField(), required=False)
    target_os = serializers.ListField(child=serializers.CharField(max_length=50), required=False)
    threats = serializers.ListField(child=serializers.CharField(max_length=100), required=False)
    actors = serializers.ListField(child=serializers.CharField(max_length=100), required=False)
    window = CoverageWindowSerializer(required=False)
    options = CoverageOptionsSerializer(required=False)

    def validate_mitre_techniques(self, value):
        # Malformed IDs are rejected; well-formed but unknown ones are only warnings in the result
        invalid = [t for t in value if not _MITRE_ID_RE.match(t.strip())]
        if invalid:
            raise serializers.ValidationError(
                f"Invalid MITRE technique ID(s): {', '.join(repr(t) for t in invalid)}; "
                "expected T1234 or T1234.001.")
        return value

    def validate(self, attrs):
        analytic_id = attrs.get('analytic_id')
        candidate_fields = [f for f in ('connector', 'query', 'mitre_techniques', 'target_os', 'threats', 'actors')
                            if attrs.get(f)]
        if analytic_id is not None:
            if candidate_fields:
                raise serializers.ValidationError(
                    f"Give either analytic_id or a candidate, not both (got: {', '.join(candidate_fields)}).")
            analytic = Analytic.objects.exclude(status='ARCH').filter(pk=analytic_id).first()
            if analytic is None:
                raise serializers.ValidationError({'analytic_id': f'No non-archived analytic with id {analytic_id}.'})
            attrs['analytic'] = analytic
            return attrs

        errors = {}
        if not attrs.get('connector'):
            errors['connector'] = 'This field is required (unless analytic_id is given).'
        if not (attrs.get('query') or '').strip():
            errors['query'] = 'This field is required (unless analytic_id is given).'
        if errors:
            raise serializers.ValidationError(errors)
        attrs['analytic'] = None
        return attrs
