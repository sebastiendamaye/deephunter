"""
FR #375 - Tests of the coverage assessment (qm/coverage.py) and of its REST endpoint.
"""
from django.contrib.auth.models import Permission, User
from django.test import override_settings
from rest_framework.test import APIClient

from qm.coverage import assess_coverage
from qm.models import Analytic, MitreTechnique
from qm.tests import AnalyticSignalsTestCase

BASE = "endpoint.os = 'linux' and event.type = 'Process Creation' and tgt.process.name = 'secretsdump.py'"


@override_settings(COVERAGE_ASSESSMENT={'QUERY_LANGUAGES': {'testconnector': 'powerquery'}})
class CoverageAssessmentTests(AnalyticSignalsTestCase):

    def setUp(self):
        super().setUp()
        self.t1003 = MitreTechnique.objects.create(mitre_id='T1003', name='OS Credential Dumping', is_subtechnique=False)
        self.t1003_006 = MitreTechnique.objects.create(
            mitre_id='T1003.006', name='DCSync', is_subtechnique=True, mitre_technique=self.t1003)
        self.t1003_001 = MitreTechnique.objects.create(
            mitre_id='T1003.001', name='LSASS Memory', is_subtechnique=True, mitre_technique=self.t1003)
        t1558 = MitreTechnique.objects.create(mitre_id='T1558', name='Steal or Forge Kerberos Tickets',
                                              is_subtechnique=False)
        MitreTechnique.objects.create(mitre_id='T1558.003', name='Kerberoasting', is_subtechnique=True,
                                      mitre_technique=t1558)

    def _analytic(self, name, query, techniques=(), **fields):
        fields.setdefault('status', 'PUB')
        fields.setdefault('create_rule', False)
        analytic = Analytic.objects.create(name=name, connector=self.connector, query=query, **fields)
        analytic.mitre_techniques.set(MitreTechnique.objects.filter(mitre_id__in=techniques))
        return analytic

    def _assess(self, query, techniques=('T1003.006',), **params):
        return assess_coverage({
            'analytic': None, 'connector': self.connector, 'query': query,
            'mitre_techniques': list(techniques), **params,
        })

    def _related(self, result, analytic):
        return next(r for r in result['related_analytics'] if r['id'] == analytic.id)

    def test_duplicate_of_standing_analytic_fails(self):
        existing = self._analytic('existing', BASE, ['T1003.006'])
        result = self._assess(BASE)
        self.assertEqual(self._related(result, existing)['logic']['type'], 'duplicate')
        self.assertEqual(result['summary']['suggested_a'], 'FAIL')
        self.assertEqual(result['summary']['suggested_action'], 'drop')

    def test_contained_in_standing_analytic_fails_with_merge(self):
        existing = self._analytic('existing', BASE, ['T1003.006'])
        result = self._assess(BASE + " and src.process.user = 'root'")
        self.assertEqual(self._related(result, existing)['logic']['type'], 'contained_in')
        self.assertEqual(result['summary']['suggested_action'], f'merge_into:{existing.id}')

    def test_duplicate_of_non_standing_analytic_suggests_update(self):
        existing = self._analytic('existing', BASE, ['T1003.006'], run_daily=False)
        result = self._assess(BASE)
        self.assertFalse(self._related(result, existing)['standing'])
        self.assertEqual(result['summary']['suggested_a'], 'PARTIAL')
        self.assertEqual(result['summary']['suggested_action'], f'update:{existing.id}')

    def test_broader_candidate_suggests_update(self):
        existing = self._analytic('existing', BASE, ['T1003.006'])
        result = self._assess("endpoint.os = 'linux' and event.type = 'Process Creation'")
        self.assertEqual(self._related(result, existing)['logic']['type'], 'contains')
        self.assertEqual(result['summary']['suggested_a'], 'PASS')
        self.assertEqual(result['summary']['suggested_action'], f'update:{existing.id}')

    def test_blind_technique_passes(self):
        result = self._assess(BASE, techniques=['T1558.003'])
        self.assertEqual(result['technique_coverage'][0]['tier'], 'BLIND')
        self.assertEqual(result['summary']['suggested_a'], 'PASS')
        self.assertEqual(result['summary']['suggested_action'], 'create')

    def test_tiers_and_related_selection(self):
        a = self._analytic('a', "tgt.process.name = 'a'", ['T1003.006'], confidence=3)
        b = self._analytic('b', "tgt.process.name = 'b'", ['T1003.006'])
        parent = self._analytic('parent', "tgt.process.name = 'c'", ['T1003'])
        sibling = self._analytic('sibling', "tgt.process.name = 'd'", ['T1003.001'])
        result = self._assess(BASE)
        self.assertEqual(result['technique_coverage'][0]['tier'], 'SOLID')
        self.assertEqual(result['technique_coverage'][0]['analytics'], sorted([a.id, b.id]))
        related_ids = {r['id'] for r in result['related_analytics']}
        self.assertIn(parent.id, related_ids)
        self.assertNotIn(sibling.id, related_ids)

    def test_fragile_when_only_low_confidence(self):
        self._analytic('a', "tgt.process.name = 'a'", ['T1003.006'], confidence=1)
        self._analytic('b', "tgt.process.name = 'b'", ['T1003.006'], confidence=1)
        self.assertEqual(self._assess(BASE)['technique_coverage'][0]['tier'], 'FRAGILE')

    def test_related_through_distinctive_query_value(self):
        unmapped = self._analytic('unmapped', "tgt.process.cmdline contains 'secretsdump.py'")
        result = self._assess(BASE)
        self.assertIn('query_value:secretsdump.py', self._related(result, unmapped)['matched_on'])

    def test_duplicate_found_without_mitre_or_distinctive_value(self):
        # 'mac' is too short to be a distinctive value
        unmapped = self._analytic('unmapped', "endpoint.os = 'mac'")
        result = self._assess("endpoint.os = 'mac'", techniques=[])
        related = self._related(result, unmapped)
        self.assertEqual(related['matched_on'], ['query_logic'])
        self.assertEqual(result['summary']['suggested_a'], 'FAIL')

    def test_unknown_technique_warning(self):
        result = self._assess(BASE, techniques=['T9999'])
        self.assertIsNone(result['technique_coverage'][0]['tier'])
        self.assertTrue(any('T9999' in w for w in result['warnings']))

    def test_existing_analytic_is_excluded_from_its_own_assessment(self):
        existing = self._analytic('existing', BASE, ['T1003.006'])
        twin = self._analytic('twin', BASE, ['T1003.006'])
        result = assess_coverage({'analytic': existing})
        self.assertEqual(result['analytic_id'], existing.id)
        self.assertEqual([r['id'] for r in result['related_analytics']], [twin.id])

    def test_archived_analytics_are_ignored(self):
        self._analytic('archived', BASE, ['T1003.006'], status='ARCH')
        result = self._assess(BASE)
        self.assertEqual(result['related_analytics'], [])
        self.assertEqual(result['summary']['suggested_a'], 'PASS')


@override_settings(COVERAGE_ASSESSMENT={'QUERY_LANGUAGES': {'testconnector': 'powerquery'}})
class CoverageAssessmentApiTests(AnalyticSignalsTestCase):

    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user('svc')
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def _post(self, payload):
        return self.client.post('/api/coverage/assess/', payload, format='json')

    def test_requires_view_analytic(self):
        response = self._post({'connector': 'testconnector', 'query': BASE})
        self.assertEqual(response.status_code, 403)

    def test_assess_candidate(self):
        self.user.user_permissions.add(Permission.objects.get(codename='view_analytic'))
        response = self._post({
            'connector': 'testconnector', 'query': BASE, 'mitre_techniques': [],
            'window': {'start': '2026-11-01T00:00:00Z', 'end': '2026-12-01'},
        })
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()['summary']['suggested_a'], 'PASS')
        self.assertEqual(response.json()['window'], {'start': '2026-11-01', 'end': '2026-12-01'})

    def test_candidate_or_analytic_id_required(self):
        self.user.user_permissions.add(Permission.objects.get(codename='view_analytic'))
        self.assertEqual(self._post({'connector': 'testconnector'}).status_code, 400)
        self.assertEqual(self._post({'analytic_id': 1, 'query': BASE}).status_code, 400)
        self.assertEqual(self._post({'analytic_id': 999999}).status_code, 400)
