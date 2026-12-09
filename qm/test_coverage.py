"""
FR #375 - Tests of the coverage assessment (qm/coverage.py) and of its REST endpoint.
"""
from django.contrib.auth.models import Permission, User
from django.test import override_settings
from rest_framework.test import APIClient

from qm.coverage import assess_coverage
from qm.models import Analytic, AnalyticMeta, Category, MitreTechnique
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

    def _meta(self, analytic, **fields):
        AnalyticMeta.objects.update_or_create(analytic=analytic, defaults=fields)
        return Analytic.objects.get(pk=analytic.pk)

    def test_weak_standing_analytics_never_make_a_technique_solid(self):
        # Standing, but DRAFT / REVIEW, Triage, or noisy: weak coverage
        self._analytic('draft', "tgt.process.name = 'a'", ['T1003.006'], status='DRAFT', confidence=4)
        self._analytic('review', "tgt.process.name = 'b'", ['T1003.006'], status='REVIEW', confidence=4)
        triage = Category.objects.create(name='Triage', short_name='TRG')
        self._analytic('triage', "tgt.process.name = 'c'", ['T1003.006'], confidence=4, category=triage)
        noisy = self._analytic('noisy', "tgt.process.name = 'd'", ['T1003.006'], confidence=4)
        self._meta(noisy, maxhosts_count=117)
        tc = self._assess(BASE)['technique_coverage'][0]
        self.assertEqual(tc['tier'], 'FRAGILE')
        self.assertEqual((tc['standing_analytics'], tc['strong_standing'], tc['weak_standing']), (4, 0, 4))
        self.assertEqual(tc['noisy_analytics'], [noisy.id])
        self.assertEqual(tc['by_status'], {'DRAFT': 1, 'PUB': 2, 'REVIEW': 1})
        self.assertEqual(tc['never_matched'], 4)

    def test_related_coverage_grade(self):
        draft = self._analytic('draft', "tgt.process.name = 'a'", ['T1003.006'], status='DRAFT')
        related = self._related(self._assess(BASE), draft)
        self.assertEqual(related['coverage'], 'weak')
        self.assertEqual(related['weak_reasons'], ['status:DRAFT'])

    def test_implicit_and_containment(self):
        existing = self._analytic('existing', "endpoint.os = 'linux' tgt.process.name = 'secretsdump.py'",
                                  ['T1003.006'])
        result = self._assess("endpoint.os = 'linux' tgt.process.name = 'secretsdump.py' src.process.user = 'root'")
        self.assertEqual(self._related(result, existing)['logic']['type'], 'contained_in')
        self.assertEqual(result['summary']['suggested_a'], 'FAIL')

    def test_text_only_comparison_is_unassessed(self):
        existing = self._analytic('existing', "tgt.process.name = 'secretsdump.py' + x", ['T1003.006'])
        result = self._assess(BASE)
        self.assertEqual(self._related(result, existing)['logic']['type'], 'unassessed')
        self.assertEqual(result['summary']['unassessed'], [existing.id])
        self.assertIn('compared as text only', result['summary']['rationale'])

    def test_one_shared_common_value_does_not_relate(self):
        config = {'QUERY_LANGUAGES': {'testconnector': 'powerquery'}, 'VALUE_MIN_DF': 3, 'VALUE_RARE_DF': 1}
        one = self._analytic('one', "endpoint.os = 'linux' and tgt.process.cmdline contains 'certutil'")
        self._analytic('other', "tgt.process.cmdline contains 'certutil'")
        two = self._analytic('two', "tgt.process.cmdline contains:anycase ('certutil', 'urlcache')")
        with self.settings(COVERAGE_ASSESSMENT=config):
            result = self._assess("endpoint.os = 'linux' and tgt.process.cmdline contains:anycase "
                                  "('certutil', 'urlcache', 'split')", techniques=['T1558.003'])
        related_ids = [r['id'] for r in result['related_analytics']]
        # 'linux' is an ignored field value; 'certutil' alone is not rare enough; two shared values are
        self.assertNotIn(one.id, related_ids)
        self.assertEqual(related_ids, [two.id])
        self.assertEqual(self._related(result, two)['matched_on'], ['query_value:urlcache', 'query_value:certutil'])

    def test_file_name_matches_its_stem(self):
        # No MITRE mapping in common: found through 'secretsdump' only
        existing = self._analytic('existing', "tgt.process.cmdline contains:anycase ('secretsdump', 'getTGT')",
                                  ['T1558.003'])
        result = self._assess("tgt.process.name = 'secretsdump.py' and tgt.process.cmdline contains 'krbtgt'",
                              techniques=[])
        self.assertEqual(self._related(result, existing)['matched_on'], ['query_value:secretsdump'])

    def test_plain_words_do_not_relate_analytics_on_other_oses(self):
        from qm.models import TargetOs
        linux, windows = TargetOs.objects.create(name='Linux'), TargetOs.objects.create(name='Windows')
        win_word = self._analytic('win_word', "tgt.file.path contains 'C:\\\\Windows\\\\security\\\\'")
        win_word.target_os.set([windows])
        win_file = self._analytic('win_file', "tgt.file.path contains 'pam_unix.so'")
        win_file.target_os.set([windows])
        no_os = self._analytic('no_os', "tgt.file.path contains 'security'")
        result = self._assess("tgt.file.path contains '/lib/security/pam_unix.so'", techniques=[],
                              target_os=['Linux'])
        related_ids = {r['id'] for r in result['related_analytics']}
        self.assertNotIn(win_word.id, related_ids)  # plain word, different OS
        self.assertIn(win_file.id, related_ids)     # file name: kept despite the OS
        self.assertIn(no_os.id, related_ids)        # no target OS: os_overlap unknown
        self.assertIsNone(self._related(result, no_os)['os_overlap'])

    def test_related_truncated(self):
        for n in range(3):
            self._analytic(f'a{n}', f"tgt.process.name = '{n}'", ['T1003.006'])
        result = self._assess(BASE, options={'max_related': 2})
        self.assertEqual(result['related_total'], 3)
        self.assertTrue(result['related_truncated'])

    def test_assessed_analytic_keep(self):
        existing = self._analytic('existing', BASE, ['T1003.006'])
        result = assess_coverage({'analytic': existing})
        self.assertEqual(result['summary']['suggested_action'], 'keep')
        self.assertTrue(result['assessed_analytic']['standing'])
        self.assertIn('without the assessed analytic', result['summary']['rationale'])

    def test_assessed_analytic_with_query_error(self):
        existing = self._meta(self._analytic('existing', BASE, ['T1003.006']),
                              query_error=True, query_error_message='Query timed out')
        result = assess_coverage({'analytic': existing})
        self.assertEqual(result['summary']['suggested_action'], f'fix:{existing.id}')
        self.assertFalse(result['assessed_analytic']['standing'])
        self.assertEqual(result['assessed_analytic']['not_standing_reasons'], ['query_error'])
        self.assertTrue(result['assessed_analytic']['health']['query_error'])
        self.assertTrue(any('query error' in w and 'Query timed out' in w for w in result['warnings']))
        self.assertIn('not standing itself: query_error', result['summary']['rationale'])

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

    def test_unknown_connector_lists_valid_ones(self):
        self.user.user_permissions.add(Permission.objects.get(codename='view_analytic'))
        response = self._post({'connector': 'xyz', 'query': BASE})
        self.assertEqual(response.status_code, 400)
        message = str(response.json()['connector'])
        self.assertIn("Unknown connector 'xyz'", message)
        self.assertIn('testconnector', message)

    def test_malformed_mitre_id_is_rejected(self):
        self.user.user_permissions.add(Permission.objects.get(codename='view_analytic'))
        response = self._post({'connector': 'testconnector', 'query': BASE, 'mitre_techniques': ['T1003.6']})
        self.assertEqual(response.status_code, 400)
        self.assertIn('T1003.6', str(response.json()['mitre_techniques']))
