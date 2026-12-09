"""
FR #375 - Tests of the query logic comparison (qm/coverage_logic.py).

Plain unittest tests with no database: qm.coverage_logic has no Django import,
so they also run without Django (python -m unittest qm.test_coverage_logic).
"""
import unittest

from qm.coverage_logic import KQL, POWERQUERY, classify, parse_query, value_terms

S1_PSEXEC = "endpoint.os = 'windows'\r\nand event.type = 'IP Connect'\r\nand src.process.name matches 'psexec\\\\.exe'"
KQL_AKAMAI = ('AkamaiSIEMEvent\r\n| where HttpRequestMethod in ("CONNECT", "TRACK", "MOVE", "COPY", '
              '"MKCOL", "LOCK", "UNLOCK", "SEARCH")\r\n| project Computer = DstDvcHostname')


def pq(query):
    return parse_query(query, POWERQUERY)


def kql(query):
    return parse_query(query, KQL)


IMPLICIT_AND = ("dataSource.name='SentinelOne' endpoint.os='linux' event.type='Process Creation' "
                "tgt.process.cmdline contains:anycase ('secretsdump','getTGT')")


class ParseTests(unittest.TestCase):

    def test_powerquery_implicit_and(self):
        parsed = pq(IMPLICIT_AND)
        self.assertTrue(parsed.ok, parsed.error)
        self.assertTrue(parsed.conjunctive)
        self.assertEqual(len(parsed.predicates), 4)
        explicit = IMPLICIT_AND.replace("' ", "' AND ")
        self.assertEqual(parsed.canonical, pq(explicit).canonical)

    def test_powerquery_implicit_and_with_negation_and_regex(self):
        parsed = pq("endpoint.os='linux' !(src.process.name in:anycase ('a','b')) "
                    "tgt.process.cmdline matches '\\bpip\\s+install' not src.process.user = 'root'")
        self.assertTrue(parsed.ok, parsed.error)
        self.assertFalse(parsed.conjunctive)
        self.assertEqual(len(parsed.predicates), 4)
        self.assertIn('not ( src.process.name in:anycase (a,b) )', parsed.canonical)

    def test_kql_requires_explicit_and(self):
        self.assertFalse(kql("T | where a == 'x' b == 'y'").ok)

    def test_powerquery_conjunction(self):
        parsed = pq(S1_PSEXEC)
        self.assertTrue(parsed.ok, parsed.error)
        self.assertTrue(parsed.conjunctive)
        self.assertEqual(len(parsed.predicates), 3)
        self.assertIn("src.process.name matches psexec\\\\.exe", parsed.keys)

    def test_powerquery_display_stages_are_ignored(self):
        self.assertEqual(
            pq(S1_PSEXEC).canonical,
            pq(S1_PSEXEC + " | columns endpoint.name, src.process.cmdline | sort -endpoint.name | limit 10").canonical,
        )

    def test_powerquery_processing_stage_is_kept(self):
        parsed = pq(S1_PSEXEC + " | group nb=count() by endpoint.name | filter nb > 5")
        self.assertTrue(parsed.ok, parsed.error)
        self.assertEqual(len(parsed.post_stages), 2)
        self.assertFalse(parsed.containment_assessable)

    def test_powerquery_anycase_operators_lowercase_values(self):
        parsed = pq("src.process.cmdline contains:anycase 'MiMiKatz' and tgt.file.path in:anycase('C:\\\\A', 'c:\\\\b')")
        self.assertTrue(parsed.ok, parsed.error)
        self.assertIn("src.process.cmdline contains:anycase mimikatz", parsed.keys)
        self.assertIn("tgt.file.path in:anycase (c:\\\\a,c:\\\\b)", parsed.keys)

    def test_case_sensitive_operator_keeps_case(self):
        self.assertIn("src.process.name = Cmd.exe", pq("src.process.name = 'Cmd.exe'").keys)

    def test_kql_table_where_and_display(self):
        parsed = kql(KQL_AKAMAI)
        self.assertTrue(parsed.ok, parsed.error)
        self.assertTrue(parsed.conjunctive)
        self.assertIn("$table == AkamaiSIEMEvent", parsed.keys)
        self.assertEqual(parsed.post_stages, ())

    def test_kql_negated_and_case_insensitive_operators(self):
        parsed = kql('DeviceProcessEvents | where FileName =~ "PowerShell.exe" and ProcessCommandLine !contains "Update"')
        self.assertTrue(parsed.ok, parsed.error)
        self.assertIn("FileName =~ powershell.exe", parsed.keys)
        self.assertIn("ProcessCommandLine !contains update", parsed.keys)

    def test_kql_let_statement_is_complex(self):
        parsed = kql('let x = 1; DeviceProcessEvents | where FileName == "a.exe"')
        self.assertTrue(parsed.ok, parsed.error)
        self.assertTrue(parsed.complex)
        self.assertFalse(parsed.containment_assessable)

    def test_or_and_not_are_not_conjunctive(self):
        self.assertFalse(pq("a = 'x' or b = 'y'").conjunctive)
        self.assertFalse(pq("a = 'x' and not b = 'y'").conjunctive)

    def test_unreadable_query_is_not_ok(self):
        parsed = pq("a = 'x' + b")
        self.assertFalse(parsed.ok)
        self.assertTrue(parsed.error)

    def test_unknown_language_is_text_only(self):
        parsed = parse_query("anything = 1", 'other:foo')
        self.assertFalse(parsed.ok)
        self.assertEqual(parsed.normalized, "anything = 1")

    def test_values_are_split_into_distinctive_terms(self):
        self.assertEqual(value_terms("psexec\\\\.exe"), {"psexec.exe", "psexec"})
        self.assertEqual(
            value_terms("\\\\Users\\\\.*?\\\\AppData\\\\Local\\\\Temp\\\\Temp1_"),
            {"users", "appdata", "local", "temp", "temp1"},
        )
        self.assertIn("psexec.exe", pq(S1_PSEXEC).values)

    def test_file_name_stem_is_a_term(self):
        self.assertEqual(value_terms("secretsdump.py"), {"secretsdump.py", "secretsdump"})
        self.assertEqual(value_terms("example.com"), {"example.com"})  # not a file extension
        self.assertEqual(value_terms("a.py"), {"a.py"})  # stem too short to be a term

    def test_regex_escapes_are_not_terms(self):
        self.assertEqual(value_terms("\\bpip3?\\s+install", regex=True), {"pip3", "install"})
        self.assertIn("bpip3", value_terms("\\bpip3"))  # not a regex: kept as is
        parsed = pq("tgt.process.cmdline matches '\\bcertutil\\s'")
        self.assertEqual(parsed.values, {"certutil"})

    def test_ignored_fields_give_no_terms(self):
        parsed = parse_query(IMPLICIT_AND, POWERQUERY, {'endpoint.os', 'event.type', 'datasource.name'})
        self.assertEqual(parsed.values, {"secretsdump", "gettgt"})


class ClassifyTests(unittest.TestCase):

    def assertType(self, candidate, existing, expected, same_connector=True):
        result = classify(candidate, existing, same_connector)
        self.assertEqual(result['type'], expected, result)
        return result

    def test_duplicate_ignores_order_whitespace_and_display(self):
        reordered = ("src.process.name matches 'psexec\\\\.exe'   and endpoint.os = 'windows' "
                     "AND event.type = 'IP Connect' | columns endpoint.name")
        result = self.assertType(pq(S1_PSEXEC), pq(reordered), 'duplicate')
        self.assertEqual(result['method'], 'exact')

    def test_one_different_condition_is_never_a_duplicate(self):
        # Many shared conditions, but cmd.exe vs powershell.exe: disjoint events
        base = "endpoint.os = 'windows' and event.type = 'Process Creation' and src.process.parent.name = 'winword.exe'"
        result = self.assertType(
            pq(base + " and tgt.process.name = 'cmd.exe'"),
            pq(base + " and tgt.process.name = 'powershell.exe'"),
            'complementary',
        )
        self.assertEqual(result['similarity'], 0.6)

    def test_candidate_adding_a_condition_is_contained_in(self):
        self.assertType(pq(S1_PSEXEC + " and dst.port.number = 445"), pq(S1_PSEXEC), 'contained_in')

    def test_candidate_removing_a_condition_contains(self):
        self.assertType(pq("endpoint.os = 'windows' and event.type = 'IP Connect'"), pq(S1_PSEXEC), 'contains')

    def test_in_list_subset_is_contained_in(self):
        self.assertType(
            pq("event.type = 'Process Creation' and tgt.process.name in ('a.exe', 'b.exe')"),
            pq("event.type = 'Process Creation' and tgt.process.name in ('a.exe', 'b.exe', 'c.exe')"),
            'contained_in',
        )

    def test_equality_is_narrower_than_matching_in_list(self):
        self.assertType(
            kql('DeviceProcessEvents | where FileName == "a.exe"'),
            kql('DeviceProcessEvents | where FileName in ("a.exe", "b.exe")'),
            'contained_in',
        )

    def test_equivalent_lists_are_duplicates(self):
        result = self.assertType(
            pq("tgt.process.name in ('b.exe', 'a.exe')"),
            pq("tgt.process.name in ('a.exe','b.exe')"),
            'duplicate',
        )
        self.assertEqual(result['method'], 'exact')

    def test_no_containment_with_or(self):
        result = self.assertType(
            pq("(a = 'x' or b = 'y') and c = 'z'"),
            pq("(a = 'x' or b = 'y')"),
            'complementary',
        )
        self.assertIn('OR/NOT', result['reasoning'])

    def test_no_containment_across_connectors(self):
        result = self.assertType(pq(S1_PSEXEC + " and dst.port.number = 445"), pq(S1_PSEXEC), 'complementary',
                                 same_connector=False)
        self.assertIn('different connectors', result['reasoning'])

    def test_no_containment_across_kql_tables(self):
        self.assertType(
            kql('DeviceProcessEvents | where FileName == "a.exe" and FolderPath has "temp"'),
            kql('DeviceImageLoadEvents | where FileName == "a.exe"'),
            'complementary',
        )

    def test_different_languages_are_unassessed(self):
        result = self.assertType(pq(S1_PSEXEC), kql(KQL_AKAMAI), 'unassessed')
        self.assertIsNone(result['similarity'])

    def test_unreadable_queries_compared_as_text_are_unassessed(self):
        # Containment can't be assessed from text: unassessed (not complementary)
        result = self.assertType(pq("a = 'x' + b"), pq("a = 'x' + c"), 'unassessed')
        self.assertEqual(result['method'], 'similarity')
        self.assertIsNotNone(result['similarity'])
        self.assertIn('Neither query', result['reasoning'])

    def test_unreadable_identical_text_is_a_duplicate(self):
        self.assertType(pq("a = 'x' + b"), pq("a  =  'x' + b"), 'duplicate')

    def test_implicit_and_contained_in(self):
        # Most SentinelOne analytics join conditions with spaces only
        existing = pq(IMPLICIT_AND)
        candidate = pq(IMPLICIT_AND + " src.process.user = 'root'")
        self.assertTrue(existing.containment_assessable, existing.error)
        self.assertType(candidate, existing, 'contained_in')

    def test_contains_list_subset_is_contained_in(self):
        self.assertType(
            pq(IMPLICIT_AND.replace("('secretsdump','getTGT')", "'SecretsDump'")),
            pq(IMPLICIT_AND),
            'contained_in',
        )


if __name__ == '__main__':
    unittest.main()
