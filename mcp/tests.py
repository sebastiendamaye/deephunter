import os
import unittest
from unittest import mock

os.environ.setdefault("DEEPHUNTER_API_TOKEN", "test-token")

import httpx
from mcp.server.mcpserver.exceptions import ToolError

import mcp.deephunter_mcp as mcp_module


class AnalyticReferenceSerializationTests(unittest.TestCase):
    def test_create_analytic_serializes_references_to_newlines(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.create_analytic(
                name="Test analytic",
                connector="sentinelone",
                query="src.process.name = 'cmd.exe'",
                references=["https://example.com/one", "https://example.com/two"],
            )

        self.assertEqual(
            mock_post.call_args[0][1]["references"],
            "https://example.com/one\nhttps://example.com/two",
        )

    def test_update_analytic_serializes_references_to_newlines(self):
        with mock.patch.object(mcp_module, "_patch", return_value={"ok": True}) as mock_patch:
            mcp_module.update_analytic(
                analytic_id=42,
                references=["https://example.com/one", "https://example.com/two"],
            )

        self.assertEqual(
            mock_patch.call_args[0][1]["references"],
            "https://example.com/one\nhttps://example.com/two",
        )


class AnalyticSchedulingAndExpirationTests(unittest.TestCase):
    """FR #369 - run_daily, run_daily_lock and expiration_date are exposed by the MCP tools"""

    def test_create_analytic_sends_scheduling_fields(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.create_analytic(
                name="IOC analytic",
                connector="sentinelone",
                query="dst.ip.address = '203.0.113.10'",
                run_daily=True,
                run_daily_lock=True,
                expiration_date="2026-12-31",
            )
        payload = mock_post.call_args[0][1]
        self.assertIs(payload["run_daily"], True)
        self.assertIs(payload["run_daily_lock"], True)
        self.assertEqual(payload["expiration_date"], "2026-12-31")

    def test_create_analytic_omits_unset_scheduling_fields(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.create_analytic(name="Test", connector="sentinelone", query="x")
        payload = mock_post.call_args[0][1]
        for key in ("run_daily", "run_daily_lock", "expiration_date"):
            self.assertNotIn(key, payload)

    def test_update_analytic_sends_false_flags(self):
        with mock.patch.object(mcp_module, "_patch", return_value={"ok": True}) as mock_patch:
            mcp_module.update_analytic(analytic_id=42, run_daily=False, run_daily_lock=False)
        self.assertEqual(mock_patch.call_args[0][1], {"run_daily": False, "run_daily_lock": False})

    def test_update_analytic_clears_expiration_date(self):
        with mock.patch.object(mcp_module, "_patch", return_value={"ok": True}) as mock_patch:
            mcp_module.update_analytic(analytic_id=42, clear_expiration_date=True)
        self.assertEqual(mock_patch.call_args[0][1], {"expiration_date": None})

    def test_update_analytic_rejects_date_and_clear_together(self):
        with mock.patch.object(mcp_module, "_patch") as mock_patch:
            with self.assertRaises(ToolError):
                mcp_module.update_analytic(analytic_id=42, expiration_date="2026-12-31", clear_expiration_date=True)
        mock_patch.assert_not_called()


class AnalyticRuleAndAnomalyFieldsTests(unittest.TestCase):
    """FR #373 - create_rule, dynamic_query and the anomaly thresholds are exposed by the MCP tools"""

    FIELDS = ("create_rule", "dynamic_query", "anomaly_threshold_count", "anomaly_threshold_endpoints")

    def test_create_analytic_sends_rule_and_anomaly_fields(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.create_analytic(
                name="Test",
                connector="sentinelone",
                query="x",
                create_rule=True,
                dynamic_query=True,
                anomaly_threshold_count=3,
                anomaly_threshold_endpoints=1,
            )
        payload = mock_post.call_args[0][1]
        self.assertIs(payload["create_rule"], True)
        self.assertIs(payload["dynamic_query"], True)
        self.assertEqual(payload["anomaly_threshold_count"], 3)
        self.assertEqual(payload["anomaly_threshold_endpoints"], 1)

    def test_create_analytic_omits_unset_rule_and_anomaly_fields(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.create_analytic(name="Test", connector="sentinelone", query="x")
        payload = mock_post.call_args[0][1]
        for key in self.FIELDS:
            self.assertNotIn(key, payload)

    def test_update_analytic_sends_false_and_zero_values(self):
        with mock.patch.object(mcp_module, "_patch", return_value={"ok": True}) as mock_patch:
            mcp_module.update_analytic(
                analytic_id=42,
                create_rule=False,
                dynamic_query=False,
                anomaly_threshold_count=0,
                anomaly_threshold_endpoints=0,
            )
        self.assertEqual(mock_patch.call_args[0][1], {
            "create_rule": False,
            "dynamic_query": False,
            "anomaly_threshold_count": 0,
            "anomaly_threshold_endpoints": 0,
        })

    def test_update_analytic_clears_category(self):
        with mock.patch.object(mcp_module, "_patch", return_value={"ok": True}) as mock_patch:
            mcp_module.update_analytic(analytic_id=42, clear_category=True)
        self.assertEqual(mock_patch.call_args[0][1], {"category": None})

    def test_update_analytic_rejects_category_and_clear_together(self):
        with mock.patch.object(mcp_module, "_patch") as mock_patch:
            with self.assertRaises(ToolError):
                mcp_module.update_analytic(analytic_id=42, category="Lateral Movement", clear_category=True)
        mock_patch.assert_not_called()


class AnalyticMatchStatisticsTests(unittest.TestCase):
    """FR #374 - Match statistics, per-day stats, matched endpoints and list filters"""

    def test_get_analytic_status_path(self):
        with mock.patch.object(mcp_module, "_get", return_value={"ok": True}) as mock_get:
            mcp_module.get_analytic_status(analytic_id=42)
        mock_get.assert_called_once_with("/analytics/42/status/")

    def test_get_analytic_stats_without_range(self):
        with mock.patch.object(mcp_module, "_get", return_value={"ok": True}) as mock_get:
            mcp_module.get_analytic_stats(analytic_id=42)
        mock_get.assert_called_once_with("/analytics/42/stats/", params=None)

    def test_get_analytic_stats_with_range(self):
        with mock.patch.object(mcp_module, "_get", return_value={"ok": True}) as mock_get:
            mcp_module.get_analytic_stats(analytic_id=42, start_date="2026-12-01", end_date="2026-12-07")
        mock_get.assert_called_once_with(
            "/analytics/42/stats/", params={"start_date": "2026-12-01", "end_date": "2026-12-07"}
        )

    def test_get_analytic_endpoints_default_limit(self):
        with mock.patch.object(mcp_module, "_get", return_value={"ok": True}) as mock_get:
            mcp_module.get_analytic_endpoints(analytic_id=42)
        mock_get.assert_called_once_with("/analytics/42/endpoints/", params={"limit": 100})

    def test_get_analytic_endpoints_no_limit_with_range(self):
        with mock.patch.object(mcp_module, "_get", return_value={"ok": True}) as mock_get:
            mcp_module.get_analytic_endpoints(analytic_id=42, start_date="2026-12-01", limit=None)
        mock_get.assert_called_once_with("/analytics/42/endpoints/", params={"start_date": "2026-12-01"})

    def test_list_analytics_without_filters(self):
        with mock.patch.object(mcp_module, "_get", return_value=[]) as mock_get:
            mcp_module.list_analytics()
        mock_get.assert_called_once_with("/analytics/", params=None)

    def test_list_analytics_sends_filters(self):
        with mock.patch.object(mcp_module, "_get", return_value=[]) as mock_get:
            mcp_module.list_analytics(
                last_time_seen_before="2026-11-01", never_matched=False, min_distinct_endpoints=0
            )
        mock_get.assert_called_once_with("/analytics/", params={
            "last_time_seen_before": "2026-11-01",
            "never_matched": False,
            "min_distinct_endpoints": 0,
        })


class CoverageAssessmentTests(unittest.TestCase):
    """FR #375 - assess_coverage sends the candidate, window and options to the API"""

    def test_assess_coverage_candidate(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.assess_coverage(
                connector="sentinelone",
                query="endpoint.os = 'linux'",
                mitre_techniques=["T1003.006"],
                threats=["Impacket"],
                hunt_id="H-0001",
                window_start="2026-11-01",
                window_end="2026-12-01",
                include_non_standing=False,
                max_related=5,
            )
        mock_post.assert_called_once_with("/coverage/assess/", {
            "connector": "sentinelone",
            "query": "endpoint.os = 'linux'",
            "mitre_techniques": ["T1003.006"],
            "threats": ["Impacket"],
            "hunt_id": "H-0001",
            "window": {"start": "2026-11-01", "end": "2026-12-01"},
            "options": {"include_non_standing": False, "max_related": 5},
        })

    def test_assess_coverage_existing_analytic(self):
        with mock.patch.object(mcp_module, "_post", return_value={"ok": True}) as mock_post:
            mcp_module.assess_coverage(analytic_id=42)
        mock_post.assert_called_once_with("/coverage/assess/", {"analytic_id": 42})


class ApiErrorTests(unittest.TestCase):
    """API errors are raised as ToolError, so that the MCP SDK sends their message
    to the client (any other exception is reported as "Error executing tool <name>" only)"""

    def test_api_error_is_a_tool_error_with_the_detail(self):
        response = httpx.Response(
            400, json={"connector": ["Unknown connector 'xyz'; valid: microsoftdefender, sentinelone."]},
            request=httpx.Request("POST", "https://deephunter.example/api/coverage/assess/"),
        )
        with mock.patch.object(mcp_module.client, "request", return_value=response):
            with self.assertRaises(ToolError) as ctx:
                mcp_module.assess_coverage(connector="xyz", query="x")
        self.assertIn("Unknown connector 'xyz'", str(ctx.exception))
        self.assertIn("400", str(ctx.exception))

    def test_unreachable_api_is_a_tool_error(self):
        with mock.patch.object(mcp_module.client, "request", side_effect=httpx.ConnectError("refused")):
            with self.assertRaises(ToolError):
                mcp_module.get_analytic_status(1)

    def test_argument_errors_are_tool_errors(self):
        with self.assertRaises(ToolError):
            mcp_module.update_analytic(analytic_id=1)
