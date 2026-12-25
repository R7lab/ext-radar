"""Comprehensive unit tests for EXT-Radar manifest auditing, CLI, CI gate & MCP 2025-03-26 stdio."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import app_extension_store
import ext_radar

SAFE_EXT_ID = "fdpohaocaechififmbbbbbknoalclacl"
RISKY_EXT_ID = "dhdgffkkebhmkfjojejmpbldmpobfkfo"
MV2_EXT_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MISSING_EXT_ID = "pppppppppppppppppppppppppppppppp"


def _make_stub_record(
    ext_id: str,
    *,
    found: bool = True,
    name: str = "Safe Capture",
    developer: str = "Example Labs",
    verified_domain: str | None = "https://example.com/",
    privacy_policy_url: str | None = "https://example.com/privacy",
    manifest_version: int = 3,
    permissions: list[str] | None = None,
    optional_permissions: list[str] | None = None,
    host_permissions: list[str] | None = None,
    optional_host_permissions: list[str] | None = None,
    content_script_matches: list[str] | None = None,
    externally_connectable: bool = False,
    user_count: int = 1_000_000,
) -> dict:
    if not found:
        return {
            "id": ext_id,
            "app_id": ext_id,
            "found": False,
            "error": f"Extension {ext_id!r} not found in Chrome Web Store (HTTP 404).",
        }

    manifest: dict = {
        "manifest_version": manifest_version,
        "name": name,
        "version": "1.2.3",
        "permissions": list(permissions or []),
        "optional_permissions": list(optional_permissions or []),
        "host_permissions": list(host_permissions or []),
        "optional_host_permissions": list(optional_host_permissions or []),
        "background": (
            {"service_worker": "sw.js"} if manifest_version == 3 else {"scripts": ["bg.js"]}
        ),
    }
    if content_script_matches:
        manifest["content_scripts"] = [{"matches": list(content_script_matches), "js": ["cs.js"]}]
    if externally_connectable:
        manifest["externally_connectable"] = {"matches": ["https://*.example.com/*"]}

    ma = app_extension_store.audit_chrome_manifest(manifest)
    return {
        "store": "chrome_web_store",
        "mode": "detail",
        "country": "us",
        "id": ext_id,
        "app_id": ext_id,
        "found": True,
        "name": name,
        "developer": developer,
        "developer_email": "security@example.com",
        "verified_domain": verified_domain,
        "rating": 4.8,
        "rating_count": 12000,
        "user_count": user_count,
        "installs_or_users": user_count,
        "price": "Free",
        "version": "1.2.3",
        "size": "1.4MiB",
        "minimum_chrome_version": "116",
        "category": "productivity/workflow",
        "updated_at": "2026-12-20T10:00:00Z",
        "privacy_policy_url": privacy_policy_url,
        "manifest_audit": ma,
        "url": f"https://chromewebstore.google.com/detail/{ext_id}",
    }


class TestValidationAndRiskScoring(unittest.TestCase):
    def test_cws_id_normalization_and_validation(self) -> None:
        self.assertEqual(
            app_extension_store.normalize_app_id("chrome_web_store", RISKY_EXT_ID.upper()),
            RISKY_EXT_ID,
        )
        self.assertEqual(
            app_extension_store.normalize_app_id(
                "chrome_web_store",
                f"https://chromewebstore.google.com/detail/tampermonkey/{RISKY_EXT_ID}?hl=en",
            ),
            RISKY_EXT_ID,
        )
        bad_inputs = [
            "",
            "not-an-id",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",  # z outside a-p
            "https://evil.example/detail/" + RISKY_EXT_ID,
            "http://127.0.0.1/" + RISKY_EXT_ID,
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    app_extension_store.normalize_app_id("chrome_web_store", bad)

    def test_manifest_risk_scoring_tiers_and_mv2_penalty(self) -> None:
        safe = _make_stub_record(
            SAFE_EXT_ID,
            name="GoFullPage",
            permissions=["activeTab", "storage"],
        )
        safe_score = ext_radar.compute_extension_risk_score(safe["manifest_audit"])
        self.assertLessEqual(safe_score, 29)
        self.assertFalse(ext_radar.has_broad_host_access(safe["manifest_audit"]))

        med = _make_stub_record(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            name="OneTab",
            permissions=["tabs", "storage"],
        )
        med_score = ext_radar.compute_extension_risk_score(med["manifest_audit"])
        self.assertGreaterEqual(med_score, 30)
        self.assertLessEqual(med_score, 59)

        risky = _make_stub_record(
            RISKY_EXT_ID,
            name="Tampermonkey",
            permissions=[
                "cookies",
                "debugger",
                "webRequest",
                "webRequestBlocking",
                "userScripts",
                "tabs",
            ],
            host_permissions=["<all_urls>"],
            externally_connectable=True,
        )
        risky_score = ext_radar.compute_extension_risk_score(risky["manifest_audit"])
        self.assertGreaterEqual(risky_score, 90)
        self.assertTrue(ext_radar.has_broad_host_access(risky["manifest_audit"]))

        mv2 = _make_stub_record(
            MV2_EXT_ID,
            name="Legacy MV2 Tool",
            manifest_version=2,
            permissions=["storage"],
        )
        mv2_score = ext_radar.compute_extension_risk_score(mv2["manifest_audit"])
        self.assertGreater(mv2_score, safe_score)
        self.assertFalse(mv2["manifest_audit"]["mv3_compliant"])


class TestBundledTop30Census(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = ext_radar.ExtRadarRuntime(
            census_path=ext_radar.DEFAULT_CENSUS_PATH,
        )

    def test_top30_census_empirical_metrics_and_filters(self) -> None:
        all_data = self.runtime.query_census(flt="all")
        self.assertEqual(all_data["matched_count"], 30)
        self.assertEqual(all_data["summary"]["total_extensions"], 30)
        self.assertEqual(all_data["summary"]["total_installs"], 311_600_000)
        self.assertEqual(all_data["summary"]["high_risk_count"], 26)
        self.assertEqual(all_data["summary"]["medium_risk_count"], 1)
        self.assertEqual(all_data["summary"]["low_risk_count"], 3)
        self.assertEqual(all_data["summary"]["mv3_compliant_count"], 30)
        self.assertEqual(all_data["summary"]["broad_host_count"], 23)
        self.assertEqual(all_data["summary"]["reads_cookies_count"], 11)
        self.assertGreater(len(all_data["summary"]["available_categories"]), 0)

        broad = self.runtime.query_census(flt="broad_host_access")
        self.assertEqual(broad["matched_count"], 23)

        low = self.runtime.query_census(flt="low_risk")
        self.assertEqual(low["matched_count"], 3)
        self.assertTrue(all(e["risk_score"] <= 29 for e in low["extensions"]))

        cookies = self.runtime.query_census(flt="reads_cookies")
        self.assertEqual(cookies["matched_count"], 11)

        tamper = self.runtime.query_census(query="tampermonkey")
        self.assertEqual(tamper["matched_count"], 1)
        self.assertEqual(tamper["extensions"][0]["extension_id"], RISKY_EXT_ID)
        self.assertEqual(tamper["extensions"][0]["risk_score"], 100)

        dev_cat = self.runtime.query_census(category="developer")
        self.assertGreater(dev_cat["matched_count"], 0)


class TestCLICIGate(unittest.TestCase):
    def _stub_auditor(self, ext_id: str, **kwargs) -> dict:
        if ext_id == SAFE_EXT_ID:
            return _make_stub_record(
                SAFE_EXT_ID,
                name="GoFullPage",
                permissions=["activeTab", "storage"],
            )
        if ext_id == RISKY_EXT_ID:
            return _make_stub_record(
                RISKY_EXT_ID,
                name="Tampermonkey",
                permissions=["cookies", "debugger", "userScripts", "webRequest"],
                host_permissions=["<all_urls>"],
                externally_connectable=True,
            )
        if ext_id == MV2_EXT_ID:
            return _make_stub_record(
                MV2_EXT_ID,
                name="Legacy MV2",
                manifest_version=2,
                permissions=["storage"],
            )
        return _make_stub_record(ext_id, found=False)

    def test_ci_gate_pass_and_github_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            summary_file = Path(tmpdir) / "summary.md"
            old_env = os.environ.get("GITHUB_STEP_SUMMARY")
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary_file)
            try:
                out = io.StringIO()
                err = io.StringIO()
                rc = ext_radar.main(
                    [
                        "--extensions",
                        SAFE_EXT_ID,
                        "--max-risk-score",
                        "60",
                        "--block-broad-host-access",
                        "--blocked-permissions",
                        "cookies,debugger",
                        "--require-mv3",
                        "--github-summary",
                    ],
                    auditor_fn=self._stub_auditor,
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, 0, msg=err.getvalue())
                md_text = summary_file.read_text(encoding="utf-8")
                self.assertIn("EXT-Radar Chrome Extension MV3 Security Gate — PASS", md_text)
                self.assertIn("GoFullPage", md_text)
                self.assertIn("✅ PASS", md_text)
            finally:
                if old_env is None:
                    os.environ.pop("GITHUB_STEP_SUMMARY", None)
                else:
                    os.environ["GITHUB_STEP_SUMMARY"] = old_env

    def test_ci_gate_fail_returns_nonzero_and_reports_all_violations(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        rc = ext_radar.main(
            [
                "--extensions",
                f"{SAFE_EXT_ID},{RISKY_EXT_ID},{MV2_EXT_ID},{MISSING_EXT_ID}",
                "--max-risk-score",
                "60",
                "--block-broad-host-access",
                "--blocked-permissions",
                "cookies,debugger",
                "--require-mv3",
                "--json",
            ],
            auditor_fn=self._stub_auditor,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 1)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["passed"])
        self.assertEqual(payload["summary"]["passed_extensions"], 1)
        self.assertEqual(payload["summary"]["failed_extensions"], 3)
        joined = "\n".join(payload["failures"])
        self.assertIn("exceeds max_risk_score=60", joined)
        self.assertIn("broad all-site host access", joined)
        self.assertIn("blocked permission(s): cookies, debugger", joined)
        self.assertIn("violates require_mv3=true", joined)
        self.assertIn("NOT_FOUND", joined)
        self.assertIn("R7lab/ext-radar@v1", payload["github_action_yaml"])

    def test_cli_direct_audit_and_census(self) -> None:
        out_audit = io.StringIO()
        rc1 = ext_radar.main(
            ["audit", SAFE_EXT_ID],
            auditor_fn=self._stub_auditor,
            stdout=out_audit,
        )
        self.assertEqual(rc1, 0)
        rec = json.loads(out_audit.getvalue())
        self.assertEqual(rec["extension_id"], SAFE_EXT_ID)
        self.assertLessEqual(rec["risk_score"], 29)
        self.assertTrue(rec["mv3_compliant"])

        out_census = io.StringIO()
        rc2 = ext_radar.main(
            ["census", "--filter", "low_risk"],
            stdout=out_census,
        )
        self.assertEqual(rc2, 0)
        census_res = json.loads(out_census.getvalue())
        self.assertEqual(census_res["matched_count"], 3)


class TestMCPStdioServer(unittest.TestCase):
    def _stub_auditor(self, ext_id: str, **kwargs) -> dict:
        if ext_id == SAFE_EXT_ID:
            return _make_stub_record(
                SAFE_EXT_ID,
                name="GoFullPage",
                permissions=["activeTab", "storage"],
            )
        return _make_stub_record(
            ext_id,
            name="Tampermonkey",
            permissions=["cookies", "userScripts", "webRequest"],
            host_permissions=["<all_urls>"],
        )

    def _run_ndjson(self, lines: list[str]) -> list[dict]:
        stdin = io.StringIO("\n".join(lines) + "\n")
        stdout = io.StringIO()
        rc = ext_radar.run_stdio_mcp(
            stdin=stdin,
            stdout=stdout,
            census_path=ext_radar.DEFAULT_CENSUS_PATH,
            auditor_fn=self._stub_auditor,
        )
        self.assertEqual(rc, 0)
        raw_lines = [ln for ln in stdout.getvalue().splitlines() if ln.strip()]
        return [json.loads(ln) for ln in raw_lines]

    def test_mcp_initialize_list_and_all_three_tools(self) -> None:
        messages = [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26"},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "audit_chrome_extension_mv3",
                        "arguments": {"extension_id": RISKY_EXT_ID},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "get_top30_ext_census",
                        "arguments": {"filter": "broad_host_access"},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "evaluate_ext_security_policy",
                        "arguments": {
                            "extension_ids": [SAFE_EXT_ID, RISKY_EXT_ID],
                            "max_risk_score": 60,
                            "block_broad_host_access": True,
                            "blocked_permissions": ["cookies", "debugger"],
                            "require_mv3": True,
                        },
                    },
                }
            ),
        ]
        responses = self._run_ndjson(messages)
        # notifications/initialized emits no response -> 6 responses total
        self.assertEqual(len(responses), 6)

        init_res = responses[0]["result"]
        self.assertEqual(init_res["protocolVersion"], "2025-03-26")
        self.assertEqual(init_res["serverInfo"]["name"], "ext-radar")
        self.assertEqual(init_res["serverInfo"]["version"], "1.0.0")

        self.assertEqual(responses[1]["result"], {})

        tools = responses[2]["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            [
                "audit_chrome_extension_mv3",
                "get_top30_ext_census",
                "evaluate_ext_security_policy",
            ],
        )
        for tool in tools:
            self.assertIn("annotations", tool)
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["destructiveHint"])
            self.assertIn("inputSchema", tool)
            self.assertIn("outputSchema", tool)

        # Tool 1: audit_chrome_extension_mv3
        r_audit = responses[3]["result"]
        self.assertFalse(r_audit["isError"])
        self.assertIn("structuredContent", r_audit)
        self.assertEqual(r_audit["structuredContent"]["tool"], "audit_chrome_extension_mv3")
        self.assertEqual(r_audit["structuredContent"]["data"]["extension_id"], RISKY_EXT_ID)
        self.assertTrue(r_audit["structuredContent"]["data"]["broad_host_access"])
        self.assertIn("cookies", r_audit["structuredContent"]["data"]["high_risk_permissions"])

        # Tool 2: get_top30_ext_census
        r_census = responses[4]["result"]
        self.assertFalse(r_census["isError"])
        self.assertEqual(r_census["structuredContent"]["data"]["matched_count"], 23)

        # Tool 3: evaluate_ext_security_policy
        r_pol = responses[5]["result"]
        self.assertFalse(r_pol["isError"])
        self.assertFalse(r_pol["structuredContent"]["data"]["passed"])
        self.assertEqual(r_pol["structuredContent"]["data"]["summary"]["total_extensions"], 2)
        self.assertEqual(r_pol["structuredContent"]["data"]["summary"]["passed_extensions"], 1)
        self.assertIn(
            "R7lab/ext-radar@v1",
            r_pol["structuredContent"]["data"]["github_action_yaml"],
        )

    def test_mcp_error_handling_and_batching(self) -> None:
        messages = [
            "{not valid json",
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "audit_chrome_extension_mv3",
                        "arguments": {"extension_id": "invalid-ext-id"},
                    },
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "unknown_tool", "arguments": {}},
                }
            ),
            json.dumps(
                [
                    {"jsonrpc": "2.0", "id": 12, "method": "ping"},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                ]
            ),
        ]
        responses = self._run_ndjson(messages)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertTrue(responses[1]["result"]["isError"])
        self.assertIn("invalid_arguments", responses[1]["result"]["content"][0]["text"])
        self.assertEqual(responses[2]["error"]["code"], -32602)
        self.assertIsInstance(responses[3], list)
        self.assertEqual(len(responses[3]), 1)
        self.assertEqual(responses[3][0]["id"], 12)


if __name__ == "__main__":
    unittest.main()
