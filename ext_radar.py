#!/usr/bin/env python3
"""EXT-Radar — Chrome Extension MV3 CRX manifest.json Security Auditor & Policy Gate.

Provides:
  1. CLI single/multi-extension CRX manifest.json security auditor
     (`ext-radar dhdgffkkebhmkfjojejmpbldmpobfkfo`)
  2. Enterprise CI/CD security policy gate
     (`ext-radar --extensions "..." --max-risk-score 60 --block-broad-host-access
      --blocked-permissions cookies,debugger --require-mv3`)
     with GitHub Actions Step Summary Markdown output (`$GITHUB_STEP_SUMMARY`)
  3. Bundled 30-extension (311.6M combined installs) MV3 & Permission Risk Census
     (`ext-radar census --filter broad_host_access`)
  4. Local MCP 2025-03-26 NDJSON stdio server (`ext-radar --stdio` / `ext-radar-mcp`)
     exposing the exact same 3 TDQS 4.5+ tools as `https://r7ai.xyz/ext/api/mcp` with full
     `annotations`, `outputSchema`, and `structuredContent`:
       - `audit_chrome_extension_mv3`
       - `get_top30_ext_census`
       - `evaluate_ext_security_policy`
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable
from urllib.parse import quote

import httpx

import app_extension_store

ROOT = Path(__file__).resolve().parent
DEFAULT_CENSUS_PATH = ROOT / "data" / "ext_top30_census_latest.json"

MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SERVER_NAME = "ext-radar"
MCP_SERVER_VERSION = "1.0.0"
MCP_MAX_BATCH_SIZE = 20
MCP_POLICY_MAX_EXTENSIONS = 10
MCP_POLICY_MAX_BLOCKED_PERMS = 20

MCP_CENSUS_FILTERS: frozenset[str] = frozenset(
    {
        "all",
        "high_risk",
        "medium_risk",
        "low_risk",
        "broad_host_access",
        "reads_cookies",
    }
)

BROAD_HOST_TOKENS: frozenset[str] = frozenset(
    {
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "*://*/",
        "http://*/",
        "https://*/",
    }
)
MCP_PERM_TOKEN_RE = re.compile(r"^[a-zA-Z0-9_.*:/<>-]+$", re.ASCII)

_RISK_CRITICAL_PERM_WEIGHTS: dict[str, int] = {
    "debugger": 16,
    "nativeMessaging": 14,
    "proxy": 14,
    "webRequestBlocking": 14,
    "userScripts": 12,
    "cookies": 10,
    "declarativeNetRequestWithHostAccess": 9,
}
_RISK_ELEVATED_PERM_WEIGHTS: dict[str, int] = {
    "webRequest": 6,
    "clipboardRead": 6,
    "management": 6,
    "browsingData": 6,
    "history": 6,
    "desktopCapture": 5,
    "tabCapture": 5,
    "pageCapture": 5,
    "privacy": 5,
    "tabs": 4,
    "webNavigation": 4,
    "clipboardWrite": 4,
}

WEB_UI_URL = "https://r7ai.xyz/ext"
GITHUB_REPO_URL = "https://github.com/R7lab/ext-radar"
REMOTE_MCP_URL = "https://r7ai.xyz/ext/api/mcp"
X402_REST_URL = "https://r7ai.xyz/mcp/v1/app-store"
APIFY_ACTOR_URL = "https://apify.com/r7lab/app-extension-store-scraper"

_MCP_META_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "server": {"type": "string"},
        "tool": {"type": "string"},
        "elapsed_ms": {"type": "integer"},
        "web_ui": {"type": "string"},
        "github": {"type": "string"},
        "transport": {"type": "string"},
    },
    "required": ["server", "tool", "elapsed_ms"],
}

MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_chrome_extension_mv3",
        "description": (
            "Run a live Chrome Extension Manifest V3 (MV3) security and permission audit for a single Chrome "
            "Web Store extension by fetching live store metadata and parsing its embedded manifest.json in "
            "pure Python. Computes a deterministic 0-100 risk_score (low <= 29, medium 30-59, high 62-100), "
            "risk_level ('low', 'medium', 'high', 'unknown'), broad_host_access (<all_urls> / *://*/* / "
            "https://*/* / http://*/*), host_permissions, install-time permissions, high_risk_permissions, "
            "install count, rating, and developer email. Use this tool for deep single-extension inspection "
            "(use get_top30_ext_census for instant zero-network queries over the cached Top-30 popular "
            "extensions census, or evaluate_ext_security_policy for concurrent 1-10 extension pass/fail "
            "policy gating and CI YAML). Pass `extension_id` as a 32-character Chrome Web Store ID matching "
            "^[a-p]{32}$ or a full chromewebstore.google.com / chrome.google.com/webstore URL; malformed IDs, "
            "non-Chrome URLs, and control characters are strictly rejected. Returns JSON `{tool, data: "
            "{extension_id, name, manifest_version, mv3_compliant, risk_score, risk_level, broad_host_access, "
            "host_permissions, permissions, high_risk_permissions, high_risk_flags, users, rating, developer, "
            "developer_email, report_url, cached}, _meta}`; invalid inputs or unlisted 404 extensions return "
            "`isError: true`. Read-only HTTP inspection with zero state mutation, no API key required, "
            "~0.8-2.5s live latency."
        ),
        "annotations": {
            "title": "Audit Single Chrome Extension MV3 & Permissions",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "extension_id": {
                    "type": "string",
                    "description": (
                        "32-character Chrome Web Store extension ID (^[a-p]{32}$, e.g. "
                        "'dhdgffkkebhmkfjojejmpbldmpobfkfo') or full Chrome Web Store URL "
                        "(e.g. 'https://chromewebstore.google.com/detail/tampermonkey/dhdgffkkebhmkfjojejmpbldmpobfkfo')."
                    ),
                    "minLength": 32,
                    "maxLength": 512,
                },
            },
            "required": ["extension_id"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "extension_id": {"type": "string"},
                        "name": {"type": "string"},
                        "manifest_version": {"type": ["integer", "null"]},
                        "mv3_compliant": {"type": ["boolean", "null"]},
                        "risk_score": {"type": "integer"},
                        "risk_level": {"type": "string"},
                        "broad_host_access": {"type": "boolean"},
                        "host_permissions": {"type": "array", "items": {"type": "string"}},
                        "permissions": {"type": "array", "items": {"type": "string"}},
                        "high_risk_permissions": {"type": "array", "items": {"type": "string"}},
                        "high_risk_flags": {"type": "array", "items": {"type": "string"}},
                        "content_script_matches": {"type": "array", "items": {"type": "string"}},
                        "optional_permissions": {"type": "array", "items": {"type": "string"}},
                        "optional_high_risk_flags": {"type": "array", "items": {"type": "string"}},
                        "has_service_worker": {"type": "boolean"},
                        "has_externally_connectable": {"type": "boolean"},
                        "users": {"type": ["integer", "null"]},
                        "rating": {"type": ["number", "null"]},
                        "rating_count": {"type": ["integer", "null"]},
                        "developer": {"type": "string"},
                        "developer_email": {"type": ["string", "null"]},
                        "verified_domain": {"type": ["string", "null"]},
                        "version": {"type": ["string", "null"]},
                        "category": {"type": ["string", "null"]},
                        "cws_url": {"type": "string"},
                        "audited_at": {"type": "string"},
                        "report_url": {"type": "string"},
                        "cached": {"type": "boolean"},
                    },
                    "required": [
                        "extension_id",
                        "name",
                        "manifest_version",
                        "risk_score",
                        "risk_level",
                        "broad_host_access",
                        "host_permissions",
                        "permissions",
                        "high_risk_permissions",
                        "users",
                        "rating",
                        "developer_email",
                        "report_url",
                        "cached",
                    ],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
    {
        "name": "get_top30_ext_census",
        "description": (
            "Query R7Lab's cached Top-30 Popular Chrome Extensions MV3 & Permission Risk Census (311.6M "
            "combined installs: 100% MV3, 86.7% HIGH risk, 76.7% broad host access, 36.7% cookies) with "
            "aggregate security statistics and filtered extension records. Use this tool for instant "
            "zero-network benchmarks, permission-prevalence lookups, and security comparisons (use "
            "audit_chrome_extension_mv3 for live manifest auditing of any Chrome Web Store extension, or "
            "evaluate_ext_security_policy for batch allowlist/CI policy gating). Optional `filter` ('all', "
            "'high_risk', 'medium_risk', 'low_risk', 'broad_host_access', or 'reads_cookies'; default 'all'), "
            "`category` (optional case-insensitive substring against Chrome Web Store category, max 80 chars, "
            "e.g. 'privacy', 'developer', 'productivity/workflow'), and `query` (optional case-insensitive "
            "substring match against extension name or 32-char ID, max 120 chars, e.g. 'password', 'metamask', "
            "'dhdgffkk') combine with logical AND; omitting all parameters returns all 30 extensions plus "
            "`summary.available_categories`. Returns JSON `{tool, data: {captured_at, filter, category, "
            "query, summary: {total_extensions, total_installs, high_risk_count, broad_host_count, "
            "available_categories}, matched_count, extensions[]}, _meta}`; unmatched queries return "
            "`matched_count: 0` and `extensions: []`, while invalid filter values or oversized strings return "
            "`isError: true`. Local read-only memory lookup with zero outbound network traffic, no API key "
            "required, <5ms latency."
        ),
        "annotations": {
            "title": "Query Cached Top-30 Chrome Extension Security Census",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {
                    "type": "string",
                    "enum": [
                        "all",
                        "high_risk",
                        "medium_risk",
                        "low_risk",
                        "broad_host_access",
                        "reads_cookies",
                    ],
                    "description": (
                        "Subset filter: 'all', 'high_risk', 'medium_risk', 'low_risk', "
                        "'broad_host_access' (<all_urls> / *://*/* / https://*/* / http://*/*), "
                        "or 'reads_cookies' (declares the 'cookies' permission). Default 'all'."
                    ),
                    "default": "all",
                },
                "category": {
                    "type": "string",
                    "description": (
                        "Optional case-insensitive category substring (max 80 chars, e.g. "
                        "'privacy', 'developer', 'productivity/workflow', 'shopping')."
                    ),
                    "maxLength": 80,
                },
                "query": {
                    "type": "string",
                    "description": (
                        "Optional case-insensitive substring match against extension name or 32-character "
                        "Chrome Web Store ID (max 120 chars, e.g. 'ublock', '1password', 'nkbihfbe')."
                    ),
                    "maxLength": 120,
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "captured_at": {"type": ["string", "null"]},
                        "filter": {"type": "string"},
                        "category": {"type": ["string", "null"]},
                        "query": {"type": ["string", "null"]},
                        "summary": {
                            "type": "object",
                            "properties": {
                                "total_extensions": {"type": "integer"},
                                "total_installs": {"type": "integer"},
                                "high_risk_count": {"type": "integer"},
                                "medium_risk_count": {"type": "integer"},
                                "low_risk_count": {"type": "integer"},
                                "mv3_compliant_count": {"type": "integer"},
                                "broad_host_count": {"type": "integer"},
                                "reads_cookies_count": {"type": "integer"},
                                "available_categories": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                            },
                            "required": [
                                "total_extensions",
                                "total_installs",
                                "high_risk_count",
                                "broad_host_count",
                                "available_categories",
                            ],
                        },
                        "matched_count": {"type": "integer"},
                        "extensions": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": [
                        "captured_at",
                        "filter",
                        "category",
                        "query",
                        "summary",
                        "matched_count",
                        "extensions",
                    ],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
    {
        "name": "evaluate_ext_security_policy",
        "description": (
            "Concurrently audit 1-10 Chrome Web Store extensions against an enterprise browser-extension "
            "security policy—enforcing maximum 0-100 risk_score, optional broad host access blocking, "
            "denied permission lists (e.g. cookies, debugger, nativeMessaging), and Manifest V3 compliance—"
            "returning a pass/fail verdict, per-extension failures, and ready-to-paste R7lab/ext-radar@v1 "
            "GitHub Action YAML. Use this tool for batch CI/allowlist gating (use audit_chrome_extension_mv3 "
            "for full single-extension manifest inspection, or get_top30_ext_census for instant cached "
            "Top-30 benchmarks). `extension_ids` requires 1-10 valid 32-char Chrome extension IDs or Chrome "
            "Web Store URLs (validated before network calls and deduplicated automatically). Policy defaults: "
            "`max_risk_score=60` (integer 0-100), `block_broad_host_access=false`, `blocked_permissions=[]` "
            "(optional array of up to 20 permission strings, matched case-insensitively), `require_mv3=true`. "
            "Returns JSON `{tool, data: {passed, policy, summary, extensions[], failures[], "
            "github_action_yaml}, _meta}`; malformed IDs or invalid policy parameters return `isError: true`, "
            "while individual unlisted or failed extensions record `NOT_FOUND`/`AUDIT_ERROR` in `failures` "
            "without aborting sibling checks. Read-only HTTP audit with zero state mutation, no API key "
            "required, ~1-5s latency."
        ),
        "annotations": {
            "title": "Evaluate Multi-Extension Chrome Security Policy Gate",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "extension_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 32, "maxLength": 512},
                    "minItems": 1,
                    "maxItems": MCP_POLICY_MAX_EXTENSIONS,
                    "description": (
                        "1 to 10 Chrome extension IDs (^[a-p]{32}$) or Chrome Web Store URLs to evaluate "
                        "(deduplicated automatically before auditing)."
                    ),
                },
                "max_risk_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": (
                        "Maximum permitted risk_score from 0 to 100 (default 60; low <= 29, "
                        "medium 30-59, high 62-100)."
                    ),
                    "default": 60,
                },
                "block_broad_host_access": {
                    "type": "boolean",
                    "description": (
                        "Fail extensions requesting wildcard all-site host access (<all_urls>, *://*/*, "
                        "http://*/*, https://*/*). Default false."
                    ),
                    "default": False,
                },
                "blocked_permissions": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 64},
                    "maxItems": MCP_POLICY_MAX_BLOCKED_PERMS,
                    "description": (
                        "Optional list of up to 20 denied permission strings (normalized to lowercase and "
                        "matched case-insensitively, e.g. ['cookies', 'debugger', 'nativeMessaging'])."
                    ),
                },
                "require_mv3": {
                    "type": "boolean",
                    "description": "Fail extensions that do not declare Manifest V3 (default true).",
                    "default": True,
                },
            },
            "required": ["extension_ids"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string"},
                "data": {
                    "type": "object",
                    "properties": {
                        "passed": {"type": "boolean"},
                        "policy": {"type": "object"},
                        "summary": {"type": "object"},
                        "extensions": {"type": "array", "items": {"type": "object"}},
                        "failures": {"type": "array", "items": {"type": "string"}},
                        "github_action_yaml": {"type": "string"},
                    },
                    "required": [
                        "passed",
                        "policy",
                        "summary",
                        "extensions",
                        "failures",
                        "github_action_yaml",
                    ],
                },
                "_meta": _MCP_META_OUTPUT_SCHEMA,
            },
            "required": ["tool", "data", "_meta"],
        },
    },
]
MCP_TOOL_NAMES = frozenset(t["name"] for t in MCP_TOOL_DEFINITIONS)


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mcp_jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _mcp_jsonrpc_error(
    req_id: Any, code: int, message: str, data: Any = None
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _coerce_bool(value: Any, *, default: bool, field: str) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"true", "1", "yes"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    raise ValueError(f"`{field}` must be a boolean.")


def _coerce_int(
    value: Any, *, default: int, minimum: int, maximum: int, field: str
) -> int:
    if value is None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"`{field}` must be an integer between {minimum} and {maximum}.")
    return parsed


def parse_token_list(raw_inputs: list[str] | str | None) -> list[str]:
    """Split whitespace-, comma-, or newline-separated tokens and deduplicate preserving order."""
    if raw_inputs is None:
        return []
    items = [raw_inputs] if isinstance(raw_inputs, str) else list(raw_inputs)
    tokens: list[str] = []
    seen: set[str] = set()
    for item in items:
        for tok in re.split(r"[\s,]+", str(item).strip()):
            cleaned = tok.strip()
            if not cleaned:
                continue
            key = cleaned.lower()
            if key not in seen:
                seen.add(key)
                tokens.append(cleaned)
    return tokens


def parse_blocked_permissions(raw: Any) -> list[str]:
    """Validate and normalize blocked permission strings to lowercase."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(
            f"`blocked_permissions` must be an array of up to {MCP_POLICY_MAX_BLOCKED_PERMS} permission strings."
        )
    if len(raw) > MCP_POLICY_MAX_BLOCKED_PERMS:
        raise ValueError(
            f"`blocked_permissions` may contain at most {MCP_POLICY_MAX_BLOCKED_PERMS} items."
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("Every entry in `blocked_permissions` must be a non-empty string.")
        tok = item.strip().lower()
        if not tok or len(tok) > 64 or not MCP_PERM_TOKEN_RE.fullmatch(tok):
            raise ValueError(f"Invalid permission name in `blocked_permissions`: {item!r}")
        if tok not in seen:
            seen.add(tok)
            cleaned.append(tok)
    return cleaned


def has_broad_host_access(manifest_audit: dict[str, Any]) -> bool:
    """Return True if manifest grants broad all-site host access (<all_urls>, *://*/*, http(s)://*/*)."""
    if not isinstance(manifest_audit, dict):
        return False
    tokens = (
        list(manifest_audit.get("host_permissions") or [])
        + list(manifest_audit.get("content_script_matches") or [])
        + list(manifest_audit.get("high_risk_flags") or [])
    )
    for tok in tokens:
        if not isinstance(tok, str):
            continue
        if tok in BROAD_HOST_TOKENS or bool(
            app_extension_store.BROAD_HOST_WILDCARD_RE.fullmatch(tok)
        ):
            return True
    return False


def extract_high_risk_permissions(manifest_audit: dict[str, Any]) -> list[str]:
    """Return install-time high-risk API permission names (excluding host wildcard patterns)."""
    if not isinstance(manifest_audit, dict):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for token in list(manifest_audit.get("high_risk_flags") or []) + list(
        manifest_audit.get("permissions") or []
    ):
        if (
            isinstance(token, str)
            and token in app_extension_store.HIGH_RISK_PERMISSIONS
            and token not in seen
        ):
            seen.add(token)
            out.append(token)
    return out


def reads_cookies(manifest_audit: dict[str, Any]) -> bool:
    """Return True if the extension declares the `cookies` install-time permission."""
    if not isinstance(manifest_audit, dict):
        return False
    perms = manifest_audit.get("permissions") or []
    flags = manifest_audit.get("high_risk_flags") or []
    return any(str(tok).lower() == "cookies" for tok in (*perms, *flags))


def compute_extension_risk_score(manifest_audit: dict[str, Any]) -> int:
    """Compute deterministic 0-100 risk score aligned with risk_level (low <= 29, medium 30-59, high 62-100)."""
    if not isinstance(manifest_audit, dict) or (
        not manifest_audit.get("parsed", True)
        and not manifest_audit.get("high_risk_flags")
        and not manifest_audit.get("permissions")
    ):
        return 50

    risk_level = str(manifest_audit.get("risk_level") or "unknown").strip().lower()
    perms = list(manifest_audit.get("permissions") or [])
    flags = list(manifest_audit.get("high_risk_flags") or [])
    opt_flags = list(manifest_audit.get("optional_high_risk_flags") or [])
    broad = has_broad_host_access(manifest_audit)
    mv = manifest_audit.get("manifest_version")
    non_mv3 = isinstance(mv, int) and not isinstance(mv, bool) and mv < 3
    ext_conn = bool(manifest_audit.get("has_externally_connectable"))

    seen_p: set[str] = set()
    crit_pts = 0
    elev_pts = 0
    for tok in (*perms, *flags):
        if not isinstance(tok, str) or tok in seen_p:
            continue
        seen_p.add(tok)
        if tok in _RISK_CRITICAL_PERM_WEIGHTS:
            crit_pts += _RISK_CRITICAL_PERM_WEIGHTS[tok]
        elif tok in _RISK_ELEVATED_PERM_WEIGHTS:
            elev_pts += _RISK_ELEVATED_PERM_WEIGHTS[tok]

    if risk_level == "low":
        score = (
            min(len(perms), 8)
            + min(len(opt_flags) * 3, 9)
            + (3 if ext_conn else 0)
            + (15 if non_mv3 else 0)
        )
        return max(0, min(29, int(score)))
    if risk_level == "medium":
        score = (
            26
            + elev_pts * 2
            + min(len(perms), 6)
            + min(len(opt_flags) * 2, 6)
            + (3 if ext_conn else 0)
            + (12 if non_mv3 else 0)
        )
        return max(30, min(59, int(score)))
    if risk_level == "high":
        has_file = "file:///*" in flags or "file:///*" in (
            manifest_audit.get("host_permissions") or []
        )
        pts = (
            (14 if broad else 0)
            + (4 if has_file else 0)
            + crit_pts
            + elev_pts
            + min(len(opt_flags) * 2, 6)
            + (2 if ext_conn else 0)
            + (10 if non_mv3 else 0)
        )
        return max(62, min(100, int(50 + pts)))
    return 50


def format_audit_payload(
    ext_id: str,
    record: dict[str, Any],
    *,
    cached: bool = False,
) -> dict[str, Any]:
    """Shape an audited Chrome extension record into the canonical EXT-Radar payload."""
    cid = str(record.get("id") or record.get("app_id") or ext_id).strip().lower()
    ma = record.get("manifest_audit") or record.get("manifestAudit") or {}
    if not isinstance(ma, dict):
        ma = {}
    risk_level = str(ma.get("risk_level") or "unknown").strip().lower()
    risk_score = compute_extension_risk_score(ma)
    broad_host = has_broad_host_access(ma)
    high_risk_perms = extract_high_risk_permissions(ma)

    users_val = record.get("user_count")
    if isinstance(users_val, bool):
        users_val = None
    rating_val = record.get("rating")
    if isinstance(rating_val, bool):
        rating_val = None
    rating_cnt = record.get("rating_count")
    if isinstance(rating_cnt, bool):
        rating_cnt = None

    return {
        "extension_id": cid,
        "name": str(record.get("name") or cid),
        "manifest_version": ma.get("manifest_version"),
        "mv3_compliant": ma.get("mv3_compliant"),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "broad_host_access": broad_host,
        "host_permissions": list(ma.get("host_permissions") or []),
        "permissions": list(ma.get("permissions") or []),
        "high_risk_permissions": high_risk_perms,
        "high_risk_flags": list(ma.get("high_risk_flags") or []),
        "content_script_matches": list(ma.get("content_script_matches") or []),
        "optional_permissions": list(ma.get("optional_permissions") or []),
        "optional_high_risk_flags": list(ma.get("optional_high_risk_flags") or []),
        "has_service_worker": bool(ma.get("has_service_worker")),
        "has_externally_connectable": bool(ma.get("has_externally_connectable")),
        "users": int(users_val) if isinstance(users_val, (int, float)) else None,
        "rating": round(float(rating_val), 4) if isinstance(rating_val, (int, float)) else None,
        "rating_count": int(rating_cnt) if isinstance(rating_cnt, (int, float)) else None,
        "developer": str(record.get("developer") or record.get("verified_domain") or "Unknown Developer"),
        "developer_email": (
            record.get("developer_email")
            if isinstance(record.get("developer_email"), str)
            else None
        ),
        "verified_domain": (
            record.get("verified_domain")
            if isinstance(record.get("verified_domain"), str)
            else None
        ),
        "version": str(record["version"]) if record.get("version") is not None else None,
        "category": str(record["category"]) if record.get("category") is not None else None,
        "cws_url": str(record.get("url") or f"https://chromewebstore.google.com/detail/{cid}"),
        "audited_at": str(record.get("fetched_at") or utc_iso()),
        "report_url": f"{WEB_UI_URL}/chrome/{quote(cid, safe='')}",
        "cached": cached,
    }


def build_github_action_yaml(
    extension_ids: list[str],
    *,
    max_risk_score: int = 60,
    block_broad_host_access: bool = False,
    blocked_permissions: list[str] | None = None,
    require_mv3: bool = True,
) -> str:
    """Generate a ready-to-paste R7lab/ext-radar@v1 GitHub Action workflow snippet."""
    ids_str = " ".join(extension_ids)
    b = lambda v: "true" if v else "false"
    lines = [
        "name: Chrome Extension MV3 Security Policy Gate",
        "on:",
        "  schedule:",
        '    - cron: "0 9 * * 1"',
        "  workflow_dispatch:",
        "jobs:",
        "  ext-security-gate:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: R7lab/ext-radar@v1",
        "        with:",
        f'          extension-ids: "{ids_str}"',
        f'          max-risk-score: "{max_risk_score}"',
        f'          block-broad-host-access: "{b(block_broad_host_access)}"',
    ]
    if blocked_permissions:
        lines.append(f'          blocked-permissions: "{",".join(blocked_permissions)}"')
    lines.append(f'          require-mv3: "{b(require_mv3)}"')
    return "\n".join(lines)


def evaluate_extension_against_policy(
    ext_id: str,
    record: dict[str, Any] | None,
    *,
    max_risk_score: int = 60,
    block_broad_host_access: bool = False,
    blocked_permissions: list[str] | None = None,
    require_mv3: bool = True,
    err_str: str | None = None,
    cached: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Evaluate one audited Chrome extension record against enterprise policy rules."""
    report_url = f"{WEB_UI_URL}/chrome/{quote(ext_id, safe='')}"
    blocked_clean = [p.lower() for p in parse_token_list(blocked_permissions or [])]

    if err_str is not None or record is None:
        ext_failures = [f"{ext_id}: AUDIT_ERROR ({err_str or 'unknown error'})"]
        row = {
            "extension_id": ext_id,
            "name": ext_id,
            "passed": False,
            "cached": False,
            "found": False,
            "manifest_version": None,
            "mv3_compliant": None,
            "risk_score": 100,
            "risk_level": "unknown",
            "broad_host_access": False,
            "high_risk_permissions": [],
            "blocked_permissions_found": [],
            "failures": ext_failures,
            "report_url": report_url,
        }
        return row, ext_failures

    if not record.get("found", True):
        reason = str(record.get("error") or "Extension not found (404)")
        ext_failures = [f"{ext_id}: NOT_FOUND ({reason})"]
        row = {
            "extension_id": ext_id,
            "name": str(record.get("name") or ext_id),
            "passed": False,
            "cached": cached,
            "found": False,
            "manifest_version": None,
            "mv3_compliant": None,
            "risk_score": 100,
            "risk_level": "unknown",
            "broad_host_access": False,
            "high_risk_permissions": [],
            "blocked_permissions_found": [],
            "failures": ext_failures,
            "report_url": report_url,
        }
        return row, ext_failures

    formatted = format_audit_payload(ext_id, record, cached=cached)
    mv = formatted["manifest_version"]
    mv3_ok = formatted["mv3_compliant"] is True
    score = formatted["risk_score"]
    broad = formatted["broad_host_access"]

    ext_perm_tokens_lower = {
        str(tok).strip().lower()
        for tok in (
            formatted["permissions"]
            + formatted["host_permissions"]
            + formatted["content_script_matches"]
            + formatted["high_risk_flags"]
        )
        if isinstance(tok, str) and tok.strip()
    }
    matched_blocked = [p for p in blocked_clean if p in ext_perm_tokens_lower]

    ext_failures: list[str] = []
    if require_mv3 and not mv3_ok:
        ext_failures.append(
            f"{ext_id} ({formatted['name']}): manifest_version={mv} violates require_mv3=true"
        )
    if score > max_risk_score:
        ext_failures.append(
            f"{ext_id} ({formatted['name']}): risk_score {score}/100 exceeds max_risk_score={max_risk_score}"
        )
    if block_broad_host_access and broad:
        ext_failures.append(
            f"{ext_id} ({formatted['name']}): requests broad all-site host access (block_broad_host_access=true)"
        )
    if matched_blocked:
        ext_failures.append(
            f"{ext_id} ({formatted['name']}): uses blocked permission(s): {', '.join(matched_blocked)}"
        )

    row = {
        "extension_id": ext_id,
        "name": formatted["name"],
        "passed": len(ext_failures) == 0,
        "cached": cached,
        "found": True,
        "manifest_version": mv,
        "mv3_compliant": formatted["mv3_compliant"],
        "risk_score": score,
        "risk_level": formatted["risk_level"],
        "broad_host_access": broad,
        "high_risk_permissions": formatted["high_risk_permissions"],
        "blocked_permissions_found": matched_blocked,
        "failures": ext_failures,
        "report_url": report_url,
    }
    return row, ext_failures


def render_ci_markdown(ci_result: dict[str, Any]) -> str:
    """Render a crisp GitHub Actions Step Summary Markdown report."""
    passed = bool(ci_result.get("passed"))
    policy = ci_result.get("policy") or {}
    summary = ci_result.get("summary") or {}
    rows = ci_result.get("extensions") or []
    failures = ci_result.get("failures") or []

    status_badge = "PASS" if passed else "FAIL"
    status_icon = "✅" if passed else "❌"
    policy_bits = [f"max-risk-score={policy.get('max_risk_score', 60)}"]
    if policy.get("block_broad_host_access"):
        policy_bits.append("block-broad-host-access=true")
    if policy.get("blocked_permissions"):
        policy_bits.append(
            f"blocked-permissions={','.join(policy['blocked_permissions'])}"
        )
    if policy.get("require_mv3"):
        policy_bits.append("require-mv3=true")

    lines = [
        f"## {status_icon} EXT-Radar Chrome Extension MV3 Security Gate — {status_badge}",
        "",
        (
            f"**Result:** `{summary.get('passed_extensions', 0)}/{summary.get('total_extensions', 0)}` extensions passed "
            f"(avg risk `{summary.get('avg_risk_score', 0.0)}/100`) · "
            f"**Policy:** `{', '.join(policy_bits)}`"
        ),
        "",
        "| Extension | Risk Score | MV3 | Broad Host Access | High-Risk Permissions | Gate |",
        "|---|---:|:---:|:---:|---:|:---:|",
    ]
    for r in rows:
        name = r.get("name") or r.get("extension_id")
        eid = r["extension_id"]
        ext_cell = f"[{name}]({r['report_url']}) (`{eid[:8]}…`)"
        score_cell = f"**{r['risk_score']}/100 ({str(r.get('risk_level', 'unknown')).upper()})**"
        mv3_cell = "✅ MV3" if r.get("mv3_compliant") is True else "❌ Non-MV3"
        broad_cell = "⚠️ Broad (`<all_urls>`)" if r.get("broad_host_access") else "✅ Scoped"
        perms_cell = str(len(r.get("high_risk_permissions") or []))
        gate_cell = "✅ PASS" if r.get("passed") else "❌ FAIL"
        lines.append(
            f"| {ext_cell} | {score_cell} | {mv3_cell} | {broad_cell} | {perms_cell} | {gate_cell} |"
        )

    if failures:
        lines.extend(["", "### Policy Violations", ""])
        for fail in failures:
            lines.append(f"- `{fail}`")

    lines.extend(
        [
            "",
            f"_Powered by [R7Lab EXT-Radar]({GITHUB_REPO_URL}) · Live Auditor: {WEB_UI_URL}_",
            "",
        ]
    )
    return "\n".join(lines)


async def _fetch_single_cws_detail(
    ext_id: str,
    *,
    timeout_s: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    return await app_extension_store.fetch_app_extension_store_intel(
        store="chrome_web_store",
        mode="detail",
        app_id=ext_id,
        timeout_s=timeout_s,
        client=client,
    )


async def _fetch_batch_cws_details(
    ext_ids: list[str],
    *,
    timeout_s: float = 15.0,
    concurrency: int = 4,
) -> list[tuple[str, dict[str, Any] | None, str | None]]:
    sem = asyncio.Semaphore(max(1, min(concurrency, len(ext_ids) or 1)))

    async with httpx.AsyncClient(
        headers=app_extension_store.DEFAULT_HEADERS,
        follow_redirects=True,
        timeout=httpx.Timeout(timeout_s),
    ) as client:

        async def _one(eid: str) -> tuple[str, dict[str, Any] | None, str | None]:
            async with sem:
                try:
                    rec = await _fetch_single_cws_detail(
                        eid, timeout_s=timeout_s, client=client
                    )
                    return eid, rec, None
                except Exception as exc:  # noqa: BLE001
                    return eid, None, f"{type(exc).__name__}: {exc}"

        return list(await asyncio.gather(*(_one(eid) for eid in ext_ids)))


class ExtRadarRuntime:
    """Core runtime backing CLI, enterprise CI gate, and local stdio MCP 2025-03-26 server."""

    def __init__(
        self,
        *,
        census_path: Path = DEFAULT_CENSUS_PATH,
        auditor_fn: Callable[..., dict[str, Any]] | None = None,
        timeout_seconds: float = 15.0,
        transport: str = "stdio",
    ) -> None:
        self.census_path = Path(census_path)
        self.timeout_seconds = float(timeout_seconds)
        self.transport = transport
        self._auditor_fn = auditor_fn
        self._census_data: dict[str, Any] = self._load_census()

    def _load_census(self) -> dict[str, Any]:
        if not self.census_path.is_file():
            return {"census_name": None, "captured_at": None, "summary": {}, "results": []}
        try:
            data = json.loads(self.census_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {"census_name": None, "captured_at": None, "summary": {}, "results": []}

    def _normalize_ext_id(self, raw_extension: str) -> str:
        return app_extension_store.normalize_app_id("chrome_web_store", raw_extension)

    def _run_single_audit(self, raw_extension: str) -> tuple[str, dict[str, Any]]:
        ext_id = self._normalize_ext_id(raw_extension)
        if self._auditor_fn is not None:
            rec = self._auditor_fn(ext_id, timeout_seconds=self.timeout_seconds)
            return ext_id, rec
        rec = asyncio.run(
            _fetch_single_cws_detail(ext_id, timeout_s=self.timeout_seconds)
        )
        return ext_id, rec

    def _run_batch_audits(
        self,
        raw_extensions: list[str],
        *,
        concurrency: int = 4,
    ) -> list[tuple[str, dict[str, Any] | None, str | None]]:
        clean_ids: list[str] = []
        seen: set[str] = set()
        for raw in raw_extensions:
            eid = self._normalize_ext_id(raw)
            if eid not in seen:
                seen.add(eid)
                clean_ids.append(eid)

        if self._auditor_fn is not None:
            out: list[tuple[str, dict[str, Any] | None, str | None]] = []
            for eid in clean_ids:
                try:
                    rec = self._auditor_fn(eid, timeout_seconds=self.timeout_seconds)
                    out.append((eid, rec, None))
                except Exception as exc:  # noqa: BLE001
                    out.append((eid, None, f"{type(exc).__name__}: {exc}"))
            return out

        return asyncio.run(
            _fetch_batch_cws_details(
                clean_ids,
                timeout_s=self.timeout_seconds,
                concurrency=concurrency,
            )
        )

    def audit_extension(self, raw_extension: str) -> dict[str, Any]:
        ext_id, rec = self._run_single_audit(raw_extension)
        if not rec.get("found", True):
            err = rec.get("error") or f"Chrome extension {ext_id} not found (404)."
            raise ValueError(str(err))
        return format_audit_payload(ext_id, rec, cached=False)

    def query_census(
        self,
        *,
        flt: str = "all",
        category: str | None = None,
        query: str | None = None,
    ) -> dict[str, Any]:
        flt_clean = flt.strip().lower()
        if flt_clean not in MCP_CENSUS_FILTERS:
            raise ValueError(
                f"`filter` must be one of: {', '.join(sorted(MCP_CENSUS_FILTERS))}."
            )
        cat_filter = category.strip() if category else ""
        if len(cat_filter) > 80:
            raise ValueError("`category` must be <= 80 characters.")
        cat_filter_low = cat_filter.lower()

        query_filter = query.strip() if query else ""
        if len(query_filter) > 120:
            raise ValueError("`query` must be <= 120 characters.")
        query_filter_low = query_filter.lower()

        results = self._census_data.get("results") or []
        total_installs = 0
        high_risk_cnt = 0
        medium_risk_cnt = 0
        low_risk_cnt = 0
        mv3_cnt = 0
        broad_host_cnt = 0
        reads_cookies_cnt = 0
        categories_seen: list[str] = []
        matched: list[dict[str, Any]] = []

        for idx, rec in enumerate(results, 1):
            cid = str(rec.get("id") or rec.get("app_id") or "").strip().lower()
            ma = rec.get("manifest_audit") or rec.get("manifestAudit") or {}
            name = str(rec.get("name") or cid)
            cat_val = str(rec.get("category") or "unknown")
            if cat_val and cat_val not in categories_seen:
                categories_seen.append(cat_val)

            users_raw = rec.get("user_count")
            users_int = (
                int(users_raw)
                if isinstance(users_raw, (int, float)) and not isinstance(users_raw, bool)
                else 0
            )
            total_installs += max(0, users_int)

            risk_level = str(ma.get("risk_level") or "unknown").strip().lower()
            risk_score = compute_extension_risk_score(ma)
            broad_host = has_broad_host_access(ma)
            has_cookies = reads_cookies(ma)
            mv3_ok = ma.get("mv3_compliant") is True

            if risk_level == "high":
                high_risk_cnt += 1
            elif risk_level == "medium":
                medium_risk_cnt += 1
            elif risk_level == "low":
                low_risk_cnt += 1
            if mv3_ok:
                mv3_cnt += 1
            if broad_host:
                broad_host_cnt += 1
            if has_cookies:
                reads_cookies_cnt += 1

            if cat_filter_low and cat_filter_low not in cat_val.lower():
                continue
            if query_filter_low and (
                query_filter_low not in name.lower() and query_filter_low not in cid.lower()
            ):
                continue
            if flt_clean == "high_risk" and risk_level != "high":
                continue
            if flt_clean == "medium_risk" and risk_level != "medium":
                continue
            if flt_clean == "low_risk" and risk_level != "low":
                continue
            if flt_clean == "broad_host_access" and not broad_host:
                continue
            if flt_clean == "reads_cookies" and not has_cookies:
                continue

            rating_raw = rec.get("rating")
            matched.append(
                {
                    "rank": int(rec.get("rank") or idx),
                    "extension_id": cid,
                    "name": name,
                    "developer": str(
                        rec.get("developer") or rec.get("verified_domain") or "Unknown Developer"
                    ),
                    "category": cat_val,
                    "users": users_int if users_raw is not None else None,
                    "rating": (
                        round(float(rating_raw), 4)
                        if isinstance(rating_raw, (int, float)) and not isinstance(rating_raw, bool)
                        else None
                    ),
                    "manifest_version": ma.get("manifest_version"),
                    "mv3_compliant": ma.get("mv3_compliant"),
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "broad_host_access": broad_host,
                    "reads_cookies": has_cookies,
                    "high_risk_permissions": extract_high_risk_permissions(ma),
                    "high_risk_flags": list(ma.get("high_risk_flags") or []),
                    "report_url": f"{WEB_UI_URL}/chrome/{quote(cid, safe='')}",
                }
            )

        return {
            "captured_at": self._census_data.get("captured_at"),
            "filter": flt_clean,
            "category": cat_filter or None,
            "query": query_filter or None,
            "summary": {
                "total_extensions": len(results),
                "total_installs": total_installs,
                "high_risk_count": high_risk_cnt,
                "medium_risk_count": medium_risk_cnt,
                "low_risk_count": low_risk_cnt,
                "mv3_compliant_count": mv3_cnt,
                "broad_host_count": broad_host_cnt,
                "reads_cookies_count": reads_cookies_cnt,
                "available_categories": categories_seen,
            },
            "matched_count": len(matched),
            "extensions": matched,
        }

    def evaluate_security_policy(
        self,
        extension_ids: list[str],
        *,
        max_risk_score: int = 60,
        block_broad_host_access: bool = False,
        blocked_permissions: list[str] | None = None,
        require_mv3: bool = True,
        max_extensions: int | None = None,
        concurrency: int = 4,
    ) -> dict[str, Any]:
        if not extension_ids:
            raise ValueError(
                "`extension_ids` must contain at least one Chrome extension ID or URL."
            )
        if max_extensions is not None and len(extension_ids) > max_extensions:
            raise ValueError(
                f"`extension_ids` may contain at most {max_extensions} extensions per call."
            )

        blocked_clean = parse_blocked_permissions(blocked_permissions or [])
        audited_triples = self._run_batch_audits(extension_ids, concurrency=concurrency)

        ext_rows: list[dict[str, Any]] = []
        all_failures: list[str] = []
        passed_exts = 0
        risk_scores: list[int] = []
        broad_cnt = 0

        for cid, rec, err_str in audited_triples:
            row, ext_failures = evaluate_extension_against_policy(
                cid,
                rec,
                max_risk_score=max_risk_score,
                block_broad_host_access=block_broad_host_access,
                blocked_permissions=blocked_clean,
                require_mv3=require_mv3,
                err_str=err_str,
                cached=False,
            )
            ext_rows.append(row)
            all_failures.extend(ext_failures)
            if row["passed"]:
                passed_exts += 1
            if row["found"]:
                risk_scores.append(row["risk_score"])
                if row["broad_host_access"]:
                    broad_cnt += 1

        clean_ids = [r["extension_id"] for r in ext_rows]
        ci_yaml = build_github_action_yaml(
            clean_ids,
            max_risk_score=max_risk_score,
            block_broad_host_access=block_broad_host_access,
            blocked_permissions=blocked_clean,
            require_mv3=require_mv3,
        )

        return {
            "passed": len(all_failures) == 0,
            "policy": {
                "max_risk_score": max_risk_score,
                "block_broad_host_access": block_broad_host_access,
                "blocked_permissions": blocked_clean,
                "require_mv3": require_mv3,
            },
            "summary": {
                "total_extensions": len(clean_ids),
                "passed_extensions": passed_exts,
                "failed_extensions": len(clean_ids) - passed_exts,
                "avg_risk_score": (
                    round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0.0
                ),
                "max_observed_risk_score": max(risk_scores) if risk_scores else 0,
                "broad_host_count": broad_cnt,
            },
            "extensions": ext_rows,
            "failures": all_failures,
            "github_action_yaml": ci_yaml,
        }

    def exec_mcp_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "audit_chrome_extension_mv3":
            raw_id = arguments.get("extension_id")
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise ValueError(
                    "`extension_id` is required and must be a 32-char Chrome extension ID or Chrome Web Store URL."
                )
            if len(raw_id.strip()) > 512:
                raise ValueError("`extension_id` must be <= 512 characters.")
            return self.audit_extension(raw_id)

        if tool_name == "get_top30_ext_census":
            raw_filter = arguments.get("filter")
            flt = "all" if raw_filter is None else str(raw_filter).strip().lower()
            raw_cat = arguments.get("category")
            if raw_cat is not None and not isinstance(raw_cat, str):
                raise ValueError("`category` must be a string.")
            raw_query = arguments.get("query")
            if raw_query is not None and not isinstance(raw_query, str):
                raise ValueError("`query` must be a string.")
            return self.query_census(flt=flt, category=raw_cat, query=raw_query)

        if tool_name == "evaluate_ext_security_policy":
            raw_ids = arguments.get("extension_ids")
            if not isinstance(raw_ids, list) or not raw_ids:
                raise ValueError(
                    f"`extension_ids` must be a non-empty array of 1 to {MCP_POLICY_MAX_EXTENSIONS} Chrome extension IDs or URLs."
                )
            if len(raw_ids) > MCP_POLICY_MAX_EXTENSIONS:
                raise ValueError(
                    f"`extension_ids` may contain at most {MCP_POLICY_MAX_EXTENSIONS} extensions per call."
                )
            for item in raw_ids:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(
                        "Every entry in `extension_ids` must be a non-empty Chrome extension ID or URL."
                    )
                if len(item.strip()) > 512:
                    raise ValueError("Each entry in `extension_ids` must be <= 512 characters.")

            max_risk_score = _coerce_int(
                arguments.get("max_risk_score"),
                default=60,
                minimum=0,
                maximum=100,
                field="max_risk_score",
            )
            block_broad = _coerce_bool(
                arguments.get("block_broad_host_access"),
                default=False,
                field="block_broad_host_access",
            )
            blocked_perms = parse_blocked_permissions(arguments.get("blocked_permissions"))
            require_mv3 = _coerce_bool(
                arguments.get("require_mv3"),
                default=True,
                field="require_mv3",
            )
            return self.evaluate_security_policy(
                extension_ids=raw_ids,
                max_risk_score=max_risk_score,
                block_broad_host_access=block_broad,
                blocked_permissions=blocked_perms,
                require_mv3=require_mv3,
                max_extensions=MCP_POLICY_MAX_EXTENSIONS,
            )

        raise KeyError(f"Unknown tool: {tool_name}")

    def handle_mcp_rpc_message(self, msg: Any) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP 2025-03-26 message. Returns None for notifications."""
        if not isinstance(msg, dict):
            return _mcp_jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = msg.get("id")
        has_id = "id" in msg and req_id is not None
        if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return _mcp_jsonrpc_error(
                req_id if has_id else None,
                -32600,
                "Invalid Request: missing jsonrpc='2.0' or method.",
            )

        method = msg["method"].strip()
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _mcp_jsonrpc_error(
                req_id if has_id else None,
                -32602,
                "Invalid params: expected JSON object.",
            )

        if method == "notifications/initialized" or (
            method.startswith("notifications/") and not has_id
        ):
            return None

        if method == "initialize":
            instructions = (
                "EXT-Radar Local Stdio MCP Server: Chrome Extension MV3 CRX manifest.json "
                "security auditor, 311.6M-install Top-30 empirical census, and enterprise "
                "extension allowlist CI gate. Tools: audit_chrome_extension_mv3, "
                f"get_top30_ext_census, evaluate_ext_security_policy. Web UI: {WEB_UI_URL} | "
                f"Remote MCP: {REMOTE_MCP_URL} | Repo: {GITHUB_REPO_URL}"
            )
            return _mcp_jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION,
                    },
                    "instructions": instructions,
                },
            )

        if method == "ping":
            return _mcp_jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _mcp_jsonrpc_result(req_id, {"tools": MCP_TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _mcp_jsonrpc_error(
                    req_id, -32602, "Invalid params: `name` must be a non-empty string."
                )
            tool_name = tool_name.strip()
            if tool_name not in MCP_TOOL_NAMES:
                return _mcp_jsonrpc_error(
                    req_id, -32602, f"Unknown tool: {tool_name!r}"
                )
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _mcp_jsonrpc_error(
                    req_id, -32602, "Invalid params: `arguments` must be a JSON object."
                )

            t0 = time.monotonic()
            try:
                data = self.exec_mcp_tool(tool_name, arguments)
            except ValueError as exc:
                err_payload = {
                    "error": "invalid_arguments",
                    "tool": tool_name,
                    "message": str(exc),
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                err_payload = {
                    "error": "tool_execution_error",
                    "tool": tool_name,
                    "message": f"{type(exc).__name__}: {exc}",
                }
                return _mcp_jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": True,
                    },
                )

            elapsed_ms = int(round((time.monotonic() - t0) * 1000))
            meta_footer = {
                "server": f"{MCP_SERVER_NAME}/{MCP_SERVER_VERSION}",
                "tool": tool_name,
                "elapsed_ms": elapsed_ms,
                "web_ui": WEB_UI_URL,
                "github": GITHUB_REPO_URL,
                "transport": self.transport,
            }
            envelope = {
                "tool": tool_name,
                "data": data,
                "_meta": meta_footer,
            }
            return _mcp_jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(envelope, ensure_ascii=False, indent=2),
                        }
                    ],
                    "structuredContent": envelope,
                    "isError": False,
                    "_meta": meta_footer,
                },
            )

        return _mcp_jsonrpc_error(
            req_id if has_id else None, -32601, f"Method not found: {method}"
        )


def run_stdio_mcp(
    stdin: Any = None,
    stdout: Any = None,
    *,
    census_path: Path = DEFAULT_CENSUS_PATH,
    auditor_fn: Callable[..., dict[str, Any]] | None = None,
    timeout_seconds: float = 15.0,
) -> int:
    """Run EXT-Radar as an MCP 2025-03-26 NDJSON stdio server."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    runtime = ExtRadarRuntime(
        census_path=census_path,
        auditor_fn=auditor_fn,
        timeout_seconds=timeout_seconds,
        transport="stdio",
    )

    def _emit(obj: Any) -> None:
        out_stream.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        out_stream.flush()

    try:
        for raw_line in in_stream:
            if isinstance(raw_line, bytes):
                line = raw_line.decode("utf-8", errors="replace").strip()
            else:
                line = str(raw_line).strip()
            if not line:
                continue

            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                _emit(_mcp_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                continue

            if isinstance(payload, list):
                if not payload:
                    _emit(_mcp_jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
                    continue
                if len(payload) > MCP_MAX_BATCH_SIZE:
                    _emit(
                        _mcp_jsonrpc_error(
                            None,
                            -32600,
                            f"Invalid Request: batch exceeds {MCP_MAX_BATCH_SIZE} messages.",
                        )
                    )
                    continue
                responses: list[dict[str, Any]] = []
                for item in payload:
                    resp_obj = runtime.handle_mcp_rpc_message(item)
                    if resp_obj is not None:
                        responses.append(resp_obj)
                if responses:
                    _emit(responses)
                continue

            resp_obj = runtime.handle_mcp_rpc_message(payload)
            if resp_obj is not None:
                _emit(resp_obj)
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ext-radar",
        description=(
            "Chrome Extension MV3 CRX manifest.json Security Auditor — "
            "CLI, Enterprise CI Policy Gate & MCP 2025-03-26 Stdio Server."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Optional mode ('audit', 'ci-gate', 'census') followed by Chrome extension IDs or URLs.",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="Run as an MCP 2025-03-26 NDJSON stdio server.",
    )
    parser.add_argument(
        "--extensions",
        "--extension-ids",
        dest="extensions",
        action="append",
        default=[],
        help="CI Gate mode: whitespace-, comma-, or newline-separated Chrome extension IDs or CWS URLs.",
    )
    parser.add_argument(
        "--max-risk-score",
        type=int,
        default=60,
        help="CI Gate: maximum allowed deterministic risk score (0-100; default: 60).",
    )
    parser.add_argument(
        "--block-broad-host-access",
        action="store_true",
        help="CI Gate: fail if any extension requests <all_urls>, *://*/*, http://*/*, or https://*/*.",
    )
    parser.add_argument(
        "--blocked-permissions",
        action="append",
        default=[],
        help="CI Gate: comma- or whitespace-separated permissions to deny (e.g. 'cookies,debugger').",
    )
    parser.add_argument(
        "--require-mv3",
        dest="require_mv3",
        action="store_true",
        default=True,
        help="CI Gate: fail if any extension is not Manifest V3 (enabled by default).",
    )
    parser.add_argument(
        "--no-require-mv3",
        dest="require_mv3",
        action="store_false",
        help="CI Gate: allow non-MV3 / legacy Manifest V2 extensions.",
    )
    parser.add_argument(
        "--github-summary",
        action="store_true",
        help="CI Gate: append Markdown summary to $GITHUB_STEP_SUMMARY when set.",
    )
    parser.add_argument(
        "--filter",
        dest="census_filter",
        default="all",
        help="Census mode filter: all, high_risk, medium_risk, low_risk, broad_host_access, reads_cookies.",
    )
    parser.add_argument(
        "--category",
        dest="census_category",
        default=None,
        help="Census mode: optional case-insensitive Chrome Web Store category substring.",
    )
    parser.add_argument(
        "--query",
        dest="census_query",
        default=None,
        help="Census mode: optional case-insensitive extension name or ID substring.",
    )
    parser.add_argument(
        "--census-path",
        type=Path,
        default=DEFAULT_CENSUS_PATH,
        help="Path to Top-30 Chrome Extensions census JSON file.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Max concurrent audits (1-10, default: 4).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request HTTP timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON output in CI gate mode instead of Markdown summary.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit single-line compact JSON.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    auditor_fn: Callable[..., dict[str, Any]] | None = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    if args.stdio:
        return run_stdio_mcp(
            census_path=args.census_path,
            auditor_fn=auditor_fn,
            timeout_seconds=args.timeout,
        )

    runtime = ExtRadarRuntime(
        census_path=args.census_path,
        auditor_fn=auditor_fn,
        timeout_seconds=args.timeout,
        transport="cli",
    )

    targets = list(args.targets or [])
    mode = ""
    if targets and targets[0] in {"audit", "ci-gate", "census"}:
        mode = targets.pop(0)

    # 1. Offline census query mode
    if mode == "census":
        try:
            payload = runtime.query_census(
                flt=args.census_filter,
                category=args.census_category,
                query=args.census_query,
            )
        except ValueError as exc:
            err.write(f"Error: {exc}\n")
            return 2
        indent = None if args.compact else 2
        out.write(json.dumps(payload, indent=indent, ensure_ascii=False) + "\n")
        return 0

    # 2. CI Gate mode (--extensions / --extension-ids or `ci-gate`)
    if mode == "ci-gate" or args.extensions:
        ci_extensions = parse_token_list(args.extensions + targets)
        if not ci_extensions:
            err.write(
                "Error: CI gate requires at least one extension ID or URL via --extensions.\n"
            )
            return 2
        if args.max_risk_score < 0 or args.max_risk_score > 100:
            err.write("Error: --max-risk-score must be between 0 and 100.\n")
            return 2

        blocked_perms = parse_token_list(args.blocked_permissions)
        try:
            ci_result = runtime.evaluate_security_policy(
                extension_ids=ci_extensions,
                max_risk_score=args.max_risk_score,
                block_broad_host_access=args.block_broad_host_access,
                blocked_permissions=blocked_perms,
                require_mv3=args.require_mv3,
                concurrency=args.concurrency,
            )
        except ValueError as exc:
            err.write(f"Error: {exc}\n")
            return 2

        summary_md = render_ci_markdown(ci_result)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if summary_path:
            try:
                with open(summary_path, "a", encoding="utf-8") as fh:
                    fh.write(summary_md + "\n")
            except OSError as exc:
                err.write(f"Warning: failed writing GITHUB_STEP_SUMMARY: {exc}\n")

        if args.json_output:
            indent = None if args.compact else 2
            out.write(json.dumps(ci_result, indent=indent, ensure_ascii=False) + "\n")
        else:
            out.write(summary_md + "\n")

        return 0 if ci_result["passed"] else 1

    # 3. Direct single or multi-extension audit mode
    audit_targets = parse_token_list(targets)
    if not audit_targets:
        parser.print_help(err)
        return 2

    try:
        if len(audit_targets) == 1:
            payload: Any = runtime.audit_extension(audit_targets[0])
        else:
            triples = runtime._run_batch_audits(
                audit_targets, concurrency=args.concurrency
            )
            payload = []
            for eid, rec, err_str in triples:
                if err_str is not None or rec is None:
                    payload.append({"extension_id": eid, "found": False, "error": err_str})
                elif not rec.get("found", True):
                    payload.append(
                        {"extension_id": eid, "found": False, "error": rec.get("error")}
                    )
                else:
                    payload.append(format_audit_payload(eid, rec, cached=False))
    except ValueError as exc:
        err.write(f"Error: {exc}\n")
        return 2

    indent = None if args.compact else 2
    out.write(json.dumps(payload, indent=indent, ensure_ascii=False) + "\n")
    return 0


def main_stdio(argv: list[str] | None = None) -> int:
    """Entrypoint for `ext-radar-mcp` console script."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--stdio" not in raw_args:
        raw_args = ["--stdio", *raw_args]
    return main(raw_args)


if __name__ == "__main__":
    sys.exit(main())
