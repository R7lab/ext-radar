#!/usr/bin/env python3
"""Pure-HTTP async App & Extension Store Intelligence engine (`app_extension_store_intel`).

Supports zero-API-key, <256MB-RAM extraction across three major software stores:
  - `apple_app_store`: search, detail, reviews (iTunes RSS + apps.apple.com serialized-server-data fallback), top_charts
  - `google_play`: search (`AF_initDataCallback` + HTML fallback), detail (`ld+json` + `ds:5`), reviews (`batchexecute` `oCPfdb` RPC)
  - `chrome_web_store`: search (`ds:1`), detail (`ds:0` + `manifest.json` security/permission audit), reviews (`ds:2` + `ds:1`)
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import re
import time
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from bs4 import BeautifulSoup
import httpx

VALID_STORES: tuple[str, ...] = (
    "chrome_web_store",
    "google_play",
    "apple_app_store",
)
VALID_MODES: tuple[str, ...] = (
    "search",
    "detail",
    "reviews",
    "top_charts",
)
VALID_CHART_TYPES: tuple[str, ...] = (
    "top-free",
    "top-paid",
)

MIN_MAX_ITEMS = 1
MAX_MAX_ITEMS = 50
MAX_QUERY_LEN = 120
MAX_APP_ID_LEN = 300

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
DEFAULT_HEADERS: dict[str, str] = {
    "User-Agent": DEFAULT_USER_AGENT,
    "Accept-Language": "en-US,en;q=0.9",
}

COUNTRY_RE = re.compile(r"^[a-z]{2}$", re.ASCII)
APPLE_NUMERIC_ID_RE = re.compile(r"^\d{5,15}$", re.ASCII)
APPLE_PREFIX_ID_RE = re.compile(r"^id(\d{5,15})$", re.ASCII | re.IGNORECASE)
APPLE_URL_ID_RE = re.compile(r"/id(\d{5,15})(?:[/?#]|$)", re.ASCII | re.IGNORECASE)
GPLAY_PKG_RE = re.compile(
    r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$",
    re.ASCII,
)
CWS_ID_RE = re.compile(r"^[a-p]{32}$", re.ASCII)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PRIVACY_URL_RE = re.compile(r"https?://[^\s\"'<>]*privac[^\s\"'<>]*", re.IGNORECASE)
BROAD_HOST_WILDCARD_RE = re.compile(
    r"^(?:https?|\*|wss?|ftp)://\*(?::\*)?/\*?$",
    re.IGNORECASE,
)

# Chrome Web Store manifest high-risk permissions & broad host patterns
HIGH_RISK_PERMISSIONS: frozenset[str] = frozenset(
    {
        "cookies",
        "webRequest",
        "webRequestBlocking",
        "debugger",
        "proxy",
        "tabs",
        "history",
        "nativeMessaging",
        "clipboardRead",
        "clipboardWrite",
        "management",
        "browsingData",
        "webNavigation",
        "userScripts",
        "desktopCapture",
        "tabCapture",
        "pageCapture",
        "privacy",
        "declarativeNetRequestWithHostAccess",
    }
)
HIGH_RISK_HOST_PATTERNS: frozenset[str] = frozenset(
    {
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "*://*/",
        "http://*/",
        "https://*/",
        "file:///*",
    }
)
CRITICAL_RISK_FLAGS: frozenset[str] = frozenset(
    {
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "*://*/",
        "debugger",
        "nativeMessaging",
        "proxy",
        "cookies",
        "webRequestBlocking",
        "userScripts",
        "declarativeNetRequestWithHostAccess",
    }
)


# ---------------------------------------------------------------------------
# Generic helpers & input validation
# ---------------------------------------------------------------------------


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unix_to_iso(value: Any) -> str | None:
    """Convert Unix seconds or `[seconds, nanos]` pair into UTC ISO-8601 string."""
    ts: float | None = None
    if isinstance(value, (list, tuple)) and value:
        first = value[0]
        if isinstance(first, (int, float)) and not isinstance(first, bool):
            ts = float(first)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
    if ts is None or not math.isfinite(ts) or ts <= 0:
        return None
    # Guard against milliseconds accidentally passed as seconds
    if ts > 1e11:
        ts /= 1000.0
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _dig(obj: Any, *path: int | str, default: Any = None) -> Any:
    """Safely traverse nested lists/dicts without raising IndexError/KeyError."""
    cur = obj
    for key in path:
        if isinstance(key, int):
            if isinstance(cur, list) and -len(cur) <= key < len(cur):
                cur = cur[key]
            else:
                return default
        else:
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return default
    return cur


def _safe_float(val: Any, *, digits: int | None = 4) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return round(num, digits) if digits is not None else num


def _safe_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val) if math.isfinite(val) else None
    if isinstance(val, str):
        cleaned = val.strip().replace(",", "")
        if cleaned.isdigit():
            return int(cleaned)
    return None


def _truncate(text: Any, limit: int = 240) -> str:
    if not isinstance(text, str):
        return ""
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= limit:
        return compact
    return compact[: limit - 1].rstrip() + "…"


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def normalize_app_id(store: str, raw_app_id: Any) -> str:
    """Validate and normalize `app_id` (or full store URL) for the target store."""
    if not isinstance(raw_app_id, str):
        raise ValueError("`app_id` must be a non-empty string.")
    text = raw_app_id.strip()
    if not text or len(text) > MAX_APP_ID_LEN or _has_control_chars(text):
        raise ValueError("`app_id` must be a valid non-empty identifier without control characters.")

    if store == "apple_app_store":
        if APPLE_NUMERIC_ID_RE.fullmatch(text):
            return text
        m_prefix = APPLE_PREFIX_ID_RE.fullmatch(text)
        if m_prefix:
            return m_prefix.group(1)
        if "://" in text:
            parsed = urlparse(text)
            host = (parsed.hostname or "").lower()
            if parsed.scheme in {"http", "https"} and (
                host == "apps.apple.com"
                or host == "itunes.apple.com"
                or host.endswith(".apple.com")
            ):
                m_url = APPLE_URL_ID_RE.search(parsed.path or "")
                if m_url:
                    return m_url.group(1)
                qs_id = (parse_qs(parsed.query).get("id") or [""])[0].strip()
                if APPLE_NUMERIC_ID_RE.fullmatch(qs_id):
                    return qs_id
        raise ValueError(
            "Invalid Apple App Store `app_id`: expected 5-15 digit track ID "
            "(e.g. '6448311069', 'id6448311069', or an apps.apple.com URL)."
        )

    if store == "google_play":
        pkg = text
        if "://" in text:
            parsed = urlparse(text)
            host = (parsed.hostname or "").lower()
            if parsed.scheme in {"http", "https"} and host == "play.google.com":
                pkg = (parse_qs(parsed.query).get("id") or [""])[0].strip()
            else:
                raise ValueError("Invalid Google Play URL host; expected play.google.com.")
        if len(pkg) <= 150 and GPLAY_PKG_RE.fullmatch(pkg):
            return pkg
        raise ValueError(
            "Invalid Google Play `app_id`: expected Android package ID "
            "(e.g. 'com.anthropic.claude') or play.google.com details URL."
        )

    if store == "chrome_web_store":
        ext_id = text.lower()
        if "://" in text:
            parsed = urlparse(text)
            host = (parsed.hostname or "").lower()
            if parsed.scheme in {"http", "https"} and host in {
                "chromewebstore.google.com",
                "chrome.google.com",
            }:
                segments = [seg.lower() for seg in parsed.path.split("/") if seg]
                matched = next((seg for seg in reversed(segments) if CWS_ID_RE.fullmatch(seg)), "")
                ext_id = matched
            else:
                raise ValueError(
                    "Invalid Chrome Web Store URL host; expected chromewebstore.google.com."
                )
        if CWS_ID_RE.fullmatch(ext_id):
            return ext_id
        raise ValueError(
            "Invalid Chrome Web Store `app_id`: expected 32-char extension ID "
            "(letters a-p, e.g. 'ddkjiahejlhfcafbddmgiahcphecmpfh') or CWS URL."
        )

    raise ValueError(f"Unsupported store: {store!r}")


def validate_inputs(
    *,
    store: Any,
    mode: Any,
    query: Any,
    app_id: Any,
    country: Any,
    chart_type: Any,
    max_items: Any,
    timeout_s: Any,
) -> dict[str, Any]:
    """Strictly validate and normalize all parameters before any network I/O."""
    if not isinstance(store, str):
        raise ValueError(f"`store` must be one of {VALID_STORES}.")
    norm_store = store.strip().lower()
    if norm_store not in VALID_STORES:
        raise ValueError(f"Invalid `store` {store!r}; must be one of {VALID_STORES}.")

    if not isinstance(mode, str):
        raise ValueError(f"`mode` must be one of {VALID_MODES}.")
    norm_mode = mode.strip().lower()
    if norm_mode not in VALID_MODES:
        raise ValueError(f"Invalid `mode` {mode!r}; must be one of {VALID_MODES}.")

    if norm_mode == "top_charts" and norm_store != "apple_app_store":
        raise ValueError("`mode='top_charts'` is only supported for `store='apple_app_store'`.")

    if not isinstance(country, str):
        raise ValueError("`country` must be a 2-letter lowercase ISO country code (e.g. 'us').")
    norm_country = country.strip().lower()
    if not COUNTRY_RE.fullmatch(norm_country):
        raise ValueError(
            f"Invalid `country` {country!r}; must match ^[a-z]{{2}}$ (e.g. 'us', 'kr', 'jp')."
        )

    if not isinstance(chart_type, str):
        raise ValueError(f"`chart_type` must be one of {VALID_CHART_TYPES}.")
    norm_chart_type = chart_type.strip().lower()
    if norm_chart_type not in VALID_CHART_TYPES:
        raise ValueError(
            f"Invalid `chart_type` {chart_type!r}; must be one of {VALID_CHART_TYPES}."
        )

    if isinstance(max_items, bool) or not isinstance(max_items, int):
        raise ValueError("`max_items` must be an integer between 1 and 50.")
    if not (MIN_MAX_ITEMS <= max_items <= MAX_MAX_ITEMS):
        raise ValueError(
            f"`max_items` must be between {MIN_MAX_ITEMS} and {MAX_MAX_ITEMS} (got {max_items})."
        )

    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ValueError("`timeout_s` must be a finite number between 0.5 and 120.0.")
    norm_timeout = float(timeout_s)
    if not math.isfinite(norm_timeout) or not (0.5 <= norm_timeout <= 120.0):
        raise ValueError("`timeout_s` must be between 0.5 and 120.0 seconds.")

    norm_query = ""
    norm_app_id = ""

    if norm_mode == "search":
        if not isinstance(query, str):
            raise ValueError("`query` must be a non-empty string for `mode='search'`.")
        norm_query = query.strip()
        if not norm_query or len(norm_query) > MAX_QUERY_LEN or _has_control_chars(norm_query):
            raise ValueError(
                f"`query` must be 1..{MAX_QUERY_LEN} printable characters for `mode='search'`."
            )
    elif norm_mode in {"detail", "reviews"}:
        norm_app_id = normalize_app_id(norm_store, app_id)

    return {
        "store": norm_store,
        "mode": norm_mode,
        "query": norm_query,
        "app_id": norm_app_id,
        "country": norm_country,
        "chart_type": norm_chart_type,
        "max_items": max_items,
        "timeout_s": norm_timeout,
    }


# ---------------------------------------------------------------------------
# Shared parsers: AF_initDataCallback, batchexecute, review sentiment, manifest
# ---------------------------------------------------------------------------


def extract_af_init_data_callbacks(html: str) -> dict[str, Any]:
    """Extract Google `AF_initDataCallback({key: 'ds:N', ..., data: ...})` JSON payloads."""
    callbacks: dict[str, Any] = {}
    if not html:
        return callbacks
    decoder = json.JSONDecoder()
    for match in re.finditer(r"AF_initDataCallback\(\s*\{\s*key:\s*['\"](ds:\d+)['\"]", html):
        key = match.group(1)
        window = html[match.end() : match.end() + 300]
        data_match = re.search(
            r"data:\s*(?:function\s*\(\)\s*\{\s*return\s*)?",
            window,
        )
        if not data_match:
            continue
        start_pos = match.end() + data_match.end()
        try:
            payload, _ = decoder.raw_decode(html, start_pos)
            callbacks[key] = payload
        except json.JSONDecodeError:
            continue
    return callbacks


def parse_batchexecute_response(raw_text: str, rpc_id: str) -> Any:
    """Decode Google `batchexecute` XSSI-prefixed response and return JSON payload for `rpc_id`."""
    if not raw_text:
        return None
    cleaned = raw_text.lstrip()
    if cleaned.startswith(")]}'"):
        cleaned = cleaned[4:].lstrip("\r\n")

    decoder = json.JSONDecoder()
    idx = 0
    length = len(cleaned)
    while idx < length:
        bracket = cleaned.find("[", idx)
        if bracket == -1:
            break
        try:
            chunk, end_idx = decoder.raw_decode(cleaned, bracket)
        except json.JSONDecodeError:
            idx = bracket + 1
            continue
        idx = end_idx
        if not isinstance(chunk, list):
            continue
        for entry in chunk:
            if (
                isinstance(entry, list)
                and len(entry) >= 3
                and entry[0] == "wrb.fr"
                and entry[1] == rpc_id
            ):
                inner = entry[2]
                if isinstance(inner, str):
                    try:
                        return json.loads(inner)
                    except json.JSONDecodeError:
                        return None
                return inner
    return None


def compute_review_sentiment(reviews: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute 1-5 star `rating_histogram` and 1-2 star `negative_review_ratio`."""
    histogram: dict[str, int] = {"1": 0, "2": 0, "3": 0, "4": 0, "5": 0}
    total = 0
    weighted = 0
    for rev in reviews:
        rating = _safe_int(rev.get("rating"))
        if rating is not None and 1 <= rating <= 5:
            histogram[str(rating)] += 1
            total += 1
            weighted += rating
    negative = histogram["1"] + histogram["2"]
    return {
        "rating_histogram": histogram,
        "negative_review_ratio": round(negative / total, 4) if total > 0 else 0.0,
        "average_sample_rating": round(weighted / total, 4) if total > 0 else None,
        "rated_count": total,
    }


def _is_high_risk_token(token: str) -> bool:
    if token in HIGH_RISK_PERMISSIONS or token in HIGH_RISK_HOST_PATTERNS:
        return True
    if BROAD_HOST_WILDCARD_RE.fullmatch(token):
        return True
    return False


def audit_chrome_manifest(manifest_raw: str | dict[str, Any] | None) -> dict[str, Any]:
    """Parse an embedded Chrome extension `manifest.json` and flag high-risk permissions."""
    empty_result: dict[str, Any] = {
        "parsed": False,
        "manifest_version": None,
        "mv3_compliant": None,
        "permissions": [],
        "optional_permissions": [],
        "host_permissions": [],
        "optional_host_permissions": [],
        "content_script_matches": [],
        "has_service_worker": False,
        "has_externally_connectable": False,
        "high_risk_flags": [],
        "optional_high_risk_flags": [],
        "risk_level": "unknown",
    }
    if not manifest_raw:
        return empty_result

    manifest: dict[str, Any]
    if isinstance(manifest_raw, dict):
        manifest = manifest_raw
    elif isinstance(manifest_raw, str):
        try:
            parsed = json.loads(manifest_raw)
        except json.JSONDecodeError as exc:
            out = dict(empty_result)
            out["error"] = f"Invalid manifest JSON: {exc.msg}"
            return out
        if not isinstance(parsed, dict):
            return empty_result
        manifest = parsed
    else:
        return empty_result

    manifest_version = _safe_int(manifest.get("manifest_version"))

    def _str_list(key: str) -> list[str]:
        raw = manifest.get(key)
        if not isinstance(raw, list):
            return []
        return [item.strip() for item in raw if isinstance(item, str) and item.strip()]

    permissions = _str_list("permissions")
    optional_permissions = _str_list("optional_permissions")
    host_permissions = _str_list("host_permissions")
    optional_host_permissions = _str_list("optional_host_permissions")

    content_script_matches: list[str] = []
    seen_cs: set[str] = set()
    raw_cs = manifest.get("content_scripts")
    if isinstance(raw_cs, list):
        for entry in raw_cs:
            if not isinstance(entry, dict):
                continue
            matches = entry.get("matches")
            if isinstance(matches, list):
                for pat in matches:
                    if isinstance(pat, str) and pat.strip() and pat.strip() not in seen_cs:
                        seen_cs.add(pat.strip())
                        content_script_matches.append(pat.strip())

    # Active install-time permissions + host permissions + content_scripts matches
    high_risk_flags: list[str] = []
    seen_flags: set[str] = set()
    for token in (*permissions, *host_permissions, *content_script_matches):
        if _is_high_risk_token(token) and token not in seen_flags:
            seen_flags.add(token)
            high_risk_flags.append(token)

    # Optional permissions/hosts requested on demand
    optional_high_risk_flags: list[str] = []
    seen_opt_flags: set[str] = set()
    for token in (*optional_permissions, *optional_host_permissions):
        if _is_high_risk_token(token) and token not in seen_opt_flags:
            seen_opt_flags.add(token)
            optional_high_risk_flags.append(token)

    has_critical = any(
        flag in CRITICAL_RISK_FLAGS or BROAD_HOST_WILDCARD_RE.fullmatch(flag)
        for flag in high_risk_flags
    )
    if has_critical or len(high_risk_flags) >= 3:
        risk_level = "high"
    elif len(high_risk_flags) >= 1:
        risk_level = "medium"
    else:
        risk_level = "low"

    bg = manifest.get("background")
    has_service_worker = isinstance(bg, dict) and bool(bg.get("service_worker"))
    has_externally_connectable = bool(manifest.get("externally_connectable"))

    return {
        "parsed": True,
        "manifest_version": manifest_version,
        "mv3_compliant": manifest_version == 3 if manifest_version is not None else None,
        "permissions": permissions,
        "optional_permissions": optional_permissions,
        "host_permissions": host_permissions,
        "optional_host_permissions": optional_host_permissions,
        "content_script_matches": content_script_matches,
        "has_service_worker": has_service_worker,
        "has_externally_connectable": has_externally_connectable,
        "high_risk_flags": high_risk_flags,
        "optional_high_risk_flags": optional_high_risk_flags,
        "risk_level": risk_level,
    }


# ---------------------------------------------------------------------------
# 1. Apple App Store parsers & fetchers
# ---------------------------------------------------------------------------


def _rss_label(node: Any) -> str:
    if isinstance(node, dict):
        val = node.get("label")
        return str(val).strip() if val is not None else ""
    if node is None:
        return ""
    return str(node).strip()


def parse_apple_search(payload: dict[str, Any], *, max_items: int) -> list[dict[str, Any]]:
    results = payload.get("results")
    if not isinstance(results, list):
        return []
    items: list[dict[str, Any]] = []
    for raw in results[:max_items]:
        if not isinstance(raw, dict):
            continue
        track_id = raw.get("trackId")
        if track_id is None:
            continue
        price_val = raw.get("price")
        formatted_price = raw.get("formattedPrice") or (
            "Free" if price_val == 0 else (str(price_val) if price_val is not None else None)
        )
        items.append(
            {
                "app_id": str(track_id),
                "bundle_id": raw.get("bundleId"),
                "name": raw.get("trackName") or "",
                "developer": raw.get("artistName") or "",
                "rating": _safe_float(raw.get("averageUserRating")),
                "rating_count": _safe_int(raw.get("userRatingCount")) or 0,
                "price": formatted_price,
                "currency": raw.get("currency"),
                "category": raw.get("primaryGenreName"),
                "genres": raw.get("genres") if isinstance(raw.get("genres"), list) else [],
                "version": raw.get("version"),
                "release_date": raw.get("releaseDate"),
                "short_desc": _truncate(raw.get("description"), 240),
                "url": raw.get("trackViewUrl") or f"https://apps.apple.com/app/id{track_id}",
                "icon_url": raw.get("artworkUrl100") or raw.get("artworkUrl512"),
            }
        )
    return items


def parse_apple_detail(payload: dict[str, Any], *, app_id: str, country: str) -> dict[str, Any]:
    results = payload.get("results")
    if not isinstance(results, list) or not results or not isinstance(results[0], dict):
        return {
            "app_id": app_id,
            "found": False,
            "error": f"App {app_id!r} not found in Apple App Store ({country}).",
        }
    raw = results[0]
    track_id = str(raw.get("trackId") or app_id)
    price_val = raw.get("price")
    formatted_price = raw.get("formattedPrice") or (
        "Free" if price_val == 0 else (str(price_val) if price_val is not None else None)
    )
    return {
        "app_id": track_id,
        "found": True,
        "bundle_id": raw.get("bundleId"),
        "name": raw.get("trackName") or "",
        "developer": raw.get("artistName") or "",
        "developer_id": str(raw["artistId"]) if raw.get("artistId") is not None else None,
        "developer_email": None,
        "developer_url": raw.get("sellerUrl") or raw.get("artistViewUrl"),
        "rating": _safe_float(raw.get("averageUserRating")),
        "rating_count": _safe_int(raw.get("userRatingCount")) or 0,
        "installs_or_users": None,
        "price": formatted_price,
        "price_amount": _safe_float(price_val, digits=2),
        "currency": raw.get("currency"),
        "version": raw.get("version"),
        "size_bytes": _safe_int(raw.get("fileSizeBytes")),
        "category": raw.get("primaryGenreName"),
        "genres": raw.get("genres") if isinstance(raw.get("genres"), list) else [],
        "content_rating": raw.get("contentAdvisoryRating"),
        "release_date": raw.get("releaseDate"),
        "updated_at": raw.get("currentVersionReleaseDate"),
        "release_notes": raw.get("releaseNotes"),
        "description": raw.get("description") or "",
        "privacy_policy_url": None,
        "similar_ids": [],
        "languages": (
            raw.get("languageCodesISO2A")
            if isinstance(raw.get("languageCodesISO2A"), list)
            else []
        ),
        "url": raw.get("trackViewUrl") or f"https://apps.apple.com/{country}/app/id{track_id}",
        "icon_url": raw.get("artworkUrl512") or raw.get("artworkUrl100"),
    }


def parse_apple_rss_reviews(payload: dict[str, Any], *, max_items: int) -> list[dict[str, Any]]:
    feed = payload.get("feed")
    if not isinstance(feed, dict):
        return []
    raw_entries = feed.get("entry")
    if isinstance(raw_entries, dict):
        entries = [raw_entries]
    elif isinstance(raw_entries, list):
        entries = raw_entries
    else:
        return []

    reviews: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        # Skip non-review metadata entries (reviews always carry `im:rating`)
        if "im:rating" not in entry:
            continue
        rating = _safe_int(_rss_label(entry.get("im:rating")))
        if rating is None:
            continue
        author_obj = entry.get("author")
        author_name = _rss_label(author_obj.get("name")) if isinstance(author_obj, dict) else ""
        reviews.append(
            {
                "review_id": _rss_label(entry.get("id")),
                "author": author_name,
                "rating": rating,
                "title": _rss_label(entry.get("title")),
                "body": _rss_label(entry.get("content")),
                "thumbs_up": _safe_int(_rss_label(entry.get("im:voteSum"))) or 0,
                "app_version": _rss_label(entry.get("im:version")) or None,
                "updated_at": _rss_label(entry.get("updated")) or None,
            }
        )
        if len(reviews) >= max_items:
            break
    return reviews


def parse_apple_web_reviews(
    html: str,
    *,
    max_items: int,
) -> tuple[list[dict[str, Any]], dict[str, int] | None]:
    """Fallback parser for Apple App Store `<script id='serialized-server-data'>` JSON."""
    if not html:
        return [], None
    soup = BeautifulSoup(html, "html.parser")
    script = soup.find("script", id="serialized-server-data")
    if script is None or not script.string:
        return [], None
    try:
        doc = json.loads(script.string)
    except json.JSONDecodeError:
        return [], None

    reviews: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    store_histogram: dict[str, int] | None = None

    def _add_review(obj: dict[str, Any]) -> None:
        rating = _safe_int(obj.get("rating"))
        body = obj.get("contents") if isinstance(obj.get("contents"), str) else obj.get("review")
        if rating is None or not isinstance(body, str):
            return
        rev_id = str(obj.get("id") or "")
        dedup_key = rev_id or f"{obj.get('reviewerName')}:{obj.get('title')}:{body[:40]}"
        if dedup_key in seen_ids:
            return
        seen_ids.add(dedup_key)
        reviews.append(
            {
                "review_id": rev_id,
                "author": str(obj.get("reviewerName") or "").strip(),
                "rating": rating,
                "title": str(obj.get("title") or "").strip(),
                "body": body.strip(),
                "thumbs_up": None,
                "app_version": None,
                "updated_at": str(obj.get("date")) if obj.get("date") else None,
            }
        )

    def _walk(node: Any) -> None:
        nonlocal store_histogram
        if isinstance(node, dict):
            if (
                store_histogram is None
                and isinstance(node.get("ratingCounts"), list)
                and len(node["ratingCounts"]) == 5
                and all(_safe_int(x) is not None for x in node["ratingCounts"])
            ):
                # Apple web `ratingCounts` is ordered [5-star, 4-star, 3-star, 2-star, 1-star]
                rc = [int(x) for x in node["ratingCounts"]]
                store_histogram = {
                    "1": rc[4],
                    "2": rc[3],
                    "3": rc[2],
                    "4": rc[1],
                    "5": rc[0],
                }
            if node.get("$kind") == "Review" or (
                "rating" in node and "contents" in node and "title" in node
            ):
                _add_review(node)
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    # Prioritize structured shelfMapping.allProductReviews first if present
    shelf_items = _dig(doc, "data", 0, "data", "shelfMapping", "allProductReviews", "items")
    if isinstance(shelf_items, list):
        for item in shelf_items:
            rev_obj = item.get("review") if isinstance(item, dict) else None
            if isinstance(rev_obj, dict):
                _add_review(rev_obj)

    _walk(doc)
    return reviews[:max_items], store_histogram


def parse_apple_top_charts(payload: dict[str, Any], *, max_items: int) -> dict[str, Any]:
    feed = payload.get("feed") if isinstance(payload, dict) else None
    if not isinstance(feed, dict):
        return {
            "chart_title": None,
            "chart_updated_at": None,
            "items": [],
        }
    results = feed.get("results")
    items: list[dict[str, Any]] = []
    if isinstance(results, list):
        for idx, raw in enumerate(results[:max_items], start=1):
            if not isinstance(raw, dict):
                continue
            genres_raw = raw.get("genres")
            genres = (
                [
                    str(g.get("name"))
                    for g in genres_raw
                    if isinstance(g, dict) and g.get("name")
                ]
                if isinstance(genres_raw, list)
                else []
            )
            items.append(
                {
                    "rank": idx,
                    "app_id": str(raw.get("id") or ""),
                    "name": raw.get("name") or "",
                    "developer": raw.get("artistName") or "",
                    "release_date": raw.get("releaseDate"),
                    "genres": genres,
                    "url": raw.get("url"),
                    "icon_url": raw.get("artworkUrl100"),
                }
            )
    return {
        "chart_title": feed.get("title"),
        "chart_updated_at": feed.get("updated"),
        "items": items,
    }


async def _fetch_apple(
    client: httpx.AsyncClient,
    params: dict[str, Any],
) -> dict[str, Any]:
    mode = params["mode"]
    country = params["country"]
    max_items = params["max_items"]

    if mode == "search":
        resp = await client.get(
            "https://itunes.apple.com/search",
            params={
                "term": params["query"],
                "entity": "software",
                "country": country,
                "limit": max_items,
            },
        )
        resp.raise_for_status()
        items = parse_apple_search(resp.json(), max_items=max_items)
        return {
            "query": params["query"],
            "count": len(items),
            "items": items,
        }

    if mode == "detail":
        app_id = params["app_id"]
        resp = await client.get(
            "https://itunes.apple.com/lookup",
            params={"id": app_id, "country": country},
        )
        resp.raise_for_status()
        return parse_apple_detail(resp.json(), app_id=app_id, country=country)

    if mode == "top_charts":
        chart_type = params["chart_type"]
        url = (
            f"https://rss.marketingtools.apple.com/api/v2/"
            f"{country}/apps/{chart_type}/{max_items}/apps.json"
        )
        resp = await client.get(url)
        resp.raise_for_status()
        parsed = parse_apple_top_charts(resp.json(), max_items=max_items)
        return {
            "chart_type": chart_type,
            "chart_title": parsed["chart_title"],
            "chart_updated_at": parsed["chart_updated_at"],
            "count": len(parsed["items"]),
            "items": parsed["items"],
        }

    # mode == "reviews"
    app_id = params["app_id"]
    rss_url = (
        f"https://itunes.apple.com/{country}/rss/customerreviews/"
        f"id={app_id}/sortBy=mostRecent/json"
    )
    reviews: list[dict[str, Any]] = []
    source = "itunes_rss"
    store_histogram: dict[str, int] | None = None

    try:
        rss_resp = await client.get(rss_url)
        if rss_resp.status_code == 200:
            reviews = parse_apple_rss_reviews(rss_resp.json(), max_items=max_items)
    except (httpx.HTTPError, ValueError):
        reviews = []

    # Single-shot fallback to apps.apple.com serialized-server-data if RSS returned empty
    if not reviews:
        web_url = f"https://apps.apple.com/{country}/app/id{app_id}"
        web_resp = await client.get(web_url)
        if web_resp.status_code == 404:
            return {
                "app_id": app_id,
                "found": False,
                "source": "apps_apple_web_fallback",
                "count": 0,
                "reviews": [],
                **compute_review_sentiment([]),
            }
        web_resp.raise_for_status()
        reviews, store_histogram = parse_apple_web_reviews(web_resp.text, max_items=max_items)
        source = "apps_apple_web_fallback"

    sentiment = compute_review_sentiment(reviews)
    result: dict[str, Any] = {
        "app_id": app_id,
        "found": True,
        "source": source,
        "count": len(reviews),
        "reviews": reviews,
        **sentiment,
    }
    if store_histogram is not None:
        result["store_rating_histogram"] = store_histogram
    return result


# ---------------------------------------------------------------------------
# 2. Google Play Store parsers & fetchers
# ---------------------------------------------------------------------------


def _extract_gplay_hero_item(section: Any, *, country: str) -> dict[str, Any] | None:
    """Extract Google Play's exact-match featured hero app card (when present in ds:4)."""
    hero = _dig(section, 23)
    if not isinstance(hero, list):
        return None
    app_arr = _dig(hero, 16, 2)
    meta_dict = _dig(hero, 16, 3)
    pkg = ""
    if isinstance(meta_dict, dict):
        candidate = _dig(meta_dict.get("12"), 0, 0)
        if isinstance(candidate, str) and GPLAY_PKG_RE.fullmatch(candidate):
            pkg = candidate
    if not pkg:
        href = _dig(hero, 17, 0, 0, 4, 2)
        if isinstance(href, str):
            m = re.search(r"id=([A-Za-z0-9_.]+)", href)
            if m and GPLAY_PKG_RE.fullmatch(m.group(1)):
                pkg = m.group(1)
    if not pkg or not isinstance(app_arr, list):
        return None

    name = _dig(app_arr, 0, 0) or pkg
    developer = _dig(app_arr, 68, 0) or _dig(app_arr, 37, 0) or ""
    rating = _safe_float(_dig(app_arr, 51, 0, 1))
    rating_count = _safe_int(_dig(app_arr, 51, 2, 1))
    installs = _dig(app_arr, 13, 0)
    category = _dig(app_arr, 79, 0, 0, 0)
    short_desc = _dig(app_arr, 73, 0, 1) or _truncate(_dig(app_arr, 72, 0, 1), 240)
    icon_url = _dig(app_arr, 95, 0, 3, 2)
    return {
        "app_id": pkg,
        "name": str(name),
        "developer": str(developer),
        "rating": rating,
        "rating_count": rating_count,
        "installs": installs,
        "category": category,
        "short_desc": short_desc or "",
        "url": f"https://play.google.com/store/apps/details?id={pkg}&hl=en&gl={country.upper()}",
        "icon_url": icon_url,
    }


def parse_gplay_search(html: str, *, country: str, max_items: int) -> list[dict[str, Any]]:
    """Parse Google Play search HTML via `AF_initDataCallback` (with HTML href fallback)."""
    callbacks = extract_af_init_data_callbacks(html)
    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    # 1. Check for featured exact-match hero app card in ds:4 sections
    ds4 = callbacks.get("ds:4")
    sections = _dig(ds4, 0, 1)
    if isinstance(sections, list):
        for sec in sections:
            hero_item = _extract_gplay_hero_item(sec, country=country)
            if hero_item and hero_item["app_id"] not in seen:
                seen.add(hero_item["app_id"])
                items.append(hero_item)
                if len(items) >= max_items:
                    return items

    # 2. Walk ds:4 (or all callbacks) for standard app cards: [[pkg, 7], icon, ..., title, [r_str, r_num], ...]
    def _walk_cards(node: Any) -> None:
        if len(items) >= max_items:
            return
        if isinstance(node, list):
            if (
                len(node) >= 12
                and isinstance(node[0], list)
                and len(node[0]) >= 2
                and isinstance(node[0][0], str)
                and node[0][1] == 7
                and GPLAY_PKG_RE.fullmatch(node[0][0])
                and isinstance(node[3], str)
            ):
                pkg = node[0][0]
                if pkg not in seen:
                    seen.add(pkg)
                    rating_val = _safe_float(_dig(node, 4, 1))
                    if rating_val is None:
                        rating_val = _safe_float(_dig(node, 4, 0))
                    items.append(
                        {
                            "app_id": pkg,
                            "name": node[3],
                            "developer": str(node[14]) if len(node) > 14 and node[14] else "",
                            "rating": rating_val,
                            "rating_count": None,
                            "installs": node[15] if len(node) > 15 and isinstance(node[15], str) else None,
                            "category": node[5] if isinstance(node[5], str) else None,
                            "short_desc": _truncate(_dig(node, 13, 1), 240),
                            "url": f"https://play.google.com/store/apps/details?id={pkg}&hl=en&gl={country.upper()}",
                            "icon_url": _dig(node, 1, 3, 2),
                        }
                    )
                return
            for child in node:
                _walk_cards(child)

    if ds4 is not None:
        _walk_cards(ds4)
    if not items:
        for cb_val in callbacks.values():
            _walk_cards(cb_val)

    # 3. HTML anchor fallback if AF_initDataCallback structure changes or is absent
    if len(items) < max_items and html:
        soup = BeautifulSoup(html, "html.parser")
        for anchor in soup.find_all("a", href=re.compile(r"/store/apps/details\?id=")):
            href = anchor.get("href") or ""
            m = re.search(r"id=([A-Za-z0-9_.]+)", href)
            if not m:
                continue
            pkg = m.group(1)
            if pkg in seen or not GPLAY_PKG_RE.fullmatch(pkg):
                continue
            seen.add(pkg)
            title = anchor.get("title") or anchor.get_text(" ", strip=True) or pkg
            items.append(
                {
                    "app_id": pkg,
                    "name": _truncate(title, 120),
                    "developer": "",
                    "rating": None,
                    "rating_count": None,
                    "installs": None,
                    "category": None,
                    "short_desc": "",
                    "url": f"https://play.google.com/store/apps/details?id={pkg}&hl=en&gl={country.upper()}",
                    "icon_url": None,
                }
            )
            if len(items) >= max_items:
                break

    return items[:max_items]


def parse_gplay_detail(html: str, *, app_id: str, country: str) -> dict[str, Any]:
    """Parse Google Play app details from `application/ld+json` + `AF_initDataCallback ds:5`."""
    soup = BeautifulSoup(html, "html.parser")
    ld_data: dict[str, Any] = {}
    for sc in soup.find_all("script", type="application/ld+json"):
        if not sc.string:
            continue
        try:
            candidate = json.loads(sc.string)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict) and candidate.get("@type") == "SoftwareApplication":
            ld_data = candidate
            break

    callbacks = extract_af_init_data_callbacks(html)
    ds5 = callbacks.get("ds:5")
    app_arr = _dig(ds5, 1, 2)
    if not isinstance(app_arr, list):
        app_arr = []

    if not ld_data and not app_arr:
        return {
            "app_id": app_id,
            "found": False,
            "error": f"App {app_id!r} could not be parsed from Google Play ({country}).",
        }

    # Ratings & histogram
    agg = ld_data.get("aggregateRating") if isinstance(ld_data.get("aggregateRating"), dict) else {}
    rating = _safe_float(_dig(app_arr, 51, 0, 1))
    if rating is None:
        rating = _safe_float(agg.get("ratingValue"))

    rating_count = _safe_int(_dig(app_arr, 51, 2, 1))
    if rating_count is None:
        rating_count = _safe_int(agg.get("ratingCount")) or 0

    store_histogram: dict[str, int] | None = None
    hist_raw = _dig(app_arr, 51, 1)
    if isinstance(hist_raw, list) and len(hist_raw) >= 6:
        parsed_hist: dict[str, int] = {}
        ok_hist = True
        for star in range(1, 6):
            cnt = _safe_int(_dig(hist_raw, star, 1))
            if cnt is None:
                ok_hist = False
                break
            parsed_hist[str(star)] = cnt
        if ok_hist:
            store_histogram = parsed_hist

    # Installs
    installs_str = _dig(app_arr, 13, 0)
    if not isinstance(installs_str, str):
        installs_str = None
    installs_exact = _safe_int(_dig(app_arr, 13, 2))
    installs_min = _safe_int(_dig(app_arr, 13, 1))

    # Developer & contact email
    author_ld = ld_data.get("author") if isinstance(ld_data.get("author"), dict) else {}
    developer = _dig(app_arr, 68, 0) or _dig(app_arr, 37, 0) or author_ld.get("name") or ""
    developer_block = _dig(app_arr, 69)
    developer_email: str | None = None
    email_candidates = [
        _dig(developer_block, 1, 0),
        _dig(developer_block, 4, 1, 0),
    ]
    for cand in email_candidates:
        if isinstance(cand, str) and EMAIL_RE.fullmatch(cand.strip()):
            developer_email = cand.strip()
            break
    if developer_email is None and developer_block is not None:
        emails_found = EMAIL_RE.findall(json.dumps(developer_block, ensure_ascii=False))
        if emails_found:
            developer_email = emails_found[0]

    developer_url = _dig(developer_block, 0, 5, 2) or author_ld.get("url")

    # Privacy policy URL
    privacy_policy_url = _dig(app_arr, 99, 0, 5, 2)
    if not isinstance(privacy_policy_url, str) or not privacy_policy_url.startswith("http"):
        privacy_policy_url = None
        if app_arr:
            m_priv = PRIVACY_URL_RE.search(json.dumps(app_arr, ensure_ascii=False))
            if m_priv:
                privacy_policy_url = m_priv.group(0)

    # Price
    price_str: str | None = None
    offers = ld_data.get("offers")
    if isinstance(offers, list) and offers and isinstance(offers[0], dict):
        p_raw = offers[0].get("price")
        curr = offers[0].get("priceCurrency") or "USD"
        if str(p_raw) in {"0", "0.0", "0.00"}:
            price_str = "Free"
        elif p_raw is not None:
            price_str = f"{curr} {p_raw}"
    elif isinstance(offers, dict):
        p_raw = offers.get("price")
        curr = offers.get("priceCurrency") or "USD"
        if str(p_raw) in {"0", "0.0", "0.00"}:
            price_str = "Free"
        elif p_raw is not None:
            price_str = f"{curr} {p_raw}"
    if price_str is None:
        micro_price = _safe_int(_dig(app_arr, 57, 0, 0, 0, 0, 1, 0, 0))
        if micro_price == 0:
            price_str = "Free"

    # Similar app package IDs from non-ds:5 callbacks (e.g. ds:8)
    similar_ids: list[str] = []
    seen_sim: set[str] = {app_id}

    def _collect_similar(node: Any) -> None:
        if len(similar_ids) >= 12:
            return
        if isinstance(node, list):
            if (
                len(node) == 2
                and isinstance(node[0], str)
                and node[1] == 7
                and GPLAY_PKG_RE.fullmatch(node[0])
            ):
                pkg = node[0]
                if pkg not in seen_sim:
                    seen_sim.add(pkg)
                    similar_ids.append(pkg)
                return
            for child in node:
                _collect_similar(child)

    for cb_key, cb_val in callbacks.items():
        if cb_key != "ds:5":
            _collect_similar(cb_val)

    name = _dig(app_arr, 0, 0) or ld_data.get("name") or ""
    version = _dig(app_arr, 140, 0, 0, 0)
    category = _dig(app_arr, 79, 0, 0, 0) or ld_data.get("applicationCategory")
    updated_at = _unix_to_iso(_dig(app_arr, 145, 0, 1)) or _dig(app_arr, 145, 0, 0)
    release_date = _dig(app_arr, 10, 0)
    description = _dig(app_arr, 72, 0, 1) or ld_data.get("description") or ""
    short_desc = _dig(app_arr, 73, 0, 1) or _truncate(description, 240)
    in_app_purchases = _dig(app_arr, 19, 0) if isinstance(_dig(app_arr, 19, 0), str) else None

    result: dict[str, Any] = {
        "app_id": app_id,
        "found": True,
        "name": str(name),
        "developer": str(developer),
        "developer_email": developer_email,
        "developer_url": developer_url,
        "rating": rating,
        "rating_count": rating_count,
        "installs": installs_str,
        "installs_or_users": installs_str,
        "installs_exact": installs_exact,
        "installs_min": installs_min,
        "price": price_str,
        "in_app_purchases": in_app_purchases,
        "version": version if isinstance(version, str) else None,
        "category": category,
        "content_rating": _dig(app_arr, 9, 0) or ld_data.get("contentRating"),
        "release_date": release_date if isinstance(release_date, str) else None,
        "updated_at": updated_at,
        "short_desc": short_desc,
        "description": description,
        "privacy_policy_url": privacy_policy_url,
        "similar_ids": similar_ids,
        "url": f"https://play.google.com/store/apps/details?id={app_id}&hl=en&gl={country.upper()}",
        "icon_url": _dig(app_arr, 95, 0, 3, 2) or ld_data.get("image"),
    }
    if store_histogram is not None:
        result["store_rating_histogram"] = store_histogram
    return result


def build_gplay_reviews_freq(app_id: str, *, max_items: int, sort_order: int = 2) -> str:
    """Build verified `f.req` form body for Google Play `oCPfdb` reviews RPC.

    `sort_order`: `2` = Newest (default), `1` = Most Relevant, `3` = Rating.
    """
    inner = json.dumps(
        [None, [2, sort_order, [max_items, None, None], None, []], [app_id, 7]],
        separators=(",", ":"),
    )
    return json.dumps([[["oCPfdb", inner, None, "generic"]]], separators=(",", ":"))


def parse_gplay_reviews(raw_text: str, *, max_items: int) -> list[dict[str, Any]]:
    """Parse Google Play `batchexecute` `oCPfdb` reviews response."""
    payload = parse_batchexecute_response(raw_text, "oCPfdb")
    if not isinstance(payload, list) or not payload or not isinstance(payload[0], list):
        return []

    reviews: list[dict[str, Any]] = []
    for raw in payload[0][:max_items]:
        if not isinstance(raw, list) or len(raw) < 5:
            continue
        rating = _safe_int(raw[2])
        if rating is None:
            continue
        author = _dig(raw, 1, 0) or ""
        body = raw[4] if isinstance(raw[4], str) else ""
        thumbs_up = _safe_int(_dig(raw, 6)) or 0
        app_version = _dig(raw, 10)
        if not isinstance(app_version, str):
            app_version = None
        updated_at = _unix_to_iso(_dig(raw, 5))
        dev_reply = _dig(raw, 7, 1)
        if not isinstance(dev_reply, str):
            dev_reply = None

        reviews.append(
            {
                "review_id": str(raw[0] or ""),
                "author": str(author),
                "rating": rating,
                "title": None,
                "body": body,
                "thumbs_up": thumbs_up,
                "app_version": app_version,
                "updated_at": updated_at,
                "developer_reply": dev_reply,
            }
        )
    return reviews


async def _fetch_google_play(
    client: httpx.AsyncClient,
    params: dict[str, Any],
) -> dict[str, Any]:
    mode = params["mode"]
    country = params["country"]
    gl = country.upper()
    max_items = params["max_items"]

    if mode == "search":
        resp = await client.get(
            "https://play.google.com/store/search",
            params={"q": params["query"], "c": "apps", "hl": "en", "gl": gl},
        )
        resp.raise_for_status()
        items = parse_gplay_search(resp.text, country=country, max_items=max_items)
        return {
            "query": params["query"],
            "count": len(items),
            "items": items,
        }

    if mode == "detail":
        app_id = params["app_id"]
        resp = await client.get(
            "https://play.google.com/store/apps/details",
            params={"id": app_id, "hl": "en", "gl": gl},
        )
        if resp.status_code == 404:
            return {
                "app_id": app_id,
                "found": False,
                "error": f"App {app_id!r} not found in Google Play ({country}).",
            }
        resp.raise_for_status()
        return parse_gplay_detail(resp.text, app_id=app_id, country=country)

    # mode == "reviews"
    app_id = params["app_id"]
    freq = build_gplay_reviews_freq(app_id, max_items=max_items, sort_order=2)
    resp = await client.post(
        "https://play.google.com/_/PlayStoreUi/data/batchexecute",
        params={"rpcids": "oCPfdb", "hl": "en", "gl": gl},
        data={"f.req": freq},
        headers={
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
            "Origin": "https://play.google.com",
            "Referer": f"https://play.google.com/store/apps/details?id={app_id}",
        },
    )
    resp.raise_for_status()
    reviews = parse_gplay_reviews(resp.text, max_items=max_items)
    sentiment = compute_review_sentiment(reviews)
    return {
        "app_id": app_id,
        "found": True,
        "source": "google_play_batchexecute_oCPfdb",
        "count": len(reviews),
        "reviews": reviews,
        **sentiment,
    }


# ---------------------------------------------------------------------------
# 3. Chrome Web Store parsers & fetchers
# ---------------------------------------------------------------------------


def parse_cws_search(html: str, *, max_items: int) -> list[dict[str, Any]]:
    """Parse Chrome Web Store search HTML (`AF_initDataCallback` `ds:1`)."""
    callbacks = extract_af_init_data_callbacks(html)
    root = callbacks.get("ds:1")
    if root is None:
        # Fallback to scanning all callbacks if key shifts
        root = list(callbacks.values())

    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _walk(node: Any) -> None:
        if len(items) >= max_items:
            return
        if isinstance(node, list):
            if (
                len(node) >= 7
                and isinstance(node[0], str)
                and CWS_ID_RE.fullmatch(node[0])
                and isinstance(node[2], str)
            ):
                ext_id = node[0]
                if ext_id not in seen:
                    seen.add(ext_id)
                    items.append(
                        {
                            "ext_id": ext_id,
                            "app_id": ext_id,
                            "name": node[2],
                            "rating": _safe_float(node[3]),
                            "rating_count": _safe_int(node[4]) or 0,
                            "user_count": _safe_int(_dig(node, 14)),
                            "category": _dig(node, 11, 0),
                            "short_desc": str(node[6] or ""),
                            "url": f"https://chromewebstore.google.com/detail/{ext_id}",
                            "icon_url": node[1] if isinstance(node[1], str) else None,
                        }
                    )
                return
            for child in node:
                _walk(child)

    _walk(root)
    return items[:max_items]


def parse_cws_detail(html: str, *, ext_id: str) -> dict[str, Any]:
    """Parse Chrome Web Store extension details + embedded `manifest.json` audit (`ds:0`)."""
    callbacks = extract_af_init_data_callbacks(html)
    ds0 = callbacks.get("ds:0")
    if not isinstance(ds0, list) or not ds0 or not isinstance(ds0[0], list):
        return {
            "id": ext_id,
            "app_id": ext_id,
            "found": False,
            "error": f"Extension {ext_id!r} not found in Chrome Web Store.",
        }

    header = ds0[0]
    found_id = header[0] if len(header) > 0 and isinstance(header[0], str) else ext_id
    name = header[2] if len(header) > 2 and isinstance(header[2], str) else ""
    rating = _safe_float(_dig(header, 3))
    rating_count = _safe_int(_dig(header, 4)) or 0
    short_desc = _dig(header, 6) if isinstance(_dig(header, 6), str) else ""
    verified_domain = _dig(header, 7) if isinstance(_dig(header, 7), str) else None
    category = _dig(header, 11, 0) if isinstance(_dig(header, 11, 0), str) else None
    user_count = _safe_int(_dig(header, 14))
    manifest_raw = _dig(header, 18) if isinstance(_dig(header, 18), str) else None

    description = _dig(ds0, 6) if isinstance(_dig(ds0, 6), str) else short_desc

    # Developer info block at ds0[10]
    dev_block = _dig(ds0, 10)
    developer_email: str | None = None
    developer: str = ""
    if isinstance(dev_block, list):
        cand_email = _dig(dev_block, 0)
        if isinstance(cand_email, str) and EMAIL_RE.fullmatch(cand_email.strip()):
            developer_email = cand_email.strip()
        cand_name = _dig(dev_block, 5)
        if isinstance(cand_name, str) and cand_name.strip():
            developer = cand_name.strip()
        elif isinstance(_dig(dev_block, 1), str) and _dig(dev_block, 1).strip():
            developer = _dig(dev_block, 1).strip()
    if not developer and verified_domain:
        developer = verified_domain
    if not developer and developer_email:
        developer = developer_email.split("@", 1)[-1]

    version = _dig(ds0, 13) if isinstance(_dig(ds0, 13), str) else None
    updated_at = _unix_to_iso(_dig(ds0, 14))
    size = _dig(ds0, 15) if isinstance(_dig(ds0, 15), str) else None
    languages = _dig(ds0, 16) if isinstance(_dig(ds0, 16), list) else []
    support_url = _dig(ds0, 26) if isinstance(_dig(ds0, 26), str) else None
    min_chrome = _dig(ds0, 27) if isinstance(_dig(ds0, 27), str) else None
    privacy_policy_url = _dig(ds0, 33) if isinstance(_dig(ds0, 33), str) else None

    similar_ids: list[str] = []
    seen_sim: set[str] = {found_id}
    sim_block = _dig(ds0, 22)
    if isinstance(sim_block, list):
        for entry in sim_block:
            cand = entry[0] if isinstance(entry, list) and entry else None
            if isinstance(cand, str) and CWS_ID_RE.fullmatch(cand) and cand not in seen_sim:
                seen_sim.add(cand)
                similar_ids.append(cand)
                if len(similar_ids) >= 12:
                    break

    manifest_audit = audit_chrome_manifest(manifest_raw)

    return {
        "id": found_id,
        "app_id": found_id,
        "found": True,
        "name": name,
        "developer": developer,
        "developer_email": developer_email,
        "verified_domain": verified_domain,
        "rating": rating,
        "rating_count": rating_count,
        "user_count": user_count,
        "installs_or_users": user_count,
        "price": "Free",
        "version": version,
        "size": size,
        "minimum_chrome_version": min_chrome,
        "category": category,
        "updated_at": updated_at,
        "short_desc": short_desc,
        "description": description,
        "support_url": support_url,
        "privacy_policy_url": privacy_policy_url,
        "languages_count": len(languages),
        "similar_ids": similar_ids,
        "manifest_audit": manifest_audit,
        "url": f"https://chromewebstore.google.com/detail/{found_id}",
        "icon_url": _dig(header, 1) if isinstance(_dig(header, 1), str) else None,
    }


def _extract_cws_store_histogram(ds1: Any) -> dict[str, int] | None:
    """Extract CWS store-wide 1-5 star rating histogram from `ds:1`."""
    found: dict[str, int] = {}

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            if (
                len(node) == 5
                and all(
                    isinstance(pair, list)
                    and len(pair) == 2
                    and isinstance(pair[0], int)
                    and 1 <= pair[0] <= 5
                    and _safe_int(pair[1]) is not None
                    for pair in node
                )
            ):
                for star, cnt in node:
                    found[str(star)] = int(cnt)
                return
            for child in node:
                _walk(child)

    _walk(ds1)
    return found if len(found) == 5 else None


def parse_cws_reviews(
    html: str,
    *,
    max_items: int,
) -> tuple[list[dict[str, Any]], dict[str, int] | None]:
    """Parse Chrome Web Store reviews page (`ds:2` reviews + `ds:1` store histogram)."""
    callbacks = extract_af_init_data_callbacks(html)
    store_histogram = _extract_cws_store_histogram(callbacks.get("ds:1"))

    ds2 = callbacks.get("ds:2")
    raw_list = _dig(ds2, 1)
    if not isinstance(raw_list, list):
        return [], store_histogram

    reviews: list[dict[str, Any]] = []
    for raw in raw_list[:max_items]:
        if not isinstance(raw, list) or len(raw) < 4:
            continue
        rating = _safe_int(raw[2])
        if rating is None:
            continue
        author = _dig(raw, 1, 0) or ""
        body = raw[3] if isinstance(raw[3], str) else ""
        updated_at = _unix_to_iso(_dig(raw, 5)) or _unix_to_iso(_dig(raw, 4))
        thumbs_up = _safe_int(_dig(raw, 6)) or 0
        app_version = _dig(raw, 11) if isinstance(_dig(raw, 11), str) else None
        language = _dig(raw, 13) if isinstance(_dig(raw, 13), str) else None

        reviews.append(
            {
                "review_id": str(raw[0] or ""),
                "author": str(author),
                "rating": rating,
                "title": None,
                "body": body,
                "thumbs_up": thumbs_up,
                "app_version": app_version,
                "language": language,
                "updated_at": updated_at,
            }
        )
    return reviews, store_histogram


async def _fetch_chrome_web_store(
    client: httpx.AsyncClient,
    params: dict[str, Any],
) -> dict[str, Any]:
    mode = params["mode"]
    max_items = params["max_items"]

    if mode == "search":
        encoded_q = quote(params["query"], safe="")
        url = f"https://chromewebstore.google.com/search/{encoded_q}?hl=en"
        resp = await client.get(url)
        resp.raise_for_status()
        items = parse_cws_search(resp.text, max_items=max_items)
        return {
            "query": params["query"],
            "count": len(items),
            "items": items,
        }

    ext_id = params["app_id"]
    if mode == "detail":
        url = f"https://chromewebstore.google.com/detail/_/{ext_id}?hl=en"
        resp = await client.get(url)
        if resp.status_code == 404:
            return {
                "id": ext_id,
                "app_id": ext_id,
                "found": False,
                "error": f"Extension {ext_id!r} not found in Chrome Web Store (HTTP 404).",
            }
        resp.raise_for_status()
        return parse_cws_detail(resp.text, ext_id=ext_id)

    # mode == "reviews"
    url = f"https://chromewebstore.google.com/detail/_/{ext_id}/reviews?hl=en"
    resp = await client.get(url)
    if resp.status_code == 404:
        return {
            "app_id": ext_id,
            "found": False,
            "source": "chrome_web_store_ds2",
            "count": 0,
            "reviews": [],
            **compute_review_sentiment([]),
        }
    resp.raise_for_status()
    reviews, store_histogram = parse_cws_reviews(resp.text, max_items=max_items)
    sentiment = compute_review_sentiment(reviews)
    result: dict[str, Any] = {
        "app_id": ext_id,
        "found": True,
        "source": "chrome_web_store_ds2",
        "count": len(reviews),
        "reviews": reviews,
        **sentiment,
    }
    if store_histogram is not None:
        result["store_rating_histogram"] = store_histogram
    return result


# ---------------------------------------------------------------------------
# Public Async Entrypoint
# ---------------------------------------------------------------------------


async def fetch_app_extension_store_intel(
    *,
    store: str,                    # "chrome_web_store" | "google_play" | "apple_app_store"
    mode: str = "search",          # "search" | "detail" | "reviews" | "top_charts"
    query: str = "",
    app_id: str = "",
    country: str = "us",
    chart_type: str = "top-free",  # "top-free" | "top-paid"
    max_items: int = 10,
    timeout_s: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Fetch app/extension metadata, search results, charts, reviews, or CWS manifest audits."""
    params = validate_inputs(
        store=store,
        mode=mode,
        query=query,
        app_id=app_id,
        country=country,
        chart_type=chart_type,
        max_items=max_items,
        timeout_s=timeout_s,
    )

    started = time.perf_counter()

    async def _dispatch(http_client: httpx.AsyncClient) -> dict[str, Any]:
        target_store = params["store"]
        if target_store == "apple_app_store":
            return await _fetch_apple(http_client, params)
        if target_store == "google_play":
            return await _fetch_google_play(http_client, params)
        return await _fetch_chrome_web_store(http_client, params)

    if client is not None:
        body = await _dispatch(client)
    else:
        async with httpx.AsyncClient(
            headers=DEFAULT_HEADERS,
            follow_redirects=True,
            timeout=httpx.Timeout(params["timeout_s"]),
        ) as owned_client:
            body = await _dispatch(owned_client)

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "store": params["store"],
        "mode": params["mode"],
        "country": params["country"],
        "fetched_at": _utc_iso(),
        "latency_ms": elapsed_ms,
        **body,
    }


__all__ = [
    "VALID_STORES",
    "VALID_MODES",
    "VALID_CHART_TYPES",
    "HIGH_RISK_PERMISSIONS",
    "HIGH_RISK_HOST_PATTERNS",
    "CRITICAL_RISK_FLAGS",
    "normalize_app_id",
    "validate_inputs",
    "extract_af_init_data_callbacks",
    "parse_batchexecute_response",
    "compute_review_sentiment",
    "audit_chrome_manifest",
    "build_gplay_reviews_freq",
    "parse_apple_search",
    "parse_apple_detail",
    "parse_apple_rss_reviews",
    "parse_apple_web_reviews",
    "parse_apple_top_charts",
    "parse_gplay_search",
    "parse_gplay_detail",
    "parse_gplay_reviews",
    "parse_cws_search",
    "parse_cws_detail",
    "parse_cws_reviews",
    "fetch_app_extension_store_intel",
]
