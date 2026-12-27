# EXT-Radar

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-r7lab-ext-radar-a579c400/badge.svg)](https://www.tensorblock.co/mcp/servers/github-r7lab-ext-radar-a579c400)

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Live Auditor](https://img.shields.io/badge/live-r7ai.xyz%2Fext-2563eb)](https://r7ai.xyz/ext)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-0ea5e9)](https://r7ai.xyz/ext/api/mcp)
[![GHCR Multi-Arch](https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-334155)](https://github.com/R7lab/ext-radar/pkgs/container/ext-radar)

[![Glama MCP Server](https://glama.ai/mcp/servers/R7lab/ext-radar/badges/score.svg)](https://glama.ai/mcp/servers/R7lab/ext-radar)

**Chrome Extension MV3 CRX `manifest.json` Security Auditor, 311.6M-Install Top-30 Census & Enterprise Allowlist Policy Gate — pure Python (`httpx` + `beautifulsoup4`), zero browser, CLI, GitHub Action & Zero-Key MCP Server.**

- **Live Web Auditor & Leaderboard**: [https://r7ai.xyz/ext](https://r7ai.xyz/ext)
- **Remote Streamable-HTTP MCP**: `https://r7ai.xyz/ext/api/mcp` *(Official MCP Registry: `io.github.R7lab/ext-radar`)*
- **Docker Stdio MCP**: `docker run -i --rm ghcr.io/r7lab/ext-radar:latest`
- **GitHub Action CI Gate**: `R7lab/ext-radar@v1`
- **Pay-Per-Call x402 v2 REST (`$0.01` Base/Polygon USDC)**: `POST https://r7ai.xyz/mcp/v1/app-store` ([x402scan listing](https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902))
- **LIVE Apify Store Actor (PPE, `$0.50/1K` items)**: [apify.com/r7lab/app-extension-store-scraper](https://apify.com/r7lab/app-extension-store-scraper) · 1-Click Tasks: [`chrome-extension-security-auditor`](https://apify.com/r7lab/app-extension-store-scraper/chrome-extension-security-auditor) · [`google-play-reviews-extractor`](https://apify.com/r7lab/app-extension-store-scraper/google-play-reviews-extractor) · [`apple-app-store-reviews-scraper`](https://apify.com/r7lab/app-extension-store-scraper/apple-app-store-reviews-scraper)

---

## Empirical 30-Extension Chrome MV3 Security Census (`311.6M` Combined Installs)

We audited 30 flagship Chrome extensions representing **`311,600,000` combined installs** in **4.09 seconds** via pure-Python HTTP extraction of Chrome Web Store embedded `manifest.json` payloads ([`data/ext_top30_census_latest.json`](data/ext_top30_census_latest.json)):

| Metric | Empirical Result | Notable Findings |
|---|---:|---|
| **Manifest V3 Adoption** | **`100.0%` (`30 / 30`)** | Every audited flagship ships MV3 + background Service Worker — yet MV3 alone does **not** eliminate broad permission blast radius |
| **HIGH Risk Classification** | **`86.7%` (`26 / 30`)** | Only **`10.0%` (`3 / 30`)** achieve **LOW** risk (`GoFullPage`, `Momentum`, `SponsorBlock`) and `3.3%` (`1 / 30`) MEDIUM (`OneTab`) |
| **Broad Host Access (`<all_urls>` / Wildcards)** | **`76.7%` (`23 / 30`)** | `50.0%` request `<all_urls>`, `46.7%` `https://*/*`, `43.3%` `http://*/*`, and `10.0%` (`3/30`) also request `file:///*` local file access |
| **Session `cookies` Access** | **`36.7%` (`11 / 30`)** | Includes Grammarly (`37M`), Tampermonkey (`12M`), MetaMask (`11M`), LastPass (`8M`), Loom (`8M`), Keepa (`5M`), DeepL (`4M`), Dashlane (`1M`) |
| **Network & Script Interception** | **`56.7%` `tabs` · `50.0%` `webRequest`** | `20.0%` (`6/30`) declare `declarativeNetRequestWithHostAccess`; `6.7%` (`2/30`) declare `userScripts` (`uBlock Origin Lite`, `Tampermonkey`) |
| **`externally_connectable` Surface** | **`23.3%` (`7 / 30`)** | Exposes runtime message passing to external web pages (`AdBlock`, `Adblock Plus`, `Grammarly`, `MetaMask`, `Loom`, `Scribe`, `Rabby Wallet`) |

### Selected Extension Benchmarks

| Extension | Users | MV3 | Risk Level | Risk Score | Broad Host Access | Notable Active Permissions |
|---|---:|:---:|:---:|---:|:---:|---|
| **Tampermonkey** (`dhdgffkk…`) | `12M` | Yes | `HIGH` | **100 / 100** | `<all_urls>` | `userScripts`, `webRequestBlocking`, `cookies`, `declarativeNetRequestWithHostAccess` |
| **1Password** (`aeblfdkh…`) | `7M` | Yes | `HIGH` | **100 / 100** | `<all_urls>`, `https://*/*` | `nativeMessaging`, `management`, `privacy`, `webRequest` |
| **Bitwarden** (`nngceckb…`) | `7M` | Yes | `HIGH` | **96 / 100** | `*://*/*`, `file:///*` | `clipboardRead`, `clipboardWrite`, `webRequest`, `webNavigation` |
| **Loom** (`liecbddm…`) | `8M` | Yes | `HIGH` | **96 / 100** | `<all_urls>` | `cookies`, `desktopCapture`, `tabCapture`, `webRequest`, `externally_connectable` |
| **AdBlock** (`gighmmpi…`) | `63M` | Yes | `HIGH` | **91 / 100** | `<all_urls>`, `https://*/*` | `declarativeNetRequestWithHostAccess`, `webRequest`, `externally_connectable` |
| **MetaMask** (`nkbihfbe…`) | `11M` | Yes | `HIGH` | **84 / 100** | `http(s)://*/*`, `ws(s)://*/*` | `cookies`, `webRequest`, `externally_connectable` |
| **Grammarly** (`kbfnbcae…`) | `37M` | Yes | `HIGH` | **84 / 100** | `<all_urls>`, `https://*/*` | `cookies`, `tabs`, `externally_connectable` |
| **uBlock Origin Lite** (`ddkjiahe…`) | `21M` | Yes | `HIGH` | **76 / 100** | `<all_urls>` | `userScripts` |
| **OneTab** (`chphlpgk…`) | `2M` | Yes | `MEDIUM` | **40 / 100** | Scoped | `tabs` only |
| **GoFullPage** (`fdpohaoc…`) | `11M` | Yes | `LOW` | **13 / 100** | Scoped | `0` install-time high-risk permissions |

---

## Connect via MCP (Claude Code / Claude Desktop / Cursor)

EXT-Radar implements **MCP `2025-03-26`** with full `annotations`, `outputSchema`, and `structuredContent` across both **Remote Streamable-HTTP** and **Local Multi-Arch Docker / Python Stdio** transports.

### Option A — Remote Zero-Key MCP (`https://r7ai.xyz/ext/api/mcp`)

```json
{
  "mcpServers": {
    "ext-radar": {
      "url": "https://r7ai.xyz/ext/api/mcp",
      "transport": "streamable-http"
    }
  }
}
```

### Option B — Local Multi-Arch Docker Stdio (`ghcr.io/r7lab/ext-radar:latest`)

Runs as non-root (`10001:10001`) on `linux/amd64` and `linux/arm64` with strict 32-character Chrome Web Store ID validation (`^[a-p]{32}$`):

```bash
docker run -i --rm ghcr.io/r7lab/ext-radar:latest
```

Claude Desktop / Cursor MCP config:

```json
{
  "mcpServers": {
    "ext-radar-local": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/r7lab/ext-radar:latest"]
    }
  }
}
```

### Try Online on Glama

View the EXT-Radar MCP server listing on [Glama (`R7lab/ext-radar`)](https://glama.ai/mcp/servers/R7lab/ext-radar) to:
- Browse all 3 MCP tools, schemas, and the live quality score badge.
- Test the server online before installing using [Glama MCP Inspector](https://glama.ai/mcp/inspector).

### MCP Tools

1. **`audit_chrome_extension_mv3`** — Live pure-HTTP CRX `manifest.json` audit by 32-char Chrome Web Store ID or URL (`extension_id`), returning a 0–100 deterministic `risk_score`, `risk_level`, MV3 status, `broad_host_access`, `host_permissions`, `permissions`, `high_risk_permissions`, install count, rating, and developer email.
2. **`get_top30_ext_census`** — Zero-network lookup against the bundled 30-extension (`311.6M` installs) census with `filter` (`all`, `high_risk`, `medium_risk`, `low_risk`, `broad_host_access`, `reads_cookies`), `category`, and `query` filters.
3. **`evaluate_ext_security_policy`** — Concurrent 1–10 extension enterprise allowlist evaluation (`extension_ids`, `max_risk_score`, `block_broad_host_access`, `blocked_permissions`, `require_mv3`) returning a pass/fail verdict, policy violations, and ready-to-paste `R7lab/ext-radar@v1` GitHub Action YAML.

---

## CI/CD Enterprise Extension Allowlist Gate (GitHub Action)

Enforce Chrome Enterprise extension security baselines on every PR or weekly schedule:

```yaml
- uses: R7lab/ext-radar@v1
  with:
    extensions: "fdpohaocaechififmbbbbbknoalclacl chphlpgkkbolifaimnlloiipkdnihall"
    max-risk-score: "60"
    block-broad-host-access: "true"
    blocked-permissions: "cookies,debugger,nativeMessaging"
    require-mv3: "true"
```

*(Accepts either `extensions:` or `extension-ids:`.)* Writes a formatted Markdown security table directly to `$GITHUB_STEP_SUMMARY` and exits non-zero on any policy violation.

---

## CLI Usage

```bash
pip install -r requirements.txt
# Or install console entrypoints (`ext-radar` and `ext-radar-mcp`):
pip install .

# Audit one or more Chrome extensions by ID or Chrome Web Store URL
python3 ext_radar.py dhdgffkkebhmkfjojejmpbldmpobfkfo
python3 ext_radar.py "https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh"

# Run enterprise CI policy gate (writes $GITHUB_STEP_SUMMARY & exits non-zero on violation)
python3 ext_radar.py \
  --extensions "fdpohaocaechififmbbbbbknoalclacl dhdgffkkebhmkfjojejmpbldmpobfkfo" \
  --max-risk-score 60 \
  --block-broad-host-access \
  --blocked-permissions cookies,debugger \
  --require-mv3

# Query the bundled 311.6M-install Top-30 census offline
python3 ext_radar.py census --filter broad_host_access
python3 ext_radar.py census --filter reads_cookies
python3 ext_radar.py census --filter low_risk

# Run local MCP 2025-03-26 stdio server
python3 ext_radar.py --stdio
```

## Bulk & Pay-Per-Call APIs

- **LIVE Apify Store Actor (256MB pure-Python PPE, `$0.50/1K` items)**: [https://apify.com/r7lab/app-extension-store-scraper](https://apify.com/r7lab/app-extension-store-scraper)
  - **1-Click Public Apify Tasks**: [`chrome-extension-security-auditor`](https://apify.com/r7lab/app-extension-store-scraper/chrome-extension-security-auditor) · [`google-play-reviews-extractor`](https://apify.com/r7lab/app-extension-store-scraper/google-play-reviews-extractor) · [`apple-app-store-reviews-scraper`](https://apify.com/r7lab/app-extension-store-scraper/apple-app-store-reviews-scraper)
- **x402 v2 Micropayment REST (`$0.01` Base/Polygon USDC, zero signup)**: `POST https://r7ai.xyz/mcp/v1/app-store` ([x402scan listing](https://www.x402scan.com/server/b9a9f5ab-7e7d-495c-84e3-fb55700a2902)) *(supports Chrome Web Store, Google Play & Apple App Store)*

## Deterministic Risk Scoring Rubric (`0–100`, aligned with `risk_level`)

- **LOW Risk (`0–29`)**: Zero install-time high-risk permissions or broad host wildcards (`permissions` count + optional permission escalation + `externally_connectable` + non-MV3 penalty).
- **MEDIUM Risk (`30–59`)**: Limited elevated permissions (e.g. `tabs`) without critical APIs or all-site host access.
- **HIGH Risk (`62–100`)**: Broad all-site host access (`<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*` -> `+14`, plus `+4` for `file:///*`), critical privilege APIs (`debugger: 16`, `nativeMessaging/proxy/webRequestBlocking: 14`, `userScripts: 12`, `cookies: 10`, `declarativeNetRequestWithHostAccess: 9`), elevated APIs (`webRequest/clipboardRead/management/browsingData/history: 6`, `desktopCapture/tabCapture/pageCapture/privacy: 5`, `tabs/webNavigation/clipboardWrite: 4`), optional escalation, `externally_connectable`, and legacy non-MV3 (`+10`).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — © 2026 R7Lab

## Standalone Batch Pro Suite ($9 · Zero API Keys)

Need concurrent **Chrome CRX3 binary security audits + PQC TLS 1.3 + AI Search (`/llms.txt`)** reports exported to Markdown, CSV, and JSON — zero API keys required?

- **[Website Security, PQC TLS and AI Search Pro Suite ($9 one-time)](https://agensi.io/skills/website-security-pqc-tls-and-ai-search-pro-suite)** — standalone pure Python 3 CLI bundle on Agensi
- [Browse all 8 R7Lab Agent Skills (6 free + 2 Pro)](https://agensi.io/creators/r7lab)
