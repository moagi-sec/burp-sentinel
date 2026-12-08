# burp-sentinel

[![CI](https://github.com/moagi-sec/burp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/moagi-sec/burp-sentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero%20core%20deps-brightgreen)
![License](https://img.shields.io/badge/license-MIT-teal)

**Zero-dependency passive Burp Suite XML & HAR security triage CLI, OWASP WSTG reporter, capture-to-capture surface diff engine, and ready-to-import Burp Suite Professional BChecks & Bambda filters.**

Built for web application security engineers, mobile-to-cloud API testers, and authorized bug bounty researchers who want structured, reproducible visibility out of their Burp Suite HTTP captures without sending noisy automated scans.

---

## Key Capabilities

- **Offline Passive Triage (`scan` / `triage`):** Parses **Burp Suite XML** exports (including Base64-encoded request/response items, with defensive XXE/DOCTYPE rejection) and **HAR 1.2** captures.
- **OWASP WSTG Posture Checks:** Flags cleartext auth traffic, permissive CORS with credentials, missing cookie hardening (`Secure`, `HttpOnly`, `SameSite`), missing HSTS/CSP/clickjacking headers, passive JWT issues (`alg: none`, missing `exp`, credentials in query strings), verbose stack traces, GraphQL introspection indicators, and potential secret leaks (**automatically redacted**).
- **IDOR / BOLA Authorization Matrix (`auth_matrix.md`):** Automatically normalizes dynamic path segments (`/api/v1/users/{id}`, `{uuid}`) and extracts authenticated endpoints carrying object identifiers into a ready-to-test **Account A vs. Account B vs. Unauthenticated** Burp Repeater matrix.
- **Release-to-Release Traffic Diff (`diff`):** Compares two Burp XML, HAR, or saved `report.json` snapshots to spotlight newly shipped endpoints, new IDOR review candidates, and new/resolved passive findings.
- **CI & GitHub Code Scanning Ready:** Outputs **Markdown**, **JSON**, and **SARIF 2.1.0**.
- **Burp Suite Professional Pack (`burp-suite/`):** Includes 4 passive `.bcheck` definitions and 4 Montoya API `.bambda` HTTP History filters ready to import directly into Burp Suite Pro.

---

## OWASP WSTG Coverage

| Area | Passive Checks | WSTG Mapping |
| :--- | :--- | :--- |
| **Transport & Headers** | Authenticated cleartext HTTP, missing HSTS/CSP/clickjacking protection, tech disclosure headers | `WSTG-CRYP-01`, `WSTG-CONF-07`, `WSTG-CLNT-09` |
| **Session Management** | Session/auth cookies missing `Secure`, `HttpOnly`, or `SameSite` | `WSTG-SESS-02`, `WSTG-SESS-06` |
| **Authentication & JWT** | Passive JWT `alg: none` / missing `exp`, credentials passed in URL query strings | `WSTG-ATHN-04`, `WSTG-ATHN-06` |
| **Authorization (IDOR/BOLA)** | Automatic extraction of authenticated object-reference endpoints into `auth_matrix.md` | `WSTG-ATHZ-04` |
| **CORS Policy** | `Access-Control-Allow-Credentials: true` combined with `*`, `null`, or reflected `Origin` | `WSTG-CLNT-07` |
| **Error Handling & Leakage** | Stack traces (Python, Java, Node, PHP, ASP.NET, SQL), GraphQL `__schema` exposure, redacted secret patterns | `WSTG-ERRH-01`, `WSTG-INFO-05` |

---

## Quick Start

```bash
git clone https://github.com/moagi-sec/burp-sentinel.git
cd burp-sentinel

# 1. Run the offline synthetic demo to see every generated artifact
PYTHONPATH=src python3 -m burp_sentinel demo -w ./demo_triage

# 2. Generate a full triage folder from a Burp Suite XML export ("Save items" -> XML) or HAR file
PYTHONPATH=src python3 -m burp_sentinel triage authorized_capture.xml -w ./workspaces

# 3. Export SARIF 2.1.0 directly
PYTHONPATH=src python3 -m burp_sentinel scan authorized_capture.har -f sarif -o results.sarif

# 4. Diff two captures across releases to surface newly added API endpoints
PYTHONPATH=src python3 -m burp_sentinel diff release_v1.xml release_v2.xml -o surface_diff.md
```

---

## Importing the Burp Suite Pro Pack

### Passive BChecks (`burp-suite/bchecks/`)
In **Burp Suite Professional**: `Extensions → BChecks → Import` and select any `.bcheck` file:
- `passive_cors_credentials.bcheck`
- `passive_cookie_flags.bcheck`
- `passive_token_in_query.bcheck`
- `passive_debug_stacktrace.bcheck`

### Bambda HTTP History Filters (`burp-suite/bambdas/`)
In **Burp Suite Professional**: `Proxy → HTTP history → Filter bar → Bambda mode` and paste any `.bambda` filter:
- `filter_idor_candidates.bambda` — Authenticated requests containing numeric/UUID path IDs or object-reference query parameters.
- `filter_auth_mutations.bambda` — In-scope authenticated `POST`/`PUT`/`PATCH`/`DELETE` calls.
- `filter_graphql_and_json_apis.bambda` — In-scope GraphQL operations and JSON API routes.
- `filter_high_signal_responses.bambda` — In-scope 5xx errors, credentialed CORS responses, and `Set-Cookie` responses.

---

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Authorized Use Notice

`burp-sentinel` is a passive, offline HTTP traffic analysis and defensive security auditing toolkit for application security teams and authorized bug bounty / penetration testing engagements. Only analyze traffic from systems you own or have explicit written authorization to test.

## Author & License

Created by **Moagi Thusego Mokgatlhe** ([@moagi-sec](https://github.com/moagi-sec)).

MIT — see [LICENSE](LICENSE).
