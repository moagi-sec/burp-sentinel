"""Passive OWASP WSTG HTTP/API security posture and triage analyzer."""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set, Tuple

from burp_sentinel import __version__
from burp_sentinel.models import EndpointSummary, Finding, HttpTransaction, TriageReport
from burp_sentinel.parsers import load_capture

IDOR_PARAM_HINTS = {
    "id",
    "user_id",
    "userid",
    "account_id",
    "accountid",
    "org_id",
    "orgid",
    "tenant_id",
    "tenantid",
    "customer_id",
    "order_id",
    "invoice_id",
    "profile_id",
    "project_id",
    "member_id",
    "document_id",
    "file_id",
    "record_id",
    "uuid",
    "guid",
}

SENSITIVE_COOKIE_HINTS = ("session", "sess", "auth", "token", "jwt", "sid", "csrf", "xsrf", "access")

STACKTRACE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE)),
    ("Java Exception", re.compile(r"\b(?:java|javax|org\.springframework)\.[A-Za-z0-9_.]+Exception\b")),
    ("Node/Express Stack", re.compile(r"\bat\s+[A-Za-z0-9_$.]+\s+\(/[^)]+:\d+:\d+\)")),
    ("PHP Fatal/Warning", re.compile(r"\b(?:Fatal error|Warning):\s+.*\sin\s+/[^\s]+\son line\s+\d+")),
    ("ASP.NET Error", re.compile(r"Server Error in '/' Application|System\.Web\.HttpException", re.IGNORECASE)),
    ("SQL Syntax Error", re.compile(r"SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|PG::SyntaxError", re.IGNORECASE)),
]

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Stripe Live Secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghs)_[A-Za-z0-9]{20,}\b")),
    ("Generic Bearer/API Secret in JSON", re.compile(r'"(?:client_secret|api_secret|private_key|secret_key)"\s*:\s*"([^"]{12,})"')),
]

STATIC_ASSET_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".map",
)


def _redact(value: str) -> str:
    """Redact sensitive token fragments before embedding evidence in reports."""
    clean = value.strip()
    if len(clean) <= 10:
        return "[REDACTED]"
    return f"{clean[:4]}...{clean[-4:]}"


def _decode_jwt_segment(segment: str) -> Dict[str, object]:
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    obj = json.loads(raw.decode("utf-8", errors="replace"))
    return obj if isinstance(obj, dict) else {}


def _is_static_asset(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(ext) for ext in STATIC_ASSET_EXTS)


def _check_idor_candidate(tx: HttpTransaction) -> Tuple[bool, str]:
    """Identify authenticated endpoints with object references worth manual authorization review."""
    if not tx.auth_schemes or _is_static_asset(tx.path):
        return False, ""

    reasons: List[str] = []
    if "{id}" in tx.route_template or "{uuid}" in tx.route_template or "{hex_id}" in tx.route_template:
        reasons.append("path object identifier")

    matched_query = [p for p in tx.query_params if p.lower() in IDOR_PARAM_HINTS]
    if matched_query:
        reasons.append(f"query params ({', '.join(matched_query[:4])})")

    matched_body = [p for p in tx.body_params if p.lower() in IDOR_PARAM_HINTS]
    if matched_body:
        reasons.append(f"body params ({', '.join(matched_body[:4])})")

    if reasons:
        return True, "; ".join(reasons)
    return False, ""


def analyze_transactions(
    transactions: List[HttpTransaction],
    source_file: str,
    source_format: str,
) -> TriageReport:
    """Run passive OWASP WSTG triage checks over parsed HTTP transactions."""
    findings: List[Finding] = []
    seen_finding_keys: Set[Tuple[str, str]] = set()

    def add_finding(f: Finding, dedupe_key: str) -> None:
        key = (f.rule_id, dedupe_key)
        if key not in seen_finding_keys:
            seen_finding_keys.add(key)
            findings.append(f)

    hosts: Set[str] = set()
    auth_schemes_seen: Set[str] = set()
    graphql_ops_all: Set[str] = set()
    endpoints_map: Dict[Tuple[str, str, str], EndpointSummary] = {}

    # Track host-level security header posture on HTML/JSON responses
    host_missing_hsts: Set[str] = set()
    host_has_hsts: Set[str] = set()

    for tx in transactions:
        if tx.host:
            hosts.add(tx.host)
        for s in tx.auth_schemes:
            auth_schemes_seen.add(s)
        for op in tx.graphql_operations:
            graphql_ops_all.add(op)

        ep_key = (tx.host, tx.method, tx.route_template)
        is_idor, idor_reason = _check_idor_candidate(tx)

        if ep_key not in endpoints_map:
            endpoints_map[ep_key] = EndpointSummary(
                host=tx.host,
                method=tx.method,
                route_template=tx.route_template,
                sample_url=tx.url,
                status_codes=[tx.status_code] if tx.status_code else [],
                auth_schemes=list(tx.auth_schemes),
                query_params=list(tx.query_params),
                body_params=list(tx.body_params),
                graphql_operations=list(tx.graphql_operations),
                idor_candidate=is_idor,
                idor_reason=idor_reason,
                hit_count=1,
            )
        else:
            ep = endpoints_map[ep_key]
            ep.hit_count += 1
            if tx.status_code and tx.status_code not in ep.status_codes:
                ep.status_codes.append(tx.status_code)
            for s in tx.auth_schemes:
                if s not in ep.auth_schemes:
                    ep.auth_schemes.append(s)
            for p in tx.query_params:
                if p not in ep.query_params:
                    ep.query_params.append(p)
            for p in tx.body_params:
                if p not in ep.body_params:
                    ep.body_params.append(p)
            for op in tx.graphql_operations:
                if op not in ep.graphql_operations:
                    ep.graphql_operations.append(op)
            if is_idor and not ep.idor_candidate:
                ep.idor_candidate = True
                ep.idor_reason = idor_reason

        location = f"{tx.method} {tx.scheme}://{tx.host}{tx.route_template}"

        # 1. Cleartext HTTP carrying credentials/auth
        if tx.scheme == "http" and tx.auth_schemes:
            add_finding(
                Finding(
                    rule_id="BS-TRANSPORT-001",
                    title="Authenticated Request Over Cleartext HTTP",
                    severity="HIGH",
                    wstg_id="WSTG-CRYP-01",
                    description="An HTTP request carrying authentication headers or cookies was transmitted over unencrypted HTTP.",
                    remediation="Enforce HTTPS across all endpoints, redirect HTTP to HTTPS, and enable Strict-Transport-Security.",
                    location=location,
                    evidence=f"Auth schemes observed over http://: {', '.join(tx.auth_schemes)}",
                    host=tx.host,
                ),
                f"{tx.host}:{tx.route_template}",
            )

        # 2. CORS misconfiguration checks
        acao = tx.response_headers.get("access-control-allow-origin", "").strip()
        acac = tx.response_headers.get("access-control-allow-credentials", "").strip().lower()
        req_origin = tx.request_headers.get("origin", "").strip()
        if acao and acac == "true":
            if acao == "*" or acao.lower() == "null":
                add_finding(
                    Finding(
                        rule_id="BS-CORS-001",
                        title="Permissive CORS Policy With Credentials Enabled",
                        severity="HIGH",
                        wstg_id="WSTG-CLNT-07",
                        description="Response sets Access-Control-Allow-Credentials: true alongside wildcard or null Access-Control-Allow-Origin.",
                        remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and never trust 'null' with credentials.",
                        location=location,
                        evidence=f"ACAO={acao}; ACAC={acac}",
                        host=tx.host,
                    ),
                    f"{tx.host}:{tx.route_template}",
                )
            elif req_origin and acao == req_origin and tx.auth_schemes:
                add_finding(
                    Finding(
                        rule_id="BS-CORS-002",
                        title="Reflected Origin With Credentials on Authenticated Endpoint",
                        severity="MEDIUM",
                        wstg_id="WSTG-CLNT-07",
                        description="Authenticated endpoint reflects the request Origin header with Access-Control-Allow-Credentials: true. Verify strict server-side allowlist validation.",
                        remediation="Validate the Origin header against a strict exact-match allowlist rather than reflecting arbitrary origins.",
                        location=location,
                        evidence=f"Origin={req_origin} -> ACAO={acao}; ACAC=true",
                        host=tx.host,
                    ),
                    f"{tx.host}:{tx.route_template}",
                )

        # 3. Cookie hardening flags (WSTG-SESS-02)
        for raw_cookie in tx.set_cookie_headers:
            parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
            if not parts or "=" not in parts[0]:
                continue
            cookie_name = parts[0].split("=", 1)[0].strip()
            attrs_lower = {p.lower().split("=", 1)[0] for p in parts[1:]}
            is_sensitive = any(h in cookie_name.lower() for h in SENSITIVE_COOKIE_HINTS)

            missing_flags: List[str] = []
            if "secure" not in attrs_lower:
                missing_flags.append("Secure")
            if is_sensitive and "httponly" not in attrs_lower:
                missing_flags.append("HttpOnly")
            if "samesite" not in attrs_lower:
                missing_flags.append("SameSite")

            if missing_flags:
                add_finding(
                    Finding(
                        rule_id="BS-COOKIE-001",
                        title=f"Cookie '{cookie_name}' Missing Hardening Attributes",
                        severity="MEDIUM" if is_sensitive else "LOW",
                        wstg_id="WSTG-SESS-02",
                        description=f"Set-Cookie for '{cookie_name}' omits recommended security attributes: {', '.join(missing_flags)}.",
                        remediation="Set Secure, HttpOnly (for session/auth cookies), and SameSite=Lax or Strict on all authentication and state cookies.",
                        location=location,
                        evidence=f"Cookie '{cookie_name}' missing: {', '.join(missing_flags)}",
                        host=tx.host,
                    ),
                    f"{tx.host}:{cookie_name}:{','.join(missing_flags)}",
                )

        # 4. Passive JWT inspection (alg:none, missing exp, token in query string)
        auth_hdr = tx.request_headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            token = auth_hdr.split(" ", 1)[1].strip()
            if token.count(".") == 2:
                try:
                    jwt_hdr = _decode_jwt_segment(token.split(".")[0])
                    jwt_claims = _decode_jwt_segment(token.split(".")[1])
                    alg = str(jwt_hdr.get("alg", "")).lower()
                    if alg == "none" or not alg:
                        add_finding(
                            Finding(
                                rule_id="BS-JWT-001",
                                title="JWT Using Unsecured 'none' or Missing Algorithm",
                                severity="CRITICAL",
                                wstg_id="WSTG-ATHN-06",
                                description="Observed a Bearer JWT whose header specifies alg='none' or omits the signing algorithm.",
                                remediation="Enforce strong asymmetric/symmetric signature algorithms server-side and reject alg='none'.",
                                location=location,
                                evidence=f"JWT header alg={jwt_hdr.get('alg')!r}",
                                host=tx.host,
                            ),
                            f"{tx.host}:jwt-alg-none",
                        )
                    if "exp" not in jwt_claims:
                        add_finding(
                            Finding(
                                rule_id="BS-JWT-002",
                                title="JWT Missing Expiration ('exp') Claim",
                                severity="MEDIUM",
                                wstg_id="WSTG-SESS-06",
                                description="Observed a Bearer JWT without an 'exp' claim, indicating potentially non-expiring bearer tokens.",
                                remediation="Issue short-lived access tokens with mandatory 'exp' validation and rotating refresh tokens.",
                                location=location,
                                evidence=f"JWT claim keys: {', '.join(sorted(jwt_claims.keys())[:10])}",
                                host=tx.host,
                            ),
                            f"{tx.host}:jwt-no-exp",
                        )
                except Exception:
                    pass

        for qp in tx.query_params:
            if qp.lower() in {"token", "access_token", "jwt", "api_key", "apikey", "secret"}:
                add_finding(
                    Finding(
                        rule_id="BS-AUTH-001",
                        title=f"Sensitive Credential Parameter '{qp}' Passed in URL Query String",
                        severity="MEDIUM",
                        wstg_id="WSTG-ATHN-04",
                        description="Passing bearer tokens or API keys in URL query parameters exposes credentials in browser history, Referer headers, and proxy logs.",
                        remediation="Transmit tokens in Authorization headers or HttpOnly Secure cookies instead of URL query strings.",
                        location=location,
                        evidence=f"Query parameter: {qp}",
                        host=tx.host,
                    ),
                    f"{tx.host}:{tx.route_template}:{qp}",
                )

        # 5. Security headers on non-static HTTPS responses
        if tx.scheme == "https" and tx.status_code and not _is_static_asset(tx.path):
            if "strict-transport-security" in tx.response_headers:
                host_has_hsts.add(tx.host)
            else:
                host_missing_hsts.add(tx.host)

            ct = tx.response_content_type.lower()
            if "text/html" in ct:
                if "content-security-policy" not in tx.response_headers:
                    add_finding(
                        Finding(
                            rule_id="BS-HDR-002",
                            title="Missing Content-Security-Policy (CSP) Header",
                            severity="LOW",
                            wstg_id="WSTG-CONF-07",
                            description="HTML response omits Content-Security-Policy, reducing defense-in-depth against XSS and script injection.",
                            remediation="Deploy a strict Content-Security-Policy with nonce/hash-based script allowlisting.",
                            location=location,
                            evidence=f"Content-Type: {tx.response_content_type}",
                            host=tx.host,
                        ),
                        f"{tx.host}:no-csp",
                    )
                if (
                    "x-frame-options" not in tx.response_headers
                    and "frame-ancestors" not in tx.response_headers.get("content-security-policy", "").lower()
                ):
                    add_finding(
                        Finding(
                            rule_id="BS-HDR-003",
                            title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                            severity="LOW",
                            wstg_id="WSTG-CLNT-09",
                            description="HTML response lacks both X-Frame-Options and CSP frame-ancestors directives.",
                            remediation="Set Content-Security-Policy: frame-ancestors 'none' (or explicit trusted origins) and X-Frame-Options: DENY.",
                            location=location,
                            evidence="No X-Frame-Options or CSP frame-ancestors header",
                            host=tx.host,
                        ),
                        f"{tx.host}:no-clickjack",
                    )

            for banner_hdr in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
                if banner_hdr in tx.response_headers:
                    add_finding(
                        Finding(
                            rule_id="BS-INFO-001",
                            title=f"Technology Disclosure Header ({banner_hdr})",
                            severity="INFO",
                            wstg_id="WSTG-INFO-02",
                            description=f"Response exposes server stack details via {banner_hdr}.",
                            remediation=f"Remove or suppress the {banner_hdr} header in production reverse-proxy/application config.",
                            location=location,
                            evidence=f"{banner_hdr}: {tx.response_headers[banner_hdr]}",
                            host=tx.host,
                        ),
                        f"{tx.host}:{banner_hdr}",
                    )

        # 6. Verbose stack trace / error leakage
        if tx.response_body_preview:
            for label, pattern in STACKTRACE_PATTERNS:
                m = pattern.search(tx.response_body_preview)
                if m:
                    add_finding(
                        Finding(
                            rule_id="BS-ERR-001",
                            title=f"Verbose Error / Stack Trace Exposure ({label})",
                            severity="MEDIUM",
                            wstg_id="WSTG-ERRH-01",
                            description="Response body contains raw server exception or database error details that leak internal paths and framework internals.",
                            remediation="Return generic error responses to clients and log detailed stack traces strictly server-side.",
                            location=location,
                            evidence=m.group(0)[:140],
                            host=tx.host,
                        ),
                        f"{tx.host}:{tx.route_template}:{label}",
                    )

            # 7. Potential secrets in HTTP responses (always redacted)
            for label, pattern in SECRET_PATTERNS:
                m = pattern.search(tx.response_body_preview)
                if m:
                    raw_match = m.group(1) if m.lastindex else m.group(0)
                    add_finding(
                        Finding(
                            rule_id="BS-SECRET-001",
                            title=f"Potential Secret Exposure in Response ({label})",
                            severity="HIGH",
                            wstg_id="WSTG-INFO-05",
                            description=f"Response body matched a high-confidence {label} pattern. Review immediately and rotate if live.",
                            remediation="Remove credentials/private keys from API responses and revoke/rotate any exposed secrets.",
                            location=location,
                            evidence=f"{label}: {_redact(raw_match)}",
                            host=tx.host,
                        ),
                        f"{tx.host}:{tx.route_template}:{label}",
                    )

            # 8. GraphQL introspection exposure indicator
            if "__schema" in tx.response_body_preview and "types" in tx.response_body_preview:
                add_finding(
                    Finding(
                        rule_id="BS-GQL-001",
                        title="GraphQL Introspection Schema Returned in Response",
                        severity="LOW",
                        wstg_id="WSTG-INFO-05",
                        description="Response includes GraphQL __schema introspection metadata, exposing internal query/mutation definitions.",
                        remediation="Disable GraphQL introspection in production environments unless explicitly required for public schemas.",
                        location=location,
                        evidence="Observed '__schema' and 'types' in response body",
                        host=tx.host,
                    ),
                    f"{tx.host}:{tx.route_template}:gql-introspection",
                )

    for host in sorted(host_missing_hsts - host_has_hsts):
        add_finding(
            Finding(
                rule_id="BS-HDR-001",
                title="Missing Strict-Transport-Security (HSTS) Header",
                severity="LOW",
                wstg_id="WSTG-CONF-07",
                description=f"HTTPS responses from {host} did not include a Strict-Transport-Security header.",
                remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses.",
                location=f"https://{host}",
                evidence="No Strict-Transport-Security header observed across captured HTTPS responses",
                host=host,
            ),
            f"{host}:no-hsts",
        )

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.host, f.rule_id, f.location))

    endpoints = sorted(endpoints_map.values(), key=lambda e: (e.host, e.route_template, e.method))
    idor_candidates = [e for e in endpoints if e.idor_candidate]

    return TriageReport(
        source_file=source_file,
        source_format=source_format,
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(),
        transaction_count=len(transactions),
        hosts=sorted(hosts),
        endpoints=endpoints,
        findings=findings,
        auth_schemes_seen=sorted(auth_schemes_seen),
        graphql_operations=sorted(graphql_ops_all),
        idor_candidates=idor_candidates,
    )


def scan_capture_file(path: Path) -> TriageReport:
    """Load and passively analyze a Burp XML or HAR file."""
    fmt, transactions = load_capture(path)
    return analyze_transactions(transactions, source_file=path.name, source_format=fmt)
