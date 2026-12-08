"""Markdown, JSON, SARIF 2.1.0, Auth-Matrix, and Playbook reporters for burp-sentinel."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from burp_sentinel.models import DiffReport, TriageReport

SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def render_json(report: TriageReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def render_sarif(report: TriageReport) -> str:
    """Export findings as SARIF 2.1.0 (GitHub Code Scanning compatible)."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "tags": ["security", "owasp-wstg", f.wstg_id],
                    "severity": f.severity,
                },
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity.upper(), "note"),
                "message": {"text": f"{f.title} ({f.wstg_id}): {f.evidence or f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location or report.source_file}
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "burp-sentinel",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/moagi-sec/burp-sentinel",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_markdown(report: TriageReport) -> str:
    counts = report.severity_counts()
    lines: List[str] = [
        f"# burp-sentinel Security Triage Report — `{report.source_file}`",
        "",
        f"- **Capture Format:** `{report.source_format}`",
        f"- **Transactions Analyzed:** `{report.transaction_count}`",
        f"- **Unique Hosts:** `{len(report.hosts)}`",
        f"- **Normalized Endpoints:** `{len(report.endpoints)}`",
        f"- **IDOR / BOLA Review Candidates:** `{len(report.idor_candidates)}`",
        f"- **Auth Schemes Observed:** `{', '.join(report.auth_schemes_seen) or 'None'}`",
        "",
        "## Severity Summary",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} |",
        "",
        "## Passive OWASP WSTG Findings",
        "",
    ]

    if not report.findings:
        lines.append("_No passive findings flagged in this capture._")
    else:
        lines.extend(
            [
                "| Severity | Rule | WSTG | Finding | Location | Evidence |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            ev = (f.evidence or "").replace("|", "\\|").replace("\n", " ")[:120]
            loc = f.location.replace("|", "\\|")
            lines.append(
                f"| **{f.severity}** | `{f.rule_id}` | `{f.wstg_id}` | {f.title} | `{loc}` | `{ev}` |"
            )

    lines.extend(["", "## Normalized Endpoint Inventory", ""])
    if not report.endpoints:
        lines.append("_No endpoints extracted._")
    else:
        lines.extend(
            [
                "| Method | Host | Route Template | Statuses | Auth | Hits | IDOR Review |",
                "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for ep in report.endpoints:
            statuses = ", ".join(str(s) for s in sorted(ep.status_codes)) or "-"
            auth = ", ".join(ep.auth_schemes) or "Unauth"
            idor = f"Yes ({ep.idor_reason})" if ep.idor_candidate else "-"
            lines.append(
                f"| `{ep.method}` | `{ep.host}` | `{ep.route_template}` | `{statuses}` | `{auth}` | {ep.hit_count} | {idor} |"
            )

    if report.graphql_operations:
        lines.extend(["", "## GraphQL Operations Observed", ""])
        for op in report.graphql_operations:
            lines.append(f"- `{op}`")

    return "\n".join(lines) + "\n"


def render_auth_matrix(report: TriageReport) -> str:
    """Generate a manual cross-account authorization testing matrix for Burp Repeater."""
    lines: List[str] = [
        f"# Authorization & IDOR/BOLA Test Matrix — `{report.source_file}`",
        "",
        "> Use this checklist in **Burp Suite Repeater / Autorize** against **authorized targets only** using two test accounts you own (Account A vs. Account B + Unauthenticated).",
        "",
        "| Priority | Method | Endpoint | Auth Observed | Object Reference Hint | Account A (Owner) | Account B (Other User) | Unauth | Notes |",
        "| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
    ]

    if not report.idor_candidates:
        lines.append("| - | - | _No authenticated object-reference endpoints detected in capture._ | - | - | - | - | - | - |")
    else:
        for ep in report.idor_candidates:
            prio = "P1 (Write)" if ep.method in {"POST", "PUT", "PATCH", "DELETE"} else "P2 (Read)"
            auth = ", ".join(ep.auth_schemes)
            lines.append(
                f"| **{prio}** | `{ep.method}` | `{ep.host}{ep.route_template}` | `{auth}` | {ep.idor_reason} | [ ] | [ ] | [ ] | |"
            )

    return "\n".join(lines) + "\n"


def render_playbook(report: TriageReport) -> str:
    """Generate a prioritized manual triage playbook from passive capture analysis."""
    counts = report.severity_counts()
    lines: List[str] = [
        f"# Where to Look First — Burp Triage Playbook (`{report.source_file}`)",
        "",
        f"- **Hosts in Capture:** {', '.join(f'`{h}`' for h in report.hosts) or '_None_'}",
        f"- **Passive Findings:** {counts['CRITICAL']} Critical · {counts['HIGH']} High · {counts['MEDIUM']} Medium · {counts['LOW']} Low · {counts['INFO']} Info",
        f"- **Authenticated IDOR/BOLA Candidates:** {len(report.idor_candidates)}",
        f"- **GraphQL Operations:** {len(report.graphql_operations)}",
        "",
        "## Step 1 — Verify High/Critical Passive Posture Findings",
        "",
    ]

    high_items = [f for f in report.findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}]
    if not high_items:
        lines.append("- No Critical/High/Medium passive issues detected; proceed directly to Step 2 (Business Logic & Authorization).")
    else:
        for f in high_items[:15]:
            lines.append(f"- [ ] **[{f.severity}] {f.title}** (`{f.wstg_id}`) at `{f.location}` — {f.evidence}")

    lines.extend(
        [
            "",
            "## Step 2 — High-Impact Authorization & Business Logic Review (Burp Repeater)",
            "",
            "1. Open `auth_matrix.md` and prioritize **P1 (Write)** endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) carrying object IDs.",
            "2. Replay authorized Account A requests with Account B's session/Bearer token and compare response status + body.",
            "3. Verify role separation (standard member vs. admin/owner) on organization/tenant endpoints.",
            "",
            "## Step 3 — OWASP WSTG Quick Checklist",
            "",
            "- [ ] `WSTG-ATHN-06` Verify JWT signature enforcement, algorithm pinning, and token expiration/revocation.",
            "- [ ] `WSTG-ATHZ-04` Test horizontal/vertical access controls across `auth_matrix.md` routes.",
            "- [ ] `WSTG-SESS-02` Confirm session cookies enforce `Secure`, `HttpOnly`, and `SameSite`.",
            "- [ ] `WSTG-CLNT-07` Validate strict server-side `Origin` allowlisting on credentialed CORS endpoints.",
            "- [ ] `WSTG-BUSL-01` Review state-changing workflows (billing, invites, password reset, MFA, quotas) for step-skipping or race conditions.",
        ]
    )
    return "\n".join(lines) + "\n"


def render_diff_markdown(diff: DiffReport) -> str:
    lines: List[str] = [
        f"# Capture Surface Diff: `{diff.baseline_source}` → `{diff.target_source}`",
        "",
        f"- **Added Hosts:** `{len(diff.added_hosts)}`",
        f"- **Added Endpoints:** `{len(diff.added_endpoints)}`",
        f"- **New IDOR/BOLA Review Candidates:** `{len(diff.new_idor_candidates)}`",
        f"- **New Passive Findings:** `{len(diff.new_findings)}`",
        f"- **Resolved Findings:** `{len(diff.resolved_findings)}`",
        "",
        "## Newly Added Endpoints",
        "",
    ]
    if diff.added_endpoints:
        for ep in diff.added_endpoints:
            lines.append(f"- `{ep}`")
    else:
        lines.append("_None_")

    lines.extend(["", "## New IDOR / BOLA Review Candidates", ""])
    if diff.new_idor_candidates:
        for ep in diff.new_idor_candidates:
            lines.append(f"- `{ep}`")
    else:
        lines.append("_None_")

    lines.extend(["", "## Newly Introduced Passive Findings", ""])
    if diff.new_findings:
        for f in diff.new_findings:
            lines.append(f"- **[{f.get('severity')}]** `{f.get('rule_id')}` — {f.get('title')} at `{f.get('location')}`")
    else:
        lines.append("_None_")

    return "\n".join(lines) + "\n"
