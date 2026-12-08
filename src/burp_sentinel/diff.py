"""Capture-to-capture surface diff engine for Burp XML, HAR, and saved JSON reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Set

from burp_sentinel.auditor import scan_capture_file
from burp_sentinel.models import DiffReport


def _load_report_dict(path: Path) -> Dict[str, Any]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if "endpoints" in data and "findings" in data:
            return data
    return scan_capture_file(path).to_dict()


def _endpoint_sig(ep: Dict[str, Any]) -> str:
    return f"{ep.get('method', 'GET')} {ep.get('host', '')}{ep.get('route_template', '/')}"


def _finding_sig(f: Dict[str, Any]) -> str:
    return f"{f.get('rule_id')}|{f.get('location')}|{f.get('title')}"


def diff_captures(baseline_path: Path, target_path: Path) -> DiffReport:
    """Compare two captures/reports to highlight new endpoints, IDOR candidates, and regressions."""
    base = _load_report_dict(baseline_path)
    curr = _load_report_dict(target_path)

    base_hosts: Set[str] = set(base.get("hosts", []))
    curr_hosts: Set[str] = set(curr.get("hosts", []))

    base_eps: Set[str] = {_endpoint_sig(e) for e in base.get("endpoints", [])}
    curr_eps: Set[str] = {_endpoint_sig(e) for e in curr.get("endpoints", [])}

    base_gql: Set[str] = set(base.get("graphql_operations", []))
    curr_gql: Set[str] = set(curr.get("graphql_operations", []))

    base_idor: Set[str] = {_endpoint_sig(e) for e in base.get("idor_candidates", [])}
    curr_idor: Set[str] = {_endpoint_sig(e) for e in curr.get("idor_candidates", [])}

    base_f = {_finding_sig(f): f for f in base.get("findings", [])}
    curr_f = {_finding_sig(f): f for f in curr.get("findings", [])}

    new_findings = [curr_f[k] for k in sorted(set(curr_f) - set(base_f))]
    resolved_findings = [base_f[k] for k in sorted(set(base_f) - set(curr_f))]

    return DiffReport(
        baseline_source=baseline_path.name,
        target_source=target_path.name,
        generated_at=datetime.now(timezone.utc).isoformat(),
        added_hosts=sorted(curr_hosts - base_hosts),
        removed_hosts=sorted(base_hosts - curr_hosts),
        added_endpoints=sorted(curr_eps - base_eps),
        removed_endpoints=sorted(base_eps - curr_eps),
        added_graphql_ops=sorted(curr_gql - base_gql),
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        new_idor_candidates=sorted(curr_idor - base_idor),
    )
