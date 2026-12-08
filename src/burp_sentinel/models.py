"""Data models for burp-sentinel passive HTTP/API security triage."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


@dataclass
class HttpTransaction:
    """Normalized HTTP request/response pair parsed from Burp XML or HAR."""

    method: str
    url: str
    scheme: str
    host: str
    port: int
    path: str
    route_template: str
    query_params: List[str] = field(default_factory=list)
    body_params: List[str] = field(default_factory=list)
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body_preview: str = ""
    status_code: int = 0
    response_headers: Dict[str, str] = field(default_factory=dict)
    set_cookie_headers: List[str] = field(default_factory=list)
    response_content_type: str = ""
    response_body_preview: str = ""
    auth_schemes: List[str] = field(default_factory=list)
    graphql_operations: List[str] = field(default_factory=list)
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A single passive security posture or triage finding."""

    rule_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    wstg_id: str
    description: str
    remediation: str
    location: str
    evidence: str = ""
    host: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointSummary:
    """Aggregated API/Web endpoint entry across a capture."""

    host: str
    method: str
    route_template: str
    sample_url: str
    status_codes: List[int] = field(default_factory=list)
    auth_schemes: List[str] = field(default_factory=list)
    query_params: List[str] = field(default_factory=list)
    body_params: List[str] = field(default_factory=list)
    graphql_operations: List[str] = field(default_factory=list)
    idor_candidate: bool = False
    idor_reason: str = ""
    hit_count: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TriageReport:
    """Complete passive triage report for a Burp XML or HAR capture."""

    source_file: str
    source_format: str
    tool_version: str
    generated_at: str
    transaction_count: int
    hosts: List[str] = field(default_factory=list)
    endpoints: List[EndpointSummary] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    auth_schemes_seen: List[str] = field(default_factory=list)
    graphql_operations: List[str] = field(default_factory=list)
    idor_candidates: List[EndpointSummary] = field(default_factory=list)

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            sev = f.severity.upper()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_file": self.source_file,
            "source_format": self.source_format,
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "transaction_count": self.transaction_count,
            "severity_counts": self.severity_counts(),
            "hosts": self.hosts,
            "auth_schemes_seen": self.auth_schemes_seen,
            "graphql_operations": self.graphql_operations,
            "endpoints": [e.to_dict() for e in self.endpoints],
            "idor_candidates": [e.to_dict() for e in self.idor_candidates],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class DiffReport:
    """Capture-to-capture attack surface diff between two triage reports."""

    baseline_source: str
    target_source: str
    generated_at: str
    added_hosts: List[str] = field(default_factory=list)
    removed_hosts: List[str] = field(default_factory=list)
    added_endpoints: List[str] = field(default_factory=list)
    removed_endpoints: List[str] = field(default_factory=list)
    added_graphql_ops: List[str] = field(default_factory=list)
    new_findings: List[Dict[str, Any]] = field(default_factory=list)
    resolved_findings: List[Dict[str, Any]] = field(default_factory=list)
    new_idor_candidates: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
