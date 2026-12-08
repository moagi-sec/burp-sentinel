"""Command-line interface for burp-sentinel."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import List, Optional

from burp_sentinel import __version__
from burp_sentinel.auditor import scan_capture_file
from burp_sentinel.diff import diff_captures
from burp_sentinel.reporters import (
    render_auth_matrix,
    render_diff_markdown,
    render_json,
    render_markdown,
    render_playbook,
    render_sarif,
)


def _write_demo_burp_xml(dest: Path) -> Path:
    """Create a synthetic, target-free Burp Suite XML capture for offline demos and CI."""
    # Unsigned demo JWT (header {"alg":"HS256","typ":"JWT"}, payload {"sub":"user_1042","role":"member"} — no exp)
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(b'{"sub":"user_1042","role":"member"}').decode().rstrip("=")
    demo_jwt = f"{hdr}.{pld}.demo_signature_placeholder"

    req1 = (
        "GET /api/v1/organizations/4821/invoices/90012?account_id=4821 HTTP/1.1\r\n"
        "Host: api.demo-app.example\r\n"
        f"Authorization: Bearer {demo_jwt}\r\n"
        "Origin: https://app.demo-app.example\r\n"
        "\r\n"
    ).encode()
    resp1 = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Access-Control-Allow-Origin: https://app.demo-app.example\r\n"
        "Access-Control-Allow-Credentials: true\r\n"
        "Set-Cookie: session_id=demo_cookie_val; Path=/\r\n"
        "X-Powered-By: Express\r\n"
        "\r\n"
        '{"invoice_id":90012,"status":"paid","owner":"user_1042"}'
    ).encode()

    req2 = (
        "POST /graphql HTTP/1.1\r\n"
        "Host: api.demo-app.example\r\n"
        f"Authorization: Bearer {demo_jwt}\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"operationName":"UpdateMemberRole","query":"mutation UpdateMemberRole($member_id: ID!) { updateRole(member_id: $member_id) { ok } }","variables":{"member_id":"7712"}}'
    ).encode()
    resp2 = (
        "HTTP/1.1 500 Internal Server Error\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"error":"Traceback (most recent call last): File /srv/app/graphql.py"}'
    ).encode()

    xml = f"""<?xml version="1.0"?>
<items burpVersion="2026.1" exportTime="Tue Dec 08 20:00:00 UTC 2026">
  <item>
    <time>Tue Dec 08 20:00:01 UTC 2026</time>
    <url>https://api.demo-app.example/api/v1/organizations/4821/invoices/90012?account_id=4821</url>
    <host>api.demo-app.example</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>GET</method>
    <path>/api/v1/organizations/4821/invoices/90012?account_id=4821</path>
    <status>200</status>
    <request base64="true">{base64.b64encode(req1).decode()}</request>
    <response base64="true">{base64.b64encode(resp1).decode()}</response>
  </item>
  <item>
    <time>Tue Dec 08 20:00:02 UTC 2026</time>
    <url>https://api.demo-app.example/graphql</url>
    <host>api.demo-app.example</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>POST</method>
    <path>/graphql</path>
    <status>500</status>
    <request base64="true">{base64.b64encode(req2).decode()}</request>
    <response base64="true">{base64.b64encode(resp2).decode()}</response>
  </item>
</items>
"""
    dest.write_text(xml, encoding="utf-8")
    return dest


def run_triage_workspace(capture_path: Path, workspace_dir: Path) -> Path:
    """Run passive triage and emit a full engagement artifact folder."""
    report = scan_capture_file(capture_path)
    out_dir = workspace_dir / f"{capture_path.stem}_triage"
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "report.md").write_text(render_markdown(report), encoding="utf-8")
    (out_dir / "report.json").write_text(render_json(report), encoding="utf-8")
    (out_dir / "report.sarif").write_text(render_sarif(report), encoding="utf-8")
    (out_dir / "PLAYBOOK.md").write_text(render_playbook(report), encoding="utf-8")
    (out_dir / "auth_matrix.md").write_text(render_auth_matrix(report), encoding="utf-8")
    (out_dir / "endpoints.txt").write_text(
        "\n".join(f"{ep.method} https://{ep.host}{ep.route_template}" for ep in report.endpoints) + "\n",
        encoding="utf-8",
    )
    return out_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="burp-sentinel",
        description="Passive Burp Suite XML & HAR security triage, OWASP WSTG reporter, and surface diff engine.",
    )
    parser.add_argument("--version", action="version", version=f"burp-sentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Analyze a Burp XML or HAR capture and output Markdown, JSON, or SARIF.")
    p_scan.add_argument("capture", type=Path, help="Path to Burp Suite XML (.xml) or HAR (.har) export")
    p_scan.add_argument("-f", "--format", choices=["markdown", "json", "sarif"], default="markdown")
    p_scan.add_argument("-o", "--output", type=Path, help="Optional output file path (prints to stdout if omitted)")

    p_triage = sub.add_parser("triage", help="Generate a full engagement folder (report, SARIF, PLAYBOOK, auth_matrix).")
    p_triage.add_argument("capture", type=Path, help="Path to Burp Suite XML (.xml) or HAR (.har) export")
    p_triage.add_argument("-w", "--workspace", type=Path, default=Path("./triage_out"), help="Output directory")

    p_diff = sub.add_parser("diff", help="Diff two Burp XML, HAR, or report.json snapshots.")
    p_diff.add_argument("baseline", type=Path, help="Older capture or report.json")
    p_diff.add_argument("target", type=Path, help="Newer capture or report.json")
    p_diff.add_argument("-f", "--format", choices=["markdown", "json"], default="markdown")
    p_diff.add_argument("-o", "--output", type=Path, help="Optional output file path")

    p_demo = sub.add_parser("demo", help="Run an offline demo triage on a synthetic Burp XML capture.")
    p_demo.add_argument("-w", "--workspace", type=Path, default=Path("./demo_triage"), help="Output workspace directory")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = scan_capture_file(args.capture)
        if args.format == "json":
            rendered = render_json(report)
        elif args.format == "sarif":
            rendered = render_sarif(report)
        else:
            rendered = render_markdown(report)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format} report to {args.output}")
        else:
            sys.stdout.write(rendered)
        return 0

    if args.command == "triage":
        out_dir = run_triage_workspace(args.capture, args.workspace)
        print(f"Generated triage workspace in {out_dir}")
        return 0

    if args.command == "diff":
        diff = diff_captures(args.baseline, args.target)
        rendered = json.dumps(diff.to_dict(), indent=2) if args.format == "json" else render_diff_markdown(diff)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
            print(f"Wrote diff report to {args.output}")
        else:
            sys.stdout.write(rendered)
        return 0

    if args.command == "demo":
        args.workspace.mkdir(parents=True, exist_ok=True)
        demo_xml = _write_demo_burp_xml(args.workspace / "synthetic_demo_capture.xml")
        out_dir = run_triage_workspace(demo_xml, args.workspace)
        print(f"Demo triage complete: {out_dir}")
        return 0

    return 1
