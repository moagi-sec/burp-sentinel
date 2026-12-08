"""Unit tests for burp-sentinel passive Burp XML & HAR triage engine."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from burp_sentinel.auditor import scan_capture_file
from burp_sentinel.cli import main, run_triage_workspace
from burp_sentinel.diff import diff_captures
from burp_sentinel.parsers import normalize_route_template
from burp_sentinel.reporters import render_auth_matrix, render_markdown, render_sarif


class TestBurpSentinel(unittest.TestCase):
    def test_route_template_normalization(self) -> None:
        self.assertEqual(
            normalize_route_template("/api/v1/users/123456/orders/550e8400-e29b-41d4-a716-446655440000"),
            "/api/v1/users/{id}/orders/{uuid}",
        )
        self.assertEqual(
            normalize_route_template("/v2/files/deadbeefcafebabe01234567"),
            "/v2/files/{hex_id}",
        )

    def test_burp_xml_base64_parsing_and_passive_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "capture.xml"
            hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
            pld = base64.urlsafe_b64encode(b'{"sub":"u1"}').decode().rstrip("=")
            jwt_val = f"{hdr}.{pld}."

            raw_req = (
                "GET /api/v1/accounts/9921?access_token=tok_demo_123456 HTTP/1.1\r\n"
                "Host: api.example.test\r\n"
                f"Authorization: Bearer {jwt_val}\r\n"
                "\r\n"
            ).encode()
            raw_resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Access-Control-Allow-Origin: *\r\n"
                "Access-Control-Allow-Credentials: true\r\n"
                "Set-Cookie: auth_session=abc123; Path=/\r\n"
                "X-Powered-By: Express\r\n"
                "\r\n"
                '{"aws_key":"AKIA1234567890ABCDEF","trace":"Traceback (most recent call last):"}'
            ).encode()

            xml_path.write_text(
                f"""<?xml version="1.0"?>
<items>
  <item>
    <url>http://api.example.test/api/v1/accounts/9921?access_token=tok_demo_123456</url>
    <host>api.example.test</host>
    <port>80</port>
    <protocol>http</protocol>
    <method>GET</method>
    <path>/api/v1/accounts/9921?access_token=tok_demo_123456</path>
    <status>200</status>
    <request base64="true">{base64.b64encode(raw_req).decode()}</request>
    <response base64="true">{base64.b64encode(raw_resp).decode()}</response>
  </item>
</items>
""",
                encoding="utf-8",
            )

            report = scan_capture_file(xml_path)
            self.assertEqual(report.source_format, "burp-xml")
            self.assertEqual(report.transaction_count, 1)
            self.assertEqual(len(report.idor_candidates), 1)

            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("BS-TRANSPORT-001", rule_ids)
            self.assertIn("BS-CORS-001", rule_ids)
            self.assertIn("BS-COOKIE-001", rule_ids)
            self.assertIn("BS-JWT-001", rule_ids)
            self.assertIn("BS-JWT-002", rule_ids)
            self.assertIn("BS-AUTH-001", rule_ids)
            self.assertIn("BS-ERR-001", rule_ids)
            self.assertIn("BS-SECRET-001", rule_ids)

            # Verify automatic redaction of secret value in reports
            md = render_markdown(report)
            self.assertNotIn("AKIA1234567890ABCDEF", md)
            self.assertIn("AKIA...CDEF", md)

            sarif = json.loads(render_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 6)

            matrix = render_auth_matrix(report)
            self.assertIn("/api/v1/accounts/{id}", matrix)

    def test_xxe_doctype_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_xml = Path(tmp) / "bad.xml"
            bad_xml.write_text('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "test">]><items/>', encoding="utf-8")
            with self.assertRaises(ValueError):
                scan_capture_file(bad_xml)

    def test_har_parsing_and_graphql_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "web.har"
            har_obj = {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "startedDateTime": "2026-12-08T18:00:00Z",
                            "request": {
                                "method": "POST",
                                "url": "https://app.example.test/graphql",
                                "headers": [
                                    {"name": "Content-Type", "value": "application/json"},
                                    {"name": "Cookie", "value": "sid=xyz"},
                                ],
                                "queryString": [],
                                "postData": {
                                    "mimeType": "application/json",
                                    "text": json.dumps(
                                        {
                                            "operationName": "GetProject",
                                            "query": "query GetProject($project_id: ID!) { project(id: $project_id) { name } }",
                                            "project_id": "442",
                                        }
                                    ),
                                },
                            },
                            "response": {
                                "status": 200,
                                "headers": [{"name": "Content-Type", "value": "application/json"}],
                                "content": {
                                    "mimeType": "application/json",
                                    "text": '{"data":{"__schema":{"types":[]}}}',
                                },
                            },
                        }
                    ],
                }
            }
            har_path.write_text(json.dumps(har_obj), encoding="utf-8")
            report = scan_capture_file(har_path)
            self.assertEqual(report.source_format, "har")
            self.assertIn("GetProject", report.graphql_operations)
            self.assertEqual(len(report.idor_candidates), 1)
            self.assertIn("BS-GQL-001", {f.rule_id for f in report.findings})
            self.assertIn("BS-HDR-001", {f.rule_id for f in report.findings})

    def test_diff_between_captures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_har = Path(tmp) / "v1.har"
            new_har = Path(tmp) / "v2.har"
            entry1 = {
                "request": {
                    "method": "GET",
                    "url": "https://api.example.test/api/v1/health",
                    "headers": [],
                    "queryString": [],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Strict-Transport-Security", "value": "max-age=31536000"}],
                    "content": {"mimeType": "application/json", "text": '{"ok":true}'},
                },
            }
            entry2 = {
                "request": {
                    "method": "DELETE",
                    "url": "https://api.example.test/api/v2/members/5501",
                    "headers": [{"name": "Authorization", "value": "Bearer opaque_token"}],
                    "queryString": [],
                },
                "response": {
                    "status": 204,
                    "headers": [{"name": "Strict-Transport-Security", "value": "max-age=31536000"}],
                    "content": {"mimeType": "application/json", "text": ""},
                },
            }
            base_har.write_text(json.dumps({"log": {"entries": [entry1]}}), encoding="utf-8")
            new_har.write_text(json.dumps({"log": {"entries": [entry1, entry2]}}), encoding="utf-8")

            diff = diff_captures(base_har, new_har)
            self.assertIn("DELETE api.example.test/api/v2/members/{id}", diff.added_endpoints)
            self.assertIn("DELETE api.example.test/api/v2/members/{id}", diff.new_idor_candidates)

    def test_cli_demo_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "demo_ws"
            rc = main(["demo", "-w", str(ws)])
            self.assertEqual(rc, 0)
            triage_dir = ws / "synthetic_demo_capture_triage"
            for fname in ("report.md", "report.json", "report.sarif", "PLAYBOOK.md", "auth_matrix.md", "endpoints.txt"):
                self.assertTrue((triage_dir / fname).is_file(), f"Missing {fname}")


if __name__ == "__main__":
    unittest.main()
