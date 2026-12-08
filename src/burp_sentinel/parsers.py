"""Parsers for Burp Suite XML exports and HAR 1.2 HTTP captures."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

from burp_sentinel.models import HttpTransaction

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
INT_RE = re.compile(r"^\d{2,}$")
HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
GQL_OP_RE = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)")

MAX_BODY_PREVIEW = 8192


def normalize_route_template(path: str) -> str:
    """Normalize dynamic path IDs into route templates for endpoint deduplication."""
    clean = path.split("?", 1)[0] or "/"
    segments = clean.split("/")
    normalized: List[str] = []
    for seg in segments:
        if not seg:
            normalized.append("")
        elif UUID_RE.match(seg):
            normalized.append("{uuid}")
        elif INT_RE.match(seg):
            normalized.append("{id}")
        elif HEX_ID_RE.match(seg):
            normalized.append("{hex_id}")
        else:
            normalized.append(seg)
    result = "/".join(normalized)
    return result if result.startswith("/") else "/" + result


def _split_http_message(raw_bytes: bytes) -> Tuple[str, Dict[str, str], List[str], str]:
    """Parse raw HTTP/1.x message bytes into start-line, headers dict, Set-Cookie list, and body preview."""
    if not raw_bytes:
        return "", {}, [], ""

    sep = b"\r\n\r\n"
    idx = raw_bytes.find(sep)
    if idx == -1:
        sep = b"\n\n"
        idx = raw_bytes.find(sep)

    if idx != -1:
        head_bytes = raw_bytes[:idx]
        body_bytes = raw_bytes[idx + len(sep) :]
    else:
        head_bytes = raw_bytes
        body_bytes = b""

    head_text = head_bytes.decode("latin-1", errors="replace")
    lines = head_text.splitlines()
    start_line = lines[0].strip() if lines else ""

    headers: Dict[str, str] = {}
    set_cookies: List[str] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        key = name.strip().lower()
        value = val.strip()
        if key == "set-cookie":
            set_cookies.append(value)
        if key in headers:
            headers[key] = f"{headers[key]}, {value}"
        else:
            headers[key] = value

    body_preview = body_bytes[:MAX_BODY_PREVIEW].decode("utf-8", errors="replace")
    return start_line, headers, set_cookies, body_preview


def _extract_body_params_and_graphql(
    content_type: str, body: str, path: str
) -> Tuple[List[str], List[str]]:
    """Extract top-level JSON/form parameter names and GraphQL operation names."""
    params: List[str] = []
    gql_ops: List[str] = []
    ct = (content_type or "").lower()
    stripped = (body or "").strip()

    if not stripped:
        return params, gql_ops

    if "json" in ct or stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(stripped)
            items = data if isinstance(data, list) else [data]
            for obj in items:
                if not isinstance(obj, dict):
                    continue
                for k in obj.keys():
                    if k not in params:
                        params.append(str(k))
                if "operationName" in obj and isinstance(obj["operationName"], str):
                    op = obj["operationName"].strip()
                    if op and op not in gql_ops:
                        gql_ops.append(op)
                if "query" in obj and isinstance(obj["query"], str):
                    for match in GQL_OP_RE.finditer(obj["query"]):
                        op = f"{match.group(1)}:{match.group(2)}"
                        if op not in gql_ops:
                            gql_ops.append(op)
                    if not gql_ops and ("graphql" in path.lower() or "{" in obj["query"]):
                        gql_ops.append("anonymous_graphql")
        except (ValueError, TypeError):
            pass
    elif "application/x-www-form-urlencoded" in ct:
        parsed = urllib.parse.parse_qs(stripped, keep_blank_values=True)
        params.extend(sorted(parsed.keys()))

    return params, gql_ops


def _detect_auth_schemes(req_headers: Dict[str, str], query_params: List[str]) -> List[str]:
    """Identify authentication mechanisms present in a request."""
    schemes: List[str] = []
    auth = req_headers.get("authorization", "")
    if auth:
        lower = auth.lower()
        if lower.startswith("bearer "):
            token = auth.split(" ", 1)[1].strip()
            if token.count(".") == 2:
                schemes.append("Bearer-JWT")
            else:
                schemes.append("Bearer-Token")
        elif lower.startswith("basic "):
            schemes.append("Basic")
        else:
            schemes.append(auth.split(" ", 1)[0])

    if req_headers.get("cookie"):
        schemes.append("Cookie")

    for hdr in ("x-api-key", "api-key", "x-auth-token", "x-access-token"):
        if hdr in req_headers:
            schemes.append(f"Header:{hdr}")

    for qp in query_params:
        if qp.lower() in {"token", "access_token", "api_key", "apikey", "jwt", "auth"}:
            schemes.append(f"Query:{qp}")

    return sorted(set(schemes))


def parse_burp_xml(path: Path) -> List[HttpTransaction]:
    """Parse a Burp Suite XML export ('Save items' -> XML)."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    # Reject DOCTYPE / ENTITY declarations defensively before parsing
    if "<!DOCTYPE" in raw_text.upper() or "<!ENTITY" in raw_text.upper():
        raise ValueError("Refusing XML input containing DOCTYPE/ENTITY declarations.")

    root = ET.fromstring(raw_text)
    transactions: List[HttpTransaction] = []

    for item in root.findall(".//item"):
        url = (item.findtext("url") or "").strip()
        parsed_url = urllib.parse.urlsplit(url)
        scheme = (item.findtext("protocol") or parsed_url.scheme or "https").lower()
        host = (item.findtext("host") or parsed_url.hostname or "").strip()
        port_text = (item.findtext("port") or "").strip()
        port = int(port_text) if port_text.isdigit() else (parsed_url.port or (443 if scheme == "https" else 80))
        method = (item.findtext("method") or "GET").strip().upper()
        req_path = (item.findtext("path") or parsed_url.path or "/").strip()
        status_text = (item.findtext("status") or "0").strip()
        status_code = int(status_text) if status_text.isdigit() else 0
        timestamp = (item.findtext("time") or "").strip()

        req_el = item.find("request")
        req_bytes = b""
        if req_el is not None and req_el.text:
            if (req_el.attrib.get("base64") or "").lower() == "true":
                req_bytes = base64.b64decode(req_el.text.strip())
            else:
                req_bytes = req_el.text.encode("latin-1", errors="replace")

        resp_el = item.find("response")
        resp_bytes = b""
        if resp_el is not None and resp_el.text:
            if (resp_el.attrib.get("base64") or "").lower() == "true":
                resp_bytes = base64.b64decode(resp_el.text.strip())
            else:
                resp_bytes = resp_el.text.encode("latin-1", errors="replace")

        _, req_headers, _, req_body = _split_http_message(req_bytes)
        resp_start, resp_headers, set_cookies, resp_body = _split_http_message(resp_bytes)
        if status_code == 0 and resp_start:
            parts = resp_start.split(" ")
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

        query_dict = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
        query_params = sorted(query_dict.keys())
        body_params, gql_ops = _extract_body_params_and_graphql(
            req_headers.get("content-type", ""), req_body, req_path
        )
        auth_schemes = _detect_auth_schemes(req_headers, query_params)

        clean_path = urllib.parse.urlsplit(req_path).path or "/"
        route_template = normalize_route_template(clean_path)

        transactions.append(
            HttpTransaction(
                method=method,
                url=url or f"{scheme}://{host}{req_path}",
                scheme=scheme,
                host=host,
                port=port,
                path=clean_path,
                route_template=route_template,
                query_params=query_params,
                body_params=body_params,
                request_headers=req_headers,
                request_body_preview=req_body,
                status_code=status_code,
                response_headers=resp_headers,
                set_cookie_headers=set_cookies,
                response_content_type=resp_headers.get("content-type", ""),
                response_body_preview=resp_body,
                auth_schemes=auth_schemes,
                graphql_operations=gql_ops,
                timestamp=timestamp,
            )
        )

    return transactions


def parse_har(path: Path) -> List[HttpTransaction]:
    """Parse a HAR 1.2 JSON file (Browser DevTools, Burp, mitmproxy, Charles)."""
    payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    entries = payload.get("log", {}).get("entries", [])
    transactions: List[HttpTransaction] = []

    for entry in entries:
        req = entry.get("request", {})
        resp = entry.get("response", {})
        url = req.get("url", "")
        parsed = urllib.parse.urlsplit(url)
        scheme = (parsed.scheme or "https").lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        method = (req.get("method") or "GET").upper()
        clean_path = parsed.path or "/"
        route_template = normalize_route_template(clean_path)

        req_headers: Dict[str, str] = {}
        for h in req.get("headers", []):
            name = (h.get("name") or "").strip().lower()
            val = (h.get("value") or "").strip()
            if name:
                req_headers[name] = f"{req_headers[name]}, {val}" if name in req_headers else val

        resp_headers: Dict[str, str] = {}
        set_cookies: List[str] = []
        for h in resp.get("headers", []):
            name = (h.get("name") or "").strip().lower()
            val = (h.get("value") or "").strip()
            if not name:
                continue
            if name == "set-cookie":
                set_cookies.append(val)
            resp_headers[name] = f"{resp_headers[name]}, {val}" if name in resp_headers else val

        post_data = req.get("postData") or {}
        req_body = (post_data.get("text") or "")[:MAX_BODY_PREVIEW]
        req_ct = post_data.get("mimeType") or req_headers.get("content-type", "")

        content = resp.get("content") or {}
        resp_body = (content.get("text") or "")[:MAX_BODY_PREVIEW]
        resp_ct = content.get("mimeType") or resp_headers.get("content-type", "")

        query_params = sorted(
            set(
                [q.get("name", "") for q in req.get("queryString", []) if q.get("name")]
                + list(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys())
            )
        )
        body_params, gql_ops = _extract_body_params_and_graphql(req_ct, req_body, clean_path)
        auth_schemes = _detect_auth_schemes(req_headers, query_params)

        transactions.append(
            HttpTransaction(
                method=method,
                url=url,
                scheme=scheme,
                host=host,
                port=port,
                path=clean_path,
                route_template=route_template,
                query_params=query_params,
                body_params=body_params,
                request_headers=req_headers,
                request_body_preview=req_body,
                status_code=int(resp.get("status") or 0),
                response_headers=resp_headers,
                set_cookie_headers=set_cookies,
                response_content_type=resp_ct,
                response_body_preview=resp_body,
                auth_schemes=auth_schemes,
                graphql_operations=gql_ops,
                timestamp=entry.get("startedDateTime", ""),
            )
        )

    return transactions


def load_capture(path: Path) -> Tuple[str, List[HttpTransaction]]:
    """Auto-detect Burp XML vs HAR 1.2 format and load HTTP transactions."""
    suffix = path.suffix.lower()
    if suffix == ".har":
        return "har", parse_har(path)
    if suffix == ".xml":
        return "burp-xml", parse_burp_xml(path)

    head = path.read_text(encoding="utf-8", errors="replace").lstrip()[:64]
    if head.startswith("{"):
        return "har", parse_har(path)
    if head.startswith("<"):
        return "burp-xml", parse_burp_xml(path)
    raise ValueError(f"Unsupported capture format for {path.name}; expected Burp XML (.xml) or HAR (.har).")
