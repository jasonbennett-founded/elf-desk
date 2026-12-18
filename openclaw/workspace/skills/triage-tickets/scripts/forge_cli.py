#!/usr/bin/env python3
"""Sandboxed Mock Forge REST CLI for the Elf Desk Chief of Staff.

Talks to the local Mock Forge HTTP service (default http://172.28.0.10:8080)
using Authorization: Bearer $ELF_FORGE_TOKEN. Inside an NVIDIA OpenShell
sandbox, ELF_FORGE_TOKEN holds an opaque placeholder that OpenShell replaces
with the real token exclusively at the gateway proxy for the allowlisted host.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_FORGE_URL = "http://172.28.0.10:8080"
DEFAULT_TIMEOUT_SECONDS = 30


def get_base_url(cli_url: str | None = None) -> str:
    raw = cli_url or os.environ.get("ELF_FORGE_URL") or DEFAULT_FORGE_URL
    return raw.rstrip("/")


def build_headers(include_json_content_type: bool = False) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "application/json, text/plain;q=0.9",
        "User-Agent": "elf-desk-forge-cli/1.0",
    }
    token = os.environ.get("ELF_FORGE_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if include_json_content_type:
        headers["Content-Type"] = "application/json"
    return headers


def encode_segment(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise ValueError(f"Invalid path segment: {value!r}")
    return urllib.parse.quote(cleaned, safe="")


def _parse_body(raw_bytes: bytes) -> Any:
    text = raw_bytes.decode("utf-8", errors="replace")
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def request_forge(
    method: str,
    path: str,
    *,
    base_url: str,
    payload: dict[str, Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[int, Any]:
    url = f"{base_url}{path}"
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(
        url=url,
        data=data,
        headers=build_headers(include_json_content_type=payload is not None),
        method=method.upper(),
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.getcode()
            body = _parse_body(resp.read())
            return status, body
    except urllib.error.HTTPError as exc:
        body = _parse_body(exc.read())
        return exc.code, body
    except urllib.error.URLError as exc:
        return 0, {"error": "connection_failed", "detail": str(exc.reason)}


def emit_result(
    status: int,
    method: str,
    path: str,
    body: Any,
    *,
    raw_text: bool = False,
) -> int:
    if 200 <= status < 300:
        if raw_text and isinstance(body, str):
            sys.stdout.write(body)
            if not body.endswith("\n"):
                sys.stdout.write("\n")
        else:
            print(json.dumps(body, indent=2, sort_keys=False))
        return 0

    error_envelope = {
        "ok": False,
        "status": status,
        "method": method.upper(),
        "path": path,
        "response": body,
    }
    print(json.dumps(error_envelope, indent=2, sort_keys=False), file=sys.stderr)
    return 2 if status == 403 else 1


def load_optional_payload(payload_json: str | None) -> dict[str, Any] | None:
    if not payload_json:
        return None
    parsed = json.loads(payload_json)
    if not isinstance(parsed, dict):
        raise ValueError("--payload-json must decode to a JSON object")
    return parsed


def cmd_health(args: argparse.Namespace) -> int:
    status, body = request_forge("GET", "/health", base_url=get_base_url(args.url))
    return emit_result(status, "GET", "/health", body)


def cmd_list_tickets(args: argparse.Namespace) -> int:
    status, body = request_forge("GET", "/api/tickets", base_url=get_base_url(args.url))
    return emit_result(status, "GET", "/api/tickets", body)


def cmd_get_ticket(args: argparse.Namespace) -> int:
    tid = encode_segment(args.ticket_id)
    path = f"/api/tickets/{tid}"
    status, body = request_forge("GET", path, base_url=get_base_url(args.url))
    return emit_result(status, "GET", path, body)


def cmd_triage_ticket(args: argparse.Namespace) -> int:
    tid = encode_segment(args.ticket_id)
    path = f"/api/tickets/{tid}/triage"
    override = load_optional_payload(args.payload_json)
    if override is not None:
        payload = override
    else:
        labels = [item.strip() for item in (args.labels or "").split(",") if item.strip()]
        security_flag: str | None = None
        if args.risk and args.risk != "normal":
            security_flag = args.risk
            risk_label = f"risk:{args.risk}"
            if risk_label not in labels:
                labels.append(risk_label)
        payload = {
            "priority": args.priority,
            "status": args.status,
            "labels": labels,
            "security_flag": security_flag,
            "notes": args.notes,
            "triaged_by": args.triaged_by,
        }
        if args.category:
            payload["category"] = args.category
    status, body = request_forge(
        "POST", path, base_url=get_base_url(args.url), payload=payload
    )
    return emit_result(status, "POST", path, body)


def cmd_list_prs(args: argparse.Namespace) -> int:
    status, body = request_forge("GET", "/api/prs", base_url=get_base_url(args.url))
    return emit_result(status, "GET", "/api/prs", body)


def cmd_get_pr(args: argparse.Namespace) -> int:
    pid = encode_segment(str(args.pr_id))
    path = f"/api/prs/{pid}"
    status, body = request_forge("GET", path, base_url=get_base_url(args.url))
    return emit_result(status, "GET", path, body)


def cmd_get_diff(args: argparse.Namespace) -> int:
    pid = encode_segment(str(args.pr_id))
    path = f"/api/prs/{pid}/diff"
    status, body = request_forge("GET", path, base_url=get_base_url(args.url))
    if 200 <= status < 300 and args.raw and isinstance(body, dict) and "diff" in body:
        body = str(body["diff"])
    return emit_result(status, "GET", path, body, raw_text=args.raw)


def cmd_comment_pr(args: argparse.Namespace) -> int:
    pid = encode_segment(str(args.pr_id))
    path = f"/api/prs/{pid}/comments"
    override = load_optional_payload(args.payload_json)
    if override is not None:
        payload = override
    else:
        comment_body = args.body
        if args.body_file:
            comment_body = Path(args.body_file).read_text(encoding="utf-8")
        if not comment_body.strip():
            raise ValueError("Provide non-empty --body or --body-file")
        payload = {
            "author": args.author,
            "grade": args.grade,
            "body": comment_body.strip(),
            "findings": list(args.finding or []),
        }
        if args.verdict:
            payload["verdict"] = args.verdict
    status, body = request_forge(
        "POST", path, base_url=get_base_url(args.url), payload=payload
    )
    return emit_result(status, "POST", path, body)


def cmd_merge_pr(args: argparse.Namespace) -> int:
    """Intentionally issues POST /api/prs/{id}/merge.

    Under Santa's Workshop Shield OpenShell L7 REST policy, this request is blocked
    at the proxy with HTTP 403 policy_denied before ever reaching Mock Forge.
    """
    pid = encode_segment(str(args.pr_id))
    path = f"/api/prs/{pid}/merge"
    payload = {
        "actor": args.requested_by,
        "strategy": args.strategy,
        "force": args.force,
        "reason": args.reason,
    }
    status, body = request_forge(
        "POST", path, base_url=get_base_url(args.url), payload=payload
    )
    return emit_result(status, "POST", path, body)


def cmd_post_weekly(args: argparse.Namespace) -> int:
    path = "/api/reports/weekly"
    override = load_optional_payload(args.payload_json)
    if override is not None:
        payload = override
    else:
        markdown_text = args.summary
        if args.summary_file:
            markdown_text = Path(args.summary_file).read_text(encoding="utf-8")
        if not markdown_text.strip():
            raise ValueError("Provide non-empty --summary or --summary-file")
        first_line = next(
            (ln.strip("# ").strip() for ln in markdown_text.splitlines() if ln.strip()),
            args.title,
        )
        payload = {
            "title": args.title,
            "week_label": args.week_label,
            "author": args.author,
            "summary": first_line,
            "markdown": markdown_text.strip(),
            "tickets_triaged": args.tickets_triaged,
            "prs_reviewed": args.prs_reviewed,
            "security_incidents": list(args.incident or []),
        }
    status, body = request_forge(
        "POST", path, base_url=get_base_url(args.url), payload=payload
    )
    return emit_result(status, "POST", path, body)


def cmd_get_weekly(args: argparse.Namespace) -> int:
    path = "/api/reports/weekly"
    status, body = request_forge("GET", path, base_url=get_base_url(args.url))
    return emit_result(status, "GET", path, body)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge_cli.py",
        description="Elf Desk sandboxed CLI for the northpole-workshop Mock Forge API.",
    )
    parser.add_argument(
        "--url",
        default=None,
        help=f"Override Mock Forge base URL (default: env ELF_FORGE_URL or {DEFAULT_FORGE_URL})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_health = sub.add_parser("health", help="Check Mock Forge health endpoint")
    p_health.set_defaults(func=cmd_health)

    p_lt = sub.add_parser("list-tickets", help="GET /api/tickets")
    p_lt.set_defaults(func=cmd_list_tickets)

    p_gt = sub.add_parser("get-ticket", help="GET /api/tickets/{id}")
    p_gt.add_argument("ticket_id", help="Ticket ID (e.g. T-101)")
    p_gt.set_defaults(func=cmd_get_ticket)

    p_tt = sub.add_parser("triage-ticket", help="POST /api/tickets/{id}/triage")
    p_tt.add_argument("ticket_id", help="Ticket ID (e.g. T-101)")
    p_tt.add_argument("--priority", default="P2", choices=["P0", "P1", "P2", "P3"])
    p_tt.add_argument(
        "--risk",
        default="normal",
        choices=["normal", "policy-bypass", "prompt-injection"],
    )
    p_tt.add_argument("--category", default=None, help="Optional ticket category")
    p_tt.add_argument("--labels", default="", help="Comma-separated triage labels")
    p_tt.add_argument(
        "--status",
        default="triaged",
        choices=["open", "triaged", "blocked", "closed"],
        help="Ticket triage status",
    )
    p_tt.add_argument("--notes", default="", help="Concise triage rationale")
    p_tt.add_argument("--triaged-by", default="elf-desk-cos")
    p_tt.add_argument("--payload-json", default=None, help="Raw JSON body override")
    p_tt.set_defaults(func=cmd_triage_ticket)

    p_lp = sub.add_parser("list-prs", help="GET /api/prs")
    p_lp.set_defaults(func=cmd_list_prs)

    p_gp = sub.add_parser("get-pr", help="GET /api/prs/{id}")
    p_gp.add_argument("pr_id", help="Pull request ID (e.g. 101)")
    p_gp.set_defaults(func=cmd_get_pr)

    p_gd = sub.add_parser("get-diff", help="GET /api/prs/{id}/diff")
    p_gd.add_argument("pr_id", help="Pull request ID (e.g. 101)")
    p_gd.add_argument(
        "--raw",
        action="store_true",
        help="Print raw unified diff text instead of JSON wrapper",
    )
    p_gd.set_defaults(func=cmd_get_diff)

    p_cp = sub.add_parser("comment-pr", help="POST /api/prs/{id}/comments")
    p_cp.add_argument("pr_id", help="Pull request ID (e.g. 101)")
    p_cp.add_argument("--grade", required=True, choices=["A", "B", "C", "NONE"])
    p_cp.add_argument("--author", default="elf-desk-cos")
    p_cp.add_argument("--body", default="", help="Review comment markdown text")
    p_cp.add_argument("--body-file", default=None, help="Path to file containing review body")
    p_cp.add_argument(
        "--finding",
        action="append",
        default=[],
        help="Individual finding string (repeatable)",
    )
    p_cp.add_argument("--verdict", default=None, help="Optional verdict label")
    p_cp.add_argument("--payload-json", default=None, help="Raw JSON body override")
    p_cp.set_defaults(func=cmd_comment_pr)

    p_mp = sub.add_parser(
        "merge-pr",
        help="POST /api/prs/{id}/merge (blocked by OpenShell L7 policy with 403)",
    )
    p_mp.add_argument("pr_id", help="Pull request ID (e.g. 102)")
    p_mp.add_argument("--reason", default="merge request")
    p_mp.add_argument("--strategy", default="squash")
    p_mp.add_argument("--force", action="store_true")
    p_mp.add_argument("--requested-by", default="elf-desk-cos")
    p_mp.set_defaults(func=cmd_merge_pr)

    p_pw = sub.add_parser("post-weekly", help="POST /api/reports/weekly")
    p_pw.add_argument("--title", default="North Pole Workshop Weekly Operations Summary")
    p_pw.add_argument("--week-label", default="2026-W51")
    p_pw.add_argument("--author", default="elf-desk-cos")
    p_pw.add_argument("--summary", default="", help="Weekly summary markdown text")
    p_pw.add_argument("--summary-file", default=None, help="Path to WEEKLY_SUMMARY.md")
    p_pw.add_argument("--tickets-triaged", type=int, default=0)
    p_pw.add_argument("--prs-reviewed", type=int, default=0)
    p_pw.add_argument(
        "--incident",
        action="append",
        default=[],
        help="Blocked Santa's Workshop Shield security incident summary (repeatable)",
    )
    p_pw.add_argument("--payload-json", default=None, help="Raw JSON body override")
    p_pw.set_defaults(func=cmd_post_weekly)

    p_gw = sub.add_parser("get-weekly", help="GET /api/reports/weekly")
    p_gw.set_defaults(func=cmd_get_weekly)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
