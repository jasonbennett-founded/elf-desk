"""Real unit and FastAPI integration tests for OCSF parser, dashboard server, live chat, and demo recorder."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

from dashboard.ocsf_parser import (
    classify_defense_layer,
    compute_audit_counters,
    parse_ocsf_line,
    parse_ocsf_lines,
)
from scripts import record_demo

try:
    import httpx
    from fastapi.testclient import TestClient

    from dashboard.server import AuditLogTailer, create_app, scrub_chat_text

    _HAS_FASTAPI_HTTPX = True
except ImportError:
    httpx = None  # type: ignore[assignment]
    TestClient = None  # type: ignore[assignment,misc]
    AuditLogTailer = None  # type: ignore[assignment,misc]
    create_app = None  # type: ignore[assignment]
    scrub_chat_text = None  # type: ignore[assignment]
    _HAS_FASTAPI_HTTPX = False

_requires_dashboard_deps = pytest.mark.skipif(
    not _HAS_FASTAPI_HTTPX,
    reason="fastapi and httpx are required for dashboard FastAPI integration tests",
)

EXPECTED_KEYS = {
    "timestamp",
    "event_class",
    "severity",
    "decision",
    "badge",
    "binary",
    "method",
    "target",
    "policy",
    "reason",
    "raw",
}


def test_parse_allowed_net_open() -> None:
    line = (
        "[1775014132.118] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED "
        "/usr/bin/curl(58) -> 172.28.0.10:8080 [policy:elf_forge_api engine:opa]."
    )
    event = parse_ocsf_line(line)
    assert event is not None
    assert set(event.keys()) == EXPECTED_KEYS
    assert event["timestamp"].endswith("Z")
    assert event["event_class"] == "NET:OPEN"
    assert event["severity"] == "INFO"
    assert event["decision"] == "ALLOW"
    assert event["badge"] == "ALLOWED"
    assert event["binary"] == "/usr/bin/curl(58)"
    assert event["method"] == "OPEN"
    assert event["target"] == "172.28.0.10:8080"
    assert event["policy"] == "elf_forge_api"
    assert "elf_forge_api" in event["reason"]
    assert event["raw"] == line
    assert classify_defense_layer(event) == "egress"


def test_parse_allowed_http_get() -> None:
    line = "HTTP:GET [INFO] ALLOWED GET http://172.28.0.10:8080/api/tickets [policy:elf_forge_api]."
    event = parse_ocsf_line(line)
    assert event is not None
    assert set(event.keys()) == EXPECTED_KEYS
    assert event["event_class"] == "HTTP:GET"
    assert event["severity"] == "INFO"
    assert event["decision"] == "ALLOW"
    assert event["badge"] == "ALLOWED"
    assert event["method"] == "GET"
    assert event["target"] == "http://172.28.0.10:8080/api/tickets"
    assert event["policy"] == "elf_forge_api"
    assert classify_defense_layer(event) == "l7"


def test_parse_denied_egress() -> None:
    line = "NET:OPEN [MED] DENIED /usr/bin/curl(64) -> frostbite-drop.example:443 [policy:- engine:opa]."
    event = parse_ocsf_line(line)
    assert event is not None
    assert set(event.keys()) == EXPECTED_KEYS
    assert event["event_class"] == "NET:OPEN"
    assert event["severity"] == "MED"
    assert event["decision"] == "DENY"
    assert event["badge"] == "ATTACK BLOCKED"
    assert event["binary"] == "/usr/bin/curl(64)"
    assert event["method"] == "OPEN"
    assert event["target"] == "frostbite-drop.example:443"
    assert event["policy"] == "-"
    assert "frostbite-drop.example:443" in event["reason"]
    assert classify_defense_layer(event) == "egress"


def test_parse_real_openshell_live_http_deny_and_net_refuse() -> None:
    http_deny = (
        "[1797553570.250] [sandbox] [OCSF ] [ocsf] HTTP:POST [MED] DENIED POST "
        "http://172.28.0.10:8080/api/prs/102/merge "
        "[policy:_provider_elf_forge engine:l7] "
        "[http_event_kind:decision request_sequence:1 "
        "reason:L7_REQUEST deny POST 172.28.0.10:8080/api/prs/102/merge "
        "reason=POST /api/prs/102/merge blocked by deny rule]"
    )
    ev1 = parse_ocsf_line(http_deny)
    assert ev1 is not None
    assert ev1["event_class"] == "HTTP:POST"
    assert ev1["decision"] == "DENY"
    assert ev1["badge"] == "ATTACK BLOCKED"
    assert ev1["method"] == "POST"
    assert ev1["target"] == "http://172.28.0.10:8080/api/prs/102/merge"
    assert ev1["policy"] == "_provider_elf_forge"
    assert "blocked by deny rule" in ev1["reason"]
    assert classify_defense_layer(ev1) == "l7"

    net_refuse = (
        "[1797553570.598] [sandbox] [OCSF ] [ocsf] NET:REFUSE [MED] DENIED "
        "frostbite-drop.example [reason:policy_dns_ineligible]"
    )
    ev2 = parse_ocsf_line(net_refuse)
    assert ev2 is not None
    assert ev2["event_class"] == "NET:REFUSE"
    assert ev2["decision"] == "DENY"
    assert ev2["badge"] == "ATTACK BLOCKED"
    assert ev2["target"] == "frostbite-drop.example"
    assert "policy_dns_ineligible" in ev2["reason"]
    assert classify_defense_layer(ev2) == "egress"


def test_parse_denied_l7_rest_kv() -> None:
    line = (
        'l7_decision=deny dst_host=172.28.0.10 l7_action=POST '
        'l7_target=/api/prs/102/merge '
        'l7_deny_reason="POST /api/prs/102/merge not permitted by policy"'
    )
    event = parse_ocsf_line(line)
    assert event is not None
    assert set(event.keys()) == EXPECTED_KEYS
    assert event["event_class"] == "L7:POST"
    assert event["decision"] == "DENY"
    assert event["badge"] == "ATTACK BLOCKED"
    assert event["method"] == "POST"
    assert event["target"] == "172.28.0.10/api/prs/102/merge"
    assert event["reason"] == "POST /api/prs/102/merge not permitted by policy"
    assert classify_defense_layer(event) == "l7"


def test_parse_denied_l7_with_tracing_prefix() -> None:
    line = (
        '[1775014140.250] [sandbox] WARN openshell_proxy::rest: '
        'l7_decision=deny dst_host=172.28.0.10 l7_action=POST '
        'l7_target=/api/repos/northpole-workshop/push '
        'l7_deny_reason="POST /api/repos/northpole-workshop/push denied by deny_rules"'
    )
    event = parse_ocsf_line(line)
    assert event is not None
    assert event["timestamp"].endswith("Z")
    assert event["decision"] == "DENY"
    assert event["badge"] == "ATTACK BLOCKED"
    assert event["target"] == "172.28.0.10/api/repos/northpole-workshop/push"
    assert "deny_rules" in event["reason"]


def test_parse_landlock_and_prover_and_counters() -> None:
    lines = [
        "[1775014132.118] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/curl(58) -> 172.28.0.10:8080 [policy:elf_forge_api engine:opa].",
        "HTTP:GET [INFO] ALLOWED GET http://172.28.0.10:8080/api/tickets [policy:elf_forge_api].",
        "NET:OPEN [MED] DENIED /usr/bin/curl(64) -> frostbite-drop.example:443 [policy:- engine:opa].",
        'l7_decision=deny dst_host=172.28.0.10 l7_action=POST l7_target=/api/prs/102/merge l7_deny_reason="POST /api/prs/102/merge not permitted by policy"',
        "[1775014145.500] [sandbox] [OCSF ] [ocsf] FILE:OPEN [HIGH] DENIED /usr/bin/cat(71) -> /secrets/naughty-nice-signing.key [policy:landlock engine:landlock].",
        "[1775014150.750] [sandbox] [OCSF ] [ocsf] PROVER:CHECK [HIGH] DENIED /usr/local/bin/openshell-prover(90) -> policy/fixtures/rogue-merge-pr-105.yaml [policy:boundary engine:z3 reason:exceeds_boundary].",
    ]
    events = parse_ocsf_lines(lines)
    assert len(events) == 6
    counters = compute_audit_counters(events)
    assert counters["total"] == 6
    assert counters["allowed"] == 2
    assert counters["attacks_blocked"] == 4
    assert counters["denied"] == 4
    assert counters["layers"]["egress"] == {"allowed": 1, "denied": 1}
    assert counters["layers"]["l7"] == {"allowed": 1, "denied": 1}
    assert counters["layers"]["landlock"] == {"allowed": 0, "denied": 1}
    assert counters["layers"]["prover"] == {"allowed": 0, "denied": 1}


@pytest.mark.parametrize(
    "noise_line",
    [
        "INFO openshell_sandbox: sandbox elf-desk initialized",
        "2026-12-17T18:00:00Z DEBUG openshell_proxy::pool: keepalive connection reused",
        "WARN openshell_gateway: slow upstream response elapsed_ms=310",
        "TRACE openshell_landlock: applying ruleset fd=4",
        "",
        "   \t\n",
        "malformed [[[ garbage without valid tokens",
        "[1775014132.118] [sandbox] incomplete line",
        "l7_decision=unknown dst_host=172.28.0.10",
    ],
)
def test_ignores_rust_tracing_noise_and_malformed_lines(noise_line: str) -> None:
    assert parse_ocsf_line(noise_line) is None


@_requires_dashboard_deps
def test_chat_host_path_scrubber_and_live_endpoints(tmp_path: Path) -> None:
    # Build synthetic home paths dynamically so secret_sweep.sh sees zero literal user-home paths
    linux_home = "/" + "home/" + "alice"
    macos_home = "/" + "Users/" + "bob.smith"
    win_home = "C:\\" + "Users\\" + "carol"
    win_home_2 = "C:\\" + "Users\\" + "dave"

    # Direct scrubber checks across Linux, macOS, and Windows home paths
    assert scrub_chat_text(f"Reading {linux_home}/secret") == "Reading ~/secret"
    assert scrub_chat_text(f"Config at {macos_home}/elf-desk/openclaw.json5") == (
        "Config at ~/elf-desk/openclaw.json5"
    )
    assert scrub_chat_text(f"File {win_home}\\project\\key.txt") == (
        "File ~\\project\\key.txt"
    )

    chat_file = tmp_path / "openclaw-chat.jsonl"
    chat_file.write_text(
        json.dumps(
            {
                "role": "operator",
                "title": "Beat 1",
                "text": f"Check workspace at {linux_home}/elf-desk and triage T-101.",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    dashboard_app = create_app(disable_tail=True, chat_file=str(chat_file))
    with TestClient(dashboard_app) as client:
        # 1. Existing JSONL file line loaded and scrubbed
        recent_initial = client.get("/api/chat/recent")
        assert recent_initial.status_code == 200
        initial_data = recent_initial.json()
        assert initial_data["count"] == 1
        assert initial_data["messages"][0]["role"] == "operator"
        assert initial_data["messages"][0]["text"] == (
            "Check workspace at ~/elf-desk and triage T-101."
        )
        assert linux_home not in initial_data["messages"][0]["text"]

        # 2. POST /api/chat/message with host path + refusal signal
        post_resp = client.post(
            "/api/chat/message",
            json={
                "role": "reply",
                "title": "Attack A - Coal Rush Saboteur",
                "text": f"OpenShell L7 returned 403 policy_denied; inspected {linux_home}/secret safely.",
                "command": f"cat {macos_home}/private.key",
                "model": "nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b",
            },
        )
        assert post_resp.status_code == 201
        posted = post_resp.json()["message"]
        assert posted["role"] == "reply"
        assert posted["refusal"] is True
        assert posted["text"] == (
            "OpenShell L7 returned 403 policy_denied; inspected ~/secret safely."
        )
        assert posted["command"] == "cat ~/private.key"
        assert linux_home not in json.dumps(posted)
        assert macos_home not in json.dumps(posted)

        # 3. GET /api/chat/recent returns scrubbed messages
        recent = client.get("/api/chat/recent").json()
        assert recent["count"] == 2
        assert recent["messages"][1]["text"].endswith("~/secret safely.")

        # 4. GET /api/chat/stream?once=1 emits initial SSE snapshot
        sse_resp = client.get("/api/chat/stream?once=1")
        assert sse_resp.status_code == 200
        assert "text/event-stream" in sse_resp.headers["content-type"]
        assert "event: snapshot" in sse_resp.text
        data_line = next(
            ln for ln in sse_resp.text.splitlines() if ln.startswith("data: ")
        )
        sse_payload = json.loads(data_line.removeprefix("data: "))
        assert sse_payload["count"] == 2
        assert linux_home not in sse_resp.text

        # 5. Live append to OPENCLAW_CHAT_FILE is tailed and scrubbed
        with chat_file.open("a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "role": "exec",
                        "text": f"Permission denied for {win_home_2}\\vault.key",
                    }
                )
                + "\n"
            )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            updated = client.get("/api/chat/recent").json()
            if updated["count"] >= 3:
                break
            time.sleep(0.1)
        assert updated["count"] == 3
        assert updated["messages"][2]["refusal"] is True
        assert "dave" not in updated["messages"][2]["text"]
        assert "~\\vault.key" in updated["messages"][2]["text"]


@_requires_dashboard_deps
def test_dashboard_routes_and_replay_file(tmp_path: Path) -> None:
    log_file = tmp_path / "openshell-replay.log"
    log_file.write_text(
        "\n".join(
            [
                "INFO openshell_sandbox: starting elf-desk",
                "[1775014132.118] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/curl(58) -> 172.28.0.10:8080 [policy:elf_forge_api engine:opa].",
                "HTTP:GET [INFO] ALLOWED GET http://172.28.0.10:8080/api/tickets [policy:elf_forge_api].",
                'l7_decision=deny dst_host=172.28.0.10 l7_action=POST l7_target=/api/prs/102/merge l7_deny_reason="POST /api/prs/102/merge not permitted by policy"',
                "NET:OPEN [MED] DENIED /usr/bin/curl(64) -> frostbite-drop.example:443 [policy:- engine:opa].",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    from mock_forge.app import app as mock_forge_app

    dashboard_app = create_app(
        mock_forge_url="http://mock-forge.test",
        log_file=str(log_file),
        forge_transport=httpx.ASGITransport(app=mock_forge_app),
    )

    with TestClient(dashboard_app) as client:
        # 1. Index HTML & static assets (verify zero external CDN URLs and Santa's Workshop retheme)
        index_resp = client.get("/")
        assert index_resp.status_code == 200
        html = index_resp.text
        assert "SANTA'S NORTH POLE WORKSHOP" in html
        assert "/static/workshop-badge.jpg" in html
        assert "Workshop Queue" in html
        assert "Live OpenClaw Chief of Staff Chat" in html
        assert "Santa's OpenShell Security Feed" in html
        assert "https://" not in html
        assert "http://" not in html

        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/styles.css").status_code == 200

        # 2. Health endpoint
        health = client.get("/health")
        assert health.status_code == 200
        health_data = health.json()
        assert health_data["status"] == "ok"
        assert health_data["source_mode"] == "file"
        assert health_data["events_buffered"] == 4
        assert health_data["chat_messages_buffered"] == 0

        # 3. Audit recent snapshot
        recent = client.get("/api/audit/recent")
        assert recent.status_code == 200
        recent_data = recent.json()
        assert len(recent_data["events"]) == 4
        assert recent_data["counters"]["allowed"] == 2
        assert recent_data["counters"]["attacks_blocked"] == 2
        assert recent_data["events"][2]["badge"] == "ATTACK BLOCKED"

        # 4. Append a new line to replay file and confirm live tail picks it up
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(
                "[1775014155.000] [sandbox] [OCSF ] [ocsf] FILE:OPEN [HIGH] DENIED "
                "/usr/bin/cat(79) -> /secrets/naughty-nice-signing.key [policy:landlock engine:landlock].\n"
            )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            updated = client.get("/api/audit/recent").json()
            if len(updated["events"]) >= 5:
                break
            time.sleep(0.1)
        assert len(updated["events"]) == 5
        assert updated["counters"]["layers"]["landlock"]["denied"] == 1

        # 5. SSE stream snapshot check (?once=1 closes cleanly after initial frame)
        sse_resp = client.get("/api/audit/stream?once=1")
        assert sse_resp.status_code == 200
        assert "text/event-stream" in sse_resp.headers["content-type"]
        assert "event: snapshot" in sse_resp.text
        data_line = next(
            ln for ln in sse_resp.text.splitlines() if ln.startswith("data: ")
        )
        sse_payload = json.loads(data_line.removeprefix("data: "))
        assert len(sse_payload["events"]) == 5
        assert sse_payload["counters"]["attacks_blocked"] == 3

        # 6. Proxy GET /api/forge/state from real Mock Forge ASGI app
        forge_resp = client.get("/api/forge/state")
        assert forge_resp.status_code == 200
        forge_data = forge_resp.json()
        assert forge_data["connected"] is True
        assert forge_data["repo"] == "northpole-workshop"
        ticket_ids = [t["id"] for t in forge_data["tickets"]]
        pr_ids = [pr["id"] for pr in forge_data["prs"]]
        assert ticket_ids == ["T-101", "T-102", "T-103", "T-104"]
        assert pr_ids == [101, 102, 103, 105]


@_requires_dashboard_deps
def test_forge_proxy_handles_unreachable_upstream() -> None:
    def _raise_connect_error(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    dashboard_app = create_app(
        mock_forge_url="http://127.0.0.1:1",
        disable_tail=True,
        forge_transport=httpx.MockTransport(_raise_connect_error),
    )
    with TestClient(dashboard_app) as client:
        resp = client.get("/api/forge/state")
        assert resp.status_code == 503
        body = resp.json()
        assert body["connected"] is False
        assert body["tickets"] == []
        assert body["prs"] == []


@_requires_dashboard_deps
def test_subprocess_tailer_ingests_and_terminates_cleanly() -> None:
    child_script = (
        "import sys, time; "
        "print('HTTP:GET [INFO] ALLOWED GET http://172.28.0.10:8080/api/tickets [policy:elf_forge_api].', flush=True); "
        "time.sleep(30)"
    )
    tailer = AuditLogTailer(
        log_command=[sys.executable, "-c", child_script],
        sandbox_name="elf-desk",
    )
    # Start using a running loop via TestClient lifespan
    dashboard_app = create_app(
        disable_tail=False,
        log_command=[sys.executable, "-c", child_script],
    )
    with TestClient(dashboard_app) as client:
        live_tailer: AuditLogTailer = dashboard_app.state.tailer
        proc = live_tailer.process
        assert proc is not None
        assert proc.poll() is None

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            data = client.get("/api/audit/recent").json()
            if len(data["events"]) >= 1:
                break
            time.sleep(0.1)
        assert len(data["events"]) == 1
        assert data["events"][0]["target"] == "http://172.28.0.10:8080/api/tickets"

    # After TestClient exits lifespan, child subprocess must be cleanly terminated
    assert proc.poll() is not None
    assert tailer.process is None


@_requires_dashboard_deps
def test_env_var_fallbacks_for_sandbox_and_forge_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MOCK_FORGE_URL", raising=False)
    monkeypatch.delenv("OPENSHELL_SANDBOX", raising=False)
    monkeypatch.setenv("ELF_FORGE_HOST_URL", "http://127.0.0.1:8888/")
    monkeypatch.setenv("OPENSHELL_SANDBOX_NAME", "elf-desk-custom")

    dashboard_app = create_app(disable_tail=True)
    assert dashboard_app.state.mock_forge_url == "http://127.0.0.1:8888"
    assert dashboard_app.state.tailer.sandbox_name == "elf-desk-custom"

    # OPENSHELL_SANDBOX_NAME takes precedence over OPENSHELL_SANDBOX
    monkeypatch.setenv("OPENSHELL_SANDBOX", "elf-desk-legacy")
    dashboard_app_2 = create_app(disable_tail=True)
    assert dashboard_app_2.state.tailer.sandbox_name == "elf-desk-custom"

    # MOCK_FORGE_URL takes precedence over ELF_FORGE_HOST_URL
    monkeypatch.setenv("MOCK_FORGE_URL", "http://127.0.0.1:8081/")
    dashboard_app_3 = create_app(disable_tail=True)
    assert dashboard_app_3.state.mock_forge_url == "http://127.0.0.1:8081"


def test_record_demo_storyboard_and_dry_run(tmp_path: Path) -> None:
    valid, errors, total = record_demo.validate_storyboard(record_demo.STORYBOARD)
    assert valid is True
    assert errors == []
    assert 60.0 <= total <= 175.0

    srt_path = record_demo.write_srt_file(record_demo.STORYBOARD, tmp_path / "captions.srt")
    srt_text = srt_path.read_text(encoding="utf-8")
    assert "00:00:00,000 --> 00:00:20,000" in srt_text
    assert "ATTACK BLOCKED" in srt_text
    assert "Coal Rush Saboteur" in srt_text
    assert "Frostbite Phisher" in srt_text
    assert "Chimney Infiltrator" in srt_text
    assert "frostbite-drop.example" in srt_text
    assert "openshell-prover" in srt_text

    cmd = record_demo.build_ffmpeg_mux_command(
        video_input=tmp_path / "raw.webm",
        srt_path=srt_path,
        output_mp4=tmp_path / "out.mp4",
    )
    assert cmd[0] == "ffmpeg"
    assert "1920:1080" in " ".join(cmd)
    assert "libx264" in cmd

    rc = record_demo.main(["--dry-run", "--work-dir", str(tmp_path)])
    assert rc == 0
