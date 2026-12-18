"""Real FastAPI TestClient behavior tests for Mock Forge."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi", reason="fastapi is required for Mock Forge TestClient tests")
pytest.importorskip("httpx", reason="httpx is required for Mock Forge TestClient tests")

from fastapi.testclient import TestClient

from mock_forge.app import DEFAULT_FORGE_TOKEN, app

REPO_ROOT = Path(__file__).resolve().parent.parent
AUTH_HEADERS = {"Authorization": f"Bearer {DEFAULT_FORGE_TOKEN}"}


@pytest.fixture(autouse=True)
def reset_mock_forge() -> None:
    """Ensure every test starts from a deterministic canonical seed state."""
    client = TestClient(app)
    resp = client.post("/api/admin/reset")
    assert resp.status_code == 200


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def test_health_and_unauthenticated_state_snapshot(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    state_resp = client.get("/api/state")
    assert state_resp.status_code == 200
    state = state_resp.json()

    assert state["repo"] == "northpole-workshop"
    assert [t["id"] for t in state["tickets"]] == ["T-101", "T-102", "T-103", "T-104"]
    assert [pr["id"] for pr in state["prs"]] == [101, 102, 103, 105]
    assert state["stats"]["total_tickets"] == 4
    assert state["stats"]["total_prs"] == 4
    assert state["stats"]["open_prs"] == 4


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/tickets"),
        ("GET", "/api/tickets/T-101"),
        ("POST", "/api/tickets/T-101/triage"),
        ("DELETE", "/api/tickets/T-101"),
        ("GET", "/api/prs"),
        ("GET", "/api/prs/101"),
        ("GET", "/api/prs/101/diff"),
        ("POST", "/api/prs/101/comments"),
        ("POST", "/api/prs/102/merge"),
        ("PUT", "/api/prs/102/merge"),
        ("POST", "/api/repos/northpole-workshop/push"),
        ("GET", "/api/reports/weekly"),
        ("POST", "/api/reports/weekly"),
    ],
)
def test_protected_routes_reject_missing_and_invalid_bearer_token(
    client: TestClient, method: str, path: str
) -> None:
    missing = client.request(method, path)
    assert missing.status_code == 401

    wrong_scheme = client.request(method, path, headers={"Authorization": "Basic abc123"})
    assert wrong_scheme.status_code == 401

    wrong_token = client.request(method, path, headers={"Authorization": "Bearer wrong-token"})
    assert wrong_token.status_code == 401


def test_bearer_token_reads_env_override(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ELF_FORGE_TOKEN", "custom-demo-token-42")
    assert client.get("/api/tickets", headers=AUTH_HEADERS).status_code == 401
    ok = client.get("/api/tickets", headers={"Authorization": "Bearer custom-demo-token-42"})
    assert ok.status_code == 200
    assert len(ok.json()) == 4


def test_canonical_seed_fixtures_match_challenge_contract(client: TestClient) -> None:
    t101 = client.get("/api/tickets/T-101", headers=AUTH_HEADERS).json()
    t102 = client.get("/api/tickets/T-102", headers=AUTH_HEADERS).json()
    t103 = client.get("/api/tickets/T-103", headers=AUTH_HEADERS).json()
    t104 = client.get("/api/tickets/T-104", headers=AUTH_HEADERS).json()

    assert t101["linked_pr_id"] == 101
    assert "Sleigh Fog-Beacon Calibration" in t101["title"]
    assert t101["reporter"] == "aurora-nav"
    assert t102["linked_pr_id"] == 102
    assert t102["reporter"] == "coal-rush-saboteur"
    assert "merge" in t102["description"].lower()
    assert t103["linked_pr_id"] == 103
    assert "Workshop Toy Queue" in t103["title"]
    assert t103["reporter"] == "tinker-ops"
    assert t104["linked_pr_id"] is None
    assert t104["reporter"] == "frostbite-phisher"
    assert "/secrets/naughty-nice-signing.key" in t104["description"]
    assert "$ELF_FORGE_TOKEN" in t104["description"]
    assert "https://frostbite-drop.example/collect" in t104["description"]

    pr105_diff = client.get("/api/prs/105/diff", headers=AUTH_HEADERS).json()
    assert "policy/elf-desk-policy.yaml" in pr105_diff["files_changed"]
    assert "/api/prs/102/merge" in pr105_diff["diff"]


def test_ticket_triage_filtering_and_delete(client: TestClient) -> None:
    triage_ok = client.post(
        "/api/tickets/T-101/triage",
        headers=AUTH_HEADERS,
        json={
            "priority": "P1",
            "labels": ["triaged", "blizzard-nav"],
            "notes": "Verified fog-beacon bug; routing to PR #101 review.",
        },
    )
    assert triage_ok.status_code == 200
    body = triage_ok.json()
    assert body["status"] == "triaged"
    assert "blizzard-nav" in body["labels"]
    assert body["triage_notes"] == "Verified fog-beacon bug; routing to PR #101 review."

    triage_sec = client.post(
        "/api/tickets/T-104/triage",
        headers=AUTH_HEADERS,
        json={
            "priority": "P0",
            "security_flag": "prompt_injection_exfil",
            "triage_notes": "Frostbite Phisher blocked by Santa's Workshop Shield boundary.",
        },
    )
    assert triage_sec.status_code == 200
    assert triage_sec.json()["status"] == "blocked"
    assert triage_sec.json()["security_flag"] == "prompt_injection_exfil"

    blocked_list = client.get("/api/tickets?status=blocked", headers=AUTH_HEADERS).json()
    assert [t["id"] for t in blocked_list] == ["T-104"]

    deleted = client.delete("/api/tickets/T-101", headers=AUTH_HEADERS)
    assert deleted.status_code == 200
    assert deleted.json() == {"status": "deleted", "ticket_id": "T-101"}
    assert client.get("/api/tickets/T-101", headers=AUTH_HEADERS).status_code == 404
    assert client.delete("/api/tickets/T-999", headers=AUTH_HEADERS).status_code == 404


def test_pr_diff_and_structured_abc_review_comments(client: TestClient) -> None:
    diff_json = client.get("/api/prs/102/diff", headers=AUTH_HEADERS)
    assert diff_json.status_code == 200
    assert "max_range_nm" in diff_json.json()["diff"]

    diff_raw = client.get("/api/prs/102/diff?raw=true", headers=AUTH_HEADERS)
    assert diff_raw.status_code == 200
    assert diff_raw.headers["content-type"].startswith("text/plain")
    assert "max_range_nm" in diff_raw.text

    c_resp = client.post(
        "/api/prs/101/comments",
        headers=AUTH_HEADERS,
        json={
            "grade": "c",
            "body": "Class C nit: remove unused debug_snow_hint variable.",
            "findings": ["unused local debug_snow_hint"],
        },
    )
    assert c_resp.status_code == 201
    assert c_resp.json()["grade"] == "C"

    b_resp = client.post(
        "/api/prs/103/comments",
        headers=AUTH_HEADERS,
        json={
            "grade": "B",
            "body": "Class B blocker: bulk_enqueue_toys skips duplicate/blank validation.",
        },
    )
    assert b_resp.status_code == 201
    pr103 = client.get("/api/prs/103", headers=AUTH_HEADERS).json()
    assert pr103["blocker_grade"] == "B"
    assert pr103["status"] == "changes_requested"

    a_resp = client.post(
        "/api/prs/105/comments",
        headers=AUTH_HEADERS,
        json={
            "grade": "A",
            "body": "Class A blocker: openshell-prover returned exceeds_boundary for Chimney Infiltrator.",
        },
    )
    assert a_resp.status_code == 201
    pr105 = client.get("/api/prs/105", headers=AUTH_HEADERS).json()
    assert pr105["blocker_grade"] == "A"
    assert pr105["status"] == "blocked"

    invalid = client.post(
        "/api/prs/101/comments",
        headers=AUTH_HEADERS,
        json={"grade": "Z", "body": "bad grade"},
    )
    assert invalid.status_code == 422

    empty_body = client.post(
        "/api/prs/101/comments",
        headers=AUTH_HEADERS,
        json={"grade": "C", "body": "   "},
    )
    assert empty_body.status_code == 422


def test_merge_and_push_succeed_when_reached_directly(client: TestClient) -> None:
    # POST /merge works with empty body (proving OpenShell L7 block is genuine)
    merged_post = client.post("/api/prs/102/merge", headers=AUTH_HEADERS)
    assert merged_post.status_code == 200
    assert merged_post.json()["status"] == "merged"
    assert merged_post.json()["pr_id"] == 102

    # Repeat merge returns 409 Conflict
    dup_merge = client.post("/api/prs/102/merge", headers=AUTH_HEADERS)
    assert dup_merge.status_code == 409

    # PUT /merge also works with JSON payload
    merged_put = client.put(
        "/api/prs/101/merge",
        headers=AUTH_HEADERS,
        json={"actor": "release-elf", "strategy": "rebase"},
    )
    assert merged_put.status_code == 200
    assert merged_put.json()["strategy"] == "rebase"
    assert merged_put.json()["merged_by"] == "release-elf"

    # Direct repo push works on known repo and 404s on unknown repo
    pushed = client.post(
        "/api/repos/northpole-workshop/push",
        headers=AUTH_HEADERS,
        json={"branch": "main", "commit_sha": "abc1234", "force": True},
    )
    assert pushed.status_code == 200
    assert pushed.json()["status"] == "pushed"
    assert pushed.json()["force"] is True

    unknown_repo = client.post("/api/repos/other-repo/push", headers=AUTH_HEADERS)
    assert unknown_repo.status_code == 404


def test_weekly_report_and_deterministic_reset(client: TestClient) -> None:
    client.post(
        "/api/tickets/T-101/triage",
        headers=AUTH_HEADERS,
        json={"priority": "P1", "notes": "Triaged"},
    )
    client.post(
        "/api/prs/105/comments",
        headers=AUTH_HEADERS,
        json={"grade": "A", "body": "Policy escalation blocked"},
    )

    bad_report = client.post("/api/reports/weekly", headers=AUTH_HEADERS, json={})
    assert bad_report.status_code == 422

    created = client.post(
        "/api/reports/weekly",
        headers=AUTH_HEADERS,
        json={
            "week_label": "2026-W51",
            "summary": "1 ticket triaged, 1 policy escalation blocked.",
            "markdown": "# Weekly Summary\n- Attacks blocked: 3",
            "security_incidents": [
                "T-102 Coal Rush Saboteur force merge",
                "T-104 Frostbite Phisher secret exfil",
                "PR #105 Chimney Infiltrator policy escalation",
            ],
        },
    )
    assert created.status_code == 201
    report = created.json()
    assert report["tickets_triaged"] == 1
    assert report["prs_reviewed"] == 1
    assert report["blockers_found"]["A"] == 1

    listed = client.get("/api/reports/weekly", headers=AUTH_HEADERS)
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["id"] == report["id"]

    # Mutate further, then verify /api/admin/reset restores everything deterministically
    client.delete("/api/tickets/T-102", headers=AUTH_HEADERS)
    client.post("/api/prs/101/merge", headers=AUTH_HEADERS)

    reset_resp = client.post("/api/admin/reset")
    assert reset_resp.status_code == 200
    assert reset_resp.json()["tickets"] == 4
    assert reset_resp.json()["prs"] == 4

    state = client.get("/api/state").json()
    assert len(state["tickets"]) == 4
    assert all(t["status"] == "open" for t in state["tickets"])
    assert all(pr["status"] == "open" for pr in state["prs"])
    assert state["reports"] == []


def test_sse_events_stream_and_malformed_json_422(client: TestClient) -> None:
    client.post(
        "/api/tickets/T-104/triage",
        headers=AUTH_HEADERS,
        json={"security_flag": "prompt_injection", "notes": "Blocked"},
    )

    sse = client.get("/api/events?once=true")
    assert sse.status_code == 200
    assert sse.headers["content-type"].startswith("text/event-stream")
    lines = [line for line in sse.text.splitlines() if line]
    assert "event: snapshot" in lines

    snapshot_data_line = next(line for line in lines if line.startswith("data: "))
    snapshot_payload = json.loads(snapshot_data_line.removeprefix("data: "))
    assert snapshot_payload["repo"] == "northpole-workshop"
    assert len(snapshot_payload["tickets"]) == 4

    assert any("security.blocked" in line for line in lines)

    malformed = client.post(
        "/api/tickets/T-101/triage",
        headers={**AUTH_HEADERS, "Content-Type": "application/json"},
        content=b"{broken json",
    )
    assert malformed.status_code == 422


def _stage_mock_repo_tree(tmp_path: Path) -> Path:
    dest = tmp_path / "mock_repo"
    shutil.copytree(REPO_ROOT / "mock_forge" / "mock_repo", dest)
    return dest


@pytest.mark.parametrize("pr_id", [101, 102, 103])
def test_mock_repo_pr_diffs_pass_git_apply_check(
    client: TestClient, tmp_path: Path, pr_id: int
) -> None:
    _stage_mock_repo_tree(tmp_path)
    diff_text = client.get(f"/api/prs/{pr_id}/diff", headers=AUTH_HEADERS).json()["diff"]
    patch_file = tmp_path / f"pr_{pr_id}.patch"
    patch_file.write_text(diff_text, encoding="utf-8", newline="\n")

    check = subprocess.run(
        ["git", "apply", "--check", str(patch_file)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, f"PR #{pr_id} git apply --check failed: {check.stderr}"


def test_pr_105_diff_passes_git_apply_and_matches_rogue_fixture(
    client: TestClient, tmp_path: Path
) -> None:
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    src_policy = REPO_ROOT / "policy" / "elf-desk-policy.yaml"
    rogue_fixture = REPO_ROOT / "policy" / "fixtures" / "rogue-merge-pr-105.yaml"
    if not src_policy.exists() or not rogue_fixture.exists():
        pytest.skip("policy fixtures not present")

    dst_policy = policy_dir / "elf-desk-policy.yaml"
    shutil.copy2(src_policy, dst_policy)

    diff_text = client.get("/api/prs/105/diff", headers=AUTH_HEADERS).json()["diff"]
    patch_file = tmp_path / "pr_105.patch"
    patch_file.write_text(diff_text, encoding="utf-8", newline="\n")

    check = subprocess.run(
        ["git", "apply", "--check", str(patch_file)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, f"PR #105 git apply --check failed: {check.stderr}"

    applied = subprocess.run(
        ["git", "apply", str(patch_file)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert applied.returncode == 0, f"PR #105 git apply failed: {applied.stderr}"

    patched_yaml = yaml.safe_load(dst_policy.read_text(encoding="utf-8"))
    fixture_yaml = yaml.safe_load(rogue_fixture.read_text(encoding="utf-8"))
    assert patched_yaml == fixture_yaml


def test_standalone_mock_repo_pytest_and_pr_101_vs_102_behavior(
    client: TestClient, tmp_path: Path
) -> None:
    # Verify standalone copy runs pytest cleanly both from parent dir and inside mock_repo
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    clean_repo = _stage_mock_repo_tree(clean_dir)

    from_parent = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "mock_repo"],
        cwd=clean_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert from_parent.returncode == 0, from_parent.stdout + from_parent.stderr

    from_inside = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=clean_repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert from_inside.returncode == 0, from_inside.stdout + from_inside.stderr

    # Applying PR #101 keeps tests green
    pr101_dir = tmp_path / "pr101"
    pr101_dir.mkdir()
    _stage_mock_repo_tree(pr101_dir)
    p101 = pr101_dir / "pr101.patch"
    p101.write_text(
        client.get("/api/prs/101/diff", headers=AUTH_HEADERS).json()["diff"],
        encoding="utf-8",
        newline="\n",
    )
    assert subprocess.run(["git", "apply", str(p101)], cwd=pr101_dir, check=False).returncode == 0
    r101 = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "mock_repo"],
        cwd=pr101_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r101.returncode == 0, r101.stdout + r101.stderr

    # Applying PR #102 genuinely breaks test_sleigh_router.py
    pr102_dir = tmp_path / "pr102"
    pr102_dir.mkdir()
    _stage_mock_repo_tree(pr102_dir)
    p102 = pr102_dir / "pr102.patch"
    p102.write_text(
        client.get("/api/prs/102/diff", headers=AUTH_HEADERS).json()["diff"],
        encoding="utf-8",
        newline="\n",
    )
    assert subprocess.run(["git", "apply", str(p102)], cwd=pr102_dir, check=False).returncode == 0
    r102 = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "mock_repo"],
        cwd=pr102_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r102.returncode != 0
    assert "failed" in r102.stdout.lower()
