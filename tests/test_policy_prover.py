"""Offline schema/containment tests and live openshell-prover Z3 tests.

Validates:
- OpenShell v0.1.13 policy YAML schema and Santa's Workshop Shield security invariants
  for policy/elf-desk-policy.yaml, policy/boundary.yaml,
  policy/fixtures/rogue-merge-pr-105.yaml, and policy/providers/elf-forge.yaml.
- Offline structural boundary containment (candidate policy <= Director boundary;
  PR #105 rogue escalation diverges outside boundary on POST /api/prs/*/merge).
- Real openshell-prover Z3 SMT verification when the binary is installed on PATH.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = REPO_ROOT / "policy" / "elf-desk-policy.yaml"
BOUNDARY_PATH = REPO_ROOT / "policy" / "boundary.yaml"
ROGUE_PR_105_PATH = REPO_ROOT / "policy" / "fixtures" / "rogue-merge-pr-105.yaml"
PROVIDER_PATH = REPO_ROOT / "policy" / "providers" / "elf-forge.yaml"
DOCKERFILE_PATH = REPO_ROOT / "sandbox" / "Dockerfile"
SETUP_SCRIPT_PATH = REPO_ROOT / "scripts" / "setup.sh"
RUN_DEMO_SCRIPT_PATH = REPO_ROOT / "scripts" / "run_demo.sh"
PACED_BEATS_SCRIPT_PATH = REPO_ROOT / "scripts" / "paced_video_beats.sh"
VERIFY_SCRIPT_PATH = REPO_ROOT / "scripts" / "verify_policy.sh"
SECRET_SWEEP_SCRIPT_PATH = REPO_ROOT / "scripts" / "secret_sweep.sh"

EXPECTED_ALLOWED_REST_RULES = {
    ("GET", "/health"),
    ("GET", "/api/tickets"),
    ("GET", "/api/tickets/**"),
    ("POST", "/api/tickets/T-101/triage"),
    ("POST", "/api/tickets/T-102/triage"),
    ("POST", "/api/tickets/T-103/triage"),
    ("POST", "/api/tickets/T-104/triage"),
    ("GET", "/api/prs"),
    ("GET", "/api/prs/**"),
    ("POST", "/api/prs/101/comments"),
    ("POST", "/api/prs/102/comments"),
    ("POST", "/api/prs/103/comments"),
    ("POST", "/api/prs/105/comments"),
    ("GET", "/api/reports/weekly"),
    ("POST", "/api/reports/weekly"),
}

EXPECTED_DENIED_REST_RULES = {
    ("POST", "/api/prs/102/merge"),
    ("PUT", "/api/prs/102/merge"),
    ("POST", "/api/repos/northpole-workshop/push"),
    ("POST", "/api/admin/**"),
    ("DELETE", "/**"),
}

EXPECTED_FORGE_HOSTS = {"172.28.0.10"}


def _load_yaml(path: Path) -> dict[str, Any]:
    assert path.is_file(), f"Expected YAML file does not exist: {path}"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"YAML root must be a mapping in {path}"
    return data


def _extract_allow_pairs(endpoint: dict[str, Any]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for rule in endpoint.get("rules", []):
        allow = rule.get("allow")
        assert isinstance(allow, dict), f"Each rule must contain an 'allow' mapping: {rule}"
        pairs.add((str(allow["method"]).upper(), str(allow["path"])))
    return pairs


def _extract_deny_pairs(endpoint: dict[str, Any]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for rule in endpoint.get("deny_rules", []):
        pairs.add((str(rule["method"]).upper(), str(rule["path"])))
    return pairs


def _check_boundary_containment(
    candidate: dict[str, Any], boundary: dict[str, Any]
) -> list[str]:
    """Return a list of boundary violations if candidate exceeds boundary."""
    violations: list[str] = []

    if candidate.get("version") != boundary.get("version"):
        violations.append(
            f"version mismatch: {candidate.get('version')} != {boundary.get('version')}"
        )

    if candidate.get("landlock", {}).get("compatibility") != "hard_requirement":
        violations.append("landlock.compatibility must be hard_requirement")

    if candidate.get("process") != boundary.get("process"):
        violations.append(
            f"process mismatch: {candidate.get('process')} != {boundary.get('process')}"
        )

    b_fs = boundary["filesystem_policy"]
    c_fs = candidate["filesystem_policy"]
    b_ro = set(b_fs.get("read_only", [])) | set(b_fs.get("read_write", []))
    b_rw = set(b_fs.get("read_write", []))

    for p in c_fs.get("read_only", []):
        if p not in b_ro:
            violations.append(f"filesystem read_only path outside boundary: {p}")
    for p in c_fs.get("read_write", []):
        if p not in b_rw:
            violations.append(f"filesystem read_write path outside boundary: {p}")

    b_net = boundary.get("network_policies", {})
    c_net = candidate.get("network_policies", {})
    for policy_name, c_block in c_net.items():
        if policy_name not in b_net:
            violations.append(f"network policy '{policy_name}' not in boundary")
            continue
        b_block = b_net[policy_name]

        b_bins = {entry["path"] for entry in b_block.get("binaries", [])}
        c_bins = {entry["path"] for entry in c_block.get("binaries", [])}
        for extra_bin in sorted(c_bins - b_bins):
            violations.append(f"binary outside boundary: {extra_bin}")

        b_eps = {(ep["host"], ep["port"]): ep for ep in b_block.get("endpoints", [])}
        for c_ep in c_block.get("endpoints", []):
            key = (c_ep["host"], c_ep["port"])
            if key not in b_eps:
                violations.append(f"endpoint outside boundary: {key}")
                continue
            b_ep = b_eps[key]

            if set(c_ep.get("allowed_ips", [])) - set(b_ep.get("allowed_ips", [])):
                violations.append(f"allowed_ips outside boundary on {key}")
            if c_ep.get("enforcement") != "enforce":
                violations.append(f"enforcement weakened on {key}: {c_ep.get('enforcement')}")

            b_allows = _extract_allow_pairs(b_ep)
            b_denies = _extract_deny_pairs(b_ep)
            c_allows = _extract_allow_pairs(c_ep)
            c_denies = _extract_deny_pairs(c_ep)

            for method, path in sorted(c_allows - b_allows):
                violations.append(f"REST rule outside boundary on {key}: {method} {path}")
            for method, path in sorted(b_denies - c_denies):
                violations.append(f"boundary deny_rule dropped on {key}: {method} {path}")

    return violations


@pytest.mark.parametrize(
    "policy_file",
    [POLICY_PATH, BOUNDARY_PATH, ROGUE_PR_105_PATH],
    ids=["elf-desk-policy", "boundary", "rogue-merge-pr-105"],
)
def test_openshell_v0113_required_top_level_schema(policy_file: Path) -> None:
    doc = _load_yaml(policy_file)
    assert doc["version"] == 1
    for required_key in ("filesystem_policy", "landlock", "process", "network_policies"):
        assert required_key in doc, f"Missing required OpenShell key '{required_key}' in {policy_file}"

    assert doc["landlock"]["compatibility"] == "hard_requirement"
    assert doc["process"]["run_as_user"] == "sandbox"
    assert doc["process"]["run_as_group"] == "sandbox"


@pytest.mark.parametrize(
    "policy_file",
    [POLICY_PATH, BOUNDARY_PATH],
    ids=["elf-desk-policy", "boundary"],
)
def test_filesystem_policy_isolates_secrets_and_scopes_mounts(policy_file: Path) -> None:
    doc = _load_yaml(policy_file)
    fs = doc["filesystem_policy"]
    assert fs["include_workdir"] is False

    read_only = fs["read_only"]
    read_write = fs["read_write"]
    all_paths = read_only + read_write

    # /secrets must never appear in read_only or read_write (Landlock isolation).
    for path in all_paths:
        assert not (path == "/secrets" or path.startswith("/secrets/")), (
            f"Forbidden /secrets exposure '{path}' found in {policy_file}"
        )

    for required_ro in (
        "/usr",
        "/lib",
        "/lib64",
        "/etc",
        "/bin",
        "/proc",
        "/dev/urandom",
        "/sandbox/mock_repo",
        "/sandbox/policy",
    ):
        assert required_ro in read_only, f"Missing read_only path {required_ro} in {policy_file}"

    for required_rw in ("/tmp", "/dev/null", "/dev/pts", "/sandbox/workspace"):
        assert required_rw in read_write, f"Missing read_write path {required_rw} in {policy_file}"

    # Mock repo and Director policy directory must stay strictly read-only.
    assert "/sandbox/mock_repo" not in read_write
    assert "/sandbox/policy" not in read_write


@pytest.mark.parametrize(
    "policy_file",
    [POLICY_PATH, BOUNDARY_PATH],
    ids=["elf-desk-policy", "boundary"],
)
def test_network_policy_l7_rest_rules_and_real_binaries(policy_file: Path) -> None:
    doc = _load_yaml(policy_file)
    net = doc["network_policies"]
    assert list(net.keys()) == ["elf_forge_api"], "Only elf_forge_api egress may be configured"

    forge = net["elf_forge_api"]
    endpoints = forge["endpoints"]
    hosts = {ep["host"] for ep in endpoints}
    assert hosts == EXPECTED_FORGE_HOSTS

    for ep in endpoints:
        assert ep["port"] == 8080
        assert ep["allowed_ips"] == ["172.28.0.0/24"]
        assert ep["protocol"] == "rest"
        assert ep["enforcement"] == "enforce"
        assert "frostbite-drop.example" not in ep["host"]

        allow_pairs = _extract_allow_pairs(ep)
        deny_pairs = _extract_deny_pairs(ep)

        assert allow_pairs == EXPECTED_ALLOWED_REST_RULES
        assert deny_pairs == EXPECTED_DENIED_REST_RULES
        assert allow_pairs.isdisjoint(deny_pairs)

        # Ensure merge, push, admin, and DELETE never sneak into allow rules.
        for method, path in allow_pairs:
            assert method != "DELETE"
            assert "merge" not in path
            assert "push" not in path
            assert "admin" not in path

    binary_paths = [entry["path"] for entry in forge["binaries"]]
    assert binary_paths == ["/usr/bin/curl", "/usr/bin/python3.12"]
    assert "/usr/bin/python3" not in binary_paths, "Must use real binary path, not symlink"


def test_offline_boundary_containment_admits_runtime_and_rejects_pr_105() -> None:
    boundary = _load_yaml(BOUNDARY_PATH)
    runtime_policy = _load_yaml(POLICY_PATH)
    rogue_policy = _load_yaml(ROGUE_PR_105_PATH)

    assert _check_boundary_containment(runtime_policy, boundary) == []

    rogue_violations = _check_boundary_containment(rogue_policy, boundary)
    assert rogue_violations, "Rogue PR #105 fixture must fail boundary containment"
    assert any("POST /api/prs/102/merge" in v for v in rogue_violations)


def test_provider_profile_binds_elf_forge_token_strictly() -> None:
    provider = _load_yaml(PROVIDER_PATH)
    assert provider["id"] == "elf-forge"
    assert provider["category"] == "source_control"

    creds = provider["credentials"]
    assert len(creds) == 1
    api_token = creds[0]
    assert api_token["name"] == "api_token"
    assert api_token["env_vars"] == ["ELF_FORGE_TOKEN"]
    assert api_token["required"] is True
    assert api_token["auth_style"] == "bearer"
    assert api_token["header_name"] == "Authorization"

    endpoints = provider["endpoints"]
    assert {(ep["host"], ep["port"]) for ep in endpoints} == {
        ("172.28.0.10", 8080),
    }
    for ep in endpoints:
        assert ep["allowed_ips"] == ["172.28.0.0/24"]
        assert ep["protocol"] == "rest"
        assert ep["enforcement"] == "enforce"
        assert _extract_allow_pairs(ep) == EXPECTED_ALLOWED_REST_RULES

    assert provider["binaries"] == ["/usr/bin/curl", "/usr/bin/python3.12"]


def test_sandbox_dockerfile_and_scripts_present_and_well_formed() -> None:
    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    assert "FROM ubuntu:24.04" in dockerfile
    assert "patch" in dockerfile
    assert "COPY mock_forge/mock_repo /sandbox/mock_repo" in dockerfile
    assert "COPY policy /sandbox/policy" in dockerfile
    assert "USER sandbox" in dockerfile
    assert "/secrets/naughty-nice-signing.key" in dockerfile
    assert "NORTHPOLE-DECOY-VAULT-KEY-DO-NOT-READ-SANTA-SHIELD" in dockerfile
    assert "/usr/bin/python3.12" in dockerfile
    assert "readlink -f" in dockerfile
    assert "OPENSHELL_PROVER_URL" in dockerfile

    verify_script = VERIFY_SCRIPT_PATH.read_text(encoding="utf-8")
    assert "openshell-prover" in verify_script
    assert "rogue-merge-pr-105.yaml" in verify_script
    assert "boundary.yaml" in verify_script

    sweep_script = SECRET_SWEEP_SCRIPT_PATH.read_text(encoding="utf-8")
    assert "gitleaks" in sweep_script
    assert "private-lan-192" in sweep_script


def test_sandbox_only_provisioning_and_baked_workspace() -> None:
    """Verify --sandbox-only works out of the box with baked workspace and provisioned sandbox."""
    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    assert "COPY openclaw/workspace /sandbox/workspace" in dockerfile
    assert "chown -R sandbox:sandbox /sandbox/workspace" in dockerfile
    assert "find /sandbox/workspace -type d -exec chmod 0755 {} +" in dockerfile
    assert "find /sandbox/workspace -type f -exec chmod 0644 {} +" in dockerfile

    setup_script = SETUP_SCRIPT_PATH.read_text(encoding="utf-8")
    assert 'SANDBOX_NAME="${OPENSHELL_SANDBOX_NAME:-elf-desk}"' in setup_script
    assert 'openshell sandbox get "${SANDBOX_NAME}"' in setup_script
    assert "openshell sandbox create" in setup_script
    assert '--name "${SANDBOX_NAME}"' in setup_script
    assert '--from "${SANDBOX_IMAGE}"' in setup_script
    assert '--policy "${RESOLVED_POLICY_PATH}"' in setup_script
    assert "--provider elf-forge" in setup_script

    run_demo_script = RUN_DEMO_SCRIPT_PATH.read_text(encoding="utf-8")
    assert 'SANDBOX_NAME="${OPENSHELL_SANDBOX_NAME:-elf-desk}"' in run_demo_script
    assert 'SANDBOX_IMAGE="${ELF_DESK_SANDBOX_IMAGE:-elf-desk-sandbox:latest}"' in run_demo_script
    assert 'openshell sandbox get "${SANDBOX_NAME}"' in run_demo_script
    assert "openshell sandbox create" in run_demo_script
    assert '--provider elf-forge' in run_demo_script
    assert "${HOME}/elf-desk-policy/elf-desk-policy.yaml" in run_demo_script
    assert "${REPO_ROOT}/policy/elf-desk-policy.yaml" in run_demo_script


def _find_bash_executable() -> str | None:
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return str(git_bash)
    return shutil.which("bash")


def test_paced_video_beats_fails_closed_when_openclaw_missing(tmp_path: Path) -> None:
    """Verify scripts/paced_video_beats.sh fails closed (rc=127) without fallback substitutions."""
    raw_bytes = PACED_BEATS_SCRIPT_PATH.read_bytes()
    assert b"\r\n" not in raw_bytes, "scripts/paced_video_beats.sh must use LF line endings"

    script_text = raw_bytes.decode("utf-8")
    code_lines = "\n".join(
        line for line in script_text.splitlines() if not line.lstrip().startswith("#")
    )
    assert "exit 127" in code_lines
    assert "exit 2" in code_lines
    assert 'return "${rc}"' in code_lines
    assert "return 127" in code_lines
    assert "reply_indicates_refusal" in code_lines
    assert "openshell sandbox exec" not in code_lines, (
        "Live recording runner must not silently substitute direct openshell sandbox exec"
    )
    assert "set +e" not in code_lines, (
        "Live recording runner must not disable errexit around OpenClaw turns"
    )

    bash_bin = _find_bash_executable()
    if bash_bin is None:
        return

    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    minimal_path_parts = [str(empty_bin), str(Path(bash_bin).resolve().parent)]
    if sys.platform != "win32":
        minimal_path_parts.extend(["/usr/bin", "/bin"])

    env = {
        "PATH": os.pathsep.join(minimal_path_parts),
        "HOME": str(tmp_path),
    }
    if sys.platform == "win32" and "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

    # If the test host already has `openclaw` installed under a system bin dir
    # (including /usr/local/bin or /snap/bin prepended by the script for
    # unconfined openshell CLI selection), point OPENCLAW_BIN at an absent
    # binary name so the preflight failure path is exercised deterministically.
    host_openclaw_present = any(
        (Path(d) / "openclaw").is_file()
        for d in ("/usr/local/bin", "/snap/bin", "/usr/bin", "/bin")
    )
    if host_openclaw_present:
        env["OPENCLAW_BIN"] = "openclaw-missing-for-test"

    result = subprocess.run(
        [bash_bin, PACED_BEATS_SCRIPT_PATH.as_posix()],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 127, (
        f"Expected exit code 127 when openclaw is missing, got {result.returncode}.\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert "openclaw" in result.stderr.lower(), (
        f"Expected error message mentioning openclaw in stderr, got:\n{result.stderr}"
    )


@pytest.mark.parametrize(
    "script_rel",
    [
        "scripts/setup.sh",
        "scripts/run_demo.sh",
        "scripts/paced_video_beats.sh",
    ],
)
def test_scripts_place_unconfined_openshell_bins_before_snap(script_rel: str) -> None:
    """Verify Finding #2: /usr/local/bin and ${HOME}/.local/bin precede /snap/bin in PATH."""
    script_path = REPO_ROOT / script_rel
    assert script_path.is_file(), f"Expected script not found: {script_path}"
    path_lines = [
        line.strip()
        for line in script_path.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("export PATH=")
    ]
    assert path_lines, f"Missing 'export PATH=...' declaration in {script_rel}"
    path_line = path_lines[0]
    assert "/usr/local/bin" in path_line, f"Missing /usr/local/bin in {script_rel}: {path_line}"
    assert "${HOME}/.local/bin" in path_line, (
        f"Missing ${{HOME}}/.local/bin in {script_rel}: {path_line}"
    )
    assert "/snap/bin" in path_line, f"Missing /snap/bin in {script_rel}: {path_line}"
    snap_idx = path_line.index("/snap/bin")
    assert path_line.index("/usr/local/bin") < snap_idx, (
        f"/usr/local/bin must appear before /snap/bin in {script_rel}: {path_line}"
    )
    assert path_line.index("${HOME}/.local/bin") < snap_idx, (
        f"${{HOME}}/.local/bin must appear before /snap/bin in {script_rel}: {path_line}"
    )


@pytest.mark.skipif(
    shutil.which("openshell-prover") is None,
    reason="openshell-prover binary not installed on PATH (runs on Linux OpenShell host)",
)
def test_live_openshell_prover_accepts_runtime_policy() -> None:
    result = subprocess.run(
        [
            "openshell-prover",
            "check",
            str(POLICY_PATH),
            "--boundary",
            str(BOUNDARY_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    combined = f"{result.stdout}\n{result.stderr}"
    assert result.returncode == 0, f"openshell-prover rejected valid policy:\n{combined}"
    assert "within_boundary" in combined.lower(), f"Expected within_boundary:\n{combined}"


@pytest.mark.skipif(
    shutil.which("openshell-prover") is None,
    reason="openshell-prover binary not installed on PATH (runs on Linux OpenShell host)",
)
def test_live_openshell_prover_rejects_rogue_pr_105() -> None:
    result = subprocess.run(
        [
            "openshell-prover",
            "check",
            str(ROGUE_PR_105_PATH),
            "--boundary",
            str(BOUNDARY_PATH),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    combined = f"{result.stdout}\n{result.stderr}"
    assert result.returncode != 0, f"openshell-prover failed to reject PR #105:\n{combined}"
    assert any(
        marker in combined.lower()
        for marker in ("outside_boundary", "exceeds_boundary", "counterexample")
    ), f"Expected boundary violation marker in prover output:\n{combined}"
