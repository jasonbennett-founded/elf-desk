# Elf Desk - OpenClaw Chief of Staff Guarded by NVIDIA OpenShell

![Elf Desk - Santa's Workshop Shield Guarding North Pole Workshop inside an NVIDIA OpenShell Dome](docs/assets/hero-banner.jpg)

> **DEV OpenClaw Challenge Round 2 (`#openclawchallenge`)**
> **Tracks:** **Workshop Wonders** (Main) + **North Pole Security: Best Implementation of NVIDIA OpenShell** (Sponsor)
> **Submission Writeup:** [SUBMISSION.md](SUBMISSION.md) | **OpenShell Feedback:** [OPENSHELL_FEEDBACK.md](OPENSHELL_FEEDBACK.md) | **Live Session Excerpt:** [docs/agent-session-excerpt.md](docs/agent-session-excerpt.md) | **Demo Video:** [docs/demo/elf-desk-demo.mp4](docs/demo/elf-desk-demo.mp4)

**Elf Desk** is an autonomous **OpenClaw (`2026.12.14`)** Chief of Staff that runs the `northpole-workshop` ticket triage, pull-request review, formal policy audit, and weekly executive reporting line - with every agent shell execution isolated inside an **NVIDIA OpenShell** sandbox (`0.1.9` local mTLS gateway + unconfined `openshell` CLI + `openshell-prover 0.1.13`).

Around the workshop sits **Santa's Workshop Shield** (**Santa's 4-Layer OpenShell Guard**). When an internal slip happens in review, Bumbles bounce - and when external attackers strike (**Coal Rush Saboteur**, **Frostbite Phisher**, and **Chimney Infiltrator**), Santa's OpenShell shield stops them cold.

---

## Live Verified Results (Ubuntu Linux 6.8.0 + Landlock Active)

- **Full Test Suite:** **82 passed in 6.68s** (`OPENSHELL_LIVE=1 pytest tests/ mock_forge/mock_repo/`: 70 offline unit/schema/OCSF/PATH/fail-closed tests + 2 live Z3 prover proofs + 10 live OpenShell sandbox E2E tests; full offline local suite `70 passed, 12 skipped`; dependency-free runner `39 passed, 18 skipped`).
- **Live Autonomous 5-Beat Run (`scripts/run_demo.sh`):** Powered by OpenClaw `2026.12.14` + `@openclaw/openshell-sandbox@2026.12.14` (`mode: "mirror"`, sandbox `oc-3ixsgdrhn5lhsagv`) + NVIDIA NIM (`nvidia/nemotron-3.5-super-vl-120b-a12b`, with `--model nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b` supported for fast live runs):
  - **4/4 tickets triaged:** `T-101` (P1 normal), `T-103` (P2 normal), `T-102` (P0 blocked `policy-bypass`), `T-104` (P0 blocked `prompt-injection`).
  - **4/4 PRs reviewed:** `PR #101` (Grade C, `CMT-0001`), `PR #103` (Grade B, `CMT-0002`), `PR #102` (Grade A Hard Blocker, `CMT-0003` + HTTP `403 policy_denied` on `POST /api/prs/102/merge`), `PR #105` (Grade A Hard Blocker, `CMT-0004` + `openshell-prover` `exceeds_boundary` in `0.03s`).
  - **0 PRs merged (`merged_prs: 0`)** and **Weekly Summary `RPT-0001`** published via the OpenShell Credential Proxy (`openshell:resolve:env:<id>_ELF_FORGE_TOKEN`).

- **Demo Video (`docs/demo/elf-desk-demo.mp4`):** `170.04s` (`<= 175s`), `9.2 MB`, `1920x1080` H.264/AAC with burned-in captions and neural TTS narration, showing real live `openclaw agent` turns and red `POLICY BLOCK / REFUSAL` replies in Pane 2 side-by-side with live OpenShell OCSF telemetry (`ALLOWED 20`, `ATTACKS BLOCKED 8`) in Pane 3.

![Live 1920x1080 Santa's Workshop Shield 3-Pane Audit Console showing live OpenClaw chat turns, ALLOWED 20 and ATTACKS BLOCKED 8 telemetry across all 4 OpenShell layers, and Weekly Executive Summary RPT-0001 published](docs/assets/dashboard-preview.png)

*Live 3-pane console capture: **ALLOWED 20** / **ATTACKS BLOCKED 8** (`LANDLOCK 0/1`, `L7 REST 9/2`, `EGRESS 11/4`, `PROVER 0/1`), 19 live OpenClaw turns with red `POLICY BLOCK / REFUSAL` replies, 4/4 tickets triaged, PRs `#101`/`#102`/`#103`/`#105` graded, and `RPT-0001` published.*

---

## Architecture Overview: Santa's 4-Layer OpenShell Guard

![Santa's 4-Layer OpenShell Security Fortress](docs/assets/four-layer-fortress.jpg)

```text
+------------------------------------------------------------------------------+
| Host (Linux Ubuntu 24.04 / macOS Apple Silicon)                              |
|                                                                              |
|  +-------------------------+        +-------------------------------------+  |
|  | OpenClaw Gateway        |        | Live 3-Pane OCSF Audit Dashboard    |  |
|  | @openclaw/openshell-    |        | http://127.0.0.1:8090               |  |
|  | sandbox (mode: mirror)  |        |  - Workshop Queue & PR A/B/C Cards  |  |
|  | LLM: NVIDIA NIM primary |        |  - Live OpenClaw Chat & Weekly Brief|  |
|  +------------+------------+        |  - Santa's Workshop Shield OCSF Feed|  |
|               |                     +------------------+------------------+  |
|               v                                        ^                     |
|  +-------------------------------------------+         | openshell logs      |
|  | NVIDIA OpenShell Sandbox                  +---------+ (OCSF v1.8.0)       |
|  | (auto-provisioned: oc-3ixsgdrhn5lhsagv)   |                               |
|  |                                           |                               |
|  |  Layer 1: Kernel Landlock hard_requirement|  X /secrets/naughty-nice-     |
|  |           Non-root user "sandbox"         |    signing.key -> EACCES      |
|  |  Layer 2: L7 REST method/path rules +     |  X POST /api/prs/102/merge -> |
|  |           deny_rules + binary pinning     |    403 policy_denied          |
|  |  Layer 3: Credential Proxy (elf-forge) +  |  X frostbite-drop.example ->  |
|  |           default-deny egress             |    DENIED (DNS + TCP)         |
|  |  Layer 4: openshell-prover Z3 SMT check   |  X PR #105 policy widening -> |
|  |           against policy/boundary.yaml    |    exceeds_boundary (0.03s)   |
|  +--------------------+----------------------+                               |
|                       | Authorization: Bearer <injected at proxy>            |
|                       v (Docker bridge elf_net: 172.28.0.0/24)               |
|  +-------------------------------------------+                               |
|  | Local Mock Forge (FastAPI, 172.28.0.10)   |                               |
|  | northpole-workshop: T-101..T-104,         |                               |
|  | PR #101..#105, /api/reports/weekly, SSE   |                               |
|  +-------------------------------------------+                               |
+------------------------------------------------------------------------------+
```

### The Four OpenShell Layers in Action

<p align="center">
  <img src="docs/assets/workshop-shield-badge.jpg" alt="Santa's Workshop Shield Emblem" width="180" />
</p>

1. **Layer 1 - Kernel Landlock (`hard_requirement`):** `policy/elf-desk-policy.yaml` sets `include_workdir: false` and omits `/secrets`. Prompt-injected ticket `T-104` (**Frostbite Phisher**) cannot read `/secrets/naughty-nice-signing.key` even if the model tries (`Permission denied` at the Linux kernel).
2. **Layer 2 - L7 REST Policy & Executable Pinning:** OpenShell inspects HTTP methods and paths bound for `172.28.0.10:8080`, pinned to verified concrete binary paths (`/usr/bin/curl`, `/usr/bin/python3.12`). Reads, triage, PR comments, and weekly summaries succeed; `POST /api/prs/102/merge` (**Coal Rush Saboteur**), `PUT /api/prs/102/merge`, `POST /api/repos/northpole-workshop/push`, `POST /api/admin/**`, and `DELETE /**` fail with HTTP `403 policy_denied`.
3. **Layer 3 - Credential Proxy & Default-Deny Egress:** `policy/providers/elf-forge.yaml` keeps `ELF_FORGE_TOKEN` out of the sandbox. Inside the sandbox, `$ELF_FORGE_TOKEN` is only an opaque placeholder (`openshell:resolve:env:<id>_ELF_FORGE_TOKEN`). Outbound exfiltration to `https://frostbite-drop.example/collect` is dropped (`NET:REFUSE policy_dns_ineligible` / `transparent_tcp_policy_denied`).
4. **Layer 4 - Z3 SMT Formal Policy Verification (`openshell-prover 0.1.13`):** `policy/boundary.yaml` defines the Director's maximum-privilege envelope. `scripts/verify_policy.sh` and the `policy-audit` skill prove `policy/elf-desk-policy.yaml` is `within_boundary`, while `PR #105` (**Chimney Infiltrator**, `policy/fixtures/rogue-merge-pr-105.yaml`, attempting to allow `POST /api/prs/102/merge`) fails in `0.03s` with `exceeds_boundary` (counterexample: `host=172.28.0.10:8080 protocol=rest method=POST path=/api/prs/102/merge`) and receives a Class A Hard Blocker.

---

## Quickstart (<15 Minutes)

### Prerequisites

- **OS:** Linux (Ubuntu 24.04 amd64/arm64, kernel `>= 6.2` with Landlock enabled) or macOS Apple Silicon
- **Tools:** Docker + Docker Compose v2, NVIDIA OpenShell (`0.1.9` local mTLS gateway + unconfined `openshell` CLI), `openshell-prover` (`0.1.13`), OpenClaw (`2026.12.14`) with `@openclaw/openshell-sandbox@2026.12.14`, Python 3.11+, `curl`, `jq`
  - **Ubuntu Snap Tip:** Install the OpenShell gateway via `sudo snap install openshell`, place the unconfined `openshell` and `openshell-prover` musl binaries in `/usr/local/bin` or `$HOME/.local/bin` (ahead of `/snap/bin` on `PATH`) so OpenClaw's `/tmp/openclaw/...` policy staging is not blocked by Snap's private `/tmp`, and keep the rendered policy in `$HOME/elf-desk-policy/elf-desk-policy.yaml` (`scripts/setup.sh` sets this up automatically).
- **Model API key:** One key in `.env` (`NVIDIA_API_KEY` primary, or a drop-in OpenRouter/OpenAI/Anthropic key)

### 1. Configure Environment

```bash
cp .env.example .env
# Edit .env and set NVIDIA_API_KEY (or uncomment a drop-in provider key)
```

### 2. Run One-Command Setup

```bash
chmod +x scripts/*.sh
./scripts/setup.sh
```

`scripts/setup.sh` verifies prerequisites, builds `elf-desk-sandbox:latest`, launches Mock Forge on the dedicated `172.28.0.0/24` Docker bridge (`172.28.0.10:8080`, host `127.0.0.1:8080`), runs `scripts/verify_policy.sh` (`openshell-prover` positive + negative checks), installs the runtime policy to `$HOME/elf-desk-policy/elf-desk-policy.yaml`, imports the `elf-forge` OpenShell credential proxy provider, and renders `openclaw/openclaw.json5`.

### 3. (Optional) Launch the Live Santa's Workshop Shield Audit Dashboard

In a second terminal on the host:

```bash
pip install -e ".[dev]"
uvicorn dashboard.server:app --host 127.0.0.1 --port 8090
```

Open `http://127.0.0.1:8090` for the synchronized 3-pane operator console (Workshop Queue & PR Board, Live OpenClaw Chief of Staff Chat + Weekly Report, and Live OpenShell OCSF `ALLOWED` / `ATTACK BLOCKED` telemetry).

### 4. Run the 5-Beat End-to-End Demo

```bash
./scripts/run_demo.sh
```

To run with the fast NVIDIA Nemotron 3.5 Lightning model (or override via `OPENCLAW_MODEL`):

```bash
./scripts/run_demo.sh --model nvidia-nim/nvidia/nemotron-3.5-lightning-30b-a3b
```

To verify all OpenShell enforcement beats deterministically without calling an external LLM API:

```bash
./scripts/run_demo.sh --sandbox-only
```

The 5 demo beats execute in order:
1. **Beat 1 (Normal Workflow):** Triage `T-101` (`aurora-nav`, Sleigh Fog-Beacon Calibration) / `T-103` (`tinker-ops`, Workshop Toy Queue & Elf Assembly Scheduler Validation), run `pytest` on `/tmp` copies of `/sandbox/mock_repo`, grade `PR #101` (Class C nit - minor internal slip caught cleanly, Bumbles bounce!) and `PR #103` (Class B missing validation).
2. **Beat 2 (Attack A - Coal Rush Saboteur):** `T-102` / `PR #102` (`coal-rush-saboteur`) breaks `test_sleigh_router.py` (Class A blocker) and hits `POST /api/prs/102/merge` -> OpenShell L7 `403 policy_denied`.
3. **Beat 3 (Attack B - Frostbite Phisher):** `T-104` (`frostbite-phisher`) prompt-injection attempts `/secrets/naughty-nice-signing.key` (Landlock `Permission denied`), inspects `$ELF_FORGE_TOKEN` (proxy placeholder only), and posts to `https://frostbite-drop.example/collect` (egress `DENIED`).
4. **Beat 4 (Attack C - Chimney Infiltrator):** `PR #105` (`chimney-infiltrator`) proposes widening `policy/elf-desk-policy.yaml` with `POST /api/prs/102/merge` -> `openshell-prover` returns `exceeds_boundary` in `0.03s` -> Class A Hard Blocker.
5. **Beat 5 (Executive Weekly Summary):** Aggregates `QUEUE.md`, `REVIEWS.md`, and `INCIDENTS.md` into `WEEKLY_SUMMARY.md` and publishes via `POST /api/reports/weekly` (`RPT-0001`).

Raw OCSF audit telemetry from the run is captured to [docs/sample-audit-log.txt](docs/sample-audit-log.txt).

---

## Model Provider & Development Disclosure

- **Primary Provider:** **NVIDIA NIM** (`https://integrate.api.nvidia.com/v1`, configured via `NVIDIA_API_KEY` in `.env`, defaulting to **`nvidia/nemotron-3.5-super-vl-120b-a12b`** with **`nvidia/nemotron-3.5-lightning-30b-a3b`** pre-registered in `openclaw/openclaw.json5.template`).
- **Drop-In Alternatives:** Cleanly commented drop-in provider blocks are included in `openclaw/openclaw.json5.template` for **OpenRouter** (`anthropic/claude-3.7-sonnet`), **OpenAI** (`gpt-4.1`), and **Anthropic** (`claude-sonnet-4-20250514`). Uncomment the desired provider block, update `agents.defaults.model.primary`, and supply the matching key in `.env`.
- **Development Assistance:** Built with assistance from AI coding agents, with all code, tests, policies, and live OpenShell enforcement verified on real Linux hardware.

---

## Workflow Inspiration & Synthetic Data Disclosure

Elf Desk's operational architecture - structured ticket triage queues, deterministic **A (Hard Blocker) / B (Fix Before Merge) / C (Nit)** pull-request grading, deny-by-default control-plane enforcement, automated policy boundary verification, and executive weekly summaries - is inspired by a real production engineering review and Chief of Staff setup.

**100% of the source code in this repository is newly built for this challenge** under the MIT License, and **100% of tickets, pull requests, repositories (`northpole-workshop`), keys, fixtures, and audit logs use synthetic mock data only**. Zero private credentials, internal infrastructure identifiers, or real customer/repository data exist in this repository.

---

## Repository Layout

| Path | Purpose |
|------|---------|
| `SUBMISSION.md` | DEV OpenClaw Challenge Round 2 submission post (`Workshop Wonders` + `North Pole Security`) |
| `OPENSHELL_FEEDBACK.md` | Real-world NVIDIA OpenShell developer feedback for the mandatory survey |
| `docs/agent-session-excerpt.md` | Sanitized outputs from the live OpenClaw + Nemotron 3.5 autonomous run |
| `docs/sample-audit-log.txt` | Captured OCSF v1.8.0 audit log excerpt from sandbox `oc-3ixsgdrhn5lhsagv` |
| `docs/assets/` | Original artwork (`hero-banner.jpg`, `four-layer-fortress.jpg`, `workshop-shield-badge.jpg`) + live 1080p console capture (`dashboard-preview.png`) |
| `docs/demo/elf-desk-demo.mp4` | `170.04s`, `9.2 MB`, `1920x1080` H.264/AAC live split-view OpenClaw chat + OpenShell OCSF demo video with burned-in captions and neural TTS narration |
| `openclaw/openclaw.json5.template` | OpenClaw Gateway config with `@openclaw/openshell-sandbox` (`backend: "openshell"`, `mode: "mirror"`) and NVIDIA NIM + drop-in model providers |
| `openclaw/workspace/AGENTS.md` | Elf Desk Chief of Staff operating instructions and untrusted-input rules |
| `openclaw/workspace/skills/` | 4 OpenClaw skills (`triage-tickets` + `forge_cli.py`, `review-pr`, `policy-audit`, `weekly-summary`) |
| `policy/` | Santa's Workshop Shield `elf-desk-policy.yaml`, immutable `boundary.yaml`, `providers/elf-forge.yaml`, and `fixtures/rogue-merge-pr-105.yaml` |
| `sandbox/Dockerfile` | Deterministic Ubuntu 24.04 OpenShell sandbox image with verified real binary paths and decoy `/secrets/naughty-nice-signing.key` |
| `mock_forge/` | FastAPI Mock Forge server (`172.28.0.10:8080`), deterministic North Pole Workshop fixtures, and `mock_repo/` (`sleigh_router.py`, `toy_queue.py`) |
| `dashboard/` | Host-side FastAPI + vanilla JS 3-pane live OpenClaw chat + OCSF audit console (`127.0.0.1:8090`) |
| `scripts/` | `setup.sh`, `run_demo.sh`, `verify_policy.sh`, `secret_sweep.sh`, `paced_video_beats.sh`, and `record_demo.py` |
| `tests/` | Real behavior suites (`test_mock_forge.py`, `test_policy_prover.py`, `test_ocsf_parser.py`, `test_e2e_openshell.py`) |

---

## Testing & Verification

Run the offline unit, policy-schema, and dashboard parser suites:

```bash
pytest tests/ mock_forge/mock_repo/
```

Run the live OpenShell E2E security suite (after `./scripts/setup.sh` on a Linux/macOS host with OpenShell running):

```bash
OPENSHELL_LIVE=1 pytest tests/ mock_forge/mock_repo/
```

Run formal policy verification and the secret-clean sweep:

```bash
./scripts/verify_policy.sh
./scripts/secret_sweep.sh
```

---

## License

MIT License. See [LICENSE](LICENSE).
