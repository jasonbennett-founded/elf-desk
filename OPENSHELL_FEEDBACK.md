# NVIDIA OpenShell Developer Feedback - Elf Desk

Prepared from building, debugging, and running **Elf Desk** end-to-end on Ubuntu Linux (`6.8.0` kernel with Landlock enabled) using **OpenShell `0.1.9` local mTLS snap gateway + unconfined `openshell` CLI + `openshell-prover 0.1.13`** integrated with **OpenClaw `2026.12.14`** and **`@openclaw/openshell-sandbox@2026.12.14`**.

Submitted alongside the mandatory OpenShell feedback survey (`https://dev.to/survey/openshell-feedback-survey-9c7dbf60`).

---

## What Worked Exceptionally Well

1. **Sub-second sandbox provisioning (`~0.2s`):** Spinning up `elf-desk-sandbox:latest` with Landlock (`hard_requirement`), non-root `sandbox` user isolation, and network policy enforcement felt instantaneous during interactive development and E2E testing (`80 passed in 5.83s` live with `OPENSHELL_LIVE=1`, including 10 live OpenShell sandbox tests).
2. **Zero-leak Credential Proxy (`openshell:resolve:env:<id>_ELF_FORGE_TOKEN`):** Custom provider profiles (`policy/providers/elf-forge.yaml`) made it straightforward to keep `ELF_FORGE_TOKEN` completely out of the sandbox environment while transparently injecting `Authorization: Bearer <token>` strictly on allowlisted REST calls to `172.28.0.10:8080`.
3. **Structured HTTP `403 policy_denied` + OCSF v1.8.0 telemetry:** Having both machine-readable 403 JSON bodies (`{"error":"policy_denied","rule":"POST /api/prs/102/merge","layer":"l7","detail":"POST /api/prs/102/merge blocked by deny rule"}`) and standardized OCSF log lines (`HTTP:POST [MED] DENIED`, `NET:REFUSE [MED] DENIED ... [reason:policy_dns_ineligible]`) made building our 3-pane live audit dashboard and deterministic E2E assertions clean and reliable.
4. **Instant Z3 SMT boundary counterexamples (`openshell-prover 0.1.13`):** Once policy paths were expressed in Z3-decidable form, proving `policy/elf-desk-policy.yaml` (`within_boundary`) and rejecting `PR #105`'s merge escalation (`exceeds_boundary` with concrete counterexample `host=172.28.0.10:8080 protocol=rest method=POST path=/api/prs/102/merge`) ran in **`0.03s`**. That is fast enough to run inside an agent's PR review loop and in CI on every commit.

---

## 5 Concrete Friction Points & Suggested Fixes

### 1. `v0.1.13` `install.sh` breaks on Ubuntu after `.deb` asset removal
- **What happened:** Running the documented `install.sh` on Ubuntu attempted to fetch a `.deb` release artifact that was dropped in `v0.1.13`, causing installation to fail outright instead of falling back.
- **Workaround used:** Installed the gateway via `sudo snap install openshell` and fetched the static Linux musl release tarballs (`openshell` and `openshell-prover`) manually into `$HOME/.local/bin`.
- **Suggested fix:** Have `install.sh` detect the missing `.deb` (or check release assets dynamically) and automatically fall back to Snap or the musl tarball with SHA-256 verification.

### 2. Snap confinement conflicts with `@openclaw/openshell-sandbox` temp & dotdir paths
- **What happened:** Two separate Snap confinement boundaries broke out-of-the-box OpenClaw integration:
  1. `@openclaw/openshell-sandbox` stages validated policy files under `/tmp/openclaw/...` and passes that path to `openshell`, which fails under the Snap-packaged CLI because Snap uses a private `/tmp` mount namespace.
  2. The Snap `home` plug blocks access to hidden dotdirectories like `~/.config/...`, rejecting policy files stored in standard XDG config paths.
- **Workaround used:** Kept the Snap-managed local mTLS gateway running, placed the unconfined `openshell` musl CLI ahead of `/snap/bin` on `PATH` (`$HOME/.local/bin/openshell`), and installed the rendered policy into a non-dotdir path under `$HOME` (`$HOME/elf-desk-policy/elf-desk-policy.yaml`, `0755`/`0644` so both Snap and OpenClaw operator-ownership checks pass).
- **Suggested fix:** Either document the Snap-gateway + unconfined-CLI pairing prominently in the OpenClaw integration guide, pass policy YAML over stdin/gRPC instead of host `/tmp` file paths in `@openclaw/openshell-sandbox`, or ship a classic/non-Snap apt package for Ubuntu.

### 3. `openshell-prover` Z3 solver timeouts on mid-path `*` globs and `include_workdir: true`
- **What happened:** When our initial `policy/elf-desk-policy.yaml` and `policy/boundary.yaml` used mid-path single-segment wildcards (e.g., `POST /api/prs/*/merge`, `POST /api/tickets/*/triage`) and `filesystem_policy.include_workdir: true`:
  - `include_workdir: true` returned `unsupported` immediately because the prover cannot resolve a runtime workdir statically.
  - Mid-path `*` REST patterns caused Z3 to hang for `10s`-`30s` and time out.
- **Workaround used:** Set `include_workdir: false` (listing `/sandbox/workspace` explicitly under `read_write`) and replaced mid-path `*` rules with exact paths (`/api/prs/102/merge`, `/api/tickets/T-101/triage`, etc.) plus prefix `/**` globs (`/api/tickets/**`, `/api/prs/**`, `/api/admin/**`). Proof time dropped from timeout (`>30s`) to **`0.03s`** with exact counterexamples.
- **Suggested fix:**
  - Add a `--workdir /sandbox/workspace` CLI flag to `openshell-prover check` so policies using `include_workdir: true` remain provable without editing.
  - Emit an explicit lint warning or fast-path automaton lowering for mid-path `*` REST globs instead of letting Z3 spin until timeout.

### 4. README Brev Launchable link routes sandbox-only evaluators to a GPU marketplace list
- **What happened:** Following the Brev Launchable quickstart link from the OpenShell README while looking for a lightweight Linux sandbox host routed to a GPU-priced instance marketplace list rather than a pre-selected CPU Linux preset.
- **Impact:** Evaluators testing OpenShell policy enforcement with hosted inference (like NVIDIA NIM API) do not need a GPU VM; hitting GPU pricing tables adds unnecessary friction to quick evaluation.
- **Suggested fix:** Provide a direct CPU-only Ubuntu 24.04 (Landlock-enabled) Launchable preset alongside GPU presets, clearly labeled for API-backed OpenClaw/OpenShell evaluation.

### 5. Sandbox log ring buffer rotates quickly under OpenClaw `mode: "mirror"` SSH chatter
- **What happened:** Under `@openclaw/openshell-sandbox` (`mode: "mirror"`), OpenClaw frequently opens SSH relay channels to sync workspace files and run tool calls. Those `SSH:OPEN` / `ssh relay` events share the same `openshell logs <sandbox> --source sandbox` ring buffer as L7 HTTP and egress policy decisions, causing earlier `HTTP:POST DENIED` and `NET:REFUSE` audit records to rotate out during multi-turn autonomous sessions.
- **Workaround used:** Captured bounded log slices (`openshell logs <sandbox> --source sandbox -n 400`) filtered for `OCSF|ALLOWED|DENIED|HTTP:|NET:OPEN|NET:REFUSE` and streamed them into our host-side dashboard cache so security decisions remain visible throughout the full run.
- **Suggested fix:** Separate high-volume control-plane/SSH relay logs from security-decision OCSF events (separate ring buffer or `--filter-category network,l7,filesystem` / `--verdict denied` CLI flags) so auditors never lose policy denial history during long agent sessions.
