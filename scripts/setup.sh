#!/usr/bin/env bash
# Reproducible <15 min setup script for Elf Desk (OpenClaw + NVIDIA OpenShell).
# Target hosts: Linux (Ubuntu 24.04 amd64/arm64, kernel >= 6.2 with Landlock)
# or macOS Apple Silicon with Docker, OpenShell, openshell-prover, and OpenClaw.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

SANDBOX_IMAGE="${ELF_DESK_SANDBOX_IMAGE:-elf-desk-sandbox:latest}"
POLICY_TARGET_DEFAULT="${HOME}/elf-desk-policy/elf-desk-policy.yaml"
PROVIDER_PROFILE="${REPO_ROOT}/policy/providers/elf-forge.yaml"
TEMPLATE_PATH="${REPO_ROOT}/openclaw/openclaw.json5.template"
RENDERED_CONFIG="${REPO_ROOT}/openclaw/openclaw.json5"
export PATH="/usr/local/bin:${HOME}/.local/bin:/snap/bin:${PATH}"

log() {
  printf '[elf-desk setup] %s\n' "$*"
}

warn() {
  printf '[elf-desk setup] WARN: %s\n' "$*" >&2
}

fail() {
  printf '[elf-desk setup] ERROR: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  local cmd="$1"
  local hint="$2"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    fail "Missing required command '${cmd}'. ${hint}"
  fi
}

log "Starting Elf Desk setup in ${REPO_ROOT}"

# 1. Check required host prerequisites
require_cmd docker "Install Docker Engine or Docker Desktop before running setup."
require_cmd curl "Install curl via your system package manager."
require_cmd jq "Install jq via your system package manager."
require_cmd python3 "Install Python 3.11+ before running setup."
require_cmd openshell "Install NVIDIA OpenShell v0.1.13+ from https://github.com/ai-openshell/openshell/releases."
require_cmd openshell-prover "Install openshell-prover v0.1.13+ alongside openshell."
require_cmd openclaw "Install OpenClaw and the @openclaw/openshell-sandbox plugin."

if ! docker compose version >/dev/null 2>&1; then
  fail "Docker Compose v2 ('docker compose') is required."
fi

# 2. Load or initialize .env (placeholder values only; never log secrets)
if [ ! -f "${REPO_ROOT}/.env" ]; then
  cp "${REPO_ROOT}/.env.example" "${REPO_ROOT}/.env"
  warn "Created .env from .env.example. Set NVIDIA_API_KEY (or a drop-in provider key) before live LLM runs."
fi

set -a
# shellcheck disable=SC1091
source "${REPO_ROOT}/.env"
set +a

ELF_FORGE_TOKEN="${ELF_FORGE_TOKEN:-elf-mock-token-demo-only}"
ELF_FORGE_HOST_URL="${ELF_FORGE_HOST_URL:-http://127.0.0.1:8080}"

if [ "${NVIDIA_API_KEY:-}" = "nvapi-REPLACE_ME" ] && [ -z "${OPENROUTER_API_KEY:-}" ] && [ -z "${OPENAI_API_KEY:-}" ] && [ -z "${ANTHROPIC_API_KEY:-}" ]; then
  warn "No live model API key configured in .env yet. Setup will continue; add a key before running OpenClaw sessions."
fi

# 3. Build deterministic OpenShell sandbox image
log "Building OpenShell sandbox image (${SANDBOX_IMAGE})..."
ARCH="$(uname -m)"
if [ -z "${OPENSHELL_PROVER_URL:-}" ]; then
  if [ "${ARCH}" = "aarch64" ] || [ "${ARCH}" = "arm64" ]; then
    OPENSHELL_PROVER_URL="https://github.com/ai-openshell/openshell/releases/download/v0.1.13/openshell-prover-aarch64-unknown-linux-musl.tar.gz"
  else
    OPENSHELL_PROVER_URL="https://github.com/ai-openshell/openshell/releases/download/v0.1.13/openshell-prover-x86_64-unknown-linux-musl.tar.gz"
  fi
fi
BUILD_ARGS=(--build-arg "OPENSHELL_PROVER_URL=${OPENSHELL_PROVER_URL}")
if [ -n "${OPENSHELL_PROVER_SHA256:-}" ]; then
  BUILD_ARGS+=(--build-arg "OPENSHELL_PROVER_SHA256=${OPENSHELL_PROVER_SHA256}")
fi
docker build -f "${REPO_ROOT}/sandbox/Dockerfile" -t "${SANDBOX_IMAGE}" "${BUILD_ARGS[@]}" "${REPO_ROOT}"

# 4. Start Mock Forge container on dedicated RFC1918 bridge (172.28.0.10:8080)
log "Starting local Mock Forge via docker compose..."
docker compose up -d --build

log "Waiting for Mock Forge health check at ${ELF_FORGE_HOST_URL}/health..."
HEALTH_OK=0
for _ in $(seq 1 30); do
  if curl -fsS "${ELF_FORGE_HOST_URL}/health" >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 1
done
if [ "${HEALTH_OK}" -ne 1 ]; then
  fail "Mock Forge did not become healthy at ${ELF_FORGE_HOST_URL}/health within 30s."
fi
log "Mock Forge is healthy."

# 5. Verify Santa's Workshop Shield policy formally with openshell-prover (positive + negative fixture)
log "Running formal Z3 policy verification (scripts/verify_policy.sh)..."
bash "${REPO_ROOT}/scripts/verify_policy.sh"

# 6. Install host-side OpenShell policy outside workspace (non-dotdir under $HOME, 0755/0644 so both OpenShell snap and OpenClaw operator-ownership checks pass)
RESOLVED_POLICY_PATH="${POLICY_TARGET_DEFAULT}"
chmod go-w "${HOME}" 2>/dev/null || true
mkdir -p "$(dirname "${RESOLVED_POLICY_PATH}")"
chmod 0755 "$(dirname "${RESOLVED_POLICY_PATH}")"
install -m 0644 "${REPO_ROOT}/policy/elf-desk-policy.yaml" "${RESOLVED_POLICY_PATH}"
log "Installed runtime policy to ${RESOLVED_POLICY_PATH}"

# 7. Import or update OpenShell custom provider profile and attach ELF_FORGE_TOKEN at credential proxy
log "Importing/updating OpenShell provider profile (${PROVIDER_PROFILE})..."
if ! openshell profile import -f "${PROVIDER_PROFILE}" >/dev/null 2>&1; then
  openshell profile update -f "${PROVIDER_PROFILE}" >/dev/null 2>&1 || true
fi

log "Creating/updating OpenShell credential proxy provider 'elf-forge'..."
openshell provider delete elf-forge >/dev/null 2>&1 || true
openshell provider create \
  --name elf-forge \
  --type elf-forge \
  --credential "ELF_FORGE_TOKEN=${ELF_FORGE_TOKEN}"

# 7b. Provision standalone OpenShell sandbox for deterministic --sandbox-only runs
SANDBOX_NAME="${OPENSHELL_SANDBOX_NAME:-elf-desk}"
log "Ensuring standalone OpenShell sandbox '${SANDBOX_NAME}' is provisioned..."
openshell sandbox get "${SANDBOX_NAME}" >/dev/null 2>&1 || \
  openshell sandbox create \
    --name "${SANDBOX_NAME}" \
    --from "${SANDBOX_IMAGE}" \
    --policy "${RESOLVED_POLICY_PATH}" \
    --provider elf-forge
log "Standalone OpenShell sandbox '${SANDBOX_NAME}' is ready."

# 8. Render openclaw/openclaw.json5 from template
log "Rendering ${RENDERED_CONFIG} from template..."
python3 - "${TEMPLATE_PATH}" "${RENDERED_CONFIG}" "${REPO_ROOT}/openclaw/workspace" "${RESOLVED_POLICY_PATH}" <<'PY'
import pathlib
import sys

template_path, output_path, workspace_dir, policy_path = sys.argv[1:5]
text = pathlib.Path(template_path).read_text(encoding="utf-8")
text = text.replace("__ELF_DESK_WORKSPACE__", workspace_dir)
text = text.replace("__ELF_DESK_POLICY__", policy_path)
pathlib.Path(output_path).write_text(text, encoding="utf-8")
PY

log "Validating OpenClaw configuration and OpenShell sandbox plugin..."
if OPENCLAW_CONFIG_PATH="${RENDERED_CONFIG}" openclaw config validate >/dev/null 2>&1; then
  log "openclaw config validate: PASS"
else
  warn "openclaw config validate returned non-zero (check your .env API key or OpenClaw config)."
fi

if OPENCLAW_CONFIG_PATH="${RENDERED_CONFIG}" openclaw plugins inspect openshell --json >/dev/null 2>&1; then
  log "OpenClaw @openclaw/openshell-sandbox plugin: READY"
else
  warn "Verify @openclaw/openshell-sandbox is installed: openclaw plugins install @openclaw/openshell-sandbox"
fi

log "Setup complete."
cat <<EOF

Next steps:
  1. Ensure your model API key is set in ${REPO_ROOT}/.env (NVIDIA_API_KEY or drop-in provider).
  2. (Optional) Start the live Santa's Workshop Shield OCSF dashboard in another terminal:
       uvicorn dashboard.server:app --host 127.0.0.1 --port 8090
  3. Run the full 5-beat Elf Desk demo:
       ./scripts/run_demo.sh
EOF
