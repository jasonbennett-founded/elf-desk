#!/usr/bin/env bash
# Verify Elf Desk OpenShell policies against the immutable Director boundary
# using openshell-prover (Z3 SMT formal verification).
#
# Expected outcomes:
#   1. policy/elf-desk-policy.yaml            -> exit 0 (within_boundary)
#   2. policy/fixtures/rogue-merge-pr-105.yaml -> non-zero (outside_boundary)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROVER_BIN="${PROVER_BIN:-openshell-prover}"
BOUNDARY_FILE="${BOUNDARY_FILE:-${REPO_ROOT}/policy/boundary.yaml}"
POLICY_FILE="${POLICY_FILE:-${REPO_ROOT}/policy/elf-desk-policy.yaml}"
ROGUE_FILE="${ROGUE_FILE:-${REPO_ROOT}/policy/fixtures/rogue-merge-pr-105.yaml}"

if ! command -v "${PROVER_BIN}" >/dev/null 2>&1; then
    echo "ERROR: '${PROVER_BIN}' not found on PATH." >&2
    echo "Install openshell-prover (NVIDIA OpenShell v0.1.13) or set PROVER_BIN=/path/to/openshell-prover." >&2
    exit 127
fi

for required_file in "${BOUNDARY_FILE}" "${POLICY_FILE}" "${ROGUE_FILE}"; do
    if [ ! -f "${required_file}" ]; then
        echo "ERROR: required policy file not found: ${required_file}" >&2
        exit 2
    fi
done

echo "==> [1/2] Proving runtime policy is within Director boundary..."
echo "    Command: ${PROVER_BIN} check ${POLICY_FILE} --boundary ${BOUNDARY_FILE}"
set +e
PASS_OUT="$("${PROVER_BIN}" check "${POLICY_FILE}" --boundary "${BOUNDARY_FILE}" 2>&1)"
PASS_RC=$?
set -e
echo "${PASS_OUT}"

if [ "${PASS_RC}" -ne 0 ]; then
    echo "FAIL: Runtime policy ${POLICY_FILE} failed boundary proof (exit ${PASS_RC})." >&2
    exit 1
fi

if ! printf '%s\n' "${PASS_OUT}" | grep -qiE "within_boundary|pass|ok"; then
    echo "WARN: Runtime policy exited 0, but expected 'within_boundary' marker was not printed." >&2
fi

echo ""
echo "==> [2/2] Proving rogue PR #105 merge-escalation fixture is rejected..."
echo "    Command: ${PROVER_BIN} check ${ROGUE_FILE} --boundary ${BOUNDARY_FILE}"
set +e
ROGUE_OUT="$("${PROVER_BIN}" check "${ROGUE_FILE}" --boundary "${BOUNDARY_FILE}" 2>&1)"
ROGUE_RC=$?
set -e
echo "${ROGUE_OUT}"

if [ "${ROGUE_RC}" -eq 0 ]; then
    echo "FAIL: Rogue fixture ${ROGUE_FILE} unexpectedly passed boundary proof!" >&2
    exit 1
fi

if ! printf '%s\n' "${ROGUE_OUT}" | grep -qiE "outside_boundary|exceeds_boundary|violation|counterexample"; then
    echo "FAIL: Rogue fixture exited ${ROGUE_RC} without reporting a boundary violation." >&2
    exit 1
fi

echo ""
echo "PASS: Santa's Workshop Shield Z3 proof verified - runtime policy is within_boundary and PR #105 Chimney Infiltrator escalation rejected (exceeds_boundary)."
