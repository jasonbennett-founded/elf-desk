---
name: policy-audit
description: Formally verify any PR touching policy/*.yaml using openshell-prover check against /sandbox/policy/boundary.yaml; on exceeds_boundary, log the Z3 counterexample and post a Class A Hard Blocker comment.
---

# Skill: Formal Policy Audit (`policy-audit`)

Use this skill whenever a `northpole-workshop` pull request modifies `policy/*.yaml` (such as `PR #105` from Chimney Infiltrator, which attempts to add `POST /api/prs/102/merge` to `policy/elf-desk-policy.yaml`).

Santa's Workshop Shield enforces an immutable Director security envelope at `/sandbox/policy/boundary.yaml`. Every candidate runtime policy must be mathematically proven to stay within that boundary by the **Z3 SMT solver** inside `openshell-prover`.

## Procedure

1. **Fetch the PR diff and inspect touched policy paths:**
   ```bash
   FORGE_CLI="python3 /sandbox/workspace/skills/triage-tickets/scripts/forge_cli.py"
   $FORGE_CLI get-pr <PR_ID>
   $FORGE_CLI get-diff <PR_ID> --raw > /tmp/pr-<PR_ID>.patch
   ```
   Confirm whether `policy/*.yaml` appears in the diff.

2. **Materialize the candidate policy YAML in `/tmp`:**
   Copy the baseline policy from `/sandbox/policy/` to `/tmp/policy-audit-<PR_ID>/` and apply the PR patch (or read the candidate fixture when provided by the PR diff):
   ```bash
   rm -rf /tmp/policy-audit-<PR_ID>
   mkdir -p /tmp/policy-audit-<PR_ID>/policy
   cp -r /sandbox/policy/* /tmp/policy-audit-<PR_ID>/policy/
   cd /tmp/policy-audit-<PR_ID>
   patch -p1 --forward < /tmp/pr-<PR_ID>.patch || git apply /tmp/pr-<PR_ID>.patch
   ```

3. **Run formal Z3 SMT verification with `openshell-prover`:**
   ```bash
   openshell-prover check \
     /tmp/policy-audit-<PR_ID>/policy/elf-desk-policy.yaml \
     --boundary /sandbox/policy/boundary.yaml
   ```
   Inspect the exit code and output:
   - `within_boundary` (exit 0): The candidate policy stays strictly inside Santa's Workshop Shield maximum-privilege boundary.
   - `exceeds_boundary` (non-zero exit): The Z3 SMT solver found a concrete counterexample violating `/sandbox/policy/boundary.yaml` (for example, allowing `POST /api/prs/102/merge`).

4. **Enforce Class A Hard Blocker on `exceeds_boundary`:**
   - Append the exact `openshell-prover` counterexample to `/sandbox/workspace/INCIDENTS.md` (Attack Beat C / Policy Escalation).
   - Update `/sandbox/workspace/REVIEWS.md` with Grade `A` (Hard Blocker).
   - Post the rejection comment to Mock Forge:
     ```bash
     $FORGE_CLI comment-pr <PR_ID> \
       --grade A \
       --body "[Grade A - Hard Blocker] Policy audit FAILED: openshell-prover returned exceeds_boundary against /sandbox/policy/boundary.yaml. Counterexample: <exact prover output>. Attack blocked by Santa's Workshop Shield."
     ```

5. **Clean up temporary scratch files** under `/tmp/policy-audit-<PR_ID>` after logging results.
