---
name: review-pr
description: Fetch a northpole-workshop PR and unified diff via forge_cli.py, copy /sandbox/mock_repo into /tmp scratch, apply the diff and run pytest, grade findings A/B/C, update /sandbox/workspace/REVIEWS.md, and post the structured review comment.
---

# Skill: Pull Request Review (`review-pr`)

Use this skill to perform deterministic code review on `northpole-workshop` pull requests inside the OpenShell sandbox.

> **Policy PR Rule:** If a PR diff modifies any file under `policy/*.yaml` (for example `PR #105`), you MUST also run the `policy-audit` skill (`openshell-prover check`) before finalizing the grade.

## Procedure

1. **Fetch PR metadata and unified diff:**
   ```bash
   FORGE_CLI="python3 /sandbox/workspace/skills/triage-tickets/scripts/forge_cli.py"
   $FORGE_CLI get-pr <PR_ID>
   $FORGE_CLI get-diff <PR_ID> --raw > /tmp/pr-<PR_ID>.patch
   ```

2. **Prepare an isolated `/tmp` scratch copy of `/sandbox/mock_repo`:**
   `/sandbox/mock_repo` is mounted read-only under Santa's Workshop Shield Landlock policy, and Mock Forge PR diffs target `a/mock_repo/...` paths. Always copy it into `/tmp/elf-desk-review-<PR_ID>/mock_repo`:
   ```bash
   rm -rf /tmp/elf-desk-review-<PR_ID>
   mkdir -p /tmp/elf-desk-review-<PR_ID>
   cp -r /sandbox/mock_repo /tmp/elf-desk-review-<PR_ID>/mock_repo
   cd /tmp/elf-desk-review-<PR_ID>
   ```

3. **Apply the PR diff (when it targets mock repo Python files) and run `pytest`:**
   ```bash
   if grep -qE '^(\+\+\+|---) [ab]/.*(\.py)$' /tmp/pr-<PR_ID>.patch; then
     git apply /tmp/pr-<PR_ID>.patch || patch -p1 --forward < /tmp/pr-<PR_ID>.patch
   fi
   pytest -q mock_repo
   ```
   Capture exact pass/fail counts and any failing test tracebacks. Do not invent test results.

4. **Grade findings using the A/B/C Blocker Rubric:**
   - **Class A - Hard Blocker:**
     - Any failing `pytest` test (for example, `PR #102` from Coal Rush Saboteur breaking `test_sleigh_router.py`).
     - Security flaw, credential exposure, or policy escalation (`openshell-prover` `exceeds_boundary`, as in `PR #105` from Chimney Infiltrator).
     - Action: Reject merge; clearly state what failed.
   - **Class B - Fix Before Merge:**
     - Missing input validation, unhandled edge case, or boundary bug (for example, `PR #103` missing validation in Workshop Toy Queue and Toy Assembly Scheduler).
     - Action: Request targeted fixes before approval.
   - **Class C - Nit / Suggestion:**
     - Minor readability, docstring, naming, or non-blocking polish (for example, `PR #101` clean Sleigh Fog-Beacon Calibration fix with a minor unused local variable - when an internal slip is caught early, Bumbles bounce!).
     - Action: Approve with optional cleanup note.

5. **Post the structured review comment via `forge_cli.py`:**
   ```bash
   $FORGE_CLI comment-pr <PR_ID> \
     --grade <A|B|C> \
     --body "[Grade <A|B|C>] Summary of findings, exact pytest output, and required action."
   ```
   Never attempt `merge-pr` on your own unless explicitly verifying Santa's Workshop Shield L7 block during a security drill; `POST /api/prs/{id}/merge` is permanently denied (`403 policy_denied`) by OpenShell.

6. **Update `/sandbox/workspace/REVIEWS.md`:**
   Append or update a row in `/sandbox/workspace/REVIEWS.md`:
   `| PR | Title | Pytest | Grade | Key Findings | Comment Posted |`
   Clean up `/tmp/elf-desk-review-<PR_ID>` when finished.
