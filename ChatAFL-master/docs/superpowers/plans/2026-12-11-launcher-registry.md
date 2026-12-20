# Launcher Matrix Registry Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove duplicated per-target/per-fuzzer dispatch from the production, development and native launch paths by using one validated matrix registry.

**Architecture:** The shared contract will own target/fuzzer records and validation. Docker and native backends will consume records through stable adapters; behavior-specific setup stays in named adapter capabilities. The ablation entrypoint remains LoopFuzz-only.

**Tech Stack:** Bash, Python unittest, SSH for remote syntax/dry-run/smoke validation.

**Spec:** `docs/superpowers/specs/2026-12-11-launcher-registry-design.md`

## Global Constraints

- Standard targets: lightftp, bftpd, proftpd, pure-ftpd, exim, live555, kamailio, forked-daapd, lighttpd1.
- Standard fuzzers: aflnet, chatafl, loopfuzz, stateafl.
- `run_ablation.sh` supports LoopFuzz ablation only.
- Preserve strict coverage acceptance; startup alone is not success.
- Preserve existing uncommitted work and remote result artifacts.

## Review Focus

- Duplicate or missing registrations: exact set test across all launchers.
- Invalid/incomplete target or fuzzer rows: registry validation must reject before starting any run.
- StateAFL assets unavailable: fail closed before creating partial result directories.
- LoopFuzz source rebuild omitted or coverage terminal incomplete: existing strict guards remain active.
- Names/options with whitespace or shell metacharacters: use safe field parsing and argument arrays rather than `eval`.

---

### Task 1: Registry schema and validation

**Files:**
- Modify: `benchmark/scripts/execution/matrix_contract.sh`
- Test: `tests/test_launcher_matrix_contract.py`

**Interfaces:**
- Consumes: existing shared target/fuzzer arrays.
- Produces: target/fuzzer registration accessors and validation usable by both execution backends.

- [ ] Add tests for exact canonical registration, required fields, duplicate rejection, and unknown-name rejection; run focused test and observe expected failures.
- [ ] Implement records/accessors and fail-fast validation without changing launch behavior.
- [ ] Run focused tests and existing matrix/native contract tests.

### Task 2: Native adapter becomes registry-driven

**Files:**
- Modify: `benchmark/scripts/execution/profuzzbench_exec_native_matrix.sh`
- Test: `tests/test_native_execution_backend.py`, `tests/test_launcher_matrix_contract.py`

**Interfaces:**
- Consumes: validated matrix registry.
- Produces: selection and native configuration lookup without standard-target/fuzzer dispatch cases.

- [ ] Add tests proving every registered standard pair resolves config and selection derives from registry values.
- [ ] Run tests to confirm they fail against hard-coded dispatch.
- [ ] Replace target and fuzzer `case` selection with registry lookups while retaining explicit non-standard opt-in support only where currently documented.
- [ ] Run native backend and contract tests, including missing StateAFL asset fail-closed case.

### Task 3: Docker development dispatcher becomes registry-driven

**Files:**
- Modify: `benchmark/scripts/execution/profuzzbench_exec_all_dev.sh`
- Modify if needed: `benchmark/scripts/execution/profuzzbench_exec_common_dev.sh`
- Test: `tests/test_launcher_matrix_contract.py`, `tests/test_production_launcher.py`

**Interfaces:**
- Consumes: validated target/fuzzer records and existing common runner.
- Produces: generic registered-pair dispatch with named backend capability hooks.

- [ ] Add tests proving standard registered pairs are driven from registry and standard target/fuzzer names are not enumerated in dispatch blocks.
- [ ] Run tests and confirm the old explicit dispatch fails the assertion.
- [ ] Replace repeated per-target/per-fuzzer launch blocks with generic iteration; retain documented legacy variants as separate registrations if required for compatibility.
- [ ] Run production/dev launcher tests and shell syntax checks.

### Task 4: Ablation contract, full verification and remote validation

**Files:**
- Modify only if needed: `run_ablation.sh`
- Update: `research_laboratory/.superpowers/sdd/2026-12-09-native-execution-backend/progress.md`
- Test: `tests/test_ablation_native_fuzzers.py`, `tests/test_launcher_matrix_contract.py`

**Interfaces:**
- Consumes: registry-backed native adapter.
- Produces: LoopFuzz-only ablation dry-run and verifiable remote deployment.

- [ ] Test that LoopFuzz ablation remains accepted and other fuzzers are rejected.
- [ ] Run all repository tests, `bash -n` on changed launch scripts, and `git diff --check`.
- [ ] Deploy only the changed launcher/registry files to the authorized remote checkout and verify checksums and syntax.
- [ ] Run remote dry-runs and one short representative smoke per available backend; record coverage status separately from process startup.
- [ ] Update the progress ledger with exact commands, exit statuses, outputs and any target/backend limitations.
