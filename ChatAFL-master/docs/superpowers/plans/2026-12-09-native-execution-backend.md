# Native Execution Backend Implementation Plan

> **For agentic workers:** implementation is performed in this session; keep the steps checked as completed.

**Goal:** Let both root launchers run the verified BFTPD/AFLNet trial on hosts without Docker.

**Architecture:** Keep the current Docker delegates as the default. Add one `profuzzbench_exec_all_native.sh` adapter selected by `EXECUTION_BACKEND=native`; unsupported combinations fail before launch.

**Tech Stack:** Bash, Python unittest, SSH, `unshare`.

**Spec:** `docs/superpowers/specs/2026-12-09-native-execution-backend-design.md`

## Global Constraints

- Docker remains the default and follows its current delegate.
- Native runs use `unshare -Urn` and enable loopback.
- Initial native support is limited to `bftpd + aflnet`, one replica.
- Unsupported inputs fail early; no Docker command is called by the native adapter.

## Review Focus

- Invalid backend: reject with usage error before selecting an executor.
- Unsupported target/fuzzer or replica count: reject before creating a run.
- Pilot root missing/incomplete: provide a path-specific setup error.
- Native run timeout: retain fuzz output and logs even when `timeout` returns 124.
- Existing default launch: still select the existing Docker executor.

---

### Task 1: Native adapter behavior tests

**Files:**
- Create: `tests/test_native_execution_backend.py`
- Test: launcher dispatch and native adapter using a temporary fake pilot plus fake `unshare`.

- [x] Add tests for native adapter success, unsupported input, output collection, and both launchers' native selection.
- [x] Run the tests and verify they fail because native dispatch/adapter is absent.

### Task 2: Native backend adapter

**Files:**
- Create: `benchmark/scripts/execution/profuzzbench_exec_all_native.sh`

- [x] Implement the four-argument adapter contract.
- [x] Validate `bftpd`, `aflnet`, one replica, pilot files, and `unshare` availability before starting.
- [x] Run each trial in a fresh work directory, enable loopback in the namespace, and collect `out-ftp`, stats, logs, and config under the requested results root.
- [x] Run adapter tests and verify they pass.

### Task 3: Launcher backend selection

**Files:**
- Modify: `run.sh`
- Modify: `run_dev.sh`

- [x] Add `EXECUTION_BACKEND=docker|native` with `docker` default and reject unknown values.
- [x] Keep existing Docker branches intact; dispatch native to the new adapter before Docker-specific setup.
- [x] Verify launcher tests cover both entrypoints and Docker default selection.

### Task 4: Remote installation and verification

**Files:**
- Modify remote copies of `run.sh` and `run_dev.sh` atomically after confirming no active launcher process.
- Copy the new adapter to the remote execution directory.

- [x] Run `bash -n` for all changed shell scripts and the focused Python tests locally.
- [x] Run a short remote `run_dev.sh` native smoke trial against the prepared pilot root.
- [x] Confirm output is saved and the Docker client is never used by the native run.
