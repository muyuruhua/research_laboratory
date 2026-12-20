# run_dev Automatic Backend Selection Implementation Plan

> **For agentic workers:** implementation is performed in this session; keep the steps checked as completed.

**Goal:** Run one `run_dev.sh` command on Docker and Dockerless native hosts, and monitor either backend.

**Architecture:** Resolve `auto` through a registered provider list, preferring a reachable Docker daemon and falling back to native prerequisites. Preserve the Docker and native adapters; make the native generic base URL alias follow `CHATAFL_LLM_BASE`; keep monitoring behind its existing backend provider registry.

**Tech Stack:** Bash, Python `unittest`, `proot` adapter, shell-script tests.

**Spec:** `docs/superpowers/specs/2026-12-18-run-dev-auto-backend-design.md`

## Global Constraints

- Docker remains first choice whenever its daemon is reachable.
- Explicit `EXECUTION_BACKEND=docker|native` remains available.
- Native requires supported rootfs assets and `proot`; auto-selection does not install prerequisites.
- Do not alter campaign duration, fuzzer behavior, result formats, or target/fuzzer registrations.
- Do not change the root `run.sh` launcher.

## Review Focus

- Docker CLI exists while the daemon is unreachable: auto must try native rather than fail inside Docker startup.
- Docker is absent and native assets are incomplete: fail early with the native adapter's exact missing prerequisite.
- Explicit backend selection: do not silently override the user's choice.
- Native environment relay: preserve the requested gateway, key, model, timeout, call cap, and non-empty ChatAFL controls.
- Native monitor startup/completion: show only running records when status metadata exists; tolerate legacy layouts without status metadata.

---

### Task 1: Registered backend resolver

**Files:**
- Create: `benchmark/scripts/execution/execution_backend.sh`
- Modify: `run_dev.sh`
- Test: `tests/test_run_dev_backend_selection.py`

- [x] Write tests for Docker preference, Docker-daemon failure falling back to native, explicit override, and no-backend diagnostics.
- [x] Run the focused test and verify it fails because the resolver is absent.
- [x] Implement registered availability checks and `auto|docker|native` resolution; make `run_dev.sh` default to `auto` and preserve the existing adapter paths.
- [x] Run focused tests and `bash -n` on the changed shell files.

### Task 2: Native ChatAFL endpoint alias

**Files:**
- Modify: `benchmark/scripts/execution/profuzzbench_exec_native_matrix.sh`
- Test: `tests/test_native_execution_backend.py`

- [x] Add a test that captures the environment passed to the native `proot` runner and checks the gateway URL, model, timeout, key, call cap, and an additional `CHATAFL_*` setting when a conflicting generic URL is present.
- [x] Run the test and verify it fails because the native adapter gives the generic URL priority over `CHATAFL_LLM_BASE`.
- [x] Set the native `OPENAI_BASE_URL` fallback from `CHATAFL_LLM_BASE` first; retain environment inheritance for the other settings.
- [x] Run native adapter tests and shell syntax checks.

### Task 3: Native monitor lifecycle discovery

**Files:**
- Modify: `monitor.sh`
- Test: `tests/test_monitor_native_backend.py`

- [x] Add tests for startup visibility without `fuzzer_stats`, exclusion of completed runs with status metadata, and graceful coexistence with unavailable Docker; add a Docker-provider CSV regression test.
- [x] Run the focused monitor test and verify completed runs are initially included.
- [x] Update only the native provider's discovery/status handling; retain the shared collectors and Docker provider unchanged.
- [x] Run focused monitor tests and the complete `tests` unittest suite (56 passed, 1 skipped because native forked-daapd rootfs is not installed).
- [x] Follow up on the optional Avahi smoke: move the real-rootfs run to `tests/integration/`, make the default matrix test assert live fake-Avahi/D-Bus startup behavior, and document the rootfs export/transfer command. Revalidation: 55 unittest tests passed with no skips; the real smoke completed all four fuzzer arms against exported rootfs.
