# Build Note — Two-Stage LoopFuzz Results

| Rung | Feature | Acceptance check (ONE command) | Tier | Status |
|------|---------|-------------------------------|------|--------|
| F0 | Raw archive/status contract test harness | `python3 -m unittest benchmark.scripts.execution.test_two_stage_result_collection` | MUST | passed |
| F1 | Atomic raw snapshot before coverage replay | `python3 -m unittest benchmark.scripts.execution.test_two_stage_result_collection.RawSnapshotArchiveTests` | MUST | passed |
| F2 | Host collection watcher marks `awaiting_replay` | `bash -n benchmark/scripts/execution/profuzzbench_exec_common_dev.sh` | MUST | passed |
| F3 | Formal archive finalization promotes only accepted replay evidence | `bash -n benchmark/subjects/DAAP/forked-daapd/finalize_staged_result.sh` | MUST | passed |
| F4 | Timed audit dependency is checked before launch | `python3 -m unittest scripts.test_ablation_shell_wallclock` | MUST | passed |
| F5 | Stage-2 replay publishes formal archives and regenerates run summary | `python3 -m unittest benchmark.scripts.execution.test_replay_awaiting_results` | MUST | passed |

## Run record

- Base commit recorded before implementation: `3bb8bb132bed201f1d53c349326435245deac714`.
- Existing staged and unstaged worktree changes inspected; unrelated changes will be preserved.

## Deferred

- Replay remains in the existing target container after the raw snapshot is copied to the host. A standalone replay worker is outside this lifecycle repair.

## Blockers

- Campaign-level timed/contract audits remain deferred by `run_ablation.sh` when any sample is awaiting replay; the per-sample coverage replay and audit are completed by the stage-2 command.
