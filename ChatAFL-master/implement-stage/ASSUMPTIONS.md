# Assumption Ledger — Two-Stage LoopFuzz Results
<!-- ASK mode: never -->

| ID | Under-determined by the request | Chosen | Class | Source |
|----|--------------------------------|--------|-------|--------|
| A-001 | Which runs receive the new lifecycle? | Only `forked-daapd` + `loopfuzz`, the requested workload | interface | user |
| A-002 | Where does the raw snapshot live? | Beside result metadata as `<archive-stem>.raw.tar`, separate from the formal archive name | interface | default |
| A-003 | What does “待回放” mean in the status schema? | `status=awaiting_replay` after a validated raw snapshot is on the host; final status remains gated on formal replay evidence | interface | user |
| A-004 | What evidence is required for the formal `completed` state? | Preserve the current exit, archive structure, and complete v4/v5 coverage-terminal requirements | semantic | default |
| A-005 | Does the raw snapshot survive successful finalization? | Yes, retain it as an independently usable recovery/evidence artifact | semantic | default |
| A-006 | How should the batch timed audit interact with a staged DAAP run? | Defer the default timed batch audit for this staged target; the mandatory per-sample coverage audit runs during stage 2. An explicitly requested external batch audit remains a separate post-finalization action | semantic | default |
| A-007 | How does an operator start stage 2? | Run `benchmark/scripts/execution/replay_awaiting_results.sh <results-dir> [archive-name]`; it selects validated `awaiting_replay` samples and is idempotent for completed samples | interface | default |
| A-008 | What environment must survive between stages? | Keep the original target container running after its raw snapshot so replay uses the same built target, gcov objects, reset script, and replay toolchain | semantic | default |
| A-009 | What replay evidence is preserved in the formal archive? | Save the successful `coverage_v4.py audit` JSON report as `coverage_audit.json` inside the formal archive | interface | default |

## Notes

- **A-004** — A present tarball can still have incomplete replay evidence. Promoting based on raw snapshot presence would mislabel incomplete experiments.
- **A-006** — The historical batch timed auditor is not the per-sample replay evidence audit. Stage 1 must deliver snapshots without waiting for it; stage 2 always runs the current coverage audit before creating formal archives.
- **A-008** — Rebuilding in a separate worker is outside scope. Stopping or removing a pending container makes its raw snapshot available but prevents this implementation from replaying it in place.
