# Launcher Matrix Registry Design

## Intent

Make the launchers for the original nine targets and four fuzzers easier to extend without editing duplicated target/fuzzer dispatch branches. Preserve the remote deployment behavior and the strict result/coverage gates already in use.

## Goals

- Keep one authoritative registration surface for the original targets and fuzzers used by `run.sh`, `run_dev.sh`, and the native execution backend.
- Drive target/fuzzer selection and dispatch from registrations rather than per-target/per-fuzzer launch blocks.
- Keep target-specific values (protocol, port, output/work paths, options, image and StateAFL seed requirements) declarative.
- Keep backend-specific execution in adapters; adding a registration that fits an existing adapter must not require editing dispatch loops.
- Preserve `run_ablation.sh` as LoopFuzz-only and preserve strict coverage completion requirements.
- Reject unknown or incomplete registrations before launching partial campaigns.

## Non-goals

- Add new target or fuzzer support beyond the agreed original nine and four.
- Claim that every target/fuzzer pair has completed coverage acceptance; known rootless target failures remain visible as failures.
- Rewrite the Docker or native execution internals unrelated to matrix selection and dispatch.

## Approaches

1. Keep parallel shell `case`/`if` blocks and add tests. This documents drift but leaves each extension coupled to multiple dispatchers.
2. Put the matrix in one declarative registry and make each backend iterate it through a stable adapter interface. This makes existing combinations data-driven while retaining unavoidable backend-specific setup hooks. **Selected**, because the launcher already shares a shell contract and has two distinct execution backends.
3. Build a general plugin loader with external executable plugins. This adds versioning, loading and error-handling machinery that the current shell launchers do not need.

## Design

Use a shared registry module with validated target and fuzzer records. The records expose stable fields consumed by the Docker and native adapters. Dispatchers enumerate registered records and call adapters; they do not branch on each standard target/fuzzer name. Adapters may implement named capabilities for genuinely different runtime behavior (for example StateAFL seed/image setup and LoopFuzz source rebuilding), and the registry names those capabilities. Unsupported capability/asset combinations fail before any run starts.

The Docker production wrapper continues to invoke the development launcher implementation. The native matrix consumes the same standard target/fuzzer registrations. The LoopFuzz ablation entrypoint validates and canonicalizes only LoopFuzz and continues to use the native adapter for its experimental groups.

## Constraints and acceptance

- The canonical matrix is exactly `lightftp`, `bftpd`, `proftpd`, `pure-ftpd`, `exim`, `live555`, `kamailio`, `forked-daapd`, `lighttpd1` and `aflnet`, `chatafl`, `loopfuzz`, `stateafl`.
- Existing public command-line interfaces and output naming remain compatible.
- Tests verify exact registration sets, registry validation, data-driven selection/dispatch, fail-closed missing assets, and LoopFuzz-only ablation behavior.
- `bash -n`, focused tests, full test suite, and remote dry-run/smoke checks are required before completion.
