# Native execution backend design

## Intent

Allow the root `run.sh` and `run_dev.sh` launchers to start fuzzing on AI Studio hosts that have no usable Docker daemon, while preserving existing Docker behavior and making future runtime backends additive.

## Approaches

1. Add native branches throughout the shared Docker execution scripts. This minimizes files but couples process execution, image setup, volume mounting, and result collection.
2. Add a backend selector at the launcher boundary and delegate to a separate backend adapter. This keeps the current Docker implementation intact and lets later backends be added as new adapters. **Chosen.**

## Design and scope

- `EXECUTION_BACKEND` selects `docker` (default) or `native` in both root launchers.
- Docker continues to call its existing execution script unchanged.
- Native delegates to a separate adapter implementing the existing launcher input contract (container count, duration, target list, fuzzer list, and propagated environment).
- The first native adapter supports only `bftpd` with `aflnet`, because that exact pair has been verified in a user network namespace on the remote host. Unsupported pairs and parallel replicas fail early with a clear message. Additional target/fuzzer pairs are added in the adapter layer without editing the launchers.
- Native execution uses `unshare -Urn` and enables `lo` within the namespace. It uses an explicit persistent result root when configured and never invokes Docker.

## Constraints and non-goals

- Do not alter the default Docker path, the fuzzer option tables, or existing campaign semantics.
- This change does not claim native support for every target or fuzzer. Each adapter mapping requires a verified target binary, config, seeds, and result collection path.
- Do not require Kubernetes permissions or a daemon on the remote host.

## Acceptance checks

- Both launchers default to Docker and preserve their current delegate.
- `EXECUTION_BACKEND=native` selects the native delegate from either launcher.
- Invalid backend values and unsupported target/fuzzer combinations fail before starting a campaign.
- The validated BFTPD/AFLNet native trial produces an AFLNet output directory and stats without invoking Docker.
