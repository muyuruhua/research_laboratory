# run_dev automatic backend selection design

## Intent

Let the same `run_dev.sh` command work on Docker hosts and on hosts without a usable Docker daemon, while keeping monitoring available for either execution mode.

## Approaches

1. Keep backend selection explicit and require `EXECUTION_BACKEND=native` on Dockerless hosts. This preserves current defaults but does not meet the same-command requirement.
2. Default to automatic selection: use Docker when its daemon is reachable; otherwise use native when `proot` and native rootfs assets are present. Keep explicit `docker` and `native` overrides. **Chosen**, because it preserves the normal Docker path and makes the command portable.

## Design

- Add a small execution-backend registry/resolver. `auto` checks Docker daemon availability first, then native prerequisites; an explicit backend bypasses automatic choice.
- Keep the existing Docker execution path and native adapter separate. If neither backend is usable, fail before starting a campaign with actionable prerequisite details.
- The native adapter already inherits configured host variables into its proot campaign. Set the generic `OPENAI_BASE_URL` alias from `CHATAFL_LLM_BASE` first, so an older inherited OpenAI URL cannot shadow the endpoint selected for ChatAFL.
- Keep monitor collection behind the existing Docker/native provider registry. Native discovery should include startup runs with status `running`, ignore completed runs when status metadata exists, and retain compatibility with older native result layouts.

## Constraints and non-goals

- Docker remains first choice whenever its daemon is reachable.
- Explicit `EXECUTION_BACKEND=docker|native` remains available for reproducibility and diagnostics.
- Native execution still requires supported target/fuzzer rootfs assets and `proot`; auto-selection does not create or install those assets.
- Do not alter campaign duration, fuzzer behavior, result formats, or existing target/fuzzer registrations.
- Do not change the root `run.sh` launcher in this task.

## Acceptance checks

- The supplied `run_dev.sh` argument shape works with default selection on a Docker host and selects Docker.
- With Docker unavailable and native prerequisites present, the same command selects native.
- With neither backend available, execution stops before campaign startup and reports missing prerequisites.
- Native receives the LLM base URL, timeout, model, key, call cap, and other configured `CHATAFL_*` variables.
- `monitor.sh` collects Docker and native runs through their registered providers; native startup rows are visible and completed native runs are not reported active when status metadata is available.
