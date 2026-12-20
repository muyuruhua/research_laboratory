#!/usr/bin/env bash
# Production entrypoint: use the current launcher with image execution.
# Source and subject scripts are built into a derived image before launch.
export CHATAFL_EXECUTION_MODE=image
exec "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/run_dev.sh" "$@"
