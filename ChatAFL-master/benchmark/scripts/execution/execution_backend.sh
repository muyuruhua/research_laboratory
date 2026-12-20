#!/usr/bin/env bash
# Backend provider registry for run_dev.sh. Add a provider availability
# function and register it in EXECUTION_BACKENDS to extend auto selection.

EXECUTION_BACKENDS=(docker native)

execution_backend_docker_available() {
    command -v docker >/dev/null 2>&1 || return 1
    if command -v timeout >/dev/null 2>&1; then
        timeout 5s docker info >/dev/null 2>&1
    else
        docker info >/dev/null 2>&1
    fi
}

execution_backend_native_available() {
    local roots="${NATIVE_IMAGE_ROOTS:-${HOME}/.cache/chatafl/native-rootfs}"
    command -v proot >/dev/null 2>&1 && [[ -d "$roots" ]]
}

execution_backend_docker_dispatch() {
    # run_dev.sh's existing Docker volume workflow follows this hook unchanged.
    return 0
}

execution_backend_native_dispatch() {
    local pfbench="$1" num_containers="$2" timeout_seconds="$3"
    local target_list="$4" fuzzer_list="$5"
    exec "$pfbench/scripts/execution/profuzzbench_exec_all_native.sh" \
        "$num_containers" "$timeout_seconds" "$target_list" "$fuzzer_list"
}

execution_backend_dispatch() {
    local backend="$1"
    shift
    "execution_backend_${backend}_dispatch" "$@"
}

execution_backend_resolve() {
    local requested="${1:-auto}" backend roots
    case "$requested" in
        docker|native)
            printf '%s\n' "$requested"
            return 0
            ;;
        auto)
            for backend in "${EXECUTION_BACKENDS[@]}"; do
                if "execution_backend_${backend}_available"; then
                    printf '%s\n' "$backend"
                    return 0
                fi
            done
            roots="${NATIVE_IMAGE_ROOTS:-${HOME}/.cache/chatafl/native-rootfs}"
            printf '[ERROR] No execution backend is ready. Docker requires an installed CLI and reachable daemon; native requires proot and rootfs assets under %s.\n' \
                "$roots" >&2
            return 2
            ;;
        *)
            printf '[ERROR] EXECUTION_BACKEND must be auto, docker, or native (got: %s)\n' \
                "$requested" >&2
            return 2
            ;;
    esac
}
