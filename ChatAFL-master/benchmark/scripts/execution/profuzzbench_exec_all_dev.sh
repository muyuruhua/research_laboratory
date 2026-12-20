#!/bin/bash

# Volume挂载开发模式的执行包装脚本
# 基于profuzzbench_exec_all.sh，但使用profuzzbench_exec_common_dev.sh

# 2026-10-10 防护：这两项不允许静默默认值。当天事故：run_dev.sh 在 104 个实例
# 运行期间被原地编辑，bash 在长命令返回后从旧偏移重读到不带环境变量前缀的裸调用，
# 旧默认值 10×86400s 逐波拉起 6 组 rogue 容器并写入旧 campaign 目录。
# 强制显式传入后，任何裸调用（脚本重读/误敲/回放）都在此立即失败。
if [[ -z "${NUM_CONTAINERS:-}" || -z "${TIMEOUT:-}" ]]; then
    echo "[ERROR] NUM_CONTAINERS 和 TIMEOUT 必须显式设置，不再提供默认值。" >&2
    echo "        通过 ./run_dev.sh <N> <minutes> <target> <fuzzer> 传入，或：" >&2
    echo "        NUM_CONTAINERS=1 TIMEOUT=94800 $0 <target> <fuzzer>" >&2
    exit 3
fi
export NUM_CONTAINERS
export TIMEOUT
export SKIPCOUNT="${SKIPCOUNT:-1}"
export TEST_TIMEOUT="${TEST_TIMEOUT:-20000}"
export PROJECT_ROOT="${PROJECT_ROOT:-$PWD/..}"
export RESULTS_ROOT="${RESULTS_ROOT:-.}"
EXECUTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PFBENCH="${PFBENCH:-$(cd "$EXECUTION_DIR/../.." && pwd)}"
source "$EXECUTION_DIR/matrix_contract.sh"
declare -a EXEC_PIDS=()
RESULT_OWNER="${SUDO_USER:-$USER}"
RESULT_GROUP="$(id -gn "${RESULT_OWNER}")"

fix_result_permissions() {
    local path="$1"
    [[ -e "$path" ]] || return 0
    chown -R "${RESULT_OWNER}:${RESULT_GROUP}" "$path"
    chmod -R u+rwX "$path"
}

# Generate timestamp for results directory
# Allow caller to pre-set TIMESTAMP (e.g., ablation scripts inject label here)
export TIMESTAMP=${TIMESTAMP:-$(date "+%b-%d_%H-%M-%S")}

# 2026-10-10 防护：禁止复用已完成的同名结果目录。裸调用会带着残留的旧 TIMESTAMP
# 静默写入并覆盖 out-*_N.tar.gz；确需同目录重跑时显式 export CHATAFL_ALLOW_RERUN=1。
if [[ "${CHATAFL_ALLOW_RERUN:-0}" != "1" ]]; then
    for _completed_dir in "${RESULTS_ROOT}"/results-*_"${TIMESTAMP}"; do
        if [[ -d "$_completed_dir" && -f "$_completed_dir/run_summary.csv" ]]; then
            echo "[ERROR] 结果目录已完成并存在归档标记：${_completed_dir}" >&2
            echo "        拒绝以 TIMESTAMP=${TIMESTAMP} 重跑（会覆盖既有归档）。确需重跑：export CHATAFL_ALLOW_RERUN=1" >&2
            exit 3
        fi
    done
fi

export TARGET_LIST=$1
export FUZZER_LIST=$2

if [[ "x$TARGET_LIST" == "x" ]] || [[ "x$FUZZER_LIST" == "x" ]]
then
    echo "Usage: $0 TARGET FUZZER"
    echo "Known fuzzers: aflnet,chatafl,chatafl-cl1,chatafl-cl2,loopfuzz,stateafl,all"
    exit 1
fi

normalize_fuzzer_list() {
    local raw="$1" item canon out=""
    for item in $(echo "$raw" | tr ',' ' '); do
        [[ -n "$item" ]] || continue
        canon="${item,,}"
        if [[ "$canon" != all ]] && ! matrix_is_registered_fuzzer "$canon"; then
            echo "[ERROR] Unknown fuzzer: $item" >&2
            echo "[ERROR] Known fuzzers: ${REGISTERED_FUZZERS[*]},all" >&2
            exit 2
        fi
        out="${out:+$out,}$canon"
    done
    if [[ -z "$out" ]]; then
        echo "[ERROR] Empty fuzzer list" >&2
        exit 2
    fi
    echo "$out"
}

validate_target_list() {
    local raw="$1" item
    for item in $(echo "$raw" | tr ',' ' '); do
        [[ -n "$item" ]] || continue
        [[ "$item" == all ]] || matrix_is_registered_target "$item" || {
            echo "[ERROR] Unknown target: $item" >&2
            echo "[ERROR] Known targets: ${REGISTERED_TARGETS[*]},all" >&2
            exit 2
        }
    done
}

validate_target_list "$TARGET_LIST"
FUZZER_LIST="$(normalize_fuzzer_list "$FUZZER_LIST")" || exit $?
export FUZZER_LIST

declare -a SELECTED_TARGETS=() SELECTED_FUZZERS=()
matrix_expand_selection targets "$TARGET_LIST" REGISTERED_TARGETS SELECTED_TARGETS || exit $?
matrix_expand_selection fuzzers "$FUZZER_LIST" REGISTERED_FUZZERS SELECTED_FUZZERS || exit $?

# The coverage wrapper uses the frame-ledger replayer for every structured
# AFLNet corpus. Build it once before parallel workers start, so workers never
# race while updating a shared host binary. This does not rebuild any fuzzer.
if [[ "${CHATAFL_EXECUTION_MODE:-dev}" != image ]]; then
    REPLAYER_SOURCE="${PROJECT_ROOT}/LoopFuzz"
    # run_ablation.sh can launch several run_dev.sh parents at once.
    exec 9>"/tmp/chatafl-coverage-replayer-$(id -u).lock" || exit 2
    flock -x 9 || exit 2
    if ! make -C "$REPLAYER_SOURCE" aflnet-replay; then
        echo "[ERROR] Failed to build coverage replayer: $REPLAYER_SOURCE/aflnet-replay" >&2
        exit 2
    fi
    REPLAYER_CAPABILITIES="$("${REPLAYER_SOURCE}/aflnet-replay" --capabilities)" || exit 2
    for capability in loopfuzz-replay-frame-ledger-v1 peer-reset-after-input-end-v1 terminal-quit-reply-v6; do
        if [[ " $REPLAYER_CAPABILITIES " != *" $capability "* ]]; then
            echo "[ERROR] Coverage replayer is missing capability: $capability" >&2
            exit 2
        fi
    done
    flock -u 9
    exec 9>&-
fi

# ── StateAFL 扩展钩子（开闭原则：不修改下方任何既有目标块）──────────────
# StateAFL 与其他 fuzzer 的三个关键差异，由该钩子统一封装：
#   1) 镜像：<target>-stateafl——目标必须用 StateAFL 自带的 afl-clang-fast 编译
#      （subjects/<proto>/<target>/Dockerfile-stateafl）；
#   2) 种子：只认 4 字节长度前缀的 replayable 格式，通过 STATEAFL_INPUTS
#      注入 common 层的 -e INPUTS（run.sh 支持 INPUTS 环境变量覆盖）；
#   3) OPTIONS 逐目标镜像该目标的 loopfuzz 行，保证臂间可比。
# 新增 StateAFL 目标 = 在 matrix_targets.tsv 登记选项和种子目录 + 构建对应镜像。

stateafl_target_config() {
    local options inputs
    options="$(matrix_target_value "$1" stateafl_options)" || return 1
    inputs="$(matrix_target_value "$1" stateafl_inputs)" || return 1
    [[ "$options" != - && "$inputs" != - ]] || return 1
    options="${options//%T4%/$((TEST_TIMEOUT * 4))}"
    options="${options//%T%/$TEST_TIMEOUT}"
    printf '%s|%s\n' "$options" "$inputs"
}

stateafl_dispatch_one() {
    local target="$1" mode="$2" cfg opts inputs
    # Missing StateAFL assets always fail closed: an "all" campaign must not
    # silently omit one of its four required fuzzers.
    if ! cfg="$(stateafl_target_config "$target")"; then
        echo "[ERROR] StateAFL 暂不支持目标 ${target}" >&2
        exit 2
    fi
    if ! docker image inspect "${target}-stateafl" >/dev/null 2>&1; then
        echo "[ERROR] missing StateAFL image ${target}-stateafl; build all original targets with: PFBENCH=$PFBENCH FORCE=0 $EXECUTION_DIR/profuzzbench_build_stateafl.sh" >&2
        exit 2
    fi
    opts="${cfg%%|*}"
    inputs="${cfg##*|}"
    cd $PFBENCH
    RESULTS_DIR="results-${target}_${TIMESTAMP}"
    RESULTS_DIR="${RESULTS_ROOT}/${RESULTS_DIR}"
    mkdir -p "${RESULTS_DIR}"
    chown "${RESULT_OWNER}:${RESULT_GROUP}" "${RESULTS_DIR}"
    STATEAFL_INPUTS="/home/ubuntu/experiments/${inputs}" \
    profuzzbench_exec_common_dev.sh "$target" $NUM_CONTAINERS "${RESULTS_DIR}" stateafl \
        "out-${target}-stateafl" "${opts}" $TIMEOUT $SKIPCOUNT & EXEC_PIDS+=("$!")
}

stateafl_dispatch() {
    local t="$1" mode="$2"
    if [[ "$t" == "all" ]]; then
        for t in "${STANDARD_TARGETS[@]}"; do
            stateafl_dispatch_one "$t" "$mode"
        done
    else
        stateafl_dispatch_one "$t" "$mode"
    fi
}

stateafl_preflight() {
    local target cfg item explicitly_selected
    for target in "${SELECTED_TARGETS[@]}"; do
        if ! cfg="$(stateafl_target_config "$target")"; then
            explicitly_selected=0
            for item in $(echo "$TARGET_LIST" | tr ',' ' '); do
                [[ "$item" == "$target" ]] && explicitly_selected=1
            done
            if ((explicitly_selected)); then
                echo "[ERROR] StateAFL 暂不支持目标 ${target}" >&2
                return 2
            fi
            continue
        fi
        if ! docker image inspect "${target}-stateafl" >/dev/null 2>&1; then
            echo "[ERROR] missing StateAFL image ${target}-stateafl; build all original targets with: PFBENCH=$PFBENCH FORCE=0 $EXECUTION_DIR/profuzzbench_build_stateafl.sh" >&2
            return 2
        fi
    done
}

if matrix_contains stateafl "${SELECTED_FUZZERS[@]}"; then
    stateafl_preflight || exit $?
fi


echo
echo "=========================================="
echo "Volume挂载开发模式"
echo "=========================================="
echo "# NUM_CONTAINERS: ${NUM_CONTAINERS}"
echo "# TIMEOUT: ${TIMEOUT} s"
echo "# SKIPCOUNT: ${SKIPCOUNT}"
echo "# TEST TIMEOUT: ${TEST_TIMEOUT} ms"
echo "# TARGET LIST: ${TARGET_LIST}"
echo "# FUZZER LIST: ${FUZZER_LIST}"
echo "# PROJECT_ROOT: ${PROJECT_ROOT}"
echo "=========================================="
echo

dispatch_registered_one() {
    local target="$1" fuzzer="$2" config options docker_name suffix inputs results_dir
    if [[ "$fuzzer" == stateafl ]]; then
        stateafl_dispatch_one "$target" explicit
        return
    fi

    config="$(matrix_target_value "$target" docker_options)" || {
        echo "[ERROR] no Docker options registered for $target" >&2
        return 2
    }
    options="${config//%T4%/$((TEST_TIMEOUT * 4))}"
    options="${options//%T%/$TEST_TIMEOUT}"
    docker_name="$(matrix_fuzzer_value "$fuzzer" docker_name)" || return 2
    suffix="$(matrix_fuzzer_value "$fuzzer" output_suffix)" || return 2
    results_dir="${RESULTS_ROOT}/results-${target}_${TIMESTAMP}"
    mkdir -p "$results_dir" || return 1
    chown "${RESULT_OWNER}:${RESULT_GROUP}" "$results_dir" || return 1
    profuzzbench_exec_common_dev.sh "$target" "$NUM_CONTAINERS" "$results_dir" "$docker_name" \
        "out-${target}-${suffix}" "$options" "$TIMEOUT" "$SKIPCOUNT" &
    EXEC_PIDS+=("$!")
}

echo
echo "=========================================="
echo "Volume挂载开发模式"
echo "=========================================="
echo "# NUM_CONTAINERS: ${NUM_CONTAINERS}"
echo "# TIMEOUT: ${TIMEOUT} s"
echo "# SKIPCOUNT: ${SKIPCOUNT}"
echo "# TEST TIMEOUT: ${TEST_TIMEOUT} ms"
echo "# TARGET LIST: ${TARGET_LIST}"
echo "# FUZZER LIST: ${FUZZER_LIST}"
echo "# PROJECT_ROOT: ${PROJECT_ROOT}"
echo "=========================================="
echo

for TARGET in "${SELECTED_TARGETS[@]}"; do
    for FUZZER in "${SELECTED_FUZZERS[@]}"; do
        # Legacy MQTT images have no StateAFL instrumentation. Under an
        # all-target/all-fuzzer request, omit only this unregistered pair;
        # an explicit request was rejected by preflight above.
        if [[ "$FUZZER" == stateafl ]] && ! stateafl_target_config "$TARGET" >/dev/null; then
            continue
        fi
        echo
        echo "***** RUNNING $FUZZER ON $TARGET (Volume Mode) *****"
        echo
        dispatch_registered_one "$TARGET" "$FUZZER" || exit $?
        sleep "${CHATAFL_DISPATCH_DELAY:-2}"
    done
done

# 等待所有后台任务完成（移到这里实现并行执行）
# Collect per-job exit codes: a bare `wait` always returns 0 and swallows
# failures (e.g. docker name-conflict aborts in profuzzbench_exec_common_dev.sh),
# which made run_ablation.sh report failed groups as "完成".
EXEC_FAIL=0
for _pid in "${EXEC_PIDS[@]}"; do
    if wait "$_pid"; then
        :
    else
        _job_rc=$?
        echo "[ERROR] Background exec job (pid=$_pid) FAILED (exit=${_job_rc})" >&2
        EXEC_FAIL=1
    fi
done

RECOVERY_HELPER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/recover_result_archives.sh"
run_final_recovery_pass() {
    local results_dir recovery_status summary_tmp summary_script
    summary_script="${PFBENCH}/scripts/analysis/run_summary.py"
    for results_dir in "${RESULTS_ROOT}"/results-*_"${TIMESTAMP}"; do
        [[ -d "$results_dir" ]] || continue
        if [[ ! -f "$RECOVERY_HELPER" ]]; then
            echo "[ERROR] Recovery helper missing: $RECOVERY_HELPER (results: $results_dir)" >&2
            EXEC_FAIL=1
        elif bash "$RECOVERY_HELPER" "$results_dir"; then
            :
        else
            recovery_status=$?
            echo "[ERROR] Recovery pass failed for $results_dir (exit $recovery_status)" >&2
            EXEC_FAIL=1
        fi
        if [[ -f "$summary_script" ]]; then
            summary_tmp="${results_dir}/.run_summary.csv.tmp.$$"
            if python3 "$summary_script" "$results_dir" --timeout-min "$((TIMEOUT / 60))" > "$summary_tmp"; then
                fix_result_permissions "$summary_tmp"
                mv -f -- "$summary_tmp" "${results_dir}/run_summary.csv"
                fix_result_permissions "${results_dir}/run_summary.csv"
            else
                echo "[ERROR] Final run_summary generation failed for $results_dir" >&2
                [[ ! -e "$summary_tmp" ]] || rm -f -- "$summary_tmp"
                EXEC_FAIL=1
            fi
        else
            echo "[ERROR] Summary generator missing: $summary_script" >&2
            EXEC_FAIL=1
        fi
        fix_result_permissions "$results_dir"
    done
}
run_final_recovery_pass

echo
echo "=========================================="
if [[ $EXEC_FAIL -ne 0 ]]; then
    echo "❌ Volume挂载模式测试完成（存在失败的 exec 任务，退出码=1）"
    echo "=========================================="
    exit 1
fi
echo "✅ Volume挂载模式测试完成"
echo "=========================================="
