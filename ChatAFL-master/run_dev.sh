#!/bin/bash

# ═══ SAFETY WARNING ═════════════════════════════════════════════════
# NEVER run: rm -rf benchmark/results-*_phase2_*  while campaigns are
# active or their containers are retained. This has caused data loss.
# Use the specific full timestamp path when cleaning up completed runs.
# Use salvage_from_container.sh for manual container data recovery.
# ═══════════════════════════════════════════════════════════════════

# Volume挂载开发模式运行脚本
# 用法：./run_dev.sh NUM_CONTAINERS TIMEOUT_MINUTES TARGET FUZZER
# 后端：默认自动选择（Docker 可用优先，否则 native）；也可设置
# EXECUTION_BACKEND=docker|native 显式指定。native 使用导出的镜像 rootfs + proot。
#
# ⚠️ 严禁在仍有实例运行时原地编辑本文件（2026-10-10 事故：bash 按偏移增量读取
#    脚本，22h 长命令返回后会执行被编辑移位的字节，拉起 6 波 10×24h rogue 容器）。
#    修改前先 `pgrep -f run_dev.sh` 确认为空，或 cp 成新文件再改。
#    下游 profuzzbench_exec_all_dev.sh 已强制显式参数、缺参即退出（双保险）。

SCRIPT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PFBENCH="$SCRIPT_ROOT/benchmark"
cd "$PFBENCH"
source "$PFBENCH/scripts/execution/matrix_contract.sh"

PATH=$PATH:$PFBENCH/scripts/execution:$PFBENCH/scripts/analysis
NUM_CONTAINERS=$1
TIMEOUT=$(( ${2:-1440} * 60))
SKIPCOUNT="${SKIPCOUNT:-1}"
TEST_TIMEOUT="${TEST_TIMEOUT:-5000}"

export TARGET_LIST=$3
export FUZZER_LIST=$4
export PROJECT_ROOT="$PFBENCH/.."  # ChatAFL-master根目录

if [[ "x$NUM_CONTAINERS" == "x" ]] || [[ "x$TIMEOUT" == "x" ]] || [[ "x$TARGET_LIST" == "x" ]] || [[ "x$FUZZER_LIST" == "x" ]]
then
    echo "Usage: $0 NUM_CONTAINERS TIMEOUT TARGET FUZZER"
    echo "Example: $0 1 30 lightftp loopfuzz"
    echo "         $0 1 30 proftpd stateafl"
    echo "Known fuzzers: aflnet,chatafl,chatafl-cl1,chatafl-cl2,loopfuzz,stateafl,all"
    echo "Backend: auto (default; Docker preferred, then native), docker, or native (proot; 9 standard targets × aflnet,chatafl,loopfuzz,stateafl)"
    echo "Native requires exported image rootfs at NATIVE_IMAGE_ROOTS/<target>/rootfs (default: ~/.cache/chatafl/native-rootfs)."
    echo ""
    echo "Volume挂载开发模式："
    echo "  - 本地代码实时挂载到容器"
    echo "  - 修改本地文件后无需重新构建镜像"
    echo "  - 只需重启容器即可测试"
    echo ""
    echo "LLM API key 设置："
    echo "  export KEY=\"sk-...\""
    echo "  ./run_dev.sh 1 20 mosquitto-v2.0.18 loopfuzz"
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
        [[ -z "$item" ]] && continue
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

# A direct run_dev invocation is always the full-effect campaign. Remove all
# inherited ablation switches before backend dispatch so Docker and native
# runs have the same semantics. Keep only LLM connection/sampling and runner
# infrastructure settings; new CHATAFL ablation switches are cleared by the
# namespace sweep without requiring a fuzzer or target list update.
if [[ "${CHATAFL_FROM_ABLATION:-0}" != "1" ]]; then
    _run_dev_keep=" CHATAFL_LLM_BASE CHATAFL_TOKEN_CAP CHATAFL_MAX_TOKENS CHATAFL_LLM_TIMEOUT_MS CHATAFL_LLM_LOW_SPEED_TIME_SEC CHATAFL_LLM_CONNECT_TIMEOUT CHATAFL_ENRICH_TIMEOUT CHATAFL_LLM_MODEL CHATAFL_TOP_P CHATAFL_EVENT_LOG CHATAFL_EXECUTION_LOG CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC CHATAFL_CLEAN_CONTAINERS "
    for _run_dev_prefix in CHATAFL_ ABLATION_; do
        while IFS= read -r _run_dev_var; do
            [[ -z "$_run_dev_var" ]] && continue
            [[ "$_run_dev_prefix" == CHATAFL_ && "$_run_dev_keep" == *" $_run_dev_var "* ]] && continue
            unset "$_run_dev_var" 2>/dev/null || true
        done < <(compgen -A variable "$_run_dev_prefix" 2>/dev/null | sort -u)
    done
    unset CHATAFL_FROM_ABLATION
    echo "[MODE] run_dev full-effect: inherited ablation switches and CHATAFL_LLM_TOTAL_CALL_CAP cleared"
fi

# Backend extension point: resolve the registered provider before Docker-only
# setup. The existing Docker path remains unchanged; native uses its adapter.
source "$PFBENCH/scripts/execution/execution_backend.sh"
EXECUTION_BACKEND="$(execution_backend_resolve "${EXECUTION_BACKEND:-auto}")" || exit $?
echo "[BACKEND] Selected execution backend: ${EXECUTION_BACKEND}"
execution_backend_dispatch "$EXECUTION_BACKEND" \
    "$PFBENCH" "$NUM_CONTAINERS" "$TIMEOUT" "$TARGET_LIST" "$FUZZER_LIST" || exit $?

# Freeze the host-side execution layer before any potentially long setup or
# campaign work.  Child dispatchers and their helpers resolve through PATH.
EXEC_SNAPSHOT_DIR="$(mktemp -d "/tmp/loopfuzz-exec-snapshot-$$.XXXXXX")" || {
    echo "[ERROR] 无法创建执行脚本快照目录" >&2
    exit 1
}
cleanup_exec_snapshot() {
    [[ -n "${EXEC_SNAPSHOT_DIR:-}" && -d "$EXEC_SNAPSHOT_DIR" ]] && rm -rf -- "$EXEC_SNAPSHOT_DIR"
}
trap cleanup_exec_snapshot EXIT

mkdir -p "$EXEC_SNAPSHOT_DIR/execution" "$EXEC_SNAPSHOT_DIR/analysis" || {
    echo "[ERROR] 无法初始化执行脚本快照目录: $EXEC_SNAPSHOT_DIR" >&2
    exit 1
}
if ! cp -a "$PFBENCH"/scripts/execution/*.sh "$PFBENCH"/scripts/execution/*.py "$PFBENCH"/scripts/execution/*.tsv "$EXEC_SNAPSHOT_DIR/execution/" || \
   ! cp -a "$PFBENCH/scripts/analysis/run_summary.py" "$EXEC_SNAPSHOT_DIR/analysis/run_summary.py"; then
    echo "[ERROR] 执行脚本快照复制失败: $EXEC_SNAPSHOT_DIR" >&2
    exit 1
fi
PATH="$EXEC_SNAPSHOT_DIR/execution:$EXEC_SNAPSHOT_DIR/analysis:$PATH"
export PATH
echo "[EXEC-SNAPSHOT] 固定执行脚本版本: $EXEC_SNAPSHOT_DIR"

# ── LLM API Key 验证 ──────────────────────────────────────────────
# CHATAFL_NO_LLM=1：短程验证专用。跳过交互确认，直接以无 LLM 模式运行
# （启动期富集约省 30 分钟——70 分钟级预算下 live555/forked-daapd 等慢目标
# 的有效 fuzz 时间会 otherwise 趋近于零，见 results-live555_Sep-25_01-08-15）。
# 无 LLM fuzzer（stateafl/aflnet）不消耗 KEY：仅当列表含 LLM fuzzer 时才检查。

list_requires_llm_key() {
    local item
    for item in $(echo "$1" | tr ',' ' '); do
        case "$item" in
            loopfuzz|chatafl|chatafl-cl1|chatafl-cl2) return 0 ;;
        esac
    done
    return 1
}

if [[ "${CHATAFL_MOCK_LLM:-0}" == "1" ]]; then
    if [[ "$FUZZER_LIST" != "loopfuzz" ]]; then
        echo "[ERROR] CHATAFL_MOCK_LLM=1 is supported only with the loopfuzz fuzzer." >&2
        exit 2
    fi
    MOCK_PORT="${MOCK_PORT:-8099}"
    if [[ ! "$MOCK_PORT" =~ ^[0-9]+$ ]] || (( MOCK_PORT < 1 || MOCK_PORT > 65535 )); then
        echo "[ERROR] MOCK_PORT must be an integer in [1, 65535]" >&2
        exit 2
    fi
    KEY="${KEY:-loopfuzz-mock-key}"
    # Do NOT force =0 here: a nollm8 arm exports CHATAFL_NO_LLM=1 and this
    # line ran AFTER the arm export, silently re-enabling all LLM channels
    # (reproduced 2026-11-02: 225 live calls in a "no-LLM" arm).  Only
    # default to enabled when the caller said nothing.
    CHATAFL_NO_LLM="${CHATAFL_NO_LLM:-0}"
    CHATAFL_LLM_BASE="http://127.0.0.1:${MOCK_PORT}/v1/chat/completions"
    export CHATAFL_MOCK_LLM MOCK_PORT CHATAFL_NO_LLM CHATAFL_LLM_BASE
    echo "[MODE] container-local LoopFuzz Mock enabled (port ${MOCK_PORT}); LLM remains enabled"
elif [[ "${CHATAFL_NO_LLM:-0}" == "1" ]]; then
    KEY=""
    echo "[MODE] CHATAFL_NO_LLM=1：无 LLM 模式（无富集，语法假设/种子富集/高原突破全部关闭）"
elif ! list_requires_llm_key "$FUZZER_LIST"; then
    KEY=""
    echo "[MODE] fuzzer 列表（${FUZZER_LIST}）不含 LLM 组件：跳过 KEY 检查"
elif [[ -z "${KEY}" ]]; then
    echo ""
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║  ⚠  WARNING: KEY 环境变量为空！                             ║"
    echo "║                                                            ║"
    echo "║  LLM 功能（语法假设、种子富集、高原突破）将全部失效。        ║"
    echo "║  LoopFuzz 将回退到纯硬编码模式运行。                     ║"
    echo "║                                                            ║"
    echo "║  设置方法:  export KEY=\"sk-...\"                            ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo ""
    read -t 10 -p "继续运行（无LLM模式）？[y/N] " confirm
    if [[ "${confirm}" != "y" && "${confirm}" != "Y" ]]; then
        echo "已取消。请先设置 KEY 后重试。"
        exit 1
    fi
    echo "[WARN] 以无LLM模式继续运行..."
else
    echo "[✓] KEY 已设置 (长度=${#KEY})"
fi

# ── 结果目录时间戳（提前生成 + 醒目打印）─────────────────────────────
# profuzzbench_exec_all_dev.sh 用 TIMESTAMP 命名结果目录：
#   benchmark/results-<target>_<TIMESTAMP>/
# 独立调用时 TIMESTAMP 未设 → exec 脚本自行生成 → 用户无法预知。
# 这里提前生成并 export，确保：
#   1) 用户在终端第一屏就能看到确切目录名
#   2) exec 脚本使用同一值（不重复生成）
#   3) run_ablation.sh 调用时透传已设的 TIMESTAMP，仅回显
if [[ -z "${TIMESTAMP:-}" ]]; then
    export TIMESTAMP="$(date "+%b-%d_%H-%M-%S")"
fi
_RESULT_DIR="benchmark/results-$(echo ${TARGET_LIST} | tr ',' '_')_${TIMESTAMP}"
echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  结果目录时间戳: ${TIMESTAMP}"
echo "║  预期结果路径:   ${_RESULT_DIR}"
echo "║  查找命令:       ls -d ${_RESULT_DIR}"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# 使用开发版本的执行脚本（带Volume挂载）
# 消融变量仅在 run_ablation.sh 设置 CHATAFL_FROM_ABLATION=1 时透传；
# 独立 run_dev 已在 backend dispatch 前清理继承值。LLM 运行参数和审计日志
# 仍按显式配置传入，以便 full-effect 运行可复现。
CHATAFL_GIT_COMMIT="$(git -C "$PROJECT_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
PFBENCH=$PFBENCH PATH=$PATH NUM_CONTAINERS=$NUM_CONTAINERS TIMEOUT=$TIMEOUT \
  SKIPCOUNT=$SKIPCOUNT TEST_TIMEOUT=$TEST_TIMEOUT KEY="$KEY" \
  LLM_MODEL="${LLM_MODEL:-codex-auto-review}" PROJECT_ROOT="$PROJECT_ROOT" \
  CHATAFL_HYPOTHESIS="${CHATAFL_HYPOTHESIS:-}" \
  CHATAFL_NO_REFINEMENT="${CHATAFL_NO_REFINEMENT:-}" \
  CHATAFL_NO_FRONTIER="${CHATAFL_NO_FRONTIER:-}" \
  CHATAFL_NO_ESCAPE_AMP="${CHATAFL_NO_ESCAPE_AMP:-}" \
  CHATAFL_NO_LEXKILL="${CHATAFL_NO_LEXKILL:-}" \
  CHATAFL_NO_NESTIMB="${CHATAFL_NO_NESTIMB:-}" \
  CHATAFL_NO_TRANSPORTSAT="${CHATAFL_NO_TRANSPORTSAT:-}" \
  CHATAFL_NO_TUNNELSWITCH="${CHATAFL_NO_TUNNELSWITCH:-}" \
  CHATAFL_KNOWLEDGE_LEVEL="${CHATAFL_KNOWLEDGE_LEVEL:-}" \
  KAMAILIO_TCP="${KAMAILIO_TCP:-}" \
  CHATAFL_CLEAN_CONTAINERS="${CHATAFL_CLEAN_CONTAINERS:-}" \
  CHATAFL_NO_ADAPTIVE="${CHATAFL_NO_ADAPTIVE:-}" \
  CHATAFL_NO_STATE_PROMPT="${CHATAFL_NO_STATE_PROMPT:-}" \
  CHATAFL_NO_ADMISSION="${CHATAFL_NO_ADMISSION:-}" \
  CHATAFL_ADMISSION_LOG="${CHATAFL_ADMISSION_LOG:-}" \
  CHATAFL_ABLATION_THRESHOLD="${CHATAFL_ABLATION_THRESHOLD:-}" \
  CHATAFL_MAX_TOKENS="${CHATAFL_MAX_TOKENS:-}" \
  CHATAFL_LLM_TIMEOUT_MS="${CHATAFL_LLM_TIMEOUT_MS:-}" \
  CHATAFL_LLM_LOW_SPEED_TIME_SEC="${CHATAFL_LLM_LOW_SPEED_TIME_SEC:-}" \
  CHATAFL_LLM_BASE="${CHATAFL_LLM_BASE:-}" \
  CHATAFL_MOCK_LLM="${CHATAFL_MOCK_LLM:-0}" \
  MOCK_PORT="${MOCK_PORT:-8099}" \
  MOCK_LATENCY="${MOCK_LATENCY:-1}" \
  MOCK_ERROR_RATE="${MOCK_ERROR_RATE:-1.5}" \
  MOCK_SEED="${MOCK_SEED:-20261102}" \
  MOCK_MODEL="${MOCK_MODEL:-}" \
  CHATAFL_MOCK_MIX="${CHATAFL_MOCK_MIX:-}" \
  CHATAFL_EPISODE_ENERGY="${CHATAFL_EPISODE_ENERGY:-}" \
  CHATAFL_LLM_TOTAL_CALL_CAP="${CHATAFL_LLM_TOTAL_CALL_CAP:-}" \
  CHATAFL_CAMPAIGN_CALL_BUDGET="${CHATAFL_CAMPAIGN_CALL_BUDGET:-}" \
  CHATAFL_CAMPAIGN_STOP_MODE="${CHATAFL_CAMPAIGN_STOP_MODE:-}" \
  CHATAFL_CAMPAIGN_DURATION_SEC="${CHATAFL_CAMPAIGN_DURATION_SEC:-}" \
  CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC="${CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC:-}" \
  CHATAFL_TOKEN_CAP="${CHATAFL_TOKEN_CAP:-}" \
  CHATAFL_TOP_P="${CHATAFL_TOP_P:-}" \
  CHATAFL_TOKEN_CAP="${CHATAFL_TOKEN_CAP:-}" \
  CHATAFL_CALIBRATION="${CHATAFL_CALIBRATION:-}" \
  CHATAFL_CAL_GAMMA="${CHATAFL_CAL_GAMMA:-}" \
  CHATAFL_CAL_EPSILON="${CHATAFL_CAL_EPSILON:-}" \
  CHATAFL_PROVISIONAL_BUDGET="${CHATAFL_PROVISIONAL_BUDGET:-}" \
  CHATAFL_PROVISIONAL_TTL_MS="${CHATAFL_PROVISIONAL_TTL_MS:-}" \
  CHATAFL_CHURN_CAP="${CHATAFL_CHURN_CAP:-}" \
  CHATAFL_SEED_RETRY_CAP="${CHATAFL_SEED_RETRY_CAP:-}" \
  CHATAFL_CODE_RETAIN="${CHATAFL_CODE_RETAIN:-}" \
  CHATAFL_TEST_FORCE_CODE_RETAIN="${CHATAFL_TEST_FORCE_CODE_RETAIN:-}" \
  CHATAFL_NO_LLM="${CHATAFL_NO_LLM:-}" \
  CHATAFL_STATE_SELECT="${CHATAFL_STATE_SELECT:-}" \
  CHATAFL_PROVISIONAL_MAX_LIVE="${CHATAFL_PROVISIONAL_MAX_LIVE:-}" \
  CHATAFL_PV_EARLY_STOP="${CHATAFL_PV_EARLY_STOP:-}" \
  CHATAFL_PV_EARLY_STOP_DUAL="${CHATAFL_PV_EARLY_STOP_DUAL:-}" \
  CHATAFL_EVENT_LOG="${CHATAFL_EVENT_LOG:-}" \
  CHATAFL_GIT_COMMIT="$CHATAFL_GIT_COMMIT" \
  "$EXEC_SNAPSHOT_DIR/execution/profuzzbench_exec_all_dev.sh" ${TARGET_LIST} ${FUZZER_LIST}
