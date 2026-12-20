#!/bin/bash
# ============================================================================
# monitor.sh — 实时监控运行中容器的覆盖率、状态空间探索、crash 和逻辑漏洞
#
# 用法:
#   ./monitor.sh                     # 监控所有运行中的模糊测试容器
#   ./monitor.sh exim                # 只监控 exim 协议的容器
#   ./monitor.sh exim,mosquitto      # 监控多个协议 (逗号分隔)
#   ./monitor.sh exim -i 60          # 监控 exim，每60秒刷新
#   ./monitor.sh -o /tmp/monitor     # 指定输出目录
#   ./monitor.sh -1                  # 只采集一次然后退出
#   ./monitor.sh --csv               # 同时输出CSV文件供后续绘图
#
# 原理:
#   通过 docker exec 只读读取容器内 fuzzer_stats / plot_data / ipsm.dot /
#   replayable-violations/ 目录, 仅使用 cat / grep / wc / ls 等轻量命令，
#   不影响容器内模糊测试进程
#
# 监控指标:
#   1. 覆盖率 & 执行效率: bitmap_cvg, paths_total, execs_done, execs_per_sec
#   2. Crash / Hang:     unique_crashes, unique_hangs
#   3. 状态空间:         ipsm.dot (nodes, edges)
#   4. 逻辑漏洞(Viola):   replayable-violations/ 文件计数 + oracle_unique_violations
#   5. MQTT Diff:        mqtt_diff_obs/pos/avg/last (multi-broker divergence)
#   6. LLM Token Cost:   llm_total_calls, prompt/completion tokens
#   7. Ablation/Arm:     direct | gated_fixed | calibrated | cal_gamma099/100
#                        | wo_* 消融组 — fuzzer_stats 的 arm 字段为运行时真值,
#                        run-config.jsonl / 启动环境仅作字段缺失时回退 (与 run_ablation.sh 组名等价)
#                        | salvageN / wrapgateN / wrapdirectN (Q1 固定阈值族)
#                        | q1aN/q1bN/q1cN/q1dN (Q1 策略臂: 直接服务/停放/回流/证据复合)
#                        | lopN/louN/lorN/logcN/logsN (P0-9 谓词 leave-one-out)
#                        | shadowrandN (P0-21 无偏随机影子抽样)
#   8. 宿主机磁盘:       根分区 used/total/avail + 使用率, 超 DISK_WARN_PCT
#                        (默认85%) 变黄、超 DISK_CRIT_PCT (默认92%) 变红加 ⚠
#
# 开闭原则 (系统总览区段注册表):
#   print_system_overview 不再硬编码各指标行, 而是按 HOST_SECTIONS 数组
#   依次调用 host_section_<name>() 渲染函数。新增系统指标 (如 inode、网络、
#   GPU) 只需两步, 不改动渲染主流程:
#     1. 按约定实现 host_section_<name>() — 自采集自格式化, 输出若干完整行
#     2. 在 HOST_SECTIONS 数组末尾追加该函数名
#
# 开闭原则 (实验臂解析器注册表):
#   scripts/monitor_arms.sh 中新增解析器并注册到 MONITOR_ABLATION_RESOLVERS，
#   需要的新环境字段追加到 MONITOR_ABLATION_ENV_KEYS；原解析器保留兜底，
#   主表、分组汇总、CSV、机制面板共享解析结果，无需逐个修改显示分支。
#
# LLM 统计说明（2026-03 起）:
#   monitor.sh 优先且仅使用 fuzzer_stats 内的 llm_* 字段，
#   这些字段来自 API usage（prompt_tokens/completion_tokens）精确值。
#   若容器尚未写出 fuzzer_stats 或缺少 llm_* 字段，则显示为 missing，
#   不再使用 bytes/4 近似估算，避免误导。
#
# Violation 监控（2026-05 起）:
#   - 主表 "Viola" 列: replayable-violations/ 文件数 (回退到 oracle_unique_violations)
#   - CSV: oracle_unique_violations, viol_file_count
#
# MQTT Differential Fuzzing（2026-05 起）:
#   - 仅对 MQTT 容器显示，检测多 broker 间响应差异
#   - Obs/Pos: 采样数/阳性数, AvgSig/LastSig: 平均/最新散度信号 [0,1]
#   - CSV: mqtt_diff_obs, mqtt_diff_pos, mqtt_diff_avg, mqtt_diff_last
# ============================================================================

set -euo pipefail

MONITOR_SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Backend providers implement discover/outdir/read/tail/env/ipsm/target/fuzzer.
# Add a provider script and register its name here; collectors and renderers
# consume the common normalized row below.
# Registered backend providers. Add provider functions below and append its name here.
MONITOR_BACKENDS=(docker native)


monitor_backend_docker_discover() {
    local cid outdir target
    command -v docker >/dev/null 2>&1 || return 0
    while IFS= read -r cid; do
        [[ -n "$cid" ]] || continue
        outdir=$(monitor_backend_docker_outdir "$cid")
        [[ -n "$outdir" ]] || continue
        target=$(target_label "$outdir")
        target_matches_filter "$target" && printf 'docker@%s\n' "$cid"
    done < <(docker ps -q 2>/dev/null || true)
}

monitor_backend_docker_read() { docker exec "$1" cat "$2" 2>/dev/null; }
monitor_backend_docker_tail() { docker exec "$1" tail -n "$3" "$2" 2>/dev/null; }
monitor_backend_docker_env() {
    docker exec "$1" bash -c 'cat /proc/1/environ 2>/dev/null | tr "\\0" "\\n" | grep "^CHATAFL_"' 2>/dev/null || true
}
monitor_backend_docker_ipsm() {
    local nodes edges
    nodes=$(docker exec "$1" grep -c '\[color=' "$2" 2>/dev/null) || true
    edges=$(docker exec "$1" grep -c '\->' "$2" 2>/dev/null) || true
    printf '%s %s\n' "${nodes:--}" "${edges:--}"
}

monitor_backend_native_discover() {
    local root="${NATIVE_MONITOR_ROOT:-$MONITOR_SCRIPT_DIR/benchmark}" metadata result_dir outdir target
    [[ -d "$root" ]] || return 0
    while IFS= read -r metadata; do
        result_dir=$(dirname "$metadata")
        target=$(awk -F= '$1=="target" {print $2; exit}' "$metadata")
        target=${target:-unknown}
        for outdir in "$result_dir"/out-*; do
            [[ -d "$outdir" ]] || continue
            target=$(target_label "$outdir")
            target=${target:-unknown}
            target_matches_filter "$target" || continue
            local run_status
            if run_status=$(monitor_backend_native_run_status "$outdir" "$target"); then
                [[ "$run_status" == running ]] || continue
            else
                # Older native results predate per-run status metadata.
                monitor_backend_native_legacy_active "$outdir" || continue
            fi
            printf 'native@%s\n' "$outdir"
        done
    done < <(find "$root" -type f -name run-metadata.txt -print 2>/dev/null | sort)
}

monitor_backend_native_legacy_active() {
    local outdir="$1" stale_after="${NATIVE_MONITOR_STALE_SEC:-180}" last_update now age
    [[ -f "$outdir/fuzzer_stats" ]] || return 1
    [[ "$stale_after" =~ ^[0-9]+$ ]] || stale_after=180
    last_update=$(awk -F: '$1 ~ /^[[:space:]]*last_update[[:space:]]*$/ {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2)
        print $2
        exit
    }' "$outdir/fuzzer_stats")
    [[ "$last_update" =~ ^[0-9]+$ ]] || return 1
    now=$(date +%s)
    age=$((now - last_update))
    (( age >= 0 && age <= stale_after ))
}

monitor_backend_native_run_status() {
    local outdir="$1" target="$2" root outname archive status_file status
    local status_target status_fuzzer
    local -a roots=() candidates=()
    outname=$(basename "$outdir")
    roots+=("$(dirname "$outdir")" "$(dirname "$(dirname "$outdir")")")

    # Current native matrix runs map each output directory to a status file
    # through the result manifest.
    for root in "${roots[@]}"; do
        [[ -f "$root/.result_manifest.tsv" ]] || continue
        # Matrix manifests store the logical output name; each replica is
        # materialized as <logical-name>_<run-index>.
        archive=$(awk -F '\t' -v out="$outname" \
            '$6 == out || ($6 "_" $1) == out {print $7; exit}' \
            "$root/.result_manifest.tsv")
        [[ -n "$archive" ]] || continue
        status_file="$root/.sample_status/$archive.status"
        [[ -f "$status_file" ]] || continue
        status=$(awk -F= '$1 == "status" {print $2; exit}' "$status_file")
        [[ -n "$status" ]] || continue
        printf '%s\n' "$status"
        return 0
    done

    # Legacy native runs may have one status file but no matching manifest
    # outdir. Use identity fields when present; accept a sole legacy record.
    for root in "${roots[@]}"; do
        candidates=()
        for status_file in "$root"/.sample_status/*.status; do
            [[ -f "$status_file" ]] || continue
            status_target=$(awk -F= '$1 == "target" {print $2; exit}' "$status_file")
            status_fuzzer=$(awk -F= '$1 == "fuzzer" {print $2; exit}' "$status_file")
            [[ -z "$status_target" || "$status_target" == "$target" ]] || continue
            [[ -z "$status_fuzzer" || "${status_fuzzer,,}" == "$(fuzzer_label "$outdir" | tr '[:upper:]' '[:lower:]')" ]] || continue
            candidates+=("$status_file")
        done
        if [[ ${#candidates[@]} -eq 1 ]]; then
            status=$(awk -F= '$1 == "status" {print $2; exit}' "${candidates[0]}")
            if [[ -n "$status" ]]; then
                printf '%s\n' "$status"
                return 0
            fi
        fi
    done
    return 1
}

monitor_backend_native_outdir() { printf '%s\n' "$1"; }
monitor_backend_native_read() { cat -- "$2" 2>/dev/null; }
monitor_backend_native_tail() { tail -n "$3" -- "$2" 2>/dev/null; }
monitor_backend_native_env() { :; }
monitor_backend_native_ipsm() {
    local nodes edges
    nodes=$(grep -c '\[color=' "$2" 2>/dev/null) || true
    edges=$(grep -c '\->' "$2" 2>/dev/null) || true
    printf '%s %s\n' "${nodes:--}" "${edges:--}"
}


# ─── 颜色 ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; RST='\033[0m'

# ─── 默认参数 ───────────────────────────────────────────────────────────────
INTERVAL=30
ONCE=0
OUT_DIR=""
CSV_MODE=0
FILTER=""           # 协议过滤器，空=全部
DISK_WARN_PCT="${DISK_WARN_PCT:-85}"   # 根分区使用率黄色告警阈值 (%)
DISK_CRIT_PCT="${DISK_CRIT_PCT:-92}"   # 根分区使用率红色告警阈值 (%)
MECH=0              # v3.5 机制面板（纯增量扩展：episode/兜底/生命周期/血缘/身份）

usage() {
    echo "Usage: $0 [PROTOCOL[,PROTOCOL...]] [-i interval_sec] [-o output_dir] [-1] [--csv] [-h]"
    echo ""
    echo "  PROTOCOL   协议名 (exim, mosquitto, pure-ftpd, ...) 多个用逗号分隔"
    echo "             不指定则监控所有运行中的容器"
    echo "  -i SEC     采集间隔秒数 (默认 30)"
    echo "  -o DIR     输出目录 (默认仅终端输出)"
    echo "  -1         单次采集后退出"
    echo "  --csv      同时生成CSV时间序列文件"
    echo "  --mech     追加LoopFuzz机制面板：episode/自旋/兜底计数/provisional/血缘/身份/告警"
    echo "  -h         显示帮助"
    echo ""
    echo "Env:"
    echo "  DISK_WARN_PCT=85  DISK_CRIT_PCT=92   根分区使用率黄/红告警阈值(%)"
    echo ""
    echo "Examples:"
    echo "  $0                     # 监控全部"
    echo "  $0 exim                # 只看 exim"
    echo "  $0 exim,mosquitto -1   # 看 exim 和 mosquitto，单次"
    echo "  $0 exim -i 60 --csv    # exim，60s间隔，输出CSV"
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -i)   INTERVAL="$2"; shift 2 ;;
        -o)   OUT_DIR="$2"; shift 2 ;;
        -1)   ONCE=1; shift ;;
        --csv) CSV_MODE=1; shift ;;
        --mech) MECH=1; shift ;;
        -h|--help) usage ;;
        -*) echo "Unknown option: $1"; usage ;;
        *)  # 位置参数 → 协议过滤器
            if [[ -z "$FILTER" ]]; then
                FILTER="$1"
            else
                FILTER="${FILTER},$1"
            fi
            shift ;;
    esac
done

if [[ -n "$OUT_DIR" ]]; then
    mkdir -p "$OUT_DIR"
    CSV_MODE=1  # 指定输出目录时自动启用CSV
fi

# ─── 工具函数 ───────────────────────────────────────────────────────────────

# 自动探测容器内的 out-* 目录路径
# 支持结构:
#   单层: /home/ubuntu/experiments/out-<target>-<fuzzer>          (mosquitto等)
#   两层: /home/ubuntu/experiments/<target>/out-<target>-<fuzzer> (exim/proftpd等)
#   三层: /home/ubuntu/experiments/<a>/<b>/out-<target>-<fuzzer>  (live555: live/testProgs/out-live555-*)
#   四层: /home/ubuntu/experiments/<a>/<b>/<c>/out-<target>-<fuzzer> (lightftp: LightFTP/Source/Release/out-lightftp-*)
detect_outdir() {
    local key="$1" backend identity
    if [[ "$key" == *@* ]]; then
        backend="${key%%@*}"; identity="${key#*@}"
    else
        backend=docker; identity="$key"
    fi
    "monitor_backend_${backend}_outdir" "$identity"
}

monitor_provider_read() {
    local key="$1" backend identity
    if [[ "$key" == *@* ]]; then
        backend="${key%%@*}"; identity="${key#*@}"
    else
        backend=docker; identity="$key"
    fi
    "monitor_backend_${backend}_read" "$identity" "$2"
}

monitor_provider_tail() {
    local key="$1" backend identity
    if [[ "$key" == *@* ]]; then
        backend="${key%%@*}"; identity="${key#*@}"
    else
        backend=docker; identity="$key"
    fi
    "monitor_backend_${backend}_tail" "$identity" "$2" "${3:-1}"
}

monitor_provider_env() {
    local key="$1" backend identity
    if [[ "$key" == *@* ]]; then
        backend="${key%%@*}"; identity="${key#*@}"
    else
        backend=docker; identity="$key"
    fi
    "monitor_backend_${backend}_env" "$identity" "$2"
}

monitor_provider_ipsm() {
    local key="$1" backend identity
    if [[ "$key" == *@* ]]; then
        backend="${key%%@*}"; identity="${key#*@}"
    else
        backend=docker; identity="$key"
    fi
    "monitor_backend_${backend}_ipsm" "$identity" "$2"
}

monitor_backend_docker_outdir() {
    local cid="$1"
    docker exec "$cid" bash -c '
        d=$(ls -d /home/ubuntu/experiments/*/out-* 2>/dev/null | head -1)
        if [ -z "$d" ]; then
            d=$(ls -d /home/ubuntu/experiments/out-* 2>/dev/null | head -1)
        fi
        if [ -z "$d" ]; then
            d=$(ls -d /home/ubuntu/experiments/*/*/out-* 2>/dev/null | head -1)
        fi
        if [ -z "$d" ]; then
            d=$(ls -d /home/ubuntu/experiments/*/*/*/out-* 2>/dev/null | head -1)
        fi
        if [ -z "$d" ]; then
            d=$(ls -d /home/ubuntu/experiments/*/*/*/*/out-* 2>/dev/null | head -1)
        fi
        echo "$d"
    ' 2>/dev/null || echo ""
}

# 从 out-dir 名称推断 fuzzer 标签
# out-exim-loopfuzz      → loopfuzz
# out-pure-ftpd-loopfuzz → loopfuzz  (目标名含连字符)
# out-exim-aflnet            → AFLNET
# 方法: 从尾部匹配已知 fuzzer 后缀 (fuzzer 名用下划线, 不会与连字符冲突)
fuzzer_label() {
    local outdir="$1"
    local metadata value
    for metadata in "$outdir/run-metadata.txt" "$(dirname "$outdir")/run-metadata.txt"; do
        [[ -f "$metadata" ]] || continue
        value=$(awk -F= '$1=="fuzzer" {print toupper($2); exit}' "$metadata")
        if [[ -n "$value" ]]; then echo "$value"; return; fi
    done
    local base rest
    base=$(basename "$outdir")
    rest="${base#out-}"          # 去掉 out- 前缀
    if   [[ "$rest" == *-stateafl ]]; then echo "STATEAFL"
    elif [[ "$rest" == *-loopfuzz || "$rest" == *-LoopFuzz ]]; then echo "loopfuzz"
    elif [[ "$rest" == *-chatafl_cl1 ]]; then echo "CHATAFL-CL1"
    elif [[ "$rest" == *-chatafl_cl2 ]]; then echo "CHATAFL-CL2"
    elif [[ "$rest" == *-chatafl ]];     then echo "CHATAFL"
    elif [[ "$rest" == *-aflnet ]];      then echo "AFLNET"
    else echo "${rest##*-}" | tr '[:lower:]' '[:upper:]'
    fi
}

# 从 out-dir 名称推断 target
# out-exim-loopfuzz      → exim
# out-pure-ftpd-loopfuzz → pure-ftpd  (正确保留连字符)
# out-mosquitto-aflnet       → mosquitto
# 方法: 去掉 out- 前缀后, 从尾部剥离已知 fuzzer 后缀, 剩余即为 target
target_label() {
    local outdir="$1"
    local metadata value
    for metadata in "$outdir/run-metadata.txt" "$(dirname "$outdir")/run-metadata.txt"; do
        [[ -f "$metadata" ]] || continue
        value=$(awk -F= '$1=="target" {print $2; exit}' "$metadata")
        if [[ -n "$value" ]]; then echo "$value"; return; fi
    done
    local base rest
    base=$(basename "$outdir")
    rest="${base#out-}"
    if   [[ "$rest" == *-stateafl ]]; then echo "${rest%-stateafl}"
    elif [[ "$rest" == *-loopfuzz ]]; then echo "${rest%-loopfuzz}"
    elif [[ "$rest" == *-LoopFuzz ]]; then echo "${rest%-LoopFuzz}"
    elif [[ "$rest" == *-chatafl_cl1 ]]; then echo "${rest%-chatafl_cl1}"
    elif [[ "$rest" == *-chatafl_cl2 ]]; then echo "${rest%-chatafl_cl2}"
    elif [[ "$rest" == *-chatafl ]];     then echo "${rest%-chatafl}"
    elif [[ "$rest" == *-aflnet ]];      then echo "${rest%-aflnet}"
    else echo "${rest%-*}"
    fi
}

# ─── 消融 / 因果 arm 标签解析 ─────────────────────────────────────────────────
# 标签词表与 run_ablation.sh 组名严格等价:
#   因果 5-arm (paper §七): direct=C(≡wo_admission 环境别名)
#                          gated_fixed=D(≡full 环境别名)
#                          calibrated=E | cal_gamma099(γ=0.99) | cal_gamma100(γ=1.0)
#   策略消融 (core/threshold 预设): wo_all | wo_hypothesis | wo_adaptive |
#                          fixedNNN | wo_refinement | wo_frontier | wo_state_prompt
#                          (多开关混合时按 +wo_xxx 拼接)
# 数据源优先级 (arm 两轴只承认 fuzzer 运行时真值):
#   1. fuzzer_stats 的 arm / calibration / cal_gamma 字段 — fuzzer 自报,
#      不受 run-config.jsonl start 事件在 env 解析前写默认值的滞后影响
#   2. /proc/1/environ 的 CHATAFL_* — 启动配置, arm 字段缺失时回退
# 用法: resolve_ablation_label <arm_name> <cal_flag> <gamma_fs> <env_flags>
#   env_flags: "NONE" (无 CHATAFL_* 环境) 或 9 字段
#     "no_hyp no_refine no_frontier no_adaptive no_sp no_admission cal cal_gamma threshold"
resolve_ablation_label() {
    local arm_name="$1" cal_flag="$2" gamma_fs="$3" env_flags="$4"

    local _no_hyp=0 _no_refine=0 _no_frontier=0 _no_adaptive=0 _no_sp=0 _no_adm=0 _cal=0 _cgamma="-" _thr="-"
    if [[ "$env_flags" != "NONE" && -n "$env_flags" ]]; then
        read -r _no_hyp _no_refine _no_frontier _no_adaptive _no_sp _no_adm _cal _cgamma _thr <<< "$env_flags"
    fi

    # Phase-2 arm 解析: arm 字段为运行时真值, 优先于 env;
    # arm 缺失 (旧版 loopfuzz / 非 loopfuzz) 时回退到启动环境变量
    local no_admission=0 calibration=0 gamma=""
    # Phase-2 新增维度: admission_mode / provisional / shadow / estimator / code_retain
    local _adm_mode="-" _prov="-" _shadow="-" _state_sel="-" _retain=0
    if [[ "$env_flags" != "NONE" && -n "$env_flags" ]]; then
        read -r _ _ _ _ _ _ _ _ _ _adm_mode _prov _shadow _state_sel _retain <<< "$env_flags"
    fi

    # ── Phase-2 精确臂识别 (arm_name + env 双源交叉) ──
    # native: arm 标签或 env 的 admission_mode
    if [[ "$arm_name" == "loopfuzz-native-retention" || "$_adm_mode" == "native" ]]; then
        echo "native"; return
    fi

    # code_retain: gate + U 旁路
    if [[ "$_retain" == "1" ]]; then
        echo "code_retain"; return
    fi

    # direct: C 臂 (arm 标签或显式 ADMISSION_MODE=direct)
    if [[ "$arm_name" == "loopfuzz-direct" || "$_adm_mode" == "direct" ]]; then
        echo "direct"; return
    fi

    # calibrated 族 (先检查, 因为 adm_mode 也是 gate): 通过 state_select 区分估计器
    if [[ "$arm_name" == "loopfuzz-gated-calibrated" || "$cal_flag" == "1" || "$_cal" == "1" ]]; then
        if [[ "$_state_sel" == "ewma" ]]; then
            echo "cal_ewma"; return
        elif [[ "$_state_sel" == "run_rate" ]]; then
            echo "cal_run_rate"; return
        fi
        # 默认 Thompson: 按 γ 细分
        gamma="$gamma_fs"
        if [[ -z "$gamma" || "$gamma" == "-" ]]; then gamma="$_cgamma"; fi
        local label="calibrated"
        if [[ "$gamma" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
            if   awk "BEGIN{exit !($gamma <= 0.993)}"; then label="cal_gamma099"
            elif awk "BEGIN{exit !($gamma >= 0.999)}"; then label="cal_gamma100"
            fi
        fi
        echo "$label"; return
    fi

    # gate 族 (calibrated 已在上面返回): 通过 provisional/shadow 开关区分
    if [[ "$arm_name" == "loopfuzz-gated-fixed" || "$_adm_mode" == "gate" ]]; then
        if [[ "$_prov" == "0" && "$_shadow" == "0" ]]; then
            echo "gate_only"; return
        elif [[ "$_prov" == "1" && "$_shadow" == "0" ]]; then
            echo "gate_prov"; return
        else
            echo "gate"; return   # prov=1 shadow=1 (or unspecified = default)
        fi
    fi

    # ── 旧版回退 (arm_name 为空时用 env 推断) ──
    if [[ -n "$arm_name" ]]; then
        [[ "$arm_name" == "loopfuzz-direct" ]] && no_admission=1
        gamma="$gamma_fs"
    else
        no_admission=$_no_adm
        calibration=$_cal
        gamma="$_cgamma"
    fi
    [[ "$cal_flag" == "1" ]] && calibration=1
    if [[ -z "$gamma" || "$gamma" == "-" ]]; then gamma="$gamma_fs"; fi

    # 无任何 CHATAFL_* 配置且无 arm 字段 → ChatAFL / AFLNet, 不具备消融能力
    if [[ -z "$arm_name" && "$env_flags" == "NONE" ]]; then
        echo "-"
        return
    fi

    # 策略消融开关 (core/threshold 预设维度); 因果 arm 与策略消融正交
    local strat_abl=0
    if [[ "$_no_hyp" == "1" || "$_no_refine" == "1" || "$_no_frontier" == "1" \
          || "$_no_adaptive" == "1" || "$_no_sp" == "1" ]]; then
        strat_abl=1
    fi
    [[ "$_thr" != "-" && "$_thr" != "512" ]] && strat_abl=1

    if [[ $strat_abl -eq 0 ]]; then
        # 纯因果 arm: admission × calibration 两轴完全刻画
        if [[ $no_admission -eq 1 ]]; then
            echo "direct"
        elif [[ $calibration -eq 1 ]]; then
            local label="calibrated"
            if [[ "$gamma" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
                if   awk "BEGIN{exit !($gamma <= 0.993)}"; then label="cal_gamma099"
                elif awk "BEGIN{exit !($gamma >= 0.999)}"; then label="cal_gamma100"
                fi
            fi
            echo "$label"
        else
            echo "gated_fixed"
        fi
        return
    fi

    # 策略消融矩阵: 先精确匹配单变量组, 再退到多开关拼接
    if [[ $_no_hyp -eq 1 && $_no_refine -eq 1 && $_no_frontier -eq 1 && $_no_adaptive -eq 1 && $_no_sp -eq 1 && $no_admission -eq 0 ]]; then
        echo "wo_all"
    elif [[ $_no_hyp -eq 1 && $_no_refine -eq 0 && $_no_frontier -eq 0 && $_no_adaptive -eq 0 && $_no_sp -eq 0 && $no_admission -eq 0 ]]; then
        echo "wo_hypothesis"
    elif [[ $_no_hyp -eq 0 && $_no_refine -eq 0 && $_no_frontier -eq 0 && $_no_adaptive -eq 1 && $_no_sp -eq 0 && $no_admission -eq 0 ]]; then
        if [[ "$_thr" == "-" || "$_thr" == "512" ]]; then
            echo "wo_adaptive"
        else
            echo "fixed$_thr"
        fi
    else
        local parts=""
        [[ $_no_hyp -eq 1 ]]      && parts+="+wo_hypothesis"
        [[ $no_admission -eq 1 ]] && parts+="+wo_admission"
        [[ $_no_refine -eq 1 ]]   && parts+="+wo_refinement"
        [[ $_no_frontier -eq 1 ]] && parts+="+wo_frontier"
        if [[ $_no_adaptive -eq 1 ]]; then
            if [[ "$_thr" != "-" && "$_thr" != "512" ]]; then
                parts+="+fixed$_thr"
            else
                parts+="+wo_adaptive"
            fi
        elif [[ "$_thr" != "-" && "$_thr" != "512" ]]; then
            parts+="+fixed$_thr"
        fi
        [[ $_no_sp -eq 1 ]]       && parts+="+wo_state_prompt"
        [[ $calibration -eq 1 ]]  && parts+="+calibrated"
        local out="${parts#+}"
        echo "${out:-gated_fixed}"
    fi
}

# 从 ipsm.dot 计算节点数和边数 (轻量: 只用 grep -c)
get_ipsm_stats() {
    local key="$1" dot_path="$2"
    local nodes edges
    read -r nodes edges < <(monitor_provider_ipsm "$key" "$dot_path" 2>/dev/null || true)
    nodes=${nodes:--}; edges=${edges:--}
    echo "${nodes} ${edges}"
}

# 计算运行时长 (分钟)
calc_runtime_min() {
    local start_ts="$1"
    local now
    now=$(date +%s)
    echo $(( (now - start_ts) / 60 ))
}

# 读取宿主机 CPU 统计
read_host_cpu_stat() {
    awk '/^cpu / {print $2, $3, $4, $5, $6, $7, $8, $9, $10, $11}' /proc/stat
}

# 计算两次 CPU 采样之间的总体/用户态/内核态/IOWait 占用
calc_host_cpu_usage() {
    local prev=($1)
    local curr=($2)

    local prev_user=${prev[0]} prev_nice=${prev[1]} prev_system=${prev[2]} prev_idle=${prev[3]}
    local prev_iowait=${prev[4]} prev_irq=${prev[5]} prev_softirq=${prev[6]} prev_steal=${prev[7]}

    local curr_user=${curr[0]} curr_nice=${curr[1]} curr_system=${curr[2]} curr_idle=${curr[3]}
    local curr_iowait=${curr[4]} curr_irq=${curr[5]} curr_softirq=${curr[6]} curr_steal=${curr[7]}

    local prev_idle_all=$((prev_idle + prev_iowait))
    local curr_idle_all=$((curr_idle + curr_iowait))
    local prev_non_idle=$((prev_user + prev_nice + prev_system + prev_irq + prev_softirq + prev_steal))
    local curr_non_idle=$((curr_user + curr_nice + curr_system + curr_irq + curr_softirq + curr_steal))
    local prev_total=$((prev_idle_all + prev_non_idle))
    local curr_total=$((curr_idle_all + curr_non_idle))

    local totald=$((curr_total - prev_total))
    local idled=$((curr_idle_all - prev_idle_all))
    local userd=$(((curr_user + curr_nice) - (prev_user + prev_nice)))
    local systemd=$((curr_system - prev_system))
    local iowaitd=$((curr_iowait - prev_iowait))

    if [[ "$totald" -le 0 ]]; then
        echo "0.00 0.00 0.00 0.00"
        return
    fi

    awk -v totald="$totald" -v idled="$idled" -v userd="$userd" -v systemd="$systemd" -v iowaitd="$iowaitd" 'BEGIN {
        total_pct=(totald-idled)*100/totald;
        user_pct=userd*100/totald;
        system_pct=systemd*100/totald;
        iowait_pct=iowaitd*100/totald;
        printf "%.2f %.2f %.2f %.2f", total_pct, user_pct, system_pct, iowait_pct;
    }'
}

# 宿主机内存 / swap 统计（MB）
get_host_mem_stats() {
    awk '
        /^MemTotal:/ {mem_total=$2}
        /^MemAvailable:/ {mem_avail=$2}
        /^SwapTotal:/ {swap_total=$2}
        /^SwapFree:/ {swap_free=$2}
        END {
            mem_used=mem_total-mem_avail;
            swap_used=swap_total-swap_free;
            mem_used_pct=(mem_total>0)?(mem_used*100/mem_total):0;
            swap_used_pct=(swap_total>0)?(swap_used*100/swap_total):0;
            printf "%.0f %.0f %.2f %.0f %.0f %.2f",
                   mem_used/1024, mem_total/1024, mem_used_pct,
                   swap_used/1024, swap_total/1024, swap_used_pct;
        }
    ' /proc/meminfo
}

get_host_loadavg() {
    awk '{print $1, $2, $3}' /proc/loadavg
}

# 根分区磁盘使用统计 (GB): used total avail use_pct
# df -BG 强制以 GB 为单位, 输出与本地化无关
get_host_disk_stats() {
    df -BG / | awk 'NR==2 {total=$2; used=$3; avail=$4; pct=$5;
        gsub(/G/, "", total); gsub(/G/, "", used); gsub(/G/, "", avail); gsub(/%/, "", pct);
        print used, total, avail, pct}'
}

get_host_uptime_human() {
    awk '{
        total=int($1);
        d=int(total/86400);
        h=int((total%86400)/3600);
        m=int((total%3600)/60);
        if (d>0) printf "%dd %02dh %02dm", d, h, m;
        else printf "%02dh %02dm", h, m;
    }' /proc/uptime
}

# ─── 系统总览: 区段渲染函数 + 注册表 (开闭原则扩展点) ───────────────────────
# 约定: 每个 host_section_<name>() 自采集、自格式化, 输出若干完整行,
#       以 printf 收尾保证返回 0 (set -e 安全)。新增指标 = 实现新函数
#       + 在 HOST_SECTIONS 末尾追加一行, 渲染主流程 print_system_overview
#       不需要任何改动。

host_section_identity() {
    local load1 load5 load15 uptime_human host_name
    read -r load1 load5 load15 <<< "$(get_host_loadavg)"
    uptime_human="$(get_host_uptime_human)"
    host_name="$(hostname)"
    printf "  ${DIM}Host:${RST} %-12s  ${DIM}Uptime:${RST} %-12s  ${DIM}Load:${RST} %s\n" \
        "$host_name" "$uptime_human" "${load1} / ${load5} / ${load15}"
}

host_section_cpu_mem() {
    local prev_cpu curr_cpu cpu_stats mem_stats
    local cpu_total cpu_user cpu_system cpu_iowait
    local mem_used mem_total mem_used_pct swap_used swap_total swap_used_pct
    local cpu_line mem_line

    prev_cpu="$(read_host_cpu_stat)"
    sleep 1
    curr_cpu="$(read_host_cpu_stat)"
    cpu_stats="$(calc_host_cpu_usage "$prev_cpu" "$curr_cpu")"
    mem_stats="$(get_host_mem_stats)"

    read -r cpu_total cpu_user cpu_system cpu_iowait <<< "$cpu_stats"
    read -r mem_used mem_total mem_used_pct swap_used swap_total swap_used_pct <<< "$mem_stats"

    cpu_line="${cpu_total}%  [user ${cpu_user}% | sys ${cpu_system}% | io ${cpu_iowait}%]"
    mem_line="${mem_used_pct}%  (${mem_used}/${mem_total} MB)"

    printf "  ${DIM}CPU:${RST}  %-34s  ${DIM}Memory:${RST} %s\n" \
        "$cpu_line" "$mem_line"
}

host_section_proc_docker() {
    local swap_used swap_total swap_used_pct process_count docker_running
    read -r _ _ _ swap_used swap_total swap_used_pct <<< "$(get_host_mem_stats)"
    process_count="$(ps -e --no-headers | wc -l | tr -d ' ')"
    docker_running=$(docker ps -q 2>/dev/null | wc -l | tr -d ' ' || true)
    docker_running=${docker_running:-0}
    printf "  ${DIM}Proc:${RST} %-12s  ${DIM}Docker:${RST} %-12s  ${DIM}Swap:${RST} %s\n" \
        "$process_count" "${docker_running} running" \
        "${swap_used_pct}%  (${swap_used}/${swap_total} MB)"
}

# 根分区容量使用情况: 使用率超 DISK_WARN_PCT 变黄, 超 DISK_CRIT_PCT 变红加 ⚠
# (2026-10-12 磁盘写满曾中断实验, 故纳入常驻监控)
host_section_disk() {
    local used total avail pct
    read -r used total avail pct <<< "$(get_host_disk_stats)"
    if [[ -z "$pct" ]]; then
        used="-"; total="-"; avail="-"; pct="?"
    fi
    local color="$GREEN" alert=""
    if [[ "$pct" =~ ^[0-9]+$ ]]; then
        if   (( pct >= DISK_CRIT_PCT )); then
            color="$RED";    alert="  ${RED}⚠ CRITICAL${RST}"
        elif (( pct >= DISK_WARN_PCT )); then
            color="$YELLOW"; alert="  ${YELLOW}⚠${RST}"
        fi
    fi
    # alert 的颜色转义必须位于格式串内 (printf 不解释 %s 参数中的 \033)
    printf "  ${DIM}Disk(/):${RST} ${color}%s%%${RST}  (%s/%s GB, %s GB free)${alert}\n" \
        "$pct" "$used" "$total" "$avail"
}

host_section_top_procs() {
    local top_cpu top_mem
    top_cpu=$(ps -eo comm,%cpu --sort=-%cpu --no-headers 2>/dev/null | head -1 | awk '{printf "%s (%s%%)", $1, $2}')
    top_mem=$(ps -eo comm,%mem --sort=-%mem --no-headers 2>/dev/null | head -1 | awk '{printf "%s (%s%%)", $1, $2}')
    [[ -z "$top_cpu" ]] && top_cpu="-"
    [[ -z "$top_mem" ]] && top_mem="-"
    printf "  ${DIM}Top CPU:${RST} %s\n" "$top_cpu"
    printf "  ${DIM}Top MEM:${RST} %s\n" "$top_mem"
}

# 区段注册表: 总览输出的构成与顺序在此声明。扩展点 — 追加即扩展。
HOST_SECTIONS=(
    host_section_identity      # Host / Uptime / Load
    host_section_cpu_mem       # CPU / Memory (含 1s 采样)
    host_section_proc_docker   # Proc / Docker / Swap
    host_section_disk          # Disk(/): 根分区容量 + 阈值告警
    host_section_top_procs     # Top CPU / Top MEM
)

print_system_overview() {
    echo -e "${BOLD}  🖥️  系统资源总览:${RST}"
    echo -e "  ${DIM}$(printf '─%.0s' {1..92})${RST}"
    local sec
    for sec in "${HOST_SECTIONS[@]}"; do
        "$sec"
    done
    echo ""
}

# ─── 协议过滤 ───────────────────────────────────────────────────────────────

# 检查 target 是否匹配过滤器
# FILTER 为空 → 全部匹配; 否则 target 必须在逗号分隔列表中
target_matches_filter() {
    local target="$1"
    [[ -z "$FILTER" ]] && return 0  # 无过滤 → 全部通过
    local f
    for f in $(echo "$FILTER" | tr ',' ' '); do
        [[ "$target" == "$f" ]] && return 0
    done
    return 1
}

# ─── 发现所有运行中的模糊测试容器 ──────────────────────────────────────────

discover_containers() {
    local provider
    for provider in "${MONITOR_BACKENDS[@]}"; do
        "monitor_backend_${provider}_discover" || true
    done
}

# Read only a bounded configuration tail; never scan per-execution ledgers on
# every refresh. The host parser normalizes JSON booleans and ignores a partial
# last line while keeping the last complete run configuration.
monitor_read_run_config() {
    monitor_provider_tail "$1" "$2/run-config.jsonl" 32 |
        python3 "$MONITOR_SCRIPT_DIR/scripts/monitor_run_config.py"
}

# ─── 采集单个容器的数据 ────────────────────────────────────────────────────

collect_one() {
    local cid="$1"
    local outdir
    outdir=$(detect_outdir "$cid")
    
    if [[ -z "$outdir" ]]; then
        return 1
    fi

    local stats_file="${outdir}/fuzzer_stats"
    local dot_file="${outdir}/ipsm.dot"
    local target fuzzer

    target=$(target_label "$outdir")
    fuzzer=$(fuzzer_label "$outdir")

    # 读取 fuzzer_stats (只执行一次 docker exec, 批量 grep)
    local stats_blob
    stats_blob=$(monitor_provider_read "$cid" "$stats_file" 2>/dev/null || echo "")

    # During grammar/enrichment startup LoopFuzz has written run-config but
    # not fuzzer_stats yet. Supplement missing identity fields with that
    # structured configuration; live stats always occur first and take priority.
    local config_blob
    config_blob=$(monitor_read_run_config "$cid" "$outdir" || true)
    stats_blob="${stats_blob}${stats_blob:+$'\n'}${config_blob}"

    # 解析关键字段
    local start_time bitmap paths_total paths_favored execs_done execs_per_sec
    local unique_crashes unique_hangs cycles_done pending_total stability
    local chat_times llm_total_calls llm_prompt_tokens llm_completion_tok
    local hyp_count hyp_fitness plateau_calls plateau_threshold

    start_time=$(monitor_ablation_stat "$stats_blob" start_time)
    bitmap=$(monitor_ablation_stat "$stats_blob" bitmap_cvg)
    paths_total=$(monitor_ablation_stat "$stats_blob" paths_total)
    paths_favored=$(monitor_ablation_stat "$stats_blob" paths_favored)
    execs_done=$(monitor_ablation_stat "$stats_blob" execs_done)
    execs_per_sec=$(monitor_ablation_stat "$stats_blob" execs_per_sec)
    unique_crashes=$(monitor_ablation_stat "$stats_blob" unique_crashes)
    unique_hangs=$(monitor_ablation_stat "$stats_blob" unique_hangs)
    cycles_done=$(monitor_ablation_stat "$stats_blob" cycles_done)
    pending_total=$(monitor_ablation_stat "$stats_blob" pending_total)
    stability=$(monitor_ablation_stat "$stats_blob" stability)

    # ChatAFL/Opt 专有字段 (不存在时默认 -)
    chat_times=$(monitor_ablation_stat "$stats_blob" plateau_calls)
    llm_total_calls=$(monitor_ablation_stat "$stats_blob" llm_total_calls)
    llm_prompt_tokens=$(monitor_ablation_stat "$stats_blob" llm_prompt_tokens)
    llm_completion_tok=$(monitor_ablation_stat "$stats_blob" llm_completion_tok)
    hyp_count=$(monitor_ablation_stat "$stats_blob" hypothesis_count)
    hyp_fitness=$(monitor_ablation_stat "$stats_blob" hypothesis_avg_fitness)
    plateau_calls=$(monitor_ablation_stat "$stats_blob" plateau_calls)
    plateau_threshold=$(monitor_ablation_stat "$stats_blob" plateau_threshold)

    # ── Protocol Oracle: 只取唯一violation计数 ──
    local oracle_unique_viol
    oracle_unique_viol=$(monitor_ablation_stat "$stats_blob" oracle_unique_violations)
    oracle_unique_viol=${oracle_unique_viol:-"-"}

    # ── MQTT Differential Fuzzing 字段 (仅 MQTT 协议, 不存在时默认 -) ──
    local mqtt_diff_obs mqtt_diff_pos mqtt_diff_avg mqtt_diff_last
    mqtt_diff_obs=$(monitor_ablation_stat "$stats_blob" mqtt_diff_obs)
    mqtt_diff_pos=$(monitor_ablation_stat "$stats_blob" mqtt_diff_pos)
    mqtt_diff_avg=$(monitor_ablation_stat "$stats_blob" mqtt_diff_avg)
    mqtt_diff_last=$(monitor_ablation_stat "$stats_blob" mqtt_diff_last)
    mqtt_diff_obs=${mqtt_diff_obs:-"-"}
    mqtt_diff_pos=${mqtt_diff_pos:-"-"}
    mqtt_diff_avg=${mqtt_diff_avg:-"-"}
    mqtt_diff_last=${mqtt_diff_last:-"-"}

    # Startup/config-only rows retain their identity while counters are unknown.
    local missing_field
    for missing_field in bitmap paths_total paths_favored execs_done execs_per_sec \
                         unique_crashes unique_hangs cycles_done pending_total stability; do
        [[ -n "${!missing_field}" ]] || printf -v "$missing_field" '%s' '-'
    done

    # 默认值
    chat_times=${chat_times:-"-"}
    llm_total_calls=${llm_total_calls:-"-"}
    llm_prompt_tokens=${llm_prompt_tokens:-"-"}
    llm_completion_tok=${llm_completion_tok:-"-"}
    hyp_count=${hyp_count:-"-"}
    hyp_fitness=${hyp_fitness:-"-"}
    plateau_calls=${plateau_calls:-"-"}
    plateau_threshold=${plateau_threshold:-"-"}

    # token source: exact (API usage) or missing (no llm_* yet)
    local token_source="missing"
    if [[ "$llm_total_calls" != "-" && "$llm_prompt_tokens" != "-" && "$llm_completion_tok" != "-" ]]; then
        token_source="exact"
    fi

    # ── Violation: 直接使用 fuzzer_stats 的 oracle_unique_violations (实时内存计数器) ──
    local viol_total="$oracle_unique_viol"
    viol_total=${viol_total:-0}

    # ── 消融/因果 arm 标签: fuzzer_stats 真值 + 启动环境变量回退 ──────────
    # arm/calibration/cal_gamma 由 fuzzer 实时写入 fuzzer_stats, 是运行时
    # 真值; /proc/1/environ 只作 arm 字段缺失时的回退 (见 resolve_ablation_label)
    local arm_name cal_flag cal_gamma_fs
    arm_name=$(monitor_ablation_stat "$stats_blob" arm)
    cal_flag=$(monitor_ablation_stat "$stats_blob" calibration)
    cal_gamma_fs=$(monitor_ablation_stat "$stats_blob" cal_gamma)

    # Keep the legacy 14 fields on the first line; extensions use named keys.
    local env_flags env_snapshot env_extensions=""
    env_snapshot=$(monitor_provider_env "$cid" "unused" | bash -c '
        env_vars=$(cat)
        if [[ -z "$env_vars" ]]; then
            echo "NONE"
            exit 0
        fi
        no_hyp=0; no_refine=0; no_frontier=0; no_adaptive=0; no_sp=0; no_admission=0
        cal=0; cal_gamma="-"; threshold="-"
        adm_mode="-"; prov="-"; shadow="-"; state_sel="-"; retain=0
        while IFS="=" read -r k v; do
            case "$k" in
                CHATAFL_HYPOTHESIS)         [[ "$v" == "0" ]] && no_hyp=1 ;;
                CHATAFL_NO_REFINEMENT)      [[ "$v" == "1" ]] && no_refine=1 ;;
                CHATAFL_NO_FRONTIER)        [[ "$v" == "1" ]] && no_frontier=1 ;;
                CHATAFL_NO_ADAPTIVE)        [[ "$v" == "1" ]] && no_adaptive=1 ;;
                CHATAFL_NO_STATE_PROMPT)    [[ "$v" == "1" ]] && no_sp=1 ;;
                CHATAFL_NO_ADMISSION)       [[ "$v" == "1" ]] && no_admission=1 ;;
                CHATAFL_CALIBRATION)        [[ "$v" == "1" ]] && cal=1 ;;
                CHATAFL_CAL_GAMMA)          [[ -n "$v" ]] && cal_gamma="$v" ;;
                CHATAFL_ABLATION_THRESHOLD) [[ -n "$v" ]] && threshold="$v" ;;
                CHATAFL_ADMISSION_MODE)     adm_mode="$v" ;;
                CHATAFL_PROVISIONAL)        prov="$v" ;;
                CHATAFL_SHADOW)             shadow="$v" ;;
                CHATAFL_STATE_SELECT)       state_sel="$v" ;;
                CHATAFL_CODE_RETAIN)        [[ "$v" == "1" ]] && retain=1 ;;
            esac
        done <<< "$env_vars"
        echo "$no_hyp $no_refine $no_frontier $no_adaptive $no_sp $no_admission $cal $cal_gamma $threshold $adm_mode $prov $shadow $state_sel $retain"
        while IFS="=" read -r k v; do
            for extension_key in $1; do
                if [[ "$k" == "$extension_key" ]]; then
                    printf "%s=%s\n" "$k" "$v"
                    break
                fi
            done
        done <<< "$env_vars"
    ' monitor-env "${MONITOR_ABLATION_ENV_KEYS[*]}" 2>/dev/null || echo "NONE")
    env_flags="${env_snapshot%%$'\n'*}"
    if [[ "$env_snapshot" == *$'\n'* ]]; then env_extensions="${env_snapshot#*$'\n'}"; fi
    env_flags="${env_flags:-NONE}"

    local ablation_label
    ablation_label=$(monitor_resolve_ablation_label "$arm_name" "$cal_flag" "$cal_gamma_fs" "$env_flags" "$stats_blob" "$env_extensions")
    ablation_label=${ablation_label:-"?"}

    # IPSM 节点/边
    local ipsm_info nodes edges
    ipsm_info=$(get_ipsm_stats "$cid" "$dot_file")
    nodes=$(echo "$ipsm_info" | awk '{print $1}')
    edges=$(echo "$ipsm_info" | awk '{print $2}')

    # 运行时长 (start_time 非纯数字时跳过, 避免算术展开报错)
    local runtime_min="?"
    if [[ "$start_time" =~ ^[0-9]+$ ]]; then
        runtime_min=$(calc_runtime_min "$start_time")
    fi

    # plot_data 最后一行的时间戳 (用于判断是否还在活跃更新)
    local last_plot_ts
    last_plot_ts=$(monitor_provider_tail "$cid" "${outdir}/plot_data" 1 2>/dev/null | awk -F',' '{print $1}' | tr -d '[:space:]' || true)
    local last_update_ago="?"
    if [[ -n "$last_plot_ts" && "$last_plot_ts" =~ ^[0-9]+$ ]]; then
        last_update_ago=$(( $(date +%s) - last_plot_ts ))
    fi

    # 输出结构体 (用 | 分隔, 方便后续格式化)
    # 字段: cid|target|fuzzer|runtime|bitmap|paths_total|paths_favored|execs_done|execs_per_sec|
    #       unique_crashes|unique_hangs|cycles_done|pending_total|stability|nodes|edges|
    #       chat_times|llm_calls|llm_ptok|llm_ctok|hyp_cnt|hyp_fit|plat_calls|plat_thresh|
    #       last_upd|token_source|ora_uviol|viol_total|mqtt_diff_obs|mqtt_diff_pos|mqtt_diff_avg|mqtt_diff_last|ablation
    echo "${cid}|${target}|${fuzzer}|${runtime_min}|${bitmap}|${paths_total}|${paths_favored}|${execs_done}|${execs_per_sec}|${unique_crashes}|${unique_hangs}|${cycles_done}|${pending_total}|${stability}|${nodes}|${edges}|${chat_times}|${llm_total_calls}|${llm_prompt_tokens}|${llm_completion_tok}|${hyp_count}|${hyp_fitness}|${plateau_calls}|${plateau_threshold}|${last_update_ago}|${token_source}|${oracle_unique_viol}|${viol_total}|${mqtt_diff_obs}|${mqtt_diff_pos}|${mqtt_diff_avg}|${mqtt_diff_last}|${ablation_label}"
}

# ─── 格式化输出 ─────────────────────────────────────────────────────────────

print_header() {
    local now
    now=$(date '+%Y-%m-%d %H:%M:%S')
    local count="$1"
    local filter_info="all protocols"
    [[ -n "$FILTER" ]] && filter_info="$FILTER"
    
    echo ""
    echo -e "${BOLD}╔══════════════════════════════════════════════════════════════════════════════════╗${RST}"
    echo -e "${BOLD}║  📊 Fuzzing Monitor — ${now}  (${count} runs, ${filter_info})${RST}"
    echo -e "${BOLD}╚══════════════════════════════════════════════════════════════════════════════════╝${RST}"
}

print_table() {
    local -a data=("$@")
    
    if [[ ${#data[@]} -eq 0 ]]; then
        echo -e "${RED}  No fuzzing runs found.${RST}"
        return
    fi

    # 按 target 分组 → fuzzer 分组 → T(min) 降序
    # 确保同协议的容器聚在一起，不会被其他协议打断
    local sorted
    sorted=$(printf '%s\n' "${data[@]}" | sort -t'|' -k2,2 -k3,3 -k4,4rn)

    # ─── 32-field data format ──────────────────────────────────────────
    # cid|target|fuzzer|runtime|bitmap|paths_total|paths_fav|execs|execs_sec|
    # crashes|hangs|cycles|pending|stab|nodes|edges|chat_t|llm_calls|llm_ptok|
    # llm_ctok|hyp_cnt|hyp_fit|plat_calls|plat_thresh|last_upd|token_source|
    # ora_uviol|viol_tot|mqtt_dobs|mqtt_dpos|mqtt_davg|mqtt_dlast

    local prev_target=""

    while IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                          crashes hangs cycles pending stab nodes edges \
                          chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                          plat_calls plat_thresh last_upd token_source \
                          ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation; do

        # 新 target 分组
        if [[ "$target" != "$prev_target" ]]; then
            prev_target="$target"
            echo ""
            echo -e "${CYAN}${BOLD}  ┌─ ${target^^} ────────────────────────────────────────────────────────────────────────────────────┐${RST}"
            printf "  ${DIM}%-14s %-12s %6s %8s %7s %6s %8s %5s %5s %5s %6s %6s %5s %-16s${RST}\n" \
                "FUZZER" "SOURCE" "T(min)" "Bitmap" "Paths" "Favrd" "Execs" "Exec/s" "Crash" "Hangs" "Nodes" "Edges" "Viola" "Ablation"
            echo -e "  ${DIM}$(printf '─%.0s' {1..135})${RST}"
        fi

        # 颜色选择
        local fc="$RST"
        case "$fuzzer" in
            loopfuzz) fc="$GREEN" ;;
            STATEAFL) fc="$RED" ;;
            CHATAFL*)    fc="$YELLOW" ;;
            AFLNET)      fc="$CYAN" ;;
        esac

        # 活跃状态指示
        local alive_mark="●"
        if [[ "$last_upd" =~ ^[0-9]+$ ]] && (( last_upd > 120 )); then
            alive_mark="○"
        fi

        # Violation 计数 (来自 fuzzer_stats oracle_unique_violations 实时内存计数器)
        local viol_display="$viol_tot"

        printf "  ${fc}%-14s${RST} %-12s %6s %8s %7s %6s %8s %5s %5s %5s %6s %6s %5s %-16s  %s\n" \
            "$fuzzer" "${cid%%@*}" "$runtime" "$bitmap" "$paths_total" "$paths_fav" \
            "$execs" "$execs_sec" "$crashes" "$hangs" "$nodes" "$edges" "$viol_display" "$ablation" "$alive_mark"

    done <<< "$sorted"

    echo ""

    # ─── MQTT Differential Fuzzing (仅 MQTT/mosquitto 容器) ─────────
    local has_mqtt_diff=0
    while IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                          crashes hangs cycles pending stab nodes edges \
                          chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                          plat_calls plat_thresh last_upd token_source \
                          ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation; do
        if [[ "$target" =~ ^(mosquitto|mqtt) ]]; then
            has_mqtt_diff=1
            break
        fi
    done <<< "$sorted"

    if [[ $has_mqtt_diff -eq 1 ]]; then
        echo -e "${BOLD}  🔬 MQTT Differential Fuzzing (multi-broker divergence):${RST}"
        printf "  ${DIM}%-14s %-12s %8s %8s %10s %10s${RST}\n" \
            "FUZZER" "SOURCE" "Obs" "Pos" "AvgSig" "LastSig"
        echo -e "  ${DIM}$(printf '─%.0s' {1..78})${RST}"

        while IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                              crashes hangs cycles pending stab nodes edges \
                              chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                              plat_calls plat_thresh last_upd token_source \
                              ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation; do

            [[ ! "$target" =~ ^(mosquitto|mqtt) ]] && continue

            local fc="$RST"
            case "$fuzzer" in
                loopfuzz) fc="$GREEN" ;;
                STATEAFL) fc="$RED" ;;
                CHATAFL*)    fc="$YELLOW" ;;
            esac

            printf "  ${fc}%-14s${RST} %-12s %8s %8s %10s %10s\n" \
                "$fuzzer" "${cid%%@*}" "$mqtt_dobs" "$mqtt_dpos" "$mqtt_davg" "$mqtt_dlast"
        done <<< "$sorted"
        echo ""
    fi

    # ─── LLM 专有指标 ──────────────────────────────────────────────────
    local has_llm=0
    while IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                          crashes hangs cycles pending stab nodes edges \
                          chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                          plat_calls plat_thresh last_upd token_source \
                          ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation; do
        if [[ "$llm_calls" != "-" && -n "$llm_calls" ]]; then
            has_llm=1
            break
        fi
    done <<< "$sorted"

    if [[ $has_llm -eq 1 ]]; then
        echo -e "${BOLD}  🤖 LLM / Token Cost (gpt-4o-mini: \$0.15/1M prompt, \$0.60/1M compl):${RST}"
        printf "  ${DIM}%-14s %-14s %-12s %8s %11s %11s %9s %8s %11s %8s %8s %7s${RST}\n" \
            "FUZZER" "Protocol" "SOURCE" "LLM#" "Prompt_Tok" "Compl_Tok" "Cost(\$)" "\$/24h" "Tok/24h" "Plateau" "Fitness" "Src"
        echo -e "  ${DIM}$(printf '─%.0s' {1..138})${RST}"

        while IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                              crashes hangs cycles pending stab nodes edges \
                              chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                              plat_calls plat_thresh last_upd token_source \
                              ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation; do

            [[ "$llm_calls" == "-" || -z "$llm_calls" ]] && continue

            local fc="$RST"
            case "$fuzzer" in
                loopfuzz) fc="$GREEN" ;;
                STATEAFL) fc="$RED" ;;
                CHATAFL*)    fc="$YELLOW" ;;
            esac

            local _ptok="${llm_ptok//[^0-9]/}"
            local _ctok="${llm_ctok//[^0-9]/}"
            local _rmin="${runtime//[^0-9]/}"
            local _cost_usd='-' _tok_per_24h='-' _cost_per_24h='-'
            if [[ "$llm_ptok" =~ ^[0-9]+$ && "$llm_ctok" =~ ^[0-9]+$ ]]; then
                _cost_usd=$(awk "BEGIN{printf \"%.4f\", ($_ptok * 0.15 + $_ctok * 0.60) / 1000000}")
                _tok_per_24h=$(awk "BEGIN{ r=${_rmin:-0}; if(r>0) printf \"%.0f\", ($_ptok+$_ctok)/r*1440; else print \"-\"}")
                _cost_per_24h=$(awk "BEGIN{ r=${_rmin:-0}; if(r>0) printf \"%.4f\", ($_ptok*0.15+$_ctok*0.60)/1000000/r*1440; else print \"-\"}")
            fi

            printf "  ${fc}%-14s${RST} %-14s %-12s %8s %11s %11s %9s %8s %11s %8s %8s %7s\n" \
                "$fuzzer" "$target" "${cid%%@*}" "$llm_calls" "$llm_ptok" "$llm_ctok" \
                "$_cost_usd" "$_cost_per_24h" "$_tok_per_24h" "$plat_calls" "$hyp_fit" "${token_source:--}"

        done <<< "$sorted"
        echo ""
    fi

    # ─── 按 fuzzer + ablation 分组的汇总统计 ──────────────────────────
    echo -e "${BOLD}  📈 Summary (mean across runs):${RST}"
    printf "  ${DIM}%-14s %5s %10s %8s %7s %8s %5s %5s %6s %6s %6s %-16s${RST}\n" \
        "FUZZER" "N" "AvgTime" "Bitmap" "Paths" "Execs" "Crash" "Hangs" "Nodes" "Edges" "Viola" "Ablation"
    echo -e "  ${DIM}$(printf '─%.0s' {1..120})${RST}"

    local -A metric_sums metric_counts count_by_fuzzer
    while IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                          crashes hangs cycles pending stab nodes edges \
                          chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                          plat_calls plat_thresh last_upd token_source \
                          ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation; do
        local key="${target}::${fuzzer}::${ablation}"
        local measurement metric value metric_key
        # Startup rows have no counters yet. Exclude unavailable values from
        # each mean instead of converting missing data to measured zeroes.
        for measurement in "bmp:${bitmap%%%}" "paths:$paths_total" "execs:$execs" \
                           "crashes:$crashes" "hangs:$hangs" "nodes:$nodes" \
                           "edges:$edges" "runtime:$runtime" "viol:$viol_tot"; do
            metric=${measurement%%:*}; value=${measurement#*:}
            [[ "$value" =~ ^[0-9]+([.][0-9]+)?$ ]] || continue
            metric_key="$key::$metric"
            metric_sums[$metric_key]=$(awk -v s="${metric_sums[$metric_key]:-0}" -v v="$value" 'BEGIN{print s+v}')
            metric_counts[$metric_key]=$(( ${metric_counts[$metric_key]:-0} + 1 ))
        done
        count_by_fuzzer[$key]=$(( ${count_by_fuzzer[$key]:-0} + 1 ))
    done <<< "$sorted"

    # Iterate keys safely: associative-array keys may contain spaces
    # (e.g. "-refine -frontier -sp" from multi-switch ablation groups).
    # "${!arr[@]}" inside a for loop preserves each key as a single word.
    local _sorted_keys
    _sorted_keys=$(for _k in "${!count_by_fuzzer[@]}"; do printf '%s\n' "$_k"; done | sort)
    while IFS= read -r key; do
        local n=${count_by_fuzzer[$key]}
        local tgt="${key%%::*}"
        local rest="${key#*::}"
        local fzr="${rest%%::*}"
        local abl="${rest##*::}"

        local avg_bmp avg_paths avg_execs avg_crashes avg_hangs avg_nodes avg_edges avg_runtime avg_viol
        for metric in bmp paths execs crashes hangs nodes edges runtime viol; do
            metric_key="$key::$metric"
            local mean='-'
            if (( ${metric_counts[$metric_key]:-0} > 0 )); then
                local mean_format='%.0f'
                [[ "$metric" == "bmp" ]] && mean_format='%.2f%%'
                mean=$(awk -v s="${metric_sums[$metric_key]}" -v n="${metric_counts[$metric_key]}" \
                           -v fmt="$mean_format" 'BEGIN{printf fmt, s/n}')
            fi
            printf -v "avg_$metric" '%s' "$mean"
        done

        local fc="$RST"
        case "$fzr" in
            loopfuzz) fc="$GREEN" ;;
            CHATAFL*)    fc="$YELLOW" ;;
            AFLNET)      fc="$CYAN" ;;
        esac

        printf "  ${fc}%-14s${RST} %5s %10s %8s %7s %8s %5s %5s %6s %6s %6s %-16s  ${DIM}[%s]${RST}\n" \
            "$fzr" "$n" "$avg_runtime" "$avg_bmp" "$avg_paths" "$avg_execs" \
            "$avg_crashes" "$avg_hangs" "$avg_nodes" "$avg_edges" "$avg_viol" "$abl" "$tgt"
    done <<< "$_sorted_keys"
    echo ""
}

# ─── CSV 输出 ───────────────────────────────────────────────────────────────

write_csv() {
    local -a data=("$@")
    local csv_file="${OUT_DIR:-/tmp}/monitor_$(date +%Y%m%d).csv"
    local ts
    ts=$(date +%s)
    local human_ts
    human_ts=$(date '+%Y-%m-%d %H:%M:%S')
    
    # 写表头 (仅首次)
    if [[ ! -f "$csv_file" ]]; then
        echo "timestamp,human_time,container_id,target,fuzzer,runtime_min,bitmap_pct,paths_total,paths_favored,execs_done,execs_per_sec,unique_crashes,unique_hangs,cycles_done,pending_total,stability,ipsm_nodes,ipsm_edges,plateau_calls,llm_total_calls,llm_prompt_tokens,llm_completion_tokens,hypothesis_count,hypothesis_fitness,plateau_threshold,cost_usd,prompt_per_24h,compl_per_24h,cost_per_24h,token_source,oracle_unique_violations,viol_file_count,mqtt_diff_obs,mqtt_diff_pos,mqtt_diff_avg,mqtt_diff_last,ablation" \
            > "$csv_file"
    fi

    for line in "${data[@]}"; do
        IFS='|' read -r cid target fuzzer runtime bitmap paths_total paths_fav execs execs_sec \
                       crashes hangs cycles pending stab nodes edges \
                       chat_t llm_calls llm_ptok llm_ctok hyp_cnt hyp_fit \
                       plat_calls plat_thresh last_upd token_source \
                       ora_uviol viol_tot mqtt_dobs mqtt_dpos mqtt_davg mqtt_dlast ablation <<< "$line"

        local bval
        bval=$(echo "$bitmap" | tr -d '%')
        local stab_val
        stab_val=$(echo "$stab" | tr -d '%')

        # LLM cost columns
        local _csv_ptok="${llm_ptok//[^0-9]/}"
        local _csv_ctok="${llm_ctok//[^0-9]/}"
        local _csv_rmin="${runtime//[^0-9]/}"
        local _csv_cost='-' _csv_ptok24='-' _csv_ctok24='-' _csv_cost24='-'
        if [[ "$llm_ptok" =~ ^[0-9]+$ && "$llm_ctok" =~ ^[0-9]+$ ]]; then
            _csv_cost=$(awk "BEGIN{printf \"%.6f\", ($_csv_ptok*0.15+$_csv_ctok*0.60)/1000000}")
            _csv_ptok24=$(awk "BEGIN{ r=${_csv_rmin:-0}; if(r>0) printf \"%.0f\", $_csv_ptok/r*1440; else print \"-\"}")
            _csv_ctok24=$(awk "BEGIN{ r=${_csv_rmin:-0}; if(r>0) printf \"%.0f\", $_csv_ctok/r*1440; else print \"-\"}")
            _csv_cost24=$(awk "BEGIN{ r=${_csv_rmin:-0}; if(r>0) printf \"%.6f\", ($_csv_ptok*0.15+$_csv_ctok*0.60)/1000000/r*1440; else print \"-\"}")
        fi

        # Sanitize numeric fields
        local _csv_vtot="${viol_tot:--}"
        local _csv_ora="${ora_uviol:--}"

        echo "${ts},${human_ts},${cid%%@*},${target},${fuzzer},${runtime},${bval},${paths_total},${paths_fav},${execs},${execs_sec},${crashes},${hangs},${cycles},${pending},${stab_val},${nodes},${edges},${plat_calls:-},${llm_calls:-},${llm_ptok:-},${llm_ctok:-},${hyp_cnt:-},${hyp_fit:-},${plat_thresh:-},${_csv_cost},${_csv_ptok24},${_csv_ctok24},${_csv_cost24},${token_source:-},${_csv_ora},${_csv_vtot},${mqtt_dobs:-0},${mqtt_dpos:-0},${mqtt_davg:-0},${mqtt_dlast:-0},${ablation:-\"?\"}" \
            >> "$csv_file"
    done

    echo -e "  ${DIM}📁 CSV → ${csv_file}${RST}"
}

# ─── 主循环 ─────────────────────────────────────────────────────────────────

main() {
    local filter_msg="all protocols"
    [[ -n "$FILTER" ]] && filter_msg="filter: $FILTER"
    echo -e "${BOLD}🔍 Discovering fuzzing runs (${filter_msg})...${RST}"
    
    while true; do
        local container_list
        container_list=$(discover_containers)

        if [[ -z "$container_list" ]]; then
            echo -e "${RED}No fuzzing runs found for [${filter_msg}]. Waiting...${RST}"
            if [[ $ONCE -eq 1 ]]; then exit 1; fi
            sleep "$INTERVAL"
            continue
        fi

        # 并行采集所有容器数据
        local -a results=()
        local count=0
        
        for cid in $container_list; do
            local row
            row=$(collect_one "$cid" 2>/dev/null || echo "")
            if [[ -n "$row" ]]; then
                results+=("$row")
                ((count++)) || true
            fi
        done

        # 清屏并输出
        clear 2>/dev/null || printf '\033c'
        print_header "$count"
        print_system_overview
        print_table "${results[@]}"

        # v3.5 机制面板（开闭扩展：仅新增钩子行，不改既有采集/打印逻辑）
        if [[ $MECH -eq 1 ]]; then
            mech_section "$container_list" "${results[@]}" || true
        fi

        # CSV 输出
        if [[ $CSV_MODE -eq 1 && ${#results[@]} -gt 0 ]]; then
            write_csv "${results[@]}"
        fi

        echo -e "  ${DIM}Next refresh in ${INTERVAL}s ... (Ctrl+C to quit)${RST}"

        if [[ $ONCE -eq 1 ]]; then
            exit 0
        fi

        sleep "$INTERVAL"
    done
}

# ─── Ctrl+C 优雅退出 ───────────────────────────────────────────────────────

# ════════════════════════════════════════════════════════════════════════════
# v3.5 机制面板（开闭原则扩展区：以下全部为新增函数，未改动上方任何既有函数）
#   覆盖三轮人工严查的全部机制指标 + 跨主机可比性身份核验 + 病态告警：
#   episode/零变异（自旋）、churn/seed 兜底计数、provisional 生命周期、
#   血缘条目/新边收益、code-retain 通道、no-LLM 真伪调用判别（计数语义
#   bug 签名 = llm_calls>0 且 tokens==0）、run-config 臂身份。
# ════════════════════════════════════════════════════════════════════════════

# 单容器采集：与主表共享输出目录探测、stats/config 身份来源
mech_collect_one() {
    local cid="$1" outdir stats_blob config_blob field
    outdir=$(detect_outdir "$cid")
    [[ -n "$outdir" ]] || return 1
    [[ "$(fuzzer_label "$outdir")" == "loopfuzz" ]] || return 1
    stats_blob=$(monitor_provider_read "$cid" "$outdir/fuzzer_stats" 2>/dev/null || true)
    config_blob=$(monitor_read_run_config "$cid" "$outdir" || true)
    stats_blob="${stats_blob}${stats_blob:+$'\n'}${config_blob}"
    local -a values=("$(target_label "$outdir")")
    for field in arm fuzzer_commit no_llm_mode code_retain state_select_override \
                 execs_done paths_total cal_episodes cal_eps_zero_mut \
                 churn_fallback_used seed_fallback_used no_seed_stalls \
                 provisional_admitted provisional_converted provisional_expired \
                 llm_lineage_entries llm_lineage_edge_gains code_retain_admitted \
                 llm_total_calls llm_prompt_tokens; do
        local value
        value=$(monitor_ablation_stat "$stats_blob" "$field")
        values+=("${value:--}")
    done
    local IFS='|'
    printf '%s\n' "${values[*]}"
}

# 打印机制面板（含告警列）
mech_print_table() {
    echo ""
    echo -e "${BOLD}── LoopFuzz Mechanism Panel (v3.5) ─────────────────────────────────────────────${RST}"
    printf "  %-12s %-13s %7s %8s %7s %5s %5s %5s %5s %5s %5s %6s %5s %6s %-8s %s\n" \
        TARGET ARM EXECs PATHS EPI ZERO CHURN SFB STALL PROV CONV LIN GAIN TOKENS COMMIT ALERTS
    printf "  %-12s %-13s %7s %8s %7s %5s %5s %5s %5s %5s %5s %6s %5s %6s %-8s %s\n" \
        ------ --- ----- ----- --- ---- ----- --- --- ----- ---- --- ---- ----- ------ ------
    local row target arm execs paths epi zero churn sfb stall prov conv lin gain cr calls tokens commit flags
    for row in "$@"; do
        IFS='|' read -r target arm commit _ _ _ execs paths epi zero churn sfb stall prov conv _ lin gain _ calls tokens _ <<< "$row"
        commit=${commit:--}; flags=""
        flags=""
        local e=0 ch=0 st=0 cl=0 tk=0 token_display='-'
        [[ "$epi" =~ ^[0-9]+$ ]] && e=$epi
        [[ "$churn" =~ ^[0-9]+$ ]] && ch=$churn
        [[ "$stall" =~ ^[0-9]+$ ]] && st=$stall
        [[ "$calls" =~ ^[0-9]+$ ]] && cl=$calls
        if [[ "$tokens" =~ ^[0-9]+$ ]]; then tk=$tokens; token_display="$((tk / 1000))k"; fi
        (( e > 5000 ))    && flags="${flags}SPIN! "
        (( ch > 1000 ))   && flags="${flags}CHURN-BURN! "
        (( st > 0 ))      && flags="${flags}STALL! "
        if [[ "$tokens" =~ ^[0-9]+$ ]] && (( cl > 0 && tk == 0 )); then flags="${flags}FAKE-LLM-CNT "; fi
        [ -z "$flags" ] && flags="ok"
        printf "  %-12s %-13s %7s %8s %7s %5s %5s %5s %5s %5s %5s %6s %5s %6s %-8s %b\n" \
            "$target" "${arm:--}" "${execs:--}" "${paths:--}" "${epi:--}" "${zero:--}" \
            "${churn:--}" "${sfb:--}" "${stall:--}" "${prov:--}" "${conv:--}" "${lin:--}" \
            "${gain:--}" "$token_display" "${commit:0:8}" "${flags}"
        :
    done
    echo -e "  ${DIM}告警阈值: SPIN epi>5000 | CHURN>1000 | STALL>0 | FAKE-LLM calls>0且tokens=0（计数语义bug签名）${RST}"
    return 0
}

mech_section() {
    local rows=() row cid container_list="$1"
    shift
    local -A arm_labels=()
    for row in "$@"; do arm_labels["${row%%|*}"]="${row##*|}"; done
    for cid in $container_list; do
        if row=$(mech_collect_one "$cid" 2>/dev/null); then
            # Reuse the identity collected for the main table and CSV.
            if [[ -n "${arm_labels[$cid]:-}" ]]; then
                local rest="${row#*|}"
                row="${row%%|*}|${arm_labels[$cid]}|${rest#*|}"
            fi
            [[ -n "$row" ]] && rows+=("$row")
        fi
    done
    if [[ ${#rows[@]} -gt 0 ]]; then
        mech_print_table "${rows[@]}"
    else
        echo -e "${YELLOW}  [mech] no mechanism data collected (non-loopfuzz containers?)${RST}"
    fi
    return 0
}

# Arm extensions are registered separately; the original resolver is the fallback.
source "$MONITOR_SCRIPT_DIR/scripts/monitor_arms.sh"

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap 'echo -e "\n${YELLOW}Monitor stopped.${RST}"; exit 0' INT TERM
    main
fi
