#!/usr/bin/env bash
# Bake current source and subject scripts into an immutable runtime image.
set -Eeuo pipefail
target="$1"; fuzzer="$2"; base="$3"; subject="$4"
repo="${PROJECT_ROOT:?PROJECT_ROOT is required}"
context="$(mktemp -d)"
trap 'rm -rf -- "$context"' EXIT
mkdir -p "$context/subject" "$context/analysis" "$context/replayer"
cp -a "$subject/." "$context/subject/"
python3 "$(dirname "$0")/stage_native_subject.py" "$target" "$context/subject" "$subject"
cp -a "$repo/benchmark/scripts/analysis/." "$context/analysis/"
cp -a "$repo/LoopFuzz/." "$context/replayer/"
source_sha="$(find "$repo/LoopFuzz" -maxdepth 1 -type f \( -name '*.c' -o -name '*.h' -o -name Makefile \) -printf '%f\n' | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$repo/LoopFuzz/$f"; done | sha256sum | awk '{print $1}')"
source_name="$fuzzer"
[[ "$fuzzer" != loopfuzz ]] || source_name=LoopFuzz
cp -a "$repo/$source_name" "$context/fuzzer"
image="chatafl-production/${target}-${fuzzer}:$(date +%s)-$$"
base_user="$(docker image inspect --format '{{.Config.User}}' "$base")"
base_user="${base_user:-root}"
cat > "$context/Dockerfile" <<'DOCKER'
ARG BASE
FROM ${BASE}
USER root
ARG BASE_USER
ARG FUZZER
ARG TARGET
ARG SOURCE_SHA
ENV CHATAFL_LOOPFUZZ_SOURCE_SHA256=${SOURCE_SHA} COVERAGE_V4_LOOPFUZZ_REPLAYER=/home/ubuntu/loopfuzz/aflnet-replay
COPY fuzzer/ /tmp/current-fuzzer/
COPY subject/ /tmp/subject-src/
COPY analysis/ /tmp/coverage-v4-src/
COPY replayer/ /tmp/current-replayer/
RUN cp -a /tmp/current-fuzzer/. /home/ubuntu/${FUZZER}/ && \
    cd /home/ubuntu/${FUZZER} && make clean && make -j2 && \
    mkdir -p /home/ubuntu/loopfuzz && cp -a /tmp/current-replayer/. /home/ubuntu/loopfuzz/ && \
    cd /home/ubuntu/loopfuzz && make clean && make -j2 aflnet-replay && \
    cp -a /tmp/subject-src/. /home/ubuntu/experiments/ && \
    test -f /home/ubuntu/experiments/run && \
    chmod +x /home/ubuntu/experiments/run /home/ubuntu/experiments/cov_script && \
    mkdir -p /home/ubuntu/experiments/coverage_v4 && \
    cp /tmp/coverage-v4-src/coverage_v4.py /home/ubuntu/experiments/coverage_v4/ && \
    if [ "$TARGET" = bftpd ]; then python3 /tmp/coverage-v4-src/install_bftpd_coverage_exit.py /home/ubuntu/experiments/bftpd-gcov; fi
RUN chown -R ${BASE_USER} /home/ubuntu/${FUZZER} /home/ubuntu/loopfuzz /home/ubuntu/experiments
USER ${BASE_USER}
DOCKER
docker build --build-arg "BASE=$base" --build-arg "BASE_USER=$base_user" --build-arg "FUZZER=$fuzzer" --build-arg "TARGET=$target" --build-arg "SOURCE_SHA=$source_sha" -t "$image" "$context" >&2
printf '%s\n' "$image"
