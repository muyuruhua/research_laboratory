#!/usr/bin/env bash
# Export the nine standard ProFuzzBench images as root filesystems for hosts
# where Docker is unavailable. Run this on the machine that owns the images.
set -Eeuo pipefail

OUTPUT="${1:-}"
[[ -n "$OUTPUT" ]] || {
  echo "Usage: $0 OUTPUT.tar.gz" >&2
  exit 2
}

TARGETS=( ${NATIVE_EXPORT_TARGETS:-lightftp bftpd proftpd pure-ftpd exim live555 kamailio forked-daapd lighttpd1 mosquitto} )
FUZZERS=(aflnet chatafl loopfuzz)
STATEAFL_TARGETS=( ${NATIVE_EXPORT_STATEAFL_TARGETS:-lightftp bftpd proftpd pure-ftpd exim live555 kamailio forked-daapd lighttpd1} )
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/chatafl-native-images.XXXXXX")"
CONTAINERS=()
cleanup() {
  local cid
  for cid in "${CONTAINERS[@]}"; do docker rm -f "$cid" >/dev/null 2>&1 || true; done
  rm -rf -- "$TMP_ROOT"
}
trap cleanup EXIT INT TERM

for target in "${TARGETS[@]}"; do
  image="$target:latest"
  docker image inspect "$image" >/dev/null 2>&1 || {
    echo "[native-export] missing image $image; build it with the target Dockerfile first" >&2
    exit 2
  }
  image_id="$(docker image inspect --format '{{.Id}}' "$image")"
  root="$TMP_ROOT/$target/rootfs"
  mkdir -p "$root"
  cid="$(docker create "$image")"
  CONTAINERS+=("$cid")
  printf '[native-export] %s %s\n' "$target" "$image_id"
  docker export "$cid" | tar -xpf - -C "$root"
  for fuzzer in "${FUZZERS[@]}"; do
    [[ -x "$root/home/ubuntu/$fuzzer/afl-fuzz" ]] || {
      echo "[native-export] $image lacks /home/ubuntu/$fuzzer/afl-fuzz" >&2
      exit 2
    }
  done
  [[ -x "$root/home/ubuntu/experiments/run" ]] || {
    echo "[native-export] $image lacks the ProFuzzBench run script" >&2
    exit 2
  }
  printf '%s\t%s\t%s\n' "$target" "$image" "$image_id" >> "$TMP_ROOT/image-map.tsv"
done

for target in "${STATEAFL_TARGETS[@]}"; do
  image="$target-stateafl:latest"
  docker image inspect "$image" >/dev/null 2>&1 || {
    echo "[native-export] missing StateAFL image $image; build it first" >&2
    exit 2
  }
  image_id="$(docker image inspect --format '{{.Id}}' "$image")"
  root="$TMP_ROOT/$target-stateafl/rootfs"
  mkdir -p "$root"
  cid="$(docker create "$image")"
  CONTAINERS+=("$cid")
  printf '[native-export] %s %s\n' "$target-stateafl" "$image_id"
  docker export "$cid" | tar -xpf - -C "$root"
  [[ -x "$root/home/ubuntu/stateafl/afl-fuzz" && -s "$root/home/ubuntu/experiments/stateafl-build.txt" ]] || {
    echo "[native-export] $image has no instrumented target/StateAFL runtime" >&2
    exit 2
  }
  printf '%s\t%s\t%s\n' "$target-stateafl" "$image" "$image_id" >> "$TMP_ROOT/image-map.tsv"
done

mkdir -p "$(dirname "$OUTPUT")"
tar -czf "$OUTPUT" -C "$TMP_ROOT" .
printf '[native-export] wrote %s (%s)\n' "$OUTPUT" "$(du -h "$OUTPUT" | awk '{print $1}')"
