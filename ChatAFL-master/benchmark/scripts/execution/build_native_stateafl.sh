#!/usr/bin/env bash
# Reuse each standard image's pinned, patched source and coverage build.
set -Eeuo pipefail
target="${1:?target required}"
base_user="$(docker image inspect --format '{{.Config.User}}' "$target:latest")"
base_user="${base_user:-root}"
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
context="$(mktemp -d)"
trap 'rm -rf -- "$context"' EXIT
cp -a "$repo/stateafl" "$context/stateafl"
cp "$repo/benchmark/scripts/execution/write_stateafl_build_metadata.sh" "$context/"
cat > "$context/build-target.sh" <<'SH'
#!/bin/bash
set -Eeuo pipefail
export AFL_PATH=/home/ubuntu/stateafl
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$AFL_PATH"
unset AFL_USE_ASAN AFL_USE_MSAN
cc="$AFL_PATH/afl-clang-fast"; cxx="$AFL_PATH/afl-clang-fast++"
cd /home/ubuntu/experiments
case "$1" in
 lightftp) cd LightFTP/Source/Release; make clean; make -j2 CC="$cc"; binary=fftp ;;
 bftpd) cd bftpd; make clean; make -j2 CC="$cc"; binary=bftpd ;;
 proftpd) cd proftpd; make clean; CC="$cc" CXX="$cxx" ./configure --enable-devel=nodaemon:nofork; make -j2; binary=proftpd ;;
 pure-ftpd) cd pure-ftpd; make clean; CC="$cc" CXX="$cxx" CFLAGS='-g -O0' CXXFLAGS='-g -O0' LDFLAGS='' ./configure --without-privsep --without-capabilities; make -j2; binary=src/pure-ftpd ;;
 exim) cd exim/src; make clean; make -j2 CFLAGS='-DUSE_OPENSSL=1' LDFLAGS+='-lssl -lcrypto -Wl,--allow-multiple-definition' CC="$cc" all install; binary=/usr/exim/bin/exim ;;
 live555) cd live; make clean; sed -i "s@^C_COMPILER[[:space:]]*=.*@C_COMPILER = $cc@g; s@^CPLUSPLUS_COMPILER[[:space:]]*=.*@CPLUSPLUS_COMPILER = $cxx@g; s@^LINK[[:space:]]*=.*@LINK = $cxx -o@g" config.linux; ./genMakefiles linux; make -j2; binary=testProgs/testOnDemandRTSPServer ;;
 kamailio) cd kamailio; make clean; make CC="$cc" MEMPKG=sys cfg; make -j2 CC="$cc" all; binary=src/kamailio ;;
 forked-daapd) cd forked-daapd; make clean; CC="$cc" CFLAGS='-DSQLITE_CORE' ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --disable-mpd --disable-itunes --disable-lastfm --disable-spotify --disable-verification --disable-shared --enable-static; make -j2; binary=src/forked-daapd ;;
 lighttpd1) cd lighttpd1; make clean; CC="$cc" CXX="$cxx" ./configure --enable-static --disable-shared; make -j2; binary=src/lighttpd ;;
 *) exit 2 ;;
esac
# Both coverage and StateAFL state instrumentation must be linked into target.
nm "$binary" | grep '__afl_area_ptr' > /tmp/stateafl-coverage-symbol.txt
nm "$binary" | grep 'new_heap_alloc_record' > /tmp/stateafl-state-symbol.txt
bash /tmp/write_stateafl_build_metadata.sh "$binary"
SH
cat > "$context/Dockerfile" <<'DOCKER'
ARG TARGET
ARG BASE_USER
FROM ${TARGET}:latest
USER root
ARG TARGET
ARG BASE_USER
COPY stateafl/ /home/ubuntu/stateafl/
RUN if [ "${TARGET}" = exim ]; then sed -i 's/\bqueue_size\b/stateafl_queue_size/g' /home/ubuntu/stateafl/llvm_mode/afl-llvm-rt-state-tracer.o.c && objcopy --redefine-sym queue_size=stateafl_queue_size /home/ubuntu/stateafl/llvm_mode/containers.a; fi && \
    cd /home/ubuntu/stateafl && make clean && make -j2 && \
    cd llvm_mode && LLVM_CONFIG=llvm-config make -j2
COPY build-target.sh /tmp/build-stateafl-target.sh
COPY write_stateafl_build_metadata.sh /tmp/write_stateafl_build_metadata.sh
RUN bash /tmp/build-stateafl-target.sh ${TARGET}
ENV STATEAFL=/home/ubuntu/stateafl AFL_PATH=/home/ubuntu/stateafl
RUN chown -R ${BASE_USER} /home/ubuntu/stateafl /home/ubuntu/experiments
USER ${BASE_USER}
DOCKER
docker build --build-arg "TARGET=$target" --build-arg "BASE_USER=$base_user" -t "$target-stateafl:latest" "$context"
