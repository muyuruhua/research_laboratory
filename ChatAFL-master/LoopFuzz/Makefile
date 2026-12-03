#
# american fuzzy lop - makefile
# -----------------------------
#
# Written and maintained by Michal Zalewski <lcamtuf@google.com>
# 
# Copyright 2013, 2014, 2015, 2016, 2017 Google LLC All rights reserved.
# 
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
# 
#   http://www.apache.org/licenses/LICENSE-2.0
#

PROGNAME    = afl
VERSION     = $(shell grep '^\#define VERSION ' config.h | cut -d '"' -f2)

PREFIX     ?= /usr/local
BIN_PATH    = $(PREFIX)/bin
HELPER_PATH = $(PREFIX)/lib/afl
DOC_PATH    = $(PREFIX)/share/doc/afl
MISC_PATH   = $(PREFIX)/share/afl

# PROGS intentionally omit afl-as, which gets installed elsewhere.

PROGS       = afl-gcc afl-fuzz afl-replay aflnet-replay aflnet-client afl-showmap afl-tmin afl-gotcpu afl-analyze
SH_PROGS    = afl-plot afl-cmin afl-whatsup

CFLAGS     ?= -O3 -funroll-loops
CFLAGS     += -Wall -D_FORTIFY_SOURCE=2 -g -Wno-pointer-sign -Wno-unused-result \
	      -DAFL_PATH=\"$(HELPER_PATH)\" -DDOC_PATH=\"$(DOC_PATH)\" \
	      -DBIN_PATH=\"$(BIN_PATH)\"

ifneq "$(filter Linux GNU%,$(shell uname))" ""
  LDFLAGS  += -ldl -lgvc -lcgraph -lm -lcap
endif

ifeq "$(findstring clang, $(shell $(CC) --version 2>/dev/null))" ""
  TEST_CC   = afl-gcc
else
  TEST_CC   = afl-clang
endif

COMM_HDR    = alloc-inl.h config.h debug.h types.h

# ── De-injection build modes (2026-10-10) ─────────────────────────────
# Default: catalog-free build.  The CVE-pattern knowledge (attack seed
# catalog, CVE-named deep templates, plateau CVE prompt patterns) is NOT
# compiled in — the binary is auditable (strings(1) + audit_infoleak.py).
# This is the paper main arm (CHATAFL_KNOWLEDGE_LEVEL=1 activates the
# class-generic channels).
#
# `make L3=1`: compiles the CVE catalog in for the level-3 leakage
# upper-bound ablation arm.  Run `make clean` when toggling L3 — the
# objects are not mode-stamped.
ifdef L3
CFLAGS += -DCHATAFL_EMBED_CVE_CATALOG
endif

all: test_x86 $(PROGS) afl-as test_build all_done

ifndef AFL_NO_X86

test_x86:
	@echo "[*] Checking for the ability to compile x86 code..."
	@echo 'main() { __asm__("xorb %al, %al"); }' | $(CC) -w -x c - -o .test || ( echo; echo "Oops, looks like your compiler can't generate x86 code."; echo; echo "Don't panic! You can use the LLVM or QEMU mode, but see docs/INSTALL first."; echo "(To ignore this error, set AFL_NO_X86=1 and try again.)"; echo; exit 1 )
	@rm -f .test
	@echo "[+] Everything seems to be working, ready to compile."

else

test_x86:
	@echo "[!] Note: skipping x86 compilation checks (AFL_NO_X86 set)."

endif

afl-gcc: afl-gcc.c $(COMM_HDR) | test_x86
	$(CC) $(CFLAGS) $@.c -o $@ $(LDFLAGS)
	set -e; for i in afl-g++ afl-clang afl-clang++; do ln -sf afl-gcc $$i; done

afl-as: afl-as.c afl-as.h $(COMM_HDR) | test_x86
	$(CC) $(CFLAGS) $@.c -o $@ $(LDFLAGS)
	ln -sf afl-as as

aflnet.o: aflnet.c aflnet.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c -o $@ aflnet.c

chat-llm.o: chat-llm.c chat-llm.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c -o $@ chat-llm.c

evidence-cal.o: evidence-cal.c evidence-cal.h
	$(CC) $(CFLAGS) -c -o $@ evidence-cal.c

mutation-ops.o: mutation-ops.c mutation-ops.h
	$(CC) $(CFLAGS) -c -o $@ mutation-ops.c

# ASAN builds of the mutation-contract tests. The T12/T13 fixtures allocate
# EXACTLY buf_cap bytes, so any write past cap is a hard heap-buffer-overflow
# (this is the 2026-09-07 early-exit root cause class).
asan_tests: cve_mutation_test.c mutation_engine_test.c mutation-ops.c mutation-ops.h
	$(CC) -O1 -g -fsanitize=address -D_GNU_SOURCE -o cve_mutation_test_asan cve_mutation_test.c mutation-ops.c
	$(CC) -O1 -g -fsanitize=address -D_GNU_SOURCE -o mutation_engine_test_asan mutation_engine_test.c mutation-ops.c
	./cve_mutation_test_asan && ./mutation_engine_test_asan

# CVE-targeted strategies test — links the REAL mutation-ops.o (2026-09-07).
cve_mutation_test: cve_mutation_test.c mutation-ops.o mutation-ops.h
	$(CC) $(CFLAGS) -D_GNU_SOURCE -o $@ cve_mutation_test.c mutation-ops.o

# Protocol-Aware Mutation Engine test — links the REAL mutation-ops.o.
mutation_engine_test: mutation_engine_test.c mutation-ops.o mutation-ops.h
	$(CC) $(CFLAGS) -D_GNU_SOURCE -o $@ mutation_engine_test.c mutation-ops.o

# Attack catalog deep-state pattern test (2026-09-07).
# L3-only test: the CVE deep templates exist solely in catalog builds;
# a dedicated catalog-enabled object keeps the default attack-catalog.o
# clean (de-injection 2026-10-10).
attack_catalog_test: attack_catalog_test.c attack-catalog.h
	$(CC) $(CFLAGS) -DCHATAFL_EMBED_CVE_CATALOG -I. -c attack-catalog.c -o attack-catalog-l3.o
	$(CC) $(CFLAGS) -D_GNU_SOURCE -I. -o $@ attack_catalog_test.c attack-catalog-l3.o

# Hot Replay + Context Snapshot unit test (mocked globals, no forkserver).
hot_replay_test: hot_replay_test.c
	$(CC) $(CFLAGS) -o $@ hot_replay_test.c

# Unit checks for the pure calibration/disposition math (no fuzzer deps).
evidence_selftest: evidence_selftest.c evidence-cal.c evidence-cal.h
	$(CC) $(CFLAGS) -o $@ evidence_selftest.c evidence-cal.c -lm

# Contract tests include the production translation unit under AFL_LIB.  Keep
# these separate from `all`: they are mandatory pre-experiment gates and do
# not launch a target, forkserver, network client, or LLM request.
scheduler_contract_selftest: scheduler_contract_selftest.c afl-fuzz.c evidence-cal.c evidence-cal.h mutation-ops.o $(COMM_HDR)
	$(CC) -D_GNU_SOURCE -O1 -g -ffunction-sections -fdata-sections -Wno-pointer-sign -Wno-unused-result \
		-o $@ scheduler_contract_selftest.c mutation-ops.o -Wl,--gc-sections -lcgraph -lm -ljson-c

gating_contract_selftest: gating_contract_selftest.c afl-fuzz.c aflnet.o evidence-cal.o mqtt-differential.o protocol-oracle.o mutation-ops.o sha256.o $(COMM_HDR)
	$(CC) -D_GNU_SOURCE -O1 -g -ffunction-sections -fdata-sections -Wno-pointer-sign -Wno-unused-result \
		-o $@ gating_contract_selftest.c aflnet.o evidence-cal.o mqtt-differential.o protocol-oracle.o mutation-ops.o sha256.o -Wl,--gc-sections \
		-lcgraph -lm -ljson-c -lpcre2-8 -lcurl -lpthread

phase2_selftests: scheduler_contract_selftest gating_contract_selftest evidence_selftest
	./scheduler_contract_selftest
	./gating_contract_selftest
	./evidence_selftest

grammar-hypothesis.o: grammar-hypothesis.c grammar-hypothesis.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c grammar-hypothesis.c -o grammar-hypothesis.o

hypothesis-adapter.o: hypothesis-adapter.c hypothesis-adapter.h grammar-hypothesis.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c hypothesis-adapter.c -o hypothesis-adapter.o

rfc-knowledge.o: rfc-knowledge.c rfc-knowledge.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c rfc-knowledge.c -o rfc-knowledge.o

llm-validator.o: llm-validator.c chat-llm.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c llm-validator.c -o llm-validator.o

mqtt-builder.o: mqtt-builder.c mqtt-builder.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c mqtt-builder.c -o mqtt-builder.o

mp-driver-mqtt.o: mp-driver-mqtt.c mp-driver.h mqtt-builder.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c mp-driver-mqtt.c -o mp-driver-mqtt.o

mqtt-generate.o: mqtt-generate.c mqtt-generate.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c mqtt-generate.c -o mqtt-generate.o

attack-catalog.o: attack-catalog.c attack-catalog.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c attack-catalog.c -o attack-catalog.o

mqtt-scheduler.o: mqtt-scheduler.c mqtt-scheduler.h mqtt-generate.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c mqtt-scheduler.c -o mqtt-scheduler.o

mqtt-differential.o: mqtt-differential.c mqtt-differential.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c mqtt-differential.c -o mqtt-differential.o

mqtt-race.o: mqtt-race.c mqtt-race.h $(COMM_HDR)
	$(CC) $(CFLAGS) -Wno-maybe-uninitialized -c mqtt-race.c -o mqtt-race.o

# Oracle source selection: default uses the indexed precise oracle (dev2026,
# ~3700 lines) which performs deep protocol semantic verification.  It now runs
# at near-single-pass cost thanks to the per-execution slot/response indexes, so
# it is the default.  Set CHATAFL_FAST_ORACLE=1 during make to fall back to the
# legacy fast oracle (~1957 lines, higher false-positive rate, no evidence
# grading, but fastest raw per-check time).
ORACLE_SRC = protocol-oracle-precise.c
ifdef CHATAFL_FAST_ORACLE
  ORACLE_SRC = protocol-oracle.c
endif

protocol-oracle.o: $(ORACLE_SRC) protocol-oracle.h $(COMM_HDR)
	$(CC) $(CFLAGS) -c $(ORACLE_SRC) -o protocol-oracle.o

afl-fuzz: afl-fuzz.c $(COMM_HDR) aflnet.o aflnet.h chat-llm.o chat-llm.h grammar-hypothesis.o hypothesis-adapter.o rfc-knowledge.o llm-validator.o mqtt-builder.o mp-driver-mqtt.o mqtt-generate.o mqtt-scheduler.o mqtt-differential.o mqtt-race.o protocol-oracle.o attack-catalog.o evidence-cal.o mutation-ops.o sha256.o | test_x86
	$(CC) $(CFLAGS) $@.c aflnet.o chat-llm.o grammar-hypothesis.o hypothesis-adapter.o rfc-knowledge.o llm-validator.o mqtt-builder.o mp-driver-mqtt.o mqtt-generate.o mqtt-scheduler.o mqtt-differential.o mqtt-race.o protocol-oracle.o attack-catalog.o evidence-cal.o mutation-ops.o sha256.o -o $@ $(LDFLAGS) -lcurl -ljson-c -lpcre2-8 -lpthread

afl-replay: afl-replay.c $(COMM_HDR) aflnet.o aflnet.h | test_x86
	$(CC) $(CFLAGS) $@.c aflnet.o -o $@ $(LDFLAGS)

aflnet-replay: aflnet-replay.c $(COMM_HDR) aflnet.o aflnet.h | test_x86
	$(CC) $(CFLAGS) $@.c aflnet.o -o $@ $(LDFLAGS)

aflnet-client: aflnet-client.c $(COMM_HDR) aflnet.o aflnet.h | test_x86
	$(CC) $(CFLAGS) $@.c aflnet.o -o $@ $(LDFLAGS)

afl-showmap: afl-showmap.c $(COMM_HDR) | test_x86
	$(CC) $(CFLAGS) $@.c -o $@ $(LDFLAGS)

afl-tmin: afl-tmin.c $(COMM_HDR) | test_x86
	$(CC) $(CFLAGS) $@.c -o $@ $(LDFLAGS)

afl-analyze: afl-analyze.c $(COMM_HDR) | test_x86
	$(CC) $(CFLAGS) $@.c -o $@ $(LDFLAGS)

afl-gotcpu: afl-gotcpu.c $(COMM_HDR) | test_x86
	$(CC) $(CFLAGS) $@.c -o $@ $(LDFLAGS)

ifndef AFL_NO_X86

test_build: afl-gcc afl-as afl-showmap
	@echo "[*] Testing the CC wrapper and instrumentation output..."
	unset AFL_USE_ASAN AFL_USE_MSAN; AFL_QUIET=1 AFL_INST_RATIO=100 AFL_PATH=. ./$(TEST_CC) $(CFLAGS) test-instr.c -o test-instr $(LDFLAGS)
	./afl-showmap -m none -q -o .test-instr0 ./test-instr < /dev/null
	echo 1 | ./afl-showmap -m none -q -o .test-instr1 ./test-instr
	@rm -f test-instr
	@cmp -s .test-instr0 .test-instr1; DR="$$?"; rm -f .test-instr0 .test-instr1; if [ "$$DR" = "0" ]; then echo; echo "Oops, the instrumentation does not seem to be behaving correctly!"; echo; echo "Please ping <lcamtuf@google.com> to troubleshoot the issue."; echo; exit 1; fi
	@echo "[+] All right, the instrumentation seems to be working!"

else

test_build: afl-gcc afl-as afl-showmap
	@echo "[!] Note: skipping build tests (you may need to use LLVM or QEMU mode)."

endif

all_done: test_build
	@if [ ! "`which clang 2>/dev/null`" = "" ]; then echo "[+] LLVM users: see llvm_mode/README.llvm for a faster alternative to afl-gcc."; fi
	@echo "[+] All done! Be sure to review README - it's pretty short and useful."
	@if [ "`uname`" = "Darwin" ]; then printf "\nWARNING: Fuzzing on MacOS X is slow because of the unusually high overhead of\nfork() on this OS. Consider using Linux or *BSD. You can also use VirtualBox\n(virtualbox.org) to put AFL inside a Linux or *BSD VM.\n\n"; fi
	@! tty <&1 >/dev/null || printf "\033[0;30mNOTE: If you can read this, your terminal probably uses white background.\nThis will make the UI hard to read. See docs/status_screen.txt for advice.\033[0m\n" 2>/dev/null

.NOTPARALLEL: clean

clean:
	rm -f $(PROGS) afl-as as afl-g++ afl-clang afl-clang++ *.o *~ a.out core core.[1-9][0-9]* *.stackdump test .test test-instr .test-instr0 .test-instr1 qemu_mode/qemu-2.10.0.tar.bz2 afl-qemu-trace
	rm -rf out_dir qemu_mode/qemu-2.10.0
	$(MAKE) -C llvm_mode clean
	$(MAKE) -C libdislocator clean
	$(MAKE) -C libtokencap clean

install: all
	mkdir -p -m 755 $${DESTDIR}$(BIN_PATH) $${DESTDIR}$(HELPER_PATH) $${DESTDIR}$(DOC_PATH) $${DESTDIR}$(MISC_PATH)
	rm -f $${DESTDIR}$(BIN_PATH)/afl-plot.sh
	install -m 755 $(PROGS) $(SH_PROGS) $${DESTDIR}$(BIN_PATH)
	rm -f $${DESTDIR}$(BIN_PATH)/afl-as
	if [ -f afl-qemu-trace ]; then install -m 755 afl-qemu-trace $${DESTDIR}$(BIN_PATH); fi
ifndef AFL_TRACE_PC
	if [ -f afl-clang-fast -a -f afl-llvm-pass.so -a -f afl-llvm-rt.o ]; then set -e; install -m 755 afl-clang-fast $${DESTDIR}$(BIN_PATH); ln -sf afl-clang-fast $${DESTDIR}$(BIN_PATH)/afl-clang-fast++; install -m 755 afl-llvm-pass.so afl-llvm-rt.o $${DESTDIR}$(HELPER_PATH); fi
else
	if [ -f afl-clang-fast -a -f afl-llvm-rt.o ]; then set -e; install -m 755 afl-clang-fast $${DESTDIR}$(BIN_PATH); ln -sf afl-clang-fast $${DESTDIR}$(BIN_PATH)/afl-clang-fast++; install -m 755 afl-llvm-rt.o $${DESTDIR}$(HELPER_PATH); fi
endif
	if [ -f afl-llvm-rt-32.o ]; then set -e; install -m 755 afl-llvm-rt-32.o $${DESTDIR}$(HELPER_PATH); fi
	if [ -f afl-llvm-rt-64.o ]; then set -e; install -m 755 afl-llvm-rt-64.o $${DESTDIR}$(HELPER_PATH); fi
	set -e; for i in afl-g++ afl-clang afl-clang++; do ln -sf afl-gcc $${DESTDIR}$(BIN_PATH)/$$i; done
	install -m 755 afl-as $${DESTDIR}$(HELPER_PATH)
	ln -sf afl-as $${DESTDIR}$(HELPER_PATH)/as
	install -m 644 docs/README docs/ChangeLog docs/*.txt $${DESTDIR}$(DOC_PATH)
	cp -r testcases/ $${DESTDIR}$(MISC_PATH)
	cp -r dictionaries/ $${DESTDIR}$(MISC_PATH)

publish: clean
	test "`basename $$PWD`" = "AFL" || exit 1
	test -f ~/www/afl/releases/$(PROGNAME)-$(VERSION).tgz; if [ "$$?" = "0" ]; then echo; echo "Change program version in config.h, mmkay?"; echo; exit 1; fi
	cd ..; rm -rf $(PROGNAME)-$(VERSION); cp -pr $(PROGNAME) $(PROGNAME)-$(VERSION); \
	  tar -cvz -f ~/www/afl/releases/$(PROGNAME)-$(VERSION).tgz $(PROGNAME)-$(VERSION)
	chmod 644 ~/www/afl/releases/$(PROGNAME)-$(VERSION).tgz
	( cd ~/www/afl/releases/; ln -s -f $(PROGNAME)-$(VERSION).tgz $(PROGNAME)-latest.tgz )
	cat docs/README >~/www/afl/README.txt
	cat docs/status_screen.txt >~/www/afl/status_screen.txt
	cat docs/historical_notes.txt >~/www/afl/historical_notes.txt
	cat docs/technical_details.txt >~/www/afl/technical_details.txt
	cat docs/ChangeLog >~/www/afl/ChangeLog.txt
	cat docs/QuickStartGuide.txt >~/www/afl/QuickStartGuide.txt
	echo -n "$(VERSION)" >~/www/afl/version.txt

# v3 (P0-2): self-contained SHA-256 (identity pinning) + selftest
sha256.o: sha256.c sha256.h
	$(CC) $(CFLAGS) -c sha256.c -o sha256.o

sha256_selftest: sha256.c
	$(CC) $(CFLAGS) -DSHA256_SELFTEST sha256.c -o sha256_selftest
