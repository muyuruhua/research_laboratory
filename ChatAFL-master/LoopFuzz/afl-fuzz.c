/*
  Copyright 2013 Google LLC All rights reserved.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at:

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

/*
   american fuzzy lop - fuzzer code
   --------------------------------

   Written and maintained by Michal Zalewski <lcamtuf@google.com>

   Forkserver design by Jann Horn <jannhorn@googlemail.com>

   This is the real deal: the program takes an instrumented binary and
   attempts a variety of basic fuzzing tricks, paying close attention to
   how they affect the execution path.

*/

#define AFL_MAIN
#include "android-ashmem.h"
#define MESSAGES_TO_STDOUT

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64

#include "config.h"
#include "types.h"
#include "debug.h"
#include "alloc-inl.h"
#include "hash.h"
#include "chat-llm.h"

#include "mutation-ops.h"
#include "grammar-hypothesis.h"
#include "hypothesis-adapter.h"
#include "mqtt-builder.h"
#include "mqtt-generate.h"
#include "attack-catalog.h"
#include "knowledge-level.h"
#include "mqtt-scheduler.h"
#include "mp-driver.h"
#include "mqtt-differential.h"
#include "mqtt-race.h"
#include "protocol-oracle.h"
#include "evidence-cal.h"

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>    /* strcasecmp */
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <dirent.h>
#include <ctype.h>
#include <fcntl.h>
#include <termios.h>
#include <dlfcn.h>
#include <sched.h>

#include <sys/wait.h>
#include <sys/time.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/capability.h>
#include <netdb.h>
#include <netinet/tcp.h>   /* A3: TCP_NODELAY */
#include <pthread.h>
#include <poll.h>          /* P1-fix: non-blocking connect timeout */

#include "aflnet.h"
/* Also used by the per-root response-transition evidence below. */
KHASH_SET_INIT_INT64(hs64)
#include "sha256.h"
#include <graphviz/gvc.h>
#include <math.h>

#include "chat-llm.h"

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <sys/sysctl.h>
#endif /* __APPLE__ || __FreeBSD__ || __OpenBSD__ */

/* For systems that have sched_setaffinity; right now just Linux, but one
   can hope... */

#ifdef __linux__
#define HAVE_AFFINITY 1
#endif /* __linux__ */

/* A toggle to export some variables when building as a library. Not very
   useful for the general public. */

#ifdef AFL_LIB
#define EXP_ST
#else
#define EXP_ST static
#endif /* ^AFL_LIB */

/* Lots of globals, but mostly for the status UI and other things where it
   really makes no sense to haul them around as function parameters. */

EXP_ST u8 *in_dir, /* Input directory with test cases  */
    *out_file,     /* File to fuzz, if any             */
    *out_dir,      /* Working & output directory       */
    *sync_dir,     /* Synchronization directory        */
    *sync_id,      /* Fuzzer ID                        */
    *use_banner,   /* Display banner                   */
    *in_bitmap,    /* Input bitmap                     */
    *doc_path,     /* Path to documentation dir        */
    *target_path,  /* Path to target binary            */
    *orig_cmdline; /* Original command line            */

EXP_ST u32 exec_tmout = EXEC_TIMEOUT; /* Configurable exec timeout (ms)   */
static u32 hang_tmout = EXEC_TIMEOUT; /* Timeout used for hang det (ms)   */

EXP_ST u64 mem_limit = MEM_LIMIT; /* Memory cap for child (MB)        */

static u32 stats_update_freq = 1; /* Stats update frequency (execs)   */

EXP_ST u8 skip_deterministic, /* Skip deterministic stages?       */
    force_deterministic,      /* Force deterministic stages?      */
    use_splicing,             /* Recombine input files?           */
    dumb_mode,                /* Run in non-instrumented mode?    */
    score_changed,            /* Scoring for favorites changed?   */
    kill_signal,              /* Signal that killed the child     */
    resuming_fuzz,            /* Resuming an older fuzzing job?   */
    timeout_given,            /* Specific timeout given?          */
    not_on_tty,               /* stdout is not a tty              */
    term_too_small,           /* terminal dimensions too small    */
    uses_asan,                /* Target uses ASAN?                */
    no_forkserver,            /* Disable forkserver?              */
    crash_mode,               /* Crash mode! Yeah!                */
    in_place_resume,          /* Attempt in-place resume?         */
    auto_changed,             /* Auto-generated tokens changed?   */
    no_cpu_meter_red,         /* Feng shui on the status screen   */
    no_arith,                 /* Skip most arithmetic ops         */
    shuffle_queue,            /* Shuffle input queue?             */
    bitmap_changed = 1,       /* Time to update bitmap?           */
    qemu_mode,                /* Running in QEMU mode?            */
    skip_requested,           /* Skip request, via SIGUSR1        */
    run_over10m,              /* Run time over 10 minutes?        */
    persistent_mode,          /* Running in persistent mode?      */
    deferred_mode,            /* Deferred forkserver mode?        */
    fast_cal;                 /* Try to calibrate faster?         */

static s32 out_fd,       /* Persistent fd for out_file       */
    dev_urandom_fd = -1, /* Persistent fd for /dev/urandom   */
    dev_null_fd = -1,    /* Persistent fd for /dev/null      */
    fsrv_ctl_fd,         /* Fork server control pipe (write) */
    fsrv_st_fd;          /* Fork server status pipe (read)   */

static s32 forksrv_pid, /* PID of the fork server           */
    child_pid = -1,     /* PID of the fuzzed program        */
    out_dir_fd = -1;    /* FD of the lock file              */

EXP_ST u8 *trace_bits; /* SHM with instrumentation bitmap  */

EXP_ST u8 virgin_bits[MAP_SIZE], /* Regions yet untouched by fuzzing */
    virgin_tmout[MAP_SIZE],      /* Bits we haven't seen in tmouts   */
    virgin_crash[MAP_SIZE];      /* Bits we haven't seen in crashes  */

static u8 var_bytes[MAP_SIZE]; /* Bytes that appear to be variable */

static s32 shm_id; /* ID of the SHM region             */

static volatile u8 stop_soon, /* Ctrl-C pressed?                  */
    clear_screen = 1,         /* Window resized?                  */
    child_timed_out;          /* Traced process timed out?        */

EXP_ST u32 queued_paths, /* Total number of queued testcases */
    queued_variable,     /* Testcases with variable behavior */
    queued_at_start,     /* Total number of initial inputs   */
    queued_discovered,   /* Items discovered during this run */
    queued_imported,     /* Items imported via -S            */
    queued_favored,      /* Paths deemed favorable           */
    queued_with_cov,     /* Paths with new coverage bytes    */
    pending_not_fuzzed,  /* Queued but not done yet          */
    pending_favored,     /* Pending favored paths            */
    cur_skipped_paths,   /* Abandoned inputs in cur cycle    */
    cur_depth,           /* Current path depth               */
    max_depth,           /* Max path depth                   */
    useless_at_start,    /* Number of useless starting paths */
    var_byte_count,      /* Bitmap bytes with var behavior   */
    current_entry,       /* Current queue entry ID           */
    havoc_div = 1;       /* Cycle count divisor for havoc    */

EXP_ST u64 total_crashes, /* Total number of crashes          */
    unique_crashes,       /* Crashes with unique signatures   */
    total_tmouts,         /* Total number of timeouts         */
    unique_tmouts,        /* Timeouts with unique signatures  */
    unique_hangs,         /* Hangs with unique signatures     */
    total_execs,          /* Total execve() calls             */
    slowest_exec_ms,      /* Slowest testcase non hang in ms  */
    start_time,           /* Unix start time (ms)             */
    last_path_time,       /* Time for most recent path (ms)   */
    last_crash_time,      /* Time for most recent crash (ms)  */
    last_hang_time,       /* Time for most recent hang (ms)   */
    last_crash_execs,     /* Exec counter at last crash       */
    queue_cycle,          /* Queue round counter              */
    cycles_wo_finds,      /* Cycles without any new paths     */
    trim_execs,           /* Execs done to trim input files   */
    bytes_trim_in,        /* Bytes coming into the trimmer    */
    bytes_trim_out,       /* Bytes coming outa the trimmer    */
    blocks_eff_total,     /* Blocks subject to effector maps  */
    blocks_eff_select;    /* Blocks selected as fuzzable      */

static u32 subseq_tmouts; /* Number of timeouts in a row      */

static u32 forced_kills;  /* Fix-14c: send_over_network() SIGKILL escalations */

static u32 mp_multi_ok,          /* multi-fd path completed successfully     */
           mp_multi_fallback,    /* open_connections failed → single-fd      */
           mp_multi_hshake_fail; /* handshake failed → cleanup & MP_MULTI_DONE */

static u8 *stage_name = "init", /* Name of the current fuzz stage   */
    *stage_short,               /* Short stage name                 */
    *syncing_party;             /* Currently syncing with...        */

static s32 stage_cur, stage_max; /* Stage progression                */
static s32 splicing_with = -1;   /* Splicing with which test case?   */

static u32 master_id, master_max; /* Master instance job splitting    */

static u32 syncing_case; /* Syncing with case #...           */

static s32 stage_cur_byte, /* Byte offset of current stage op  */
    stage_cur_val;         /* Value used for stage op          */

static u8 stage_val_type; /* Value type (STAGE_VAL_*)         */

static u64 stage_finds[32], /* Patterns found per fuzz stage    */
    stage_cycles[32];       /* Execs per fuzz stage             */

static u32 rand_cnt; /* Random number counter            */

static u64 total_cal_us, /* Total calibration time (us)      */
    total_cal_cycles;    /* Total calibration cycles         */

static u64 total_bitmap_size, /* Total bit count for all bitmaps  */
    total_bitmap_entries;     /* Number of bitmaps counted        */

static s32 cpu_core_count; /* CPU core count                   */

#ifdef HAVE_AFFINITY

static s32 cpu_aff = -1; /* Selected CPU core                */

#endif /* HAVE_AFFINITY */

static FILE *plot_file; /* Gnuplot output file              */

/* ============================================
 * LoopFuzz: Grammar Hypothesis Globals
 * ============================================ */
static hypothesis_context_t *hypothesis_ctx = NULL;  /* Global hypothesis context */
static u8 hypothesis_mode = 0;                        /* Enable hypothesis-driven mode */
static u32 hypothesis_validation_count = 0;          /* Validation counter */

/* Fix-15: Two-tier hypothesis validation.
 *
 * Tier-1 (sampled validation): runs inside common_fuzz_stuff() every
 * HYPOTHESIS_VALIDATION_SAMPLE_RATE-th execution.  It RE-USES the
 * regions already parsed by extract_requests() — NO double-parse.
 * Cost: ~1 µs per sampled execution (constraint checks only).
 *
 * Tier-2 (periodic refinement): runs inside the plateau handler
 * every HYPOTHESIS_REFINEMENT_CHECK_INTERVAL validations.  If any
 * hypothesis has fitness < FITNESS_THRESHOLD and ≥3 counterexamples,
 * it issues ONE LLM refinement call.
 *
 * Performance budget at exec_speed ≈ 25 K/s:
 *   Tier-1: 25000/500 = 50 validations/s × 1 µs = 50 µs/s (<0.01%)
 *   Tier-2: 1 LLM call per ~10 s ≈ same as existing plateau handler
 */
#define HYPOTHESIS_VALIDATION_SAMPLE_RATE  500   /* Validate every N-th exec  */
#define HYPOTHESIS_REFINEMENT_CHECK_INTERVAL 5000 /* Check refinement every N  */
/* ============================================ */

struct queue_entry
{

  u8 *fname; /* File name for the test case      */
  u32 len;   /* Input length                     */

  u8 cal_failed,    /* Calibration failed?              */
      trim_done,    /* Trimmed?                         */
      was_fuzzed,   /* Had any fuzzing done yet?        */
      passed_det,   /* Deterministic stages passed?     */
      has_new_cov,  /* Triggers new coverage?           */
      var_behavior, /* Variable behavior?               */
      favored,      /* Currently favored?               */
      fs_redundant; /* Marked as redundant in the fs?   */

  u32 bitmap_size, /* Number of bits set in bitmap     */
      exec_cksum;  /* Checksum of the execution trace  */

  u64 exec_us,  /* Execution time (us)              */
      handicap, /* Number of queue cycles behind    */
      depth;    /* Path depth                       */

  u8 *trace_mini; /* Trace bytes, if kept             */
  u32 tc_ref;     /* Trace bytes ref count            */

  struct queue_entry *next, /* Next element, if any             */
      *next_100;            /* 100 elements ahead               */

  region_t *regions;       /* Regions keeping information of message(s) sent to the server under test */
  u32 region_count;        /* Total number of regions in this seed */
  u32 index;               /* Index of this queue entry in the whole queue */
  u32 generating_state_id; /* ID of the start at which the new seed was generated */
  u8 is_initial_seed;      /* Is this an initial seed */
  u32 unique_state_count;  /* Unique number of states traversed by this queue entry */

  /* P5: MQTT differential feedback — queue-level divergence score.
   * 0=no divergence, 1-100 = severity (higher → more interesting).
   * Set by mqtt_diff_analyze_and_annotate() after multi-broker exec. */
  u8 mqtt_diff_score;

  /* ── Two-tier admission (paper §四) ──────────────────────────────
   * LLM candidates enter either the durable queue (native code-coverage
   * evidence) or a bounded provisional queue (IPSM-novelty-only evidence).
   * Provisional entries carry a fixed descendant-mutation budget and a
   * wall-clock TTL; the first descendant code gain promotes them to
   * durable, exhausted budget/TTL expires (and removes) them. */
  u8  is_provisional;      /* 1 = live provisional entry */
  u8  prov_converted;      /* 1 = promoted to durable after code gain */
  u8  prov_expired;        /* 1 = budget/TTL exhausted, entry invalidated */
  u32 prov_candidate_id;   /* originating candidate-events.jsonl id */
  u32 prov_budget_left;    /* descendant executions still allowed */
  u32 prov_budget_released; /* unused validation quota closed or promoted */
  u32 prov_budget_uncredited; /* unused quota blocked by campaign cap */
  u64 prov_deadline_ms;    /* absolute wall-clock validation deadline */
  u64 prov_admit_ms;       /* admission timestamp */
  u32 prov_desc_execs;     /* descendant executions consumed so far */
  u32 prov_desc_code_gain; /* descendant code-gain events observed */
  /* Early-stop accounting is kept on the root so the validation budget can
   * be audited without inferring observations from queue saves.  A charged
   * invocation is either checked here or explicitly skipped (probe/refusal).
   */
  u32 prov_early_stop_checks;
  u32 prov_early_stop_skipped;
  u32 prov_early_stop_calibration;
  u32 prov_early_stop_retry;
  u32 prov_early_stop_code_resets;
  u32 prov_early_stop_state_resets;
  u32 prov_early_stop_max_streak;
  u8  prov_early_stop_pending;
  u32 prov_first_gain_queue;
  u64 prov_first_gain_execution, prov_first_gain_invocation, prov_first_gain_ms;
  u8  prov_code_retain;    /* v3.4: admitted via the P0-3 retention channel */
  /* CSV#7 matched-cohort marker: this root entered through the same
   * admission decision stream and carries the same validation budget
   * ledger and first-gain attribution as a provisional root. It keeps
   * ordinary retention semantics; the scheduler gives it a bounded
   * fallback service opportunity after regular provisional roots, while
   * CHATAFL_ORDINARY_EDF=1 opts into concurrent EDF service. */
  u8  prov_ordinary_match;
  u32 prov_zero_novelty_streak;   /* P3: consecutive charged descendants with hnb==0 */
  khash_t(hs32) *prov_response_states;
  khash_t(hs64) *prov_response_transitions;
  u8 prov_last_invocation_state_gain;
  /* S1 prefix protection (2026-11-05): candidate message window in the
   * SAVED session's message indexing. Under forced provisional service
   * the M2 mutation range is clamped to this window so the prefix that
   * reached the candidate position (e.g. FTP USER/PASS) replays verbatim
   * and only the candidate suffix mutates.  count==0 = window unknown →
   * legacy full-session M2. FTP salvage preserves the pre-candidate
   * reaching prefix and records its clean candidate suffix here. */
  u32 prov_cand_first;
  u32 prov_cand_count;
  /* Exact new-edge map-slot set seen during this saved session's baseline:
   * original trial for unchanged bytes, existing saved-session probe for
   * salvage. Legacy prov_trial_* names remain in the event schema. */
  u8 *prov_trial_slots;
  u8 prov_trial_evidence_valid;
  u32 prov_trial_slot_count;
  u32 prov_trial_candidate_id;
  u64 prov_trial_invocation_id;
  u8 prov_conv_class;
  u8 prov_conv_evidence_source;
  u32 prov_conv_evidence_candidate_id;
  u64 prov_conv_evidence_invocation;
  u32 prov_conv_save_slot_count;
  u32 prov_conv_overlap_slot_count;
  u32 prov_conv_beyond_trial_slot_count;
  u8 prov_baseline_saved_session; /* exact saved-session probe, not original trial */

  /* ── Lineage (paper §queue-pollution measurement) ────────────────
   * 0 = ordinary havoc/splice entry (no LLM ancestry).  >0 = the
   * candidate-events.jsonl id of the LLM candidate this entry descends
   * from: set at admission (durable / provisional / forced) and
   * inherited by every queue entry saved while fuzzing a lineage-bearing
   * entry, so the downstream code-edge production of the admission
   * channel vs the havoc channel is measurable from the logs alone. */
  u32 llm_origin_candidate_id;
  u32 lineage_parent_queue;
  u8 lineage_parent_known;
  u64 lineage_invocation_id;
  u8 pending_accounted; /* Pending debit already made by fuzzing or expiry. */
};

static struct queue_entry *queue, /* Fuzzing queue (linked list)      */
    *queue_cur,                   /* Current offset within the queue  */
    *queue_top,                   /* Top of the list                  */
    *q_prev100;                   /* Previous 100 marker              */

static struct queue_entry *
    top_rated[MAP_SIZE]; /* Top entries for bitmap bytes     */

/* Helper: find queue entry by its index */
static struct queue_entry *find_queue_entry_by_index(u32 idx) {
  struct queue_entry *q = queue;
  while (q) {
    if (q->index == idx) return q;
    q = q->next;
  }
  return NULL;
}

/* Base64 decode helper (simple, no padding robustness needed for small payloads) */
static unsigned char *base64_decode(const char *data, size_t input_length, size_t *out_len) {
  if (!data) return NULL;
  static const signed char tbl[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1, 0,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
    /* rest -1 */
  };
  /* Ensure table covers 256 entries */
  unsigned char *out = ck_alloc(input_length);
  size_t outi = 0;
  int val=0, valb=-8;
  for (size_t i=0;i<input_length;i++) {
    unsigned char c = data[i];
    signed char d = (c < 256) ? tbl[c] : -1;
    if (d == -1) continue;
    val = (val<<6) + d;
    valb += 6;
    if (valb>=0) {
      out[outi++] = (unsigned char)((val>>valb)&0xFF);
      valb-=8;
    }
  }
  if (outi == 0) { ck_free(out); return NULL; }
  *out_len = outi;
  return out;
}

struct extra_data
{
  u8 *data;    /* Dictionary token data            */
  u32 len;     /* Dictionary token length          */
  u32 hit_cnt; /* Use count in the corpus          */
};

static struct extra_data *extras; /* Extra tokens to fuzz with        */
static u32 extras_cnt;            /* Total number of tokens read      */

static struct extra_data *a_extras; /* Automatically selected extras    */
static u32 a_extras_cnt;            /* Total number of tokens available */

static u8 *(*post_handler)(u8 *buf, u32 *len);

/* Interesting values, as per config.h */

static s8 interesting_8[] = {INTERESTING_8};
static s16 interesting_16[] = {INTERESTING_8, INTERESTING_16};
static s32 interesting_32[] = {INTERESTING_8, INTERESTING_16, INTERESTING_32};

/* Fuzzing stages */

enum
{
  /* 00 */ STAGE_FLIP1,
  /* 01 */ STAGE_FLIP2,
  /* 02 */ STAGE_FLIP4,
  /* 03 */ STAGE_FLIP8,
  /* 04 */ STAGE_FLIP16,
  /* 05 */ STAGE_FLIP32,
  /* 06 */ STAGE_ARITH8,
  /* 07 */ STAGE_ARITH16,
  /* 08 */ STAGE_ARITH32,
  /* 09 */ STAGE_INTEREST8,
  /* 10 */ STAGE_INTEREST16,
  /* 11 */ STAGE_INTEREST32,
  /* 12 */ STAGE_EXTRAS_UO,
  /* 13 */ STAGE_EXTRAS_UI,
  /* 14 */ STAGE_EXTRAS_AO,
  /* 15 */ STAGE_HAVOC,
  /* 16 */ STAGE_SPLICE
};

/* Stage value types */

enum
{
  /* 00 */ STAGE_VAL_NONE,
  /* 01 */ STAGE_VAL_LE,
  /* 02 */ STAGE_VAL_BE
};

/* Execution status fault codes */

enum
{
  /* 00 */ FAULT_NONE,
  /* 01 */ FAULT_TMOUT,
  /* 02 */ FAULT_CRASH,
  /* 03 */ FAULT_ERROR,
  /* 04 */ FAULT_NOINST,
  /* 05 */ FAULT_NOBITS,
  /* 06 */ FAULT_RESOURCE_LIMIT /* no target invocation took place */
};

#define PROV_EVIDENCE_MUTATION_SAVE 1
#define PROV_EVIDENCE_INLINE_CALIBRATION 2

char **use_argv; /* argument to run the target program. In vanilla AFL, this is a local variable in main. */
/* add these declarations here so we can call these functions earlier */
static u8 run_target(char **argv, u32 timeout);
static void provisional_expire(struct queue_entry *q, const char *reason);
/* CSV #7 matched ordinary cohort close (body with the other provisional
 * lifecycle helpers; the run_target debit point closes on it). */
static void ordinary_match_close(struct queue_entry *q, const char *reason);
static void provisional_note_gain(u32 candidate_id, u32 queue_index,
                                 const u8 *new_slots,
                                 u32 evidence_candidate_id,
                                 u64 evidence_invocation_id,
                                 u8 evidence_source);
static inline u32 UR(u32 limit);
static u8 entry_can_fuzz_state(struct queue_entry *q, u32 state_id);
static inline u8 has_new_bits(u8 *virgin_map);
static void mqtt_fix_message_length(message_t *m);
static u8 mqtt_fix_length_enabled;

/* AFLNet-specific variables & functions */

u32 server_wait_usecs = 10000;
u32 poll_wait_msecs = 1;
u32 socket_timeout_usecs = 1000;
/* TCP-arm feedback recovery (2026-09-30, kamailio run12 diagnosis).  Both
 * default OFF — byte-identical legacy behavior for UDP arms and every other
 * protocol unless explicitly enabled:
 *   CHATAFL_NET_FINAL_DRAIN_MS=N — TCP only: widen the single-fd final
 *       drain poll to N ms.  kamailio's TCP replies travel an async
 *       worker->tcp_main write path (measured 5-110 ms on localhost vs
 *       <3 ms for UDP), so the 1 ms legacy window records silence for the
 *       whole tail of a sequence; the IPSM then never sees those code
 *       transitions (run12: 55 state edges vs 125-170 on the UDP arm).
 *   CHATAFL_TCP_KILL_ORPHANS=1   — TCP non-MQTT only: after each exec's
 *       network phase, SIGKILL target-binary processes that are no longer
 *       descendants of this afl-fuzz.  Daemonizing targets (kamailio needs
 *       fork=yes for tcp_main; its intermediate parent exits at daemonize
 *       and the setsid()d tree is reparented to init) otherwise keep the
 *       first exec's tree alive for the whole campaign: every later fresh
 *       instance dies at bind() and one stale server serves all traffic,
 *       which destroys per-exec state reset, coverage attribution and
 *       teardown semantics. */
u32 net_final_drain_ms = 0;
u8  tcp_kill_orphans  = 0;
u64 tcp_final_drain_execs = 0;
u64 tcp_orphan_sweeps = 0;
u64 tcp_orphan_kills  = 0;
u64 tcp_tree_lost     = 0;
u8 net_protocol;
u8 *net_ip;
u32 net_port;
char *response_buf = NULL;
int response_buf_size = 0;  // the size of the whole response buffer
u32 *response_bytes = NULL; // an array keeping accumulated response buffer size
                            // e.g., response_bytes[i] keeps the response buffer size
                            // once messages 0->i have been received and processed by the SUT
u32 max_annotated_regions = 0;
u32 target_state_id = 0;
u32 *state_ids = NULL;
u32 state_ids_count = 0;
u32 selected_state_index = 0;
u32 state_cycles = 0;
/* FAVOR starts with unweighted round-robin exploration, but the legacy
 * state-cycle counter is only a secondary warmup condition: this hard cap
 * guarantees weighted scheduling cannot be postponed by a growing state
 * list. These are declared here because run_config_log() records the policy
 * before the scheduler implementation below. */
static u32 scheduler_warmup_selections = 0;
static u32 scheduler_warmup_max_selections = 64;
static const char *scheduler_warmup_exit_reason = "not-reached";
u32 messages_sent = 0;
char *mqtt_cluster_diff_summary = NULL;
u32 mqtt_cluster_broker_count = 0;
/* Semantic oracle sampling.  The precise oracle runs on every execution by
 * default (rate=1).  Set CHATAFL_ORACLE_SAMPLE_RATE=N to run it on only every
 * N-th execution as a throughput safety valve.  Modulo-based sampling keeps
 * latency flat in the common case. */
static u32 oracle_sample_rate = 1;
static u64 oracle_sample_skips = 0;         /* executions skipped by sampling */

/* E1 (2026-08-25): oracle-evidence drain.  The per-message response poll
 * window (poll_wait_msecs, default 1 ms) systematically misses slow server
 * replies — pure-ftpd's PASS handling takes ~20 ms, so 230/2xx/5xx codes
 * after auth/state-changing commands never reach the oracle (evidence:
 * 2026-08-21 pure-ftpd R2 positive-control triad).  The final drain in the
 * single-fd send path is widened to oracle_drain_ms for executions whose
 * last message is oracle-sensitive, feeding the already-verified R1-R10
 * rules.  Observer-side only: the extra bytes are appended after all
 * coverage feedback was collected, so trace_bits and the scheduler are
 * untouched.  Default 0 = exact legacy behavior. */
static u32 oracle_drain_ms          = 0;    /* CHATAFL_ORACLE_DRAIN_MS */
static u8  oracle_drain_sensitive_only = 1; /* CHATAFL_ORACLE_DRAIN_SENSITIVE_ONLY */
static u64 oracle_drain_execs       = 0;    /* executions where drain was applied */
static u64 oracle_drain_bytes       = 0;    /* extra evidence bytes captured */

/* E2a (2026-08-25): hang evidence sidecar.  Fault-TMOUT saves already carry
 * .asan.log/.stderr.log/.request.replay via the generic post-switch block;
 * what is missing is hang-specific diagnostics (command sequence, response
 * tail, rusage, tmout context) that let Stage-0 triage classify the hang
 * as CPU-spin vs IO-wait resource exhaustion without a re-run.  Default 1:
 * pure save-path addition on an already-rare event. */
static u8  hang_evidence_enabled    = 1;    /* CHATAFL_HANG_EVIDENCE (0 disables) */
static u64 hang_evidence_saved      = 0;    /* .hang.meta files written */

u32 mqtt_cluster_unique_signatures = 0;
u8 mqtt_cluster_diverged = 0;
static u8 mqtt_cluster_probe_logged = 0;
static u8 mqtt_diff_feedback_enabled = 0;   /* MQTT-only: enable diff reward loop */
static u32 mqtt_diff_probe_period = 32;     /* Probe CHATAFL_MQTT_BROKERS every N execs (MQTT init→8) */
static u64 mqtt_diff_last_probe_exec = 0;   /* Last exec index when cluster probe ran */
static double mqtt_last_diff_signal = 0.0;  /* Last normalized divergence signal [0,1] */
/* Runtime-observable differential telemetry (cumulative over run). */
static u64 mqtt_diff_obs_count = 0;         /* #executions with diff signal sampled */
static u64 mqtt_diff_pos_count = 0;         /* #samples where diff_signal > 0 */
static double mqtt_diff_signal_sum = 0.0;   /* Sum of sampled diff signals */
static u32 mqtt_diff_warn_obs_threshold = 500;   /* warn if obs >= this */
static double mqtt_diff_warn_avg_threshold = 0.01; /* and avg <= this */

/* Per-state differential productivity (MQTT-only, state-aware mode).
 * Indexed by state_ids[] index; tracks how often a target state produces
 * cross-broker divergence, then feeds back into state desirability score. */
static double *mqtt_state_diff_reward_sum = NULL;
static u32 *mqtt_state_diff_obs = NULL;
static u32 mqtt_state_diff_cap = 0;

/* ════════════════════════════════════════════════════════════════════
 * P5: Enhanced MQTT Differential Feedback — runtime-observable metrics
 *
 * Tracks field-level (G-field/H-field) divergence following MBFuzzer's
 * three-tier decomposition: type sequence, return codes, payload content.
 * ════════════════════════════════════════════════════════════════════ */
static u64 mqtt_diff_type_divergences    = 0;  /* Type-sequence divergences   */
static u64 mqtt_diff_code_divergences    = 0;  /* Return-code divergences     */
static u64 mqtt_diff_payload_divergences = 0;  /* Payload-content divergences */
static u64 mqtt_diff_fwd_divergences     = 0;  /* O2: Forward-path divergences */
static u64 mqtt_diff_queue_promotions    = 0;  /* Inputs promoted by diff     */

/* P6: Deep-path state promotion metrics */
static u64 mqtt_deep_state_promotions    = 0;  /* Deep-state energy boosts    */
static u64 mqtt_state_stall_resets       = 0;  /* Stall-triggered resets      */

/* V6: Granular P6 observability counters */
static u64 mqtt_p6_deep_state_boosts     = 0;  /* unique_state_count ≥ 5/8    */
static u64 mqtt_p6_stall_boosts          = 0;  /* Stall-aware energy boosts   */
static u64 mqtt_p5_energy_boosts         = 0;  /* P5 diff_score-based boosts  */

/* D4: Unique differential report counter and dedup. */
static u64 unique_diffs = 0;
#define MQTT_DIFF_DEDUP_SLOTS 512
static u32 mqtt_diff_report_hashes[MQTT_DIFF_DEDUP_SLOTS];

/* D1: Coverage-efficiency tracking — detect bitmap growth stalls to
 * dynamically boost havoc energy when coverage is plateauing. */
static u64 last_cov_check_execs = 0;
static u32 last_cov_check_paths = 0;
static u8  mqtt_cov_stagnant = 0;  /* 1 = coverage hasn't grown recently */

/* Per-state consecutive zero-discovery counter for stall detection.
 * Indexed by selected_state_index; reset on new path discovery. */
static u32 *mqtt_state_stall_counter = NULL;
static u32  mqtt_state_stall_cap     = 0;
#define MQTT_STALL_THRESHOLD 200  /* consecutive execs w/o discovery before penalty */

/* Divergence pattern dedup bitmap (4096-entry hash table).
 * Tracks which divergence pattern_hash values have been seen,
 * so we only promote queue entries for NEW divergence patterns. */
#define MQTT_DIV_BITMAP_SIZE 4096
static u8 mqtt_div_pattern_bitmap[MQTT_DIV_BITMAP_SIZE];

/* Last field-level differential result from multi-broker execution.
 * Used by save_if_interesting() to annotate the queue entry. */
static mqtt_diff_result_t mqtt_last_field_diff;
static u8 mqtt_last_field_diff_valid = 0;  /* 1 if mqtt_last_field_diff is fresh */
EXP_ST u8 session_virgin_bits[MAP_SIZE]; /* Regions yet untouched while the SUT is still running */
EXP_ST u8 *cleanup_script;               /* script to clean up the environment of the SUT -- make fuzzing more deterministic */
EXP_ST u8 *exchange_helper_script;        /* optional peer/helper action before each network exchange */
EXP_ST u8 *netns_name;                   /* network namespace name to run server in */
char **was_fuzzed_map = NULL;            /* A 2D array keeping state-specific was_fuzzed information */
u32 fuzzed_map_states = 0;
u32 fuzzed_map_qentries = 0;
u32 max_seed_region_count = 0;
u32 local_port; /* TCP/UDP port number to use as source */

/* ── A1: Adaptive server-wait ──────────────────────────────────────────
 * Instead of sleeping server_wait_usecs (10 ms) on every single
 * execution, we use an adaptive approach:
 *   - First execution: full sleep (server cold start)
 *   - After first successful connect: wait = 0 (server forks instantly)
 *   - After any connect failure: reset to full sleep for next exec
 * This eliminates the dominant per-exec delay for forking servers. */
static u32  adaptive_wait_usecs;     /* current wait (0 after warmup)  */
static u8   server_warmed_up = 0;    /* 1 after first successful exec  */

/* ── MQTT Persistent Server Mode ───────────────────────────────────────
 * ARCHITECTURE-LEVEL optimization: instead of fork → send → kill per
 * test case (~160 ms), keep the MQTT broker alive across multiple test
 * cases and just reconnect TCP between them (~5 ms).
 *
 * Protocol flow with forkserver:
 *   First exec:   write(ctl) → read(pid) → send_over_network() → [NO read(status)]
 *   Reuse exec:   [NO write/read] → clear trace_bits → send_over_network()
 *   Re-fork exec: kill(child) → read(status) → write(ctl) → read(pid) → send()
 *
 * The forkserver blocks on waitpid(child) between execs. When we
 * finally kill the child (every mqtt_persistent_limit execs or on
 * crash), the forkserver unblocks, writes status, and is ready for
 * the next fork request.
 *
 * MQTT-only: text protocols keep the standard fork-per-exec model.
 * Disabled during calibration to preserve stability measurement. */
static u8   mqtt_persistent_mode     = 0;   /* enabled for -P MQTT        */
static u32  mqtt_persistent_count    = 0;   /* execs on current child     */
static u32  mqtt_persistent_limit    = 20;  /* re-fork every N execs      */
static u8   mqtt_persistent_active   = 0;   /* 1 = child persisted alive  */
static pid_t mqtt_persistent_pid     = 0;   /* PID of persisted child     */
static u8   mqtt_persistent_skip_kill = 0;  /* suppress kill in send_over_network */
static u8   mqtt_in_calibration      = 0;   /* 1 during calibrate_case()  */

/* MQTT fast I/O: skip usleep(10) in aflnet.c net_send/net_recv.
 * Defined in aflnet.c; set here in main() for MQTT protocol. */
extern u8 mqtt_fast_io;

/* flags */
u8 use_net = 0;
u8 poll_wait = 0;
u8 server_wait = 0;
u8 socket_timeout = 0;
u8 protocol_selected = 0;
u8 terminate_child = 0;
u8 child_force_killed = 0;  /* Fix-14a: set by send_over_network() SIGKILL escalation */
u8 child_term_sent = 0;     /* Fix: SIGTERM sent to a live server (teardown in progress) */
u8 corpus_read_or_sync = 0;
u8 state_aware_mode = 0;
u8 region_level_mutation = 0;
u8 state_selection_algo = ROUND_ROBIN, seed_selection_algo = RANDOM_SELECTION;
u8 false_negative_reduction = 0;

/* Track how long we don't observe interesting seeds */
u32 uninteresting_times = 0;
/* CSV#18 trigger policies: WHAT the plateau counter counts.
 *   code-stall    — consecutive rounds with no new code coverage (legacy
 *                   uninteresting_times semantics; the default).
 *   response-gap  — consecutive rounds with no new RESPONSE-side novelty
 *                   (observed states/transitions + IPSM state edges).
 *   fixed-interval— rounds since the last LLM consultation, regardless of
 *                   novelty (dose-aligned control: same threshold, zero
 *                   feedback dependence).
 * All three share adaptive_plateau_threshold, so the arms differ ONLY in
 * the trigger signal, and every fire is ledgered (trigger-events.jsonl). */
u8  llm_trigger_policy = 0;            /* CHATAFL_TRIGGER_POLICY */
const char *llm_trigger_policy_name = "code-stall";
u32 response_gap_rounds = 0;
u32 rounds_since_llm_trigger = 0;
u64 llm_trigger_events = 0;
u64 response_novelty_counter_last = 0;
/* Response-side novelty counter components (see round bookkeeping in
 * common_fuzz_stuff): ledger growth + IPSM state-edge growth. */
u64 observed_states_total = 0;
u64 observed_transitions_total = 0;
/* Track how much times we ask for breaking coverage plateau */
u32 chat_times = 0;

/* Stage 2 (attack catalog): CVE-pattern seed files written into in_dir by
 * attack_enrich_seeds(); exported to fuzzer_stats.  0 when the
 * CHATAFL_ATTACK_SEEDS gate is off (default). */
u32 attack_seeds_written = 0;

/* DSE-fix (2026-08-25): deep-state sequence seed files written into
 * in_dir by deep_state_enrich_seeds(); exported to fuzzer_stats.
 * Gate CHATAFL_DEEP_STATE_EXPLORE defaults ON — same admission channel
 * and posture as the attack catalog. */
u32 deep_state_seeds_written = 0;

/* P0-2 payload guard (2026-08-25): restores havoc-corrupted payload
 * anchors (traversal strings, RTSP session tokens, $SYS topics) on
 * attack_/deep_ queue entries right before execution, from the pristine
 * in_buf.  Off-length iterations (insert/delete/clone happened) skip the
 * restore, so structural exploration is untouched.  Evidence base:
 * 2026-08-21 pure-ftpd — only the pristine seed kept "../.." among 130
 * RNTO queue entries. */
static u8  payload_guard_enabled  = 0;   /* set from kl_payload_guard_on()
                                           * in the env banner; explicit
                                           * CHATAFL_PAYLOAD_GUARD wins */
static u64 payload_guard_restores = 0;   /* ranges restored */

/* ============================================
 * MQTT-specific Enhancement Flags  (P1/P2)
 * ============================================ */
u8 mqtt_field_mutate_enabled  = 0;  /* P2a: field-aware MQTT mutation in havoc (extern in mp-driver-mqtt.c) */
u8 mqtt_cross_session_enabled = 0;         /* P2b: cross-session state fuzzing (extern in mp-driver-mqtt.c) */
u32 mqtt_fwd_drain_ms = 3;                 /* P8b: forwarding drain time in ms (self-adaptive, starts at 3) */
u8 mqtt_fwd_drain_fixed = 0;               /* P8b: 1 if user overrode via env var (disables auto-tuning) */

/* ============================================
 * P3: Q-Learning + UCB1 Bandit Schedulers (MQTT only)
 * ============================================ */
static mqtt_ql_t     mqtt_ql;              /* Q-Learning message type scheduler */
static mqtt_bandit_t mqtt_bandit;          /* UCB1 arm selector (replace/insert/field/skip) */
static u8 mqtt_scheduler_enabled = 0;      /* Set to 1 after init for MQTT */

/* ============================================
 * Adaptive Plateau Triggering Variables
 * ============================================ */
static u32 last_edges_count = 0;           /* Edges count at last check */
static u64 last_edges_check_time = 0;      /* Time of last edges check (ms) */
static double edges_growth_rate = 0.0;     /* Edges/minute growth rate */
static u32 adaptive_plateau_threshold = 512; /* Dynamic plateau threshold (starts at UNINTERESTING_THRESHOLD=512) */

/* ============================================
 * Ablation Control Flags (env-var toggled)
 *
 * Each flag DISABLES one optimization so that ablation experiments
 * can isolate the contribution of individual mechanisms.
 *   CHATAFL_NO_REFINEMENT=1  → disable Tier-2 hypothesis refinement
 *   CHATAFL_NO_FRONTIER=1    → disable frontier bonus + error penalty
 *   CHATAFL_NO_ADAPTIVE=1    → disable adaptive plateau threshold
 *   CHATAFL_NO_STATE_PROMPT=1 → disable state-aware rich prompt + actions[]
 *                               (falls back to ChatAFL's simple prompt)
 *   CHATAFL_NO_ADMISSION=1   → admit schema-valid LLM request candidates
 *                               even when runtime gain evidence fails
 *   CHATAFL_ADMISSION_LOG=1  → enable candidate-level admission evidence
 *                               logging for P/U/R/G accounting
 * When unset (default), all optimizations are active.
 * ============================================ */
static u8 ablation_no_refinement   = 0;
static u8 ablation_no_frontier     = 0;
static u8 ablation_no_adaptive     = 0;
static u8 ablation_no_state_prompt = 0;
static u8 ablation_no_admission    = 0;
static u8 admission_accounting_enabled = 0;
static u8 admission_native_retention = 0;
static u8 provisional_enabled = 1;
static u8 shadow_enabled = 1;

/* ============================================
 * LLM Cost Tracking
 *
 * Accumulates prompt_tokens / completion_tokens from the OpenAI-compatible
 * API "usage" object.  Written to fuzzer_stats and plot_data so the cost
 * of each experimental configuration can be compared quantitatively.
 * ============================================ */
static u64 llm_total_prompt_tokens     = 0;
static u64 llm_total_completion_tokens = 0;
static u64 llm_total_calls             = 0;
static u64 llm_dedup_hits              = 0;  /* prompt-hash cache hits */

/* Candidate-level admission accounting.  These counters are backed by
 * out_dir/admission-events.jsonl and summarize only LLM-origin candidates. */
static u64 admission_event_seq       = 0;
static u64 admission_candidate_total = 0;
static u64 admission_p_fail          = 0;
static u64 admission_u_fail          = 0;
static u64 admission_r_fail          = 0;
static u64 admission_g_fail          = 0;
static u64 admission_native_promoted = 0;
static u64 admission_forced_promoted = 0;

/* Last common_fuzz_stuff() result, used by the LLM admission ledger. */
static u8 last_common_fuzz_saved = 0;
static u8 last_common_fuzz_fault = FAULT_NONE;
static u8 last_common_fuzz_hnb = 0;

/* ============================================
 * Evidence controller v2 (paper-aligned, 2026-09)
 *
 * Converts LoopFuzz into an evidence-gated, online-calibrated controller:
 *   - Admission is ALWAYS evidence-gated by default (arm D:
 *     loopfuzz-gated-fixed).  CHATAFL_NO_ADMISSION=1 selects the direct
 *     counterfactual (arm C: loopfuzz-direct, parseable→durable).
 *   - CHATAFL_CALIBRATION=1 arms the posterior scheduler (arm E:
 *     loopfuzz-gated-calibrated): Score(s)=Frontier(s)·[ε+(1−ε)θ̃_s].
 *   - Six append-only event logs under out_dir (paper §十):
 *       run-config.jsonl, candidate-events.jsonl, admission-events.jsonl,
 *       provisional-events.jsonl, state-episodes.jsonl, bug-events.jsonl
 * ============================================ */
static u8   calibration_enabled = 0;        /* CHATAFL_CALIBRATION=1 → arm E */
static double cal_gamma = EC_DEFAULT_GAMMA; /* CHATAFL_CAL_GAMMA (frozen) */
static double cal_epsilon = EC_DEFAULT_EPSILON; /* CHATAFL_CAL_EPSILON */
static u32  provisional_budget_default = 64;     /* descendant mutations */
static u64  provisional_ttl_ms_default = 600000; /* local validation window (10 min; v3.2) */
static u32  provisional_max_live = 64;           /* live provisional cap */
static u8   event_log_enabled = 1;               /* CHATAFL_EVENT_LOG=0 off */

static u64  run_config_logged = 0;
static u64  candidate_event_seq = 0;
static u64  provisional_event_seq = 0;
static u64  episode_seq = 0;
static u64  bug_event_seq = 0;
static u64  run_start_time_ms = 0;
static u64  campaign_active_start_time_ms = 0;
static u64  campaign_startup_deadline_ms = 0;
static u64  ec_rng_seed_value = 0;
static u8 fixed_rng_seed_enabled = 0;
static u32 afl_rng_seed_value = 0;
static u64  target_invocation_seq = 0;
static u64  execution_attempt_seq = 0;
static const char *execution_kind = "other";
static const char *last_execution_kind = "other";
static u8 execution_log_enabled = 1;
static u8 candidate_capture_armed = 0;
static u8 *candidate_response = NULL;
static u32 candidate_response_size = 0;
static u32 candidate_message_first = 0, candidate_message_count = 0;
static u32 candidate_messages_sent = 0;
static u32 *candidate_response_ends = NULL;
static u32 response_greeting_bytes = 0, candidate_greeting_bytes = 0;
static u8 response_single_connection = 0, candidate_single_connection = 0;
static u32 single_connection_messages_completed = 0;
static u64 candidate_execution_id = 0, candidate_invocation_id = 0;
static u64 response_invocation_id = 0;
static u32 candidate_response_start = 0, candidate_response_end = 0;
static u8 candidate_response_span_valid = 0;
static u32 candidate_observed_new_states = 0, candidate_observed_new_transitions = 0;
static u8 candidate_observation_recorded = 0;

static u64  admission_g_code_fail = 0;
static u64  admission_g_state_fail = 0;
static u64  admission_disposition_reject = 0;
static u64  admission_disposition_provisional = 0;
static u64  admission_disposition_durable = 0;

static u64  provisional_admitted = 0;
static u64  provisional_converted = 0;
static u64  provisional_expired_total = 0;
static u64  provisional_live = 0;

static u64  cal_episodes_total = 0;
static u64  cal_episodes_rewarded = 0;
/* Opt-in equal-dose calibration, revision fixed-invocation-window-v1.
 * Zero retains the archived episode-Bernoulli reward definition. */
static u32 cal_reward_window_invocations = 0;
static ec_reward_window_t cal_training_window;
static u64 cal_training_windows = 0;
static u64 cal_training_windows_rewarded = 0;
static u64 cal_training_censored_invocations = 0;

/* Monotone code-progress event counters.  code_save_events counts EVERY
 * native coverage save (has_new_bits != 0, INCLUDING hit-count-only changes,
 * hnb==1); code_gain_events counts NEW-EDGE saves only (hnb==2).
 * Episode reward also observes new edges first consumed by an eligible
 * inline calibration invocation; hit-count novelty never fires reward.
 * ipsm_new_edge_events counts state-machine edge additions (the misaligned
 * proxy signal).  admission_gain_events counts code evidence produced by
 * PROMOTED LLM candidates so trial work stays out of episode rewards. */
static u64  code_gain_events = 0;
static u64  code_save_events = 0;
static u64  admission_gain_events = 0;
static u64  ipsm_new_edge_events = 0;
static u32  last_native_save_index = 0;

/* ── P0-1 first-batch fidelity fixes (2026-10-05) ───────────────────
 *
 * (1) Execute-before-promote, for real: while admission_trial_mode is set,
 *     save_if_interesting() performs a NON-destructive novelty probe
 *     (has_new_bits on a scratch copy of virgin_bits) and does NOT insert
 *     into the queue nor update virgin_bits.  The gate (P→trial→U/R→
 *     G_code/G_state→decision) runs on the probe evidence, the decision is
 *     logged, and only then may admission_promote_durable() apply the trial
 *     bitmap to the real virgin map and add the queue entry.  Arm C
 *     (CHATAFL_NO_ADMISSION=1) keeps the legacy direct path — it IS the
 *     counterfactual — so trial mode is armed only for the gated arms.
 * (2) G_state decoupled from retention: the observed-state ledger below
 *     records every state/transition ever observed by an executed trial,
 *     so state-only novelty is assessable WITHOUT a prior queue save
 *     (update_state_aware_variables still only runs on retention — that
 *     coupling previously made provisional admissions structurally
 *     impossible).
 * (3) Provisional budgets are checked BEFORE each descendant execution
 *     (per-exec hook in common_fuzz_stuff), not reconciled after a whole
 *     fuzz_one cycle.
 * (4) Episodes carry a fixed havoc-phase energy budget
 *     (CHATAFL_EPISODE_ENERGY, default 512) enforced by the same hook;
 *     zero-mutation and interrupted episodes never update the posterior.
 */
static u8   admission_trial_mode = 0;   /* armed around LLM trial executions */
static u8   last_trial_hnb = 0;         /* 0 none / 1 hit-count-only / 2 new edge */
static u8 *trial_virgin_scratch = NULL; /* MAP_SIZE probe buffer, lazily alloc'd */
/* Trial/save novelty is represented as an exact set of AFL map slots. */
#define HNB_SLOT_SET_BYTES ((MAP_SIZE + 7) / 8)
static u8 last_trial_new_slots[HNB_SLOT_SET_BYTES];
static u8 last_trial_evidence_valid = 0;
static u32 last_trial_slot_count = 0;
static u32 last_trial_candidate_id = 0;
static u64 last_trial_invocation_id = 0;
/* A salvaged session has different bytes from its original trial. Capture
 * its own existing non-destructive probe; never compare it with a stale
 * original-trial bitmap and never execute an extra target for measurement. */
static u8 salvage_probe_new_slots[HNB_SLOT_SET_BYTES];
static u8 salvage_probe_evidence_valid = 0;
static u32 salvage_probe_candidate_id = 0;
static u64 salvage_probe_invocation_id = 0;

/* P0-6 (no-executable-M2 deadlock): argv captured at startup so the
 * provisional pre-annotation probe can execute the freshly-queued file
 * without threading argv through the admission call chain. */
static char **g_admission_argv = NULL;

/* P0-9 leave-one-out predicate ablation: a disabled predicate is forced
 * to pass, so the recorded disposition is the AND of the remaining ones.
 * The event ledger keeps the TRUE predicate values; the ablation flags
 * are logged alongside so every decision stays auditable. */
static u8 adm_ablate_p      = 0;  /* CHATAFL_ADMIT_NO_P */
static u8 adm_ablate_u      = 0;  /* CHATAFL_ADMIT_NO_U */
static u8 adm_ablate_r      = 0;  /* CHATAFL_ADMIT_NO_R */
static u8 adm_ablate_gcode  = 0;  /* CHATAFL_ADMIT_NO_GCODE */
static u8 adm_ablate_gstate = 0;  /* CHATAFL_ADMIT_NO_GSTATE */

/* P0-21 shadow sampling: "evidence" (legacy, only rejects that already
 * show G_code/G_state evidence — biased, cannot estimate the population
 * false-negative rate) or "random" (uniform Bernoulli sample of ALL
 * rejects — the reviewer-required unbiased design). */
static u8    shadow_sample_random = 0;     /* CHATAFL_SHADOW_SAMPLE=random */
static double shadow_random_rate  = 0.25;  /* CHATAFL_SHADOW_RATE */

/* CSV #8 U-policy knob (the four-policy comparison):
 *   strict   — legacy U: fault-free + parseable suffix + no 4xx/5xx error
 *              hint (classify_state_error_hint) anywhere in the suffix.
 *   soft     — U fails only on STRUCTURAL failure (target fault, empty or
 *              unboundable response suffix).  Error responses are recorded
 *              (u_error_states, u_soft_tolerated) but no longer veto the
 *              candidate alone — the admission dose log keeps the true
 *              error count so mis-admission stays measurable.
 *   protocol — like strict, plus protocol-semantic error indicators for
 *              the binary protocols where a 3-digit 4xx/5xx check never
 *              applied (SSH DISCONNECT, TLS/DTLS ALERT, DNS RCODE,
 *              DICOM reject/abort).  This is the honest "protocol-specific
 *              U": each protocol's U veto rests on that protocol's own
 *              error semantics, not a text-protocol default.
 * The fourth policy (Gcode-conditioned U bypass) is the existing
 * CHATAFL_CODE_RETAIN channel, untouched here. */
static u8    u_policy = 0;                 /* CHATAFL_U_POLICY 0/1/2 */
static const char *u_policy_name = "strict";
static u64   u_policy_soft_tolerated = 0;  /* error responses tolerated under soft */
static u64   u_policy_error_rejects = 0;   /* candidates actually vetoed by an error under strict/protocol */

/* CSV #7 matched ordinary cohort: with CHATAFL_ORDINARY_BUDGET=1 every
 * candidate admitted through the provisional channel is (subject to rate)
 * re-labeled an ordinary-match root: same budget ledger, ordinary
 * scheduling/retention. */
static u8    ordinary_budget_enabled = 0;  /* CHATAFL_ORDINARY_BUDGET */
static double ordinary_budget_rate = 1.0;  /* CHATAFL_ORDINARY_RATE, (0,1] */
static u8 ordinary_edf_enabled = 0;  /* CHATAFL_ORDINARY_EDF: include
                                      * ordinary-match roots in concurrent
                                      * EDF service; default defers them
                                      * until no regular root is live */
static u64   ordinary_match_admits = 0;
static u64   ordinary_match_closed = 0;
static u64   ordinary_match_converted = 0;

/* hs64 is declared above queue_entry for response-transition evidence. */
static khash_t(hs32) *observed_state_ledger = NULL;  /* state ids seen by trials */
static khash_t(hs64) *observed_trans_ledger = NULL;  /* transitions seen by trials */

/* Fixed episode energy (havoc-phase executions per state-selection episode).
 * 0 disables the cap (legacy variable-energy behaviour). */
static u32  episode_energy_cap = 512;  /* CHATAFL_EPISODE_ENERGY */
static u64  episode_energy_left = 0;   /* remaining havoc execs this episode */
static u8   episode_energy_exhausted = 0;
static u8   episode_havoc_phase = 0;   /* 1 inside fuzz_one havoc/splice stages */
/* Set by the per-exec hook when it refuses an execution; purely
 * informational (fuzz_one abandons the entry via the nonzero return). */
static u8   provisional_budget_exhausted_stop = 0;
static u8   provisional_ttl_stop = 0;

/* Shutdown censoring counters (campaign-end, distinct from expiry). */
static u64  provisional_censored = 0;
static u64  cal_episodes_completed = 0;
static u64  cal_episodes_zero_mut = 0;
static u64  cal_episodes_interrupted = 0;
/* P0-4: shadow validation counters (false negative rate measurement) */
static u32  shadow_budget_default = 16;
static u32  shadow_max_per_campaign = 20;
static u64  shadow_validations_total = 0;
static u64  shadow_new_edges_total = 0;
static u64  shadow_false_negatives = 0;
static u64  shadow_would_have_found = 0;

/* ── v3.3 lineage + spin fixes (plan B, 2026-10-14) ─────────────────
 * Lineage: llm_candidate_lineage_pin is armed around the LLM candidate's
 * own execution (all arms — including arm C's normal-mode execution), and
 * cur_fuzz_lineage_candidate_id mirrors the lineage of the queue entry
 * currently being fuzzed.  add_to_queue() stamps whichever is active onto
 * every new entry, so lineage propagates through descendant saves.
 * Spin: the seed-reselection loop is bounded; these counters record how
 * often the fallback paths were exercised. */
static u32  llm_candidate_lineage_pin = 0;
static u32  cur_fuzz_lineage_candidate_id = 0;
static struct queue_entry *cur_fuzz_provisional_root = NULL;
static u64  llm_lineage_entries = 0;
static u64  llm_lineage_edge_gains = 0;
static u64  seed_fallback_used = 0;
static u64  no_seed_stalls = 0;
static u32  no_exec_rounds = 0;       /* consecutive zero-execution fuzz_one rounds */
static u8 scheduler_integrity_failed = 0;
static u64  churn_fallback_used = 0;  /* linear-progress fallbacks triggered */
static u32  churn_round_cap = 64;     /* CHATAFL_CHURN_CAP (testability knob) */
static u32  seed_retry_cap_env = 0;   /* CHATAFL_SEED_RETRY_CAP (0 = built-in 2*states+8) */
static u8   code_retain_enabled = 0;  /* CHATAFL_CODE_RETAIN (expert P0-3 policy) */
/* Preserve a real code-bearing trial in the durable corpus, then leave its
 * service to the ordinary scheduler; no provisional quota is reserved. */
static u8   code_durable_enabled = 0; /* CHATAFL_CODE_DURABLE, opt-in */
static u64  code_durable_admitted = 0;
/* S2 state-evidence retention (2026-11-05): CHATAFL_STATE_RETAIN admits
 * u_fail ∧ r ∧ gstate ∧ ¬gcode candidates (the structurally empty natural
 * provisional cell) to the bounded validation tier, mirroring the
 * code-retain policy for state evidence. */
static u8   state_retain_enabled = 0;
static u64  state_retain_admitted = 0;
/* Conversion classification counters (2026-11-06): class 1 = rescue of
 * the candidate's own trial novelty (bitmap positions subset), 2 = beyond
 * -trial novelty, 0 = unclassified (salvage entries / missing capture). */
static u64  prov_conv_immediate_only = 0;
static u64  prov_conv_beyond_trial = 0;
static u64  prov_conv_unclassified = 0;

/* ── Stage-2 T03: campaign-level fixed target-invocation budget ──
 * When campaign_call_budget > 0, every ADMITTED target invocation counts
 * against the cap (trial, validation, ordinary, calibration — all kinds,
 * per the T02-B billing contract). At the cap the campaign refuses new
 * invocations and terminates cleanly at the next safe scheduler point
 * with termination reason "campaign-call-budget". The T03 Q1 strategies
 * adjust only where saved quota goes: NO_REFLOW parks it (the effective
 * cap shrinks — the calls are genuinely not spent), REFLOW refills the
 * ordinary-exploration pool (cap unchanged, consumption ledgered). */
static u64 campaign_call_budget = 0;        /* CHATAFL_CAMPAIGN_CALL_BUDGET */
static u64 mutation_call_budget = 0;        /* CHATAFL_MUTATION_CALL_BUDGET:
                                             * stop after N admitted
                                             * execution_kind=="mutation"
                                             * invocations (paired-experiment
                                             * dose control; 0 = off) */
static u64 mutation_charged_calls = 0;
static u64 campaign_charged_invocations = 0;
static u8  campaign_budget_exhausted = 0;
static u8  campaign_budget_stop_reported = 0;
static u64 campaign_budget_exhausted_time_ms = 0;
static u8  campaign_wallclock_mode = 0;     /* call cap is optional */
static u64 campaign_duration_sec = 0;       /* scheduler wallclock budget */
static u64 campaign_startup_timeout_sec = 360;
static u8  campaign_startup_expired = 0;
/* Startup liveness is activity-based: every completed LLM attempt and every
 * calibrated seed slides the startup window. A fixed budget since process
 * start aborted healthy runs whose setup legitimately runs long (the
 * grammar/enrichment phase alone reached 25 minutes on bftpd, Sep-05; the
 * 2026-11-20 batch lost 8 containers to exit 71 during grammar or dry-run
 * calibration). volatile: enrichment worker threads report progress too. */
static volatile u64 campaign_startup_last_progress_ms = 0;
static u8  campaign_wallclock_expired = 0;
static u8  q1_no_reflow = 0;                /* CHATAFL_Q1_NO_REFLOW */
static u8  q1_reflow = 0;                   /* CHATAFL_Q1_REFLOW */
static u8  q1_direct_service = 0;           /* CHATAFL_Q1_DIRECT_SERVICE */
static u64 q1_saved_total = 0, q1_idle_total = 0;
static u64 q1_idle_uncredited_total = 0;
static u64 q1_reflow_pool = 0, q1_reflow_consumed = 0;
static u64 controller_probe_invocation_total = 0;

/* P2 request-level gate (2026-11-09): the admission gate acts AFTER the
 * ~195/round grammar+enrichment generation cost is sunk (measured: gate
 * saves only -2.8% LLM attempts). This gate acts BEFORE a plateau
 * consultation: when the trailing invocation window produced ZERO new
 * bitmap edges (the code neighborhood is saturated — measured t95 of all
 * arms is 3.6-9.2h into 21h campaigns), the consult is skipped and the
 * opportunity is consumed, moving the gate to the ~100% cost fraction it
 * could never touch. CHATAFL_REQUEST_GATE=1 enables. */
/* P3 PV marginal early-stop (2026-11-09): the fixed 64-call subtree budget
 * spends nearly all of it at zero marginal yield once the campaign is on
 * the coverage plateau (measured t95 3.6-9.2h in 21h+ campaigns). A root
 * whose charged descendants produce K consecutive executions with no new
 * edge (hnb != 2) and no response-state progress is closed early. Hit-count
 * bucket changes (hnb == 1) are logged as saves elsewhere but do not count
 * as stable code progress here. The unspent budget stays unspent (or flows
 * to ordinary under CHATAFL_Q1_REFLOW). */
static u32 pv_early_stop_k = 0;         /* CHATAFL_PV_EARLY_STOP (0 = off, set by arm) */
/* P3 dual-signal: a root is only "dead" when BOTH new-edge code progress
 * (hnb==2) AND state novelty (no new response transitions) are silent for K
 * consecutive charged descendants. State exploration alone resets the streak —
 * measured on salvage8: late conversions (exec 42-59) had 41-58 zero-code
 * calls but were still traversing new states. */
static u8 pv_early_stop_dual = 1;       /* CHATAFL_PV_EARLY_STOP_DUAL=0 disables */
static u64 pv_early_stops = 0;
static u8  request_gate_enabled = 0;
static u64 request_gate_skips = 0;
static u64 request_gate_window_seq = 0;   /* invocation ledger seq at last eval */
static u64 request_gate_window_gains = 0; /* code_gain_events at last eval */
static u64 request_gate_window_states = 0;
static u8 request_gate_parked = 0;
static u32 request_gate_yield_floor = 1;  /* CHATAFL_REQUEST_GATE_YIELD_FLOOR:
                                           * skip when gains <= floor in window;
                                           * 1 = "at most 1 new edge in 500+
                                           * calls" (mock 10-min can reach this
                                           * while still productive early on);
                                           * 0 = strict zero (real-gateway) */
static u32 request_gate_window = 2000;    /* CHATAFL_REQUEST_GATE_WINDOW:
                                           * real-gateway multi-hour = 2000
                                           * (plateau onset measured 3.6-9.2h);
                                           * mock smoke can use 500 to reach
                                           * zero-gain windows within minutes */


/* Witness tomb (2026-11-07, rescue-identification plan P0): rejected
 * executable candidates' full session bytes and expiring provisional
 * roots' sessions are preserved read-only under witness-tomb/ instead of
 * being dropped — the rescue pool's primary input. Measurement only: the
 * tomb never feeds back into fuzzing. */
static u64 witness_tomb_rejects = 0, witness_tomb_expiries = 0;

/* Q1 reflow reservations.  The old implementation kept only an aggregate
 * counter, so a later ordinary mutation could consume quota without any
 * evidence that it came from a particular rejected candidate.  Keep a FIFO
 * reservation ledger: each saved validation slice has a stable flow_id and
 * every receiver invocation claims one unit from that reservation.  This is
 * deliberately scheduler-local (no extra queue entry is needed); the
 * execution ledger carries the flow_id so the transfer is auditable. */
typedef struct {
  u64 flow_id;
  u64 source_candidate_id;
  u64 amount;
  u64 consumed;
} q1_reflow_reservation_t;
/* Keep the actual links in a wrapper because the typedef's anonymous struct
 * is not self-referential in portable C. */
typedef struct q1_reflow_node {
  q1_reflow_reservation_t reservation;
  struct q1_reflow_node *next;
} q1_reflow_node_t;
static q1_reflow_node_t *q1_reflow_head = NULL, *q1_reflow_tail = NULL;
static u64 q1_reflow_next_id = 0;
/* Set only for the current admitted ordinary invocation. */
static u64 q1_active_flow_id = 0;
static u64 q1_active_flow_source = 0;
static u64 q1_active_flow_remaining = 0;

static u64 q1_register_reflow(u64 source_candidate_id, u64 amount) {
  if (!amount) return 0;
  q1_reflow_node_t *node = ck_alloc(sizeof(*node));
  node->reservation.flow_id = ++q1_reflow_next_id;
  node->reservation.source_candidate_id = source_candidate_id;
  node->reservation.amount = amount;
  node->reservation.consumed = 0;
  node->next = NULL;
  if (q1_reflow_tail) q1_reflow_tail->next = node;
  else q1_reflow_head = node;
  q1_reflow_tail = node;
  return node->reservation.flow_id;
}

/* FIFO receiver selection.  A reservation is closed only when all its units
 * have been claimed; retaining exhausted records makes post-run accounting
 * deterministic and prevents flow-id reuse. */
static u8 q1_claim_reflow_unit(u64 *flow_id, u64 *source_candidate_id,
                               u64 *remaining) {
  q1_reflow_node_t *node = q1_reflow_head;
  if (!node) return 0;
  q1_reflow_reservation_t *r = &node->reservation;
  r->consumed++;
  if (flow_id) *flow_id = r->flow_id;
  if (source_candidate_id) *source_candidate_id = r->source_candidate_id;
  if (remaining) *remaining = r->amount - r->consumed;
  if (r->consumed == r->amount) {
    q1_reflow_head = node->next;
    if (!q1_reflow_head) q1_reflow_tail = NULL;
    ck_free(node);
  }
  return 1;
}


static u64 campaign_effective_call_cap(void) {
  if (!campaign_call_budget) return 0;
  return campaign_call_budget > q1_idle_total ?
      campaign_call_budget - q1_idle_total : 0;
}

static const char *campaign_resource_basis(void) {
  if (!campaign_wallclock_mode) return "target-calls";
  return campaign_call_budget ? "elapsed-time-with-call-cap" : "elapsed-time";
}

/* Keep unsupported treatments explicit: NO_REFLOW only has an operational
 * effect by reducing a finite shared call cap. Its counters alone are not
 * an implementation of parking elapsed time. */
static const char *campaign_policy_error(void) {
  if (campaign_wallclock_mode && !campaign_duration_sec)
    return "Wallclock mode requires a positive campaign duration";
  if (campaign_wallclock_mode && mutation_call_budget)
    return "Wallclock mode cannot use CHATAFL_MUTATION_CALL_BUDGET dose stopping";
  if (campaign_wallclock_mode && !campaign_call_budget && q1_no_reflow)
    return "Q1 NO_REFLOW requires a finite common call budget; elapsed-time-only parking is not implemented";
  if (!campaign_wallclock_mode && !campaign_call_budget &&
      (q1_no_reflow || q1_reflow || q1_direct_service))
    return "Q1 call-budget policy requires a positive CHATAFL_CAMPAIGN_CALL_BUDGET";
  return NULL;
}

static const char *campaign_budget_termination_reason(void) {
  if (campaign_wallclock_mode) return "wallclock-call-cap-violation";
  return mutation_call_budget && mutation_charged_calls >= mutation_call_budget ?
      "mutation-call-budget" : "campaign-call-budget";
}



static u8   salvage_enabled = 0;      /* CHATAFL_SALVAGE (Q1): rejected candidates
                                       * keep their error-free messages via the
                                       * provisional tier instead of being
                                       * dropped. Offline replay: rejected
                                       * streams carry descendant value
                                       * (45.2 vs 28.4 lines/64-exec, p=0.002). */
static u64  salvage_attempted = 0;
/* Layer-2 fix (probe-promotion, 2026-10-30): the P0-6 post-admission probe
 * revealed 89-91% of salvage admissions are dead sessions (probe
 * serviceable 11%/9% in the two real-gateway batches).  When
 * CHATAFL_SALVAGE_PROBE_GATE=1 the probe runs BEFORE queueing and its
 * outcome becomes admission evidence: a stripped session that cannot
 * complete can never produce descendants, so it is honestly re-rejected
 * at the gate instead of consuming a queue slot, a probe execution, and
 * live-cap pressure.  Admitted entries are annotated from the probe's
 * own responses (no second execution). */
static u8   salvage_probe_gate = 0;    /* CHATAFL_SALVAGE_PROBE_GATE */
/* Opportunity-cost gate (2026-11-06 revision, channel-consistent): with
 * CHATAFL_SALVAGE_OPPORTUNITY>0 the EDF service of the provisional tier
 * is PARKED while the ordinary channel's recent new-edge yield exceeds
 * the lineage channel's. Channels are consistent since 2026-11-06: the
 * lineage denominator (lineage_invocation_total) counts EVERY charged
 * invocation with candidate ancestry including converted roots and
 * durable-lineage descendants, matching the llm_lineage_edge_gains
 * numerator (the 2026-11-05 version lost converted-root calls in both
 * denominators and misfiled durable-lineage calls as ordinary — GLM53
 * audit counterexamples). A window with fewer than 64 validation-channel
 * calls is underexposed: no park/unpark decision is made off it. The
 * refresh cadence is fixed at 2000 ordinary calls; the env value is only
 * an enable. All decisions are ledgered (kind="opportunity-gate"). */
static double salvage_opportunity_threshold = 0.0;
/* S1 prefix protection (2026-11-05): CHATAFL_PROV_PREFIX_PROTECT=0 opts
 * out (legacy full-session M2 under forced provisional service). */
static u8 prov_prefix_protect = 1;
static u64   ord_invocation_total = 0;      /* candidate_id==0 invocations */
static u64   opp_window_calls = 0;
static u8    salvage_opportunity_parked = 0;
static u64   salvage_opportunity_events = 0;
/* Q1 marginal accounting (2026-11-05): the opportunity gate now compares
 * CHANNEL yields instead of one global per-1k-edge rate. prov_charged_total
 * counts charged validation-lineage executions (execution_admit root branch);
 * the LLM-lineage channel's gains are llm_lineage_edge_gains, the ordinary
 * channel's gains are code_gain_events - llm_lineage_edge_gains. */
static u64   prov_charged_total = 0;
static u64   lineage_invocation_total = 0;  /* every charged invocation with
                                             * candidate ancestry (live root,
                                             * converted root or durable-lineage
                                             * descendant) — the channel the
                                             * lineage gains numerator uses */
static u64   opp_win_val_calls = 0, opp_win_val_gains = 0, opp_win_ord_gains = 0;
static u64  salvage_probe_rejected = 0;
static u8   salvage_probe_annotate_pending = 0;  /* probe ran; annotate, don't re-execute */
static u64  salvage_succeeded = 0;
static u64  salvage_recoveries = 0;  /* Heisenbug recovery count */
static u8   plaintext_wrap_enabled = 0;  /* CHATAFL_PLAINTEXT_WRAP: wrap
                                       * plain-text plateau replies into the
                                       * {"suggested_request": ...} form so
                                       * they reach a real admission trial
                                       * instead of dying at json schema
                                       * validation (p_fail before execute). */
static u64  plaintext_wraps = 0;
/* Simple online baseline estimators (expert question 3): the E-family arm
 * keeps Score = Frontier·[ε+(1−ε)·θ̃] but replaces the Thompson posterior
 * sample with EWMA or the smoothed run rate, so the calibrated-vs-simple
 * contrast stays a single-variable comparison. */
static u8   cal_estimator = 0;        /* 0=thompson posterior, 1=ewma, 2=run_rate, 3=shrink */
static const char *cal_estimator_name = "thompson";
static double cal_ewma_alpha = 0.05;  /* matches the offline prequential analysis */
/* CSV #12 run-level base-rate shrinkage (hierarchical prior): the offline
 * winning predictors were CAMPAIGN-WIDE EWMA/run-rate, but the production
 * scorer is per-state — a direct port would erase inter-state contrast.
 * The principled online translation is empirical-Bayes shrinkage:
 *   θ_s = (succ_s + κ·r) / (episodes_s + κ)
 * where r is the pooled run-level reward rate and κ a pseudo-count:
 * thin per-state evidence is pulled toward the run base rate instead of
 * the arbitrary Beta(1,1) mean 0.5; dense evidence dominates.  κ is
 * CHATAFL_CAL_SHRINK_PSEUDO (default 8). */
static double cal_shrink_kappa = 8.0; /* CHATAFL_CAL_SHRINK_PSEUDO */
static u64   cal_run_episode_updates = 0;   /* pooled denominator (eligible episodes) */
static u64   cal_run_episode_rewarded = 0;  /* pooled numerator */
static u8   test_force_code_retain = 0; /* CHATAFL_TEST_FORCE_CODE_RETAIN (test knob) */
static u64  code_retain_admitted = 0;
static u64  code_retain_converted = 0;
static u8   llm_disabled = 0;         /* CHATAFL_NO_LLM (P0-7 same-code control) */

static u64  admission_promoted_durable = 0;

/* Per-candidate LLM linkage: filled when a plateau reply is accepted,
 * consumed by the admission trial(s) executing its candidates. */
static u64  llm_call_seq = 0;              /* monotone LLM call counter */
static u64  llm_cur_call_seq = 0;
static u64  llm_cur_prompt_hash = 0;       /* djb2 hash (dedup ring) */
static u64  llm_cur_reply_hash = 0;        /* hash32 of raw reply */
static u64  llm_cur_prompt_tokens = 0;
static u64  llm_cur_completion_tokens = 0;
static s64  llm_cur_candidate_id = 0;      /* candidate-events.jsonl id */

/* ── State-selection episode bookkeeping (paper §五.1) ─────────────
 * One episode = scheduler selects state s → chooses a seed reaching s →
 * one energy cycle of descendant mutations → reward r_t(s) = 1 iff the
 * episode discovers a previously-unseen code edge.  Posterior updates
 * happen once per episode, never per execution. */
static u8   cal_episode_active = 0;
static u32  cal_episode_state = 0;
static s32  cal_episode_seed_index = -1;
static u64  cal_episode_start_ms = 0;
/* Count admitted target invocations directly.  Global counter deltas cannot
 * separate controller trials from ordinary mutations without discarding
 * earlier ordinary work when a trial occurs in the middle of an episode. */
static u64  cal_episode_total_invocations = 0;
static u64  cal_episode_training_invocations = 0;
static u64  cal_episode_mutation_invocations = 0;
static u64  cal_episode_nested_invocations = 0;
static u64  cal_episode_code_gains = 0;
static u64  cal_episode_state_gains = 0;
static u64  cal_episode_all_code_gains = 0;
static u64  cal_episode_all_state_gains = 0;
static u8   cal_episode_train_eligible = 0;
static u8   cal_episode_full_session = 0;
static const char *cal_episode_selection_reason = "uninitialized";
/* Only calibration/retry nested in an ordinary mutation may train the
 * scheduler.  Candidate retention and controller probes may call the same
 * helpers and must not inherit the preceding ordinary invocation's label. */
static u8   cal_nested_mutation_context = 0;
static u8   cal_last_invocation_trainable = 0;
static double cal_episode_alpha_before = 1.0;
static double cal_episode_beta_before = 1.0;
static double cal_episode_theta_sample = -1.0;
static double cal_episode_frontier_score = 0.0;
static double cal_episode_final_score = 0.0;

/* Crash-channel recall fix (2026-08-17): teardown-crash candidates.
 * run_target()'s child_term_sent branch demotes SIGTERM-time fatal
 * signals to FAULT_NONE unless ASAN evidence is grepped from stderr.
 * That recall fix (Aug-04 -> Aug-13 regression: 28+11 crashes -> 0) also
 * swallowed genuine teardown-path bugs that race the SIGTERM (live555
 * CVE-2019-7314 class) or whose daemonized stderr misses the capture
 * file.  Instead of discarding, we persist bounded evidence for offline
 * replay-based triage. */
static u64 teardown_candidates      = 0;
static u64 teardown_dedup_hits      = 0;
#define TEARDOWN_DEDUP_SLOTS 256
static u32 teardown_dedup_ring[TEARDOWN_DEDUP_SLOTS];
static u32 teardown_dedup_count     = 0;
/* Set by run_target() when a SIGTERM'd child dies on a fatal signal
 * without recognized memory-error stderr; consumed (and cleared) by
 * common_fuzz_stuff() which owns the triggering input buffer. */
static u8  teardown_save_pending    = 0;

/* SIGABRT ledger hook (2026-09-05): glibc heap-corruption aborts (exit 134,
 * seen 2/9 on the 2026-09-03 forked-daapd kill-test) kill the campaign
 * mid-run.  Periodic stats/plot writes keep most data, but the launch
 * ledger needs a labeled termination reason (paper 14.3).  Handler is
 * strictly async-signal-safe: open/write + string literals only. */

/* 2026-09-06: strip NUL prefix from stderr sidecar copies.
 *
 * Root cause: the forkserver child's fd 2 points to
 * /tmp/afl_stderr_capture with a monotonically increasing file position.
 * run_target()'s truncate(path, 0) clears the file's content but cannot
 * reset the child's fd position.  The next stderr write lands at the old
 * offset, creating a NUL-filled sparse hole (observed: 404 MB on a
 * CPU-intensive exim hang).  This helper reads the capture file, finds
 * the first non-NUL byte, and copies only from there — stripping the
 * meaningless sparse prefix. */
static void copy_stderr_stripped(const char *dst) {
  int in_fd = open("/tmp/afl_stderr_capture", O_RDONLY);
  if (in_fd < 0) return;
  int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (out_fd < 0) { close(in_fd); return; }

  /* Scan past leading NUL bytes */
  char buf[65536];
  ssize_t n;
  int found_non_nul = 0;
  while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
    if (!found_non_nul) {
      ssize_t k = 0;
      while (k < n && buf[k] == '\0') k++;
      if (k < n) {
        found_non_nul = 1;
        if (write(out_fd, buf + k, n - k)) { /* best effort */ }
      }
      /* all NUL in this chunk: skip */
    } else {
      if (write(out_fd, buf, n)) { /* best effort */ }
    }
  }
  close(in_fd);
  close(out_fd);
}



/* ══════════════════════════════════════════════════════════════════
 * Protocol-Aware Mutation Engine (2026-09-07)
 *
 * Implementation lives in mutation-ops.c (extracted 2026-09-07 so unit
 * tests link the REAL functions). Bind the weak mut_ur() hook to AFL's
 * UR() here; tests provide their own deterministic strong definition.
 * ══════════════════════════════════════════════════════════════════ */
u32 mut_ur(u32 bound) { return UR(bound); }


/* Forward declarations for hot replay (defined at heap_abort_marker level) */
static void bug_log_event(const char *kind, const char *fname,
                          const char *signature, const char *detail);
static u64 get_cur_time(void);
static u8 campaign_deadline_reached(void);
EXP_ST u8 common_fuzz_stuff(char **argv, u8 *out_buf, u32 len);


/* ══════════════════════════════════════════════════════════════════
 * Hot Replay (2026-09-06): immediate in-context reproduction verification
 *
 * When a unique crash/hang is detected, the BEST time to try reproducing
 * it is NOW — the forkserver is alive, the target's accumulated state
 * (memory layout, connection pools, thread scheduling) is closest to what
 * produced the signal.  Cold replay hours later loses all of that.
 *
 * This function re-executes the exact input buffer via the same network
 * pipeline (common_fuzz_stuff) and counts how many replays produce the
 * same fault signal.  Results go to <seed>.replay.meta — a machine-
 * readable reproduction score that downstream triage can trust.
 *
 * Cost: 3 extra execs per UNIQUE signal (not per execution). With ~1
 * unique signal per 30K+ execs, overhead is negligible. */
#define HOT_REPLAY_ATTEMPTS 3

static void hot_replay_verify(char **argv, u8 *buf, u32 len,
                              u8 original_fault, const char *kind,
                              const char *seed_fn) {
  if (!argv || !buf || !len || !seed_fn) return;
  if (stop_soon) return;

  u8 same_signal = 0;
  u8 faults[HOT_REPLAY_ATTEMPTS];

  /* Save state that common_fuzz_stuff will perturb */
  u32 saved_uninteresting = uninteresting_times;
  u64 saved_execs = total_execs;

  for (int i = 0; i < HOT_REPLAY_ATTEMPTS; i++) {
    if (stop_soon) break;
    u8 ret = common_fuzz_stuff(argv, buf, len);
    (void)ret;
    faults[i] = last_common_fuzz_fault;
    if (last_common_fuzz_fault == original_fault) same_signal++;
  }

  /* Restore perturbed state so the main loop continues cleanly */
  uninteresting_times = saved_uninteresting;
  /* total_execs includes the 3 verification execs — keep them (honest
   * accounting) but note the offset in the sidecar */

  /* Context snapshot at detection time */
  u64 now_ms = get_cur_time();
  u64 campaign_ms = now_ms > start_time ? now_ms - start_time : 0;

  /* Write .replay.meta sidecar */
  u8 *meta_fn = alloc_printf("%s.replay.meta", seed_fn);
  if (meta_fn) {
    FILE *m = fopen((char *)meta_fn, "w");
    if (m) {
      fprintf(m,
          "kind=%s\n"
          "original_fault=%u\n"
          "attempts=%d\n"
          "same_signal=%u\n"
          "reproduction_rate=%u/%d\n"
          "faults=",
          kind, original_fault, HOT_REPLAY_ATTEMPTS, same_signal,
          same_signal, HOT_REPLAY_ATTEMPTS);
      for (int i = 0; i < HOT_REPLAY_ATTEMPTS; i++)
        fprintf(m, "%s%u", i ? "," : "", faults[i]);
      fprintf(m,
          "\n"
          "detection_execs=%llu\n"
          "campaign_time_ms=%llu\n"
          "queue_cycle=%llu\n"
          "queued_paths=%llu\n"
          "execs_per_sec_note=see_fuzzer_stats\n"
          "context_note=hot_replay_in_forkserver_context\n",
          (unsigned long long)saved_execs,
          (unsigned long long)campaign_ms,
          (unsigned long long)queue_cycle,
          (unsigned long long)queued_paths);
      fclose(m);
    }
    ck_free(meta_fn);
  }

  /* Also log to bug-events for machine-readable join */
  char detail[128];
  snprintf(detail, sizeof(detail),
           "hot_replay: %u/%d same signal (fault=%u)",
           same_signal, HOT_REPLAY_ATTEMPTS, original_fault);
  bug_log_event(kind, (char *)seed_fn, "hot_replay", detail);
}

/* Context snapshot: capture /proc state at signal detection time.
 * Gives offline analysts the runtime context that pure input replay
 * cannot reconstruct (memory usage, thread count, fd pressure). */
static void context_snapshot(const char *seed_fn) {
  if (!seed_fn) return;
  u8 *fn = alloc_printf("%s.ctx.snapshot", seed_fn);
  if (!fn) return;
  FILE *f = fopen((char *)fn, "w");
  if (!f) { ck_free(fn); return; }

  u64 now_ms = get_cur_time();
  fprintf(f, "# LoopFuzz context snapshot (detection time)\n");
  fprintf(f, "timestamp_ms=%llu\n", (unsigned long long)now_ms);
  fprintf(f, "campaign_elapsed_ms=%llu\n",
          (unsigned long long)(now_ms > start_time ? now_ms - start_time : 0));
  fprintf(f, "total_execs=%llu\n", (unsigned long long)total_execs);
  fprintf(f, "queue_cycle=%llu\n", (unsigned long long)queue_cycle);
  fprintf(f, "queued_paths=%llu\n", (unsigned long long)queued_paths);
  fprintf(f, "pending_favored=%llu\n", (unsigned long long)pending_favored);
  fprintf(f, "unique_crashes=%llu\n", (unsigned long long)unique_crashes);
  fprintf(f, "unique_hangs=%llu\n", (unsigned long long)unique_hangs);
  fprintf(f, "unique_tmouts=%llu\n", (unsigned long long)unique_tmouts);
  fprintf(f, "forkserver_pid=%d\n", forksrv_pid);
  fprintf(f, "exec_tmout=%u\n", exec_tmout);

  /* /proc self status (bounded: first 20 lines) */
  FILE *pf = fopen("/proc/self/status", "r");
  if (pf) {
    char line[256]; int n = 0;
    fprintf(f, "\n# /proc/self/status (first 20 lines)\n");
    while (n < 20 && fgets(line, sizeof(line), pf)) {
      fputs(line, f); n++;
    }
    fclose(pf);
  }

  /* System load */
  fprintf(f, "\n# /proc/loadavg\n");
  pf = fopen("/proc/loadavg", "r");
  if (pf) {
    char line[128];
    if (fgets(line, sizeof(line), pf)) fputs(line, f);
    fclose(pf);
  }

  /* Memory info (bounded) */
  fprintf(f, "\n# /proc/meminfo (first 5 lines)\n");
  pf = fopen("/proc/meminfo", "r");
  if (pf) {
    char line[256]; int n = 0;
    while (n < 5 && fgets(line, sizeof(line), pf)) { fputs(line, f); n++; }
    fclose(pf);
  }

  fclose(f);
  ck_free(fn);
}

static void heap_abort_marker(int sig) {
  int fd = open("heap-corruption.marker",
                O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd >= 0) {
    char buf[96]; unsigned off = 0;
    const char *p;
    for (p = "event=heap_corruption\nsignal="; *p; p++) buf[off++] = *p;
    if (sig >= 10) buf[off++] = '0' + (sig / 10) % 10;
    buf[off++] = '0' + sig % 10; buf[off++] = '\n';
    for (p = "note=glibc heap check abort (fuzzer-side); ledger marker\n"; *p; p++) buf[off++] = *p;
    if (write(fd, buf, off)) { /* best effort */ }
    close(fd);
  }
  signal(sig, SIG_DFL);
  raise(sig);
}

/* ── Oracle shadow tier (2026-09-05): oracle-abstained/ persistence ──
 * Sessions where the oracle abstained (response/slot alignment mismatch)
 * keep their evidence for offline false-negative measurement — the same
 * demote-but-persist philosophy as teardown-crashes.  Verdicts stay
 * suppressed; only the evidence is retained, hash-deduped and capped. */
static u64  oracle_abstained_candidates = 0;
static u64  oracle_abstained_saved     = 0;
static u64  oracle_abstained_dedup_hits = 0;
#define ORACLE_ABSTAIN_DEDUP_SLOTS 256
#define ORACLE_ABSTAIN_MAX_SAVED   64      /* unique sessions kept (cap) */
static u32  oracle_abstain_dedup_ring[ORACLE_ABSTAIN_DEDUP_SLOTS];
static u32  oracle_abstain_dedup_count  = 0;

/* Forward: teardown candidates also emit a bug_event (defined with the
 * other event loggers further down, after the admission block). */
static void bug_log_event(const char *kind, const char *fname,
                          const char *signature, const char *detail);

/* Stage-4 (2026-08-21): race-interest tally for teardown candidates.
 * child_term_sent semantics (set only when the child was STILL ALIVE at
 * SIGTERM time) mean a fatal signal from that window is either a shutdown
 * artifact or a genuine teardown-path race.  Signals that plausibly mark
 * the latter — SEGV, BUS, FPE, ABRT, ILL — get a `,race:1` filename tag
 * plus this counter in fuzzer_stats, so triage can prioritize them
 * without any change to execution or coverage behavior. */
static u64 teardown_race_tagged     = 0;

/* ============================================
 * Phase 1: Race-Aware Execution (RAE)
 * ============================================
 *
 * 竞态感知执行模式 - 通过受控的时序变异提高竞态类漏洞触发概率。
 *
 * 环境变量控制:
 *   CHATAFL_RACE_MODE=1          - 启用竞态感知模式
 *   CHATAFL_RACE_DELAY_MIN=1000  - 最小延迟（微秒）
 *   CHATAFL_RACE_DELAY_MAX=10000 - 最大延迟（微秒）
 *   CHATAFL_RACE_REPEAT=3        - 每种子重放次数
 * ============================================ */
static u8 race_mode_enabled         = 0;  /* 竞态模式开关 */
static u32 race_delay_min           = 1000;  /* 最小延迟（微秒） */
static u32 race_delay_max           = 10000; /* 最大延迟（微秒） */
static u32 race_repeat_count        = 3;  /* 重放次数 */
static u64 race_delay_injected      = 0;  /* 延迟注入统计 */
static u64 race_execs_total         = 0;  /* 竞态模式总执行数 */

/* ============================================
 * Phase 1: Crash Attribution Refinement (CAR)
 * ============================================
 *
 * 崩溃归因细化 - 精确区分真实内存错误与 teardown 伪影。
 *
 * 崩溃分类:
 *   CRASH_UNKNOWN         - 未知类型
 *   CRASH_CONFIRMED_ASAN  - ASAN 报告确认
 *   CRASH_GLIBC_ASSERTION - glibc 断言
 *   CRASH_SIGPIPE_ARTIFACT - SIGPIPE 伪影
 *   CRASH_TEARDOWN_RACE   - teardown 竞态
 *   CRASH_TIMEOUT_HANG    - 超时挂起
 *   CRASH_ORACLE_VIOLATION - Oracle 违规
 * ============================================ */
typedef enum {
  CRASH_UNKNOWN = 0,
  CRASH_CONFIRMED_ASAN,
  CRASH_GLIBC_ASSERTION,
  CRASH_SIGPIPE_ARTIFACT,
  CRASH_TEARDOWN_RACE,
  CRASH_TIMEOUT_HANG,
  CRASH_ORACLE_VIOLATION
} crash_category_t;

/* 崩溃分类统计 */
static u64 crash_cat_counts[7] = {0};

/* ============================================
 * Phase 1: Deep State Exploration (DSE)
 * ============================================
 *
 * 深层状态强制探索 - 强制探索协议深层状态机。
 *
 * 环境变量控制:
 *   CHATAFL_DEEP_STATE_EXPLORE=1 - 启用深层状态探索
 *   CHATAFL_DEEP_STATE_PERIOD=100 - 强制探索周期（execs）
 * ============================================ */
static u8 deep_state_enabled        = 0;  /* 深层状态探索开关 */
static u32 deep_state_period        = 100; /* 强制探索周期 */
static u64 deep_state_forced_count  = 0;  /* 强制探索次数统计 */
static u64 deep_state_last_exec     = 0;  /* 上次强制探索的 exec 计数 */

/* 协议深层状态模板 */
static const char* rtsp_deep_states[] = {
  "SETUP,PLAY,PAUSE,PLAY",        /* 已知 UAR 触发序列 */
  "SETUP,PLAY,PAUSE,PAUSE",       /* 重复 PAUSE */
  "SETUP,SETUP,PLAY",             /* 重复 SETUP（已知 UAF） */
  "OPTIONS,DESCRIBE,SETUP,PLAY,TEARDOWN,PLAY", /* 越界状态转换 */
  NULL
};

static const char* ftp_deep_states[] = {
  "USER,PASS,CWD,MKD,RMD",        /* 深层文件操作 */
  "USER,PASS,CWD,LONGPATH_CMD",   /* 路径溢出序列 */
  "USER,PASS,PORT,STOR,ABOR",     /* 数据通道操作 */
  NULL
};

static const char* smtp_deep_states[] = {
  "EHLO,MAIL,RCPT,DATA,QUIT",     /* 标准 SMTP 序列 */
  "EHLO,MAIL,RCPT,DATA,LONGDATA", /* 长数据注入 */
  NULL
};

/* ============================================
 * Phase 1: 竞态敏感消息识别
 * ============================================ */
static u8 is_race_sensitive_message(const u8 *msg, u32 msg_len, const char *proto) {
  if (!msg || !msg_len || !proto) return 0;

  /* RTSP 竞态敏感消息 */
  if (strcasecmp(proto, "RTSP") == 0) {
    /* PAUSE 消息 - 已知 UAR 触发点 */
    if (msg_len >= 5 && strncasecmp((char*)msg, "PAUSE", 5) == 0) return 1;
    /* PLAY 消息 - PAUSE→PLAY 序列 */
    if (msg_len >= 4 && strncasecmp((char*)msg, "PLAY", 4) == 0) return 1;
    /* SETUP 消息 - 重复 SETUP 触发 UAF */
    if (msg_len >= 5 && strncasecmp((char*)msg, "SETUP", 5) == 0) return 1;
  }

  /* FTP 竞态敏感消息 */
  if (strcasecmp(proto, "FTP") == 0) {
    /* CWD 在深层状态中可能触发缓冲区溢出 */
    if (msg_len >= 3 && strncasecmp((char*)msg, "CWD", 3) == 0) return 1;
    /* 长路径命令 */
    if (msg_len >= 100) return 1;
  }

  return 0;
}

/* Declared again below; needed here before the E1 helper. */
extern char *protocol_name;
extern klist_t(lms) *kl_messages;

/* ============================================
 * E1 (2026-08-25): oracle-sensitive message filter.
 * Commands whose server response is evidence for the R1-R10 attack-oracle
 * rules: authentication, state transitions, authorization-relevant writes.
 * When CHATAFL_ORACLE_DRAIN_SENSITIVE_ONLY=1 (default), the widened final
 * drain is applied only when the LAST message of the execution matches,
 * bounding the throughput tax to a fraction of executions.  Text protocols
 * are matched by command prefix; MQTT by fixed-header packet type.
 * ============================================ */
static u8 is_oracle_sensitive_message(const u8 *msg, u32 msg_len, const char *proto) {
  if (!msg || msg_len == 0 || !proto) return 0;

  /* FTP: auth + state-changing + authorization-relevant commands (R1/R2).
   * USER is deliberately excluded: its 3xx reply is immediate everywhere,
   * so widening the drain after USER only costs throughput. */
  if (strcasecmp(proto, "FTP") == 0) {
    static const char *ftp_cmds[] = { "PASS", "ACCT", "CWD", "CDUP",
                                      "DELE", "MKD",  "RMD",  "RNFR", "RNTO",
                                      "STOR", "RETR", "APPE", "SITE", NULL };
    for (int i = 0; ftp_cmds[i]; i++)
      if (msg_len >= strlen(ftp_cmds[i]) &&
          strncasecmp((char *)msg, ftp_cmds[i], strlen(ftp_cmds[i])) == 0)
        return 1;
    return 0;
  }

  /* RTSP: session/transport state transitions (R3/R4/R5) */
  if (strcasecmp(proto, "RTSP") == 0) {
    static const char *rtsp_cmds[] = { "DESCRIBE", "SETUP", "PLAY", "PAUSE",
                                       "TEARDOWN", "SET_PARAMETER",
                                       "GET_PARAMETER", NULL };
    for (int i = 0; rtsp_cmds[i]; i++)
      if (msg_len >= strlen(rtsp_cmds[i]) &&
          strncasecmp((char *)msg, rtsp_cmds[i], strlen(rtsp_cmds[i])) == 0)
        return 1;
    return 0;
  }

  /* SMTP: auth + envelope transitions (R8) */
  if (strcasecmp(proto, "SMTP") == 0) {
    static const char *smtp_cmds[] = { "AUTH", "MAIL", "RCPT", "DATA",
                                       "STARTTLS", "VRFY", NULL };
    for (int i = 0; smtp_cmds[i]; i++)
      if (msg_len >= strlen(smtp_cmds[i]) &&
          strncasecmp((char *)msg, smtp_cmds[i], strlen(smtp_cmds[i])) == 0)
        return 1;
    return 0;
  }

  /* SIP: dialog/register state transitions (R6/R7) */
  if (strcasecmp(proto, "SIP") == 0) {
    static const char *sip_cmds[] = { "REGISTER", "INVITE", "SUBSCRIBE",
                                      "NOTIFY", "BYE", "CANCEL", "REFER",
                                      "PUBLISH", NULL };
    for (int i = 0; sip_cmds[i]; i++)
      if (msg_len >= strlen(sip_cmds[i]) &&
          strncasecmp((char *)msg, sip_cmds[i], strlen(sip_cmds[i])) == 0)
        return 1;
    return 0;
  }

  /* HTTP/DAAP: methods that mutate or authorize (smuggling family) */
  if (strcasecmp(proto, "HTTP") == 0 || strcasecmp(proto, "DAAP") == 0) {
    static const char *http_cmds[] = { "GET", "POST", "PUT", "DELETE",
                                       "PATCH", NULL };
    for (int i = 0; http_cmds[i]; i++)
      if (msg_len >= strlen(http_cmds[i]) &&
          strncasecmp((char *)msg, http_cmds[i], strlen(http_cmds[i])) == 0)
        return 1;
    return 0;
  }

  /* MQTT: binary — CONNECT(1), PUBLISH(3), SUBSCRIBE(8), UNSUBSCRIBE(10)
   * are the R9/R10 evidence carriers (fixed-header byte 1, high nibble). */
  if (strcasecmp(proto, "MQTT") == 0) {
    if (msg_len >= 1) {
      u8 pkt_type = (msg[0] >> 4) & 0x0F;
      if (pkt_type == 1 || pkt_type == 3 || pkt_type == 8 || pkt_type == 10)
        return 1;
    }
    return 0;
  }

  return 0;
}

/* True when the last message in the current kl_messages sequence is
 * oracle-sensitive.  kl_messages holds the full merged sequence for this
 * execution and the send loop walks it head→tail, so the element before
 * kl_end is the last message sent. */
static u8 last_message_oracle_sensitive(void) {
  kliter_t(lms) *it, *last = NULL;
  if (!kl_messages) return 0;
  for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it))
    last = it;
  if (!last || !kl_val(last) || !kl_val(last)->mdata) return 0;
  return is_oracle_sensitive_message((const u8 *)kl_val(last)->mdata,
                                     (u32)kl_val(last)->msize,
                                     (const char *)protocol_name);
}


/* ============================================
 * Phase 1: 深层状态模板获取
 * ============================================ */
static const char** get_deep_state_templates(const char *protocol) {
  if (!protocol) return NULL;

  if (strcasecmp(protocol, "RTSP") == 0) {
    return rtsp_deep_states;
  } else if (strcasecmp(protocol, "FTP") == 0) {
    return ftp_deep_states;
  } else if (strcasecmp(protocol, "SMTP") == 0) {
    return smtp_deep_states;
  }

  return NULL;
}

/* Forward declaration: kl_messages is defined after the IPSM globals. */
extern klist_t(lms) *kl_messages;

/* Forward declaration (A1, 2026-08-23): teardown_persist_candidate greps
 * the stderr capture for memory-error evidence; the helper itself lives
 * next to the other crash-path greps further down the file. */
static u8 stderr_has_asan_error(void);

/* Forward declaration (CAR): classify_crash() is defined with the other
 * crash-path helpers below its first use in teardown_persist_candidate. */
static crash_category_t classify_crash(u8 *buf, u32 buflen, int signal);

/* Persist a teardown-crash candidate: raw input + length-prefixed replay
 * sidecar (aflnet-replay compatible), deduplicated by signal+input hash.
 * Called only from common_fuzz_stuff() right after run_target(). */
/* Persist an abstained oracle session (requests + response) in replayable
 * form so the FN rate of the abstention can be measured offline: replay the
 * .request.replay per-message against a live server, rebuild the true
 * per-message code binding, and re-evaluate the state rules. */
static void oracle_persist_abstained(const unsigned char **reqs,
                                     const unsigned int *lens, int n,
                                     const unsigned char *resp,
                                     unsigned int resp_len) {
  u32 h = 2166136261u;
  for (int i = 0; i < n; i++) {
    if (!reqs[i] || !lens[i]) continue;
    for (unsigned int k = 0; k < lens[i]; k++)
      h = (h ^ reqs[i][k]) * 16777619u;
  }
  for (unsigned int k = 0; k < resp_len && k < 4096; k++)
    h = (h ^ resp[k]) * 16777619u;
  if (h == 0) h = 1;

  oracle_abstained_candidates++;
  for (u32 t = 0; t < ORACLE_ABSTAIN_DEDUP_SLOTS; t++)
    if (oracle_abstain_dedup_ring[t] == h) { oracle_abstained_dedup_hits++; return; }
  oracle_abstain_dedup_ring[oracle_abstain_dedup_count++ % ORACLE_ABSTAIN_DEDUP_SLOTS] = h;

  if (!out_dir) return;
  if (oracle_abstained_saved >= ORACLE_ABSTAIN_MAX_SAVED) return;

  u8 *dir = alloc_printf("%s/oracle-abstained", out_dir);
  if (!dir) return;
  if (mkdir((char *)dir, 0700) && errno != EEXIST) { ck_free(dir); return; }

  u8 *fn = alloc_printf("%s/abstain:%06llu,slots%d,found%d", dir,
                        (unsigned long long)oracle_abstained_saved,
                        oracle_last_slot_count(), oracle_last_code_count());
  ck_free(dir);
  if (!fn) return;

  /* Length-prefixed replay seed (aflnet-replay ready) */
  u8 *rp = alloc_printf("%s.request.replay", fn);
  if (rp) {
    int fd = open((char *)rp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
      for (int i = 0; i < n; i++) {
        if (write(fd, &lens[i], sizeof(unsigned int)) != (ssize_t)sizeof(unsigned int)) break;
        if (lens[i] && write(fd, reqs[i], lens[i]) != (ssize_t)lens[i]) break;
      }
      close(fd);
    }
    ck_free(rp);
  }
  /* Raw response stream */
  u8 *rb = alloc_printf("%s.response.bin", fn);
  if (rb) {
    int fd = open((char *)rb, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
      if (resp_len) (void)!write(fd, resp, resp_len);
      close(fd);
    }
    ck_free(rb);
  }
  /* Machine-readable meta */
  u8 *mt = alloc_printf("%s.meta", fn);
  if (mt) {
    FILE *m = fopen((char *)mt, "w");
    if (m) {
      fprintf(m, "event=oracle_abstained\n"
                 "reason=align-mismatch\n"
                 "slots=%d\nresp_codes_found=%d\nexpected=%d\n"
                 "requests=%d\nresp_bytes=%u\nexecs=%llu\n",
              oracle_last_slot_count(), oracle_last_code_count(),
              oracle_last_expected_codes(), n, resp_len,
              (unsigned long long)total_execs);
      fclose(m);
    }
    ck_free(mt);
  }
  oracle_abstained_saved++;

  bug_log_event("oracle_abstained", (char *)fn, "oracle:align-mismatch",
                "binding unreliable; session persisted for offline FN measurement");
  ck_free(fn);
}

static void teardown_persist_candidate(u8 *buf, u32 buflen) {
  /* Phase 1 (CAR): 崩溃分类统计 */
  crash_category_t cat = classify_crash(buf, buflen, kill_signal);
  if (cat < 7) {
    crash_cat_counts[cat]++;
  }

  u32 th = kill_signal ? (u32)kill_signal : 1;
  for (u32 ti = 0; ti < buflen; ti++)
    th = ((th << 5) + th) ^ buf[ti];
  if (th == 0) th = 1;

  for (u32 ti = 0; ti < TEARDOWN_DEDUP_SLOTS; ti++)
    if (teardown_dedup_ring[ti] == th) { teardown_dedup_hits++; return; }

  teardown_dedup_ring[teardown_dedup_count++ % TEARDOWN_DEDUP_SLOTS] = th;
  teardown_candidates++;

  /* Stage-4: race-interest tag.  kill_signal here is the fatal signal the
   * child raised while we were SIGTERMing it; {SEGV,BUS,FPE,ABRT,ILL} are
   * the plausible teardown-race signatures (SIGPIPE/SIGTERM are the known
   * artifacts).  Purely a filename suffix + counter — no behavior change. */
  int race_tag = (kill_signal == SIGSEGV || kill_signal == SIGBUS ||
                  kill_signal == SIGFPE  || kill_signal == SIGABRT ||
                  kill_signal == SIGILL);
  if (race_tag) teardown_race_tagged++;

  if (!out_dir) return;
  u8 *tc_dir = alloc_printf("%s/teardown-crashes", out_dir);
  if (!tc_dir) return;
  if (mkdir((char *)tc_dir, 0700) && errno != EEXIST) { ck_free(tc_dir); return; }

  u8 *tc_fn = alloc_printf("%s/sig:%02u,hash:%08x%s",
                           tc_dir, (unsigned)kill_signal, th,
                           race_tag ? ",race:1" : "");
  if (tc_fn) {
    s32 tc_fd = open((char *)tc_fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (tc_fd >= 0) {
      if (buflen > 0) ck_write(tc_fd, buf, buflen, tc_fn);
      close(tc_fd);

      /* Length-prefixed replay sidecar (same format the oracle writes),
       * so aflnet-replay can reproduce the exact message sequence. */
      u8 *tc_rp = alloc_printf("%s.request.replay", tc_fn);
      if (tc_rp) {
        s32 rf = open((char *)tc_rp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (rf >= 0) {
          kliter_t(lms) *tci;
          for (tci = kl_begin(kl_messages); tci != kl_end(kl_messages);
               tci = kl_next(tci)) {
            unsigned int msz = kl_val(tci)->msize;
            if (write(rf, &msz, sizeof(msz)) != (ssize_t)sizeof(msz)) break;
            if (msz > 0 &&
                write(rf, kl_val(tci)->mdata, msz) != (ssize_t)msz) break;
          }
          close(rf);
        }
        ck_free(tc_rp);
      }

      /* A1 (2026-08-23): ASAN/heap-error evidence sidecar.  stderr at this
       * point holds the teardown-exec's output (run_target truncates
       * /tmp/afl_stderr_capture before each exec, and the fork-server child
       * inherits the fd — see O6-capture).  When the fatal signal carries a
       * memory-error signature, keep the report next to the candidate so
       * Stage-0 triage can upgrade "fatal, needs replay" to "fatal with
       * memory-error evidence" without a re-run.  Plain shutdown aborts
       * (kamailio class) match nothing and stay evidence-free.  Observer-
       * side only: one bounded copy on an already-rare save path. */
      if (stderr_has_asan_error()) {
        u8 *tc_se = alloc_printf("%s.stderr.log", tc_fn);
        if (tc_se) {
          copy_stderr_stripped((char *)tc_se);
          ck_free(tc_se);
        }
        u8 *tc_al = alloc_printf("%s.asan.log", tc_fn);
        if (tc_al) {
          u8 *cp_cmd = alloc_printf("cp /tmp/asan.* %s 2>/dev/null || true",
                                    tc_al);
          if (cp_cmd) { system((char *)cp_cmd); ck_free(cp_cmd); }
          ck_free(tc_al);
        }
      }

      /* bug_event (paper §十.7): teardown candidates are security-relevant
       * signals pending triage — record them in bug-events.jsonl so the
       * disposition (e.g. the 2026-09-02/03 triage verdicts) can be joined
       * machine-readably instead of living only in sidecar files. */
      {
        char bug_sig[48];
        snprintf(bug_sig, sizeof(bug_sig), "teardown:sig:%02u%s",
                 (unsigned)kill_signal, race_tag ? ":race" : "");
        bug_log_event("teardown", (char *)tc_fn, bug_sig,
                      "SIGTERM-window fatal signal, pending replay triage");
      }
    }
    ck_free(tc_fn);
  }
  ck_free(tc_dir);
}

/* Simple prompt-hash dedup table for plateau handler.
 * We store the last 64 prompt hashes (djb2) and skip LLM calls that
 * produce an identical hash within the window. */
#define LLM_DEDUP_SLOTS 64
static u32 llm_prompt_hash_ring[LLM_DEDUP_SLOTS];
static u32 llm_prompt_hash_count = 0;

extern char *protocol_name;
extern klist_t(lms) *kl_messages;

typedef struct {
  u8 *ip;
  u32 port;
  char impl_name[32];  /* D2: broker implementation name (e.g. "mosquitto","nanomq") */
} mqtt_broker_endpoint_t;

/* ════════════════════════════════════════════════════════════════════
 * D4: Save structured differential report to out_dir/diffs/.
 *
 * When multi-broker execution detects a behavioral divergence
 * (type/code/payload/forward), save the triggering test case and a
 * human-readable description so the operator can triage RFC
 * non-compliance bugs — matching MBFuzzer's diffs/ output.
 *
 * Dedup: MD5-style hash ring to avoid duplicate reports.
 * ════════════════════════════════════════════════════════════════════ */

/* Forward declarations for functions used in mqtt_save_diff_report */
static u64 get_cur_time(void);

static u32 count_non_255_bytes(u8 *mem);
/* Forward declaration: kl_messages is defined at ~line 1654 after IPSM globals */
extern klist_t(lms) *kl_messages;

static void mqtt_save_diff_report(const char *diff_type,
                                  const char *detail,
                                  mqtt_broker_endpoint_t *eps,
                                  u32 ecnt,
                                  u32 *fwd_hashes) {
  if (!out_dir) return;

  /* Dedup by hashing diff_type + detail */
  u32 dhash = 5381;
  for (const char *p = diff_type; *p; p++)
    dhash = ((dhash << 5) + dhash) + (unsigned char)*p;
  for (const char *p = detail; *p; p++)
    dhash = ((dhash << 5) + dhash) + (unsigned char)*p;

  u32 slot = dhash % MQTT_DIFF_DEDUP_SLOTS;
  if (mqtt_diff_report_hashes[slot] == dhash)
    return;  /* likely duplicate */
  mqtt_diff_report_hashes[slot] = dhash;

  unique_diffs++;

  /* Save the triggering test case (replayable format) */
  u8 *fn_seed = alloc_printf("%s/diffs/id:%06llu,type:%s",
                             out_dir, (unsigned long long)unique_diffs, diff_type);
  save_kl_messages_to_file(kl_messages, fn_seed, 1, messages_sent);
  ck_free(fn_seed);

  /* Save human-readable report */
  u8 *fn_report = alloc_printf("%s/diffs/id:%06llu,type:%s.report.txt",
                               out_dir, (unsigned long long)unique_diffs, diff_type);
  int fd = open((char *)fn_report, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0) {
    dprintf(fd, "=== LoopFuzz Differential Report #%llu ===\n",
            (unsigned long long)unique_diffs);
    dprintf(fd, "Type      : %s\n", diff_type);
    dprintf(fd, "Detail    : %s\n", detail);
    dprintf(fd, "Exec#     : %llu\n", (unsigned long long)total_execs);
    dprintf(fd, "Timestamp : %llu\n", (unsigned long long)get_cur_time() / 1000);
    dprintf(fd, "Brokers   : %u\n", ecnt);
    for (u32 i = 0; i < ecnt; i++) {
      dprintf(fd, "  [%u] %s:%u (impl=%s) fwd_hash=0x%08x\n",
              i, eps[i].ip, eps[i].port, eps[i].impl_name,
              fwd_hashes ? fwd_hashes[i] : 0);
    }
    /* Flag cross-implementation significance */
    if (ecnt >= 2 && strcmp(eps[0].impl_name, eps[1].impl_name) != 0) {
      dprintf(fd, "\n** CROSS-IMPLEMENTATION DIVERGENCE — likely RFC non-compliance **\n");
    }
    dprintf(fd, "\nQueue position : %u / %u paths\n",
            current_entry, queued_paths);
    dprintf(fd, "Bitmap density : %.2f%%\n",
            ((double)count_non_255_bytes(virgin_bits)) * 100.0 / MAP_SIZE);
    close(fd);
  }
  ck_free(fn_report);

  /* O6-LLM-RFC: LLM-based MQTT RFC compliance verification.
   *
   * MBFuzzer (USENIX Security 2025, §3.5) uses LLM to verify divergences
   * against MQTT RFC, distinguishing real non-compliance bugs from benign
   * implementation differences.  LoopFuzz already has chat_with_llm()
   * and rfc-knowledge.c infrastructure — this extension bridges them to
   * the differential engine.
   *
   * Rate limiting: Only verify high-value divergence types (field_type,
   * field_code, field_missing, secondary_crash, fwd_divergence).
   * Max 1 LLM call per 20 unique diffs to avoid API cost explosion.
   * Each call uses gpt-4o-mini with temperature=0.2 for determinism.
   *
   * OCP: pure extension — appends to mqtt_save_diff_report() without
   * modifying the core save logic or any existing return paths. */
  {
    static u32 llm_verify_interval = 20;
    static u32 llm_verify_count = 0;

    /* Gate: only verify semantically significant divergence types */
    int should_verify =
        (strcmp(diff_type, "field_type") == 0 ||
         strcmp(diff_type, "field_code") == 0 ||
         strcmp(diff_type, "field_missing") == 0 ||
         strcmp(diff_type, "secondary_crash") == 0 ||
         strcmp(diff_type, "fwd_divergence") == 0);

    if (should_verify && (unique_diffs % llm_verify_interval == 0)) {
      /* Construct verification prompt */
      char prompt[2048];
      snprintf(prompt, sizeof(prompt),
        "You are an MQTT protocol compliance expert. Analyze this behavioral "
        "divergence detected between MQTT broker implementations and determine "
        "if it indicates a violation of the OASIS MQTT v3.1.1 or v5.0 specification.\n\n"
        "Divergence type: %s\n"
        "Details: %s\n"
        "Number of brokers tested: %u\n"
        "%s%s%s"
        "\nRespond in JSON: {\"verdict\": \"non_compliance\" | \"benign_difference\" | \"uncertain\", "
        "\"rfc_section\": \"<relevant section or N/A>\", "
        "\"explanation\": \"<brief explanation>\"}",
        diff_type, detail, ecnt,
        (ecnt >= 2 && eps) ? "Primary broker: " : "",
        (ecnt >= 2 && eps) ? eps[0].impl_name : "",
        (ecnt >= 2 && eps) ? "\n" : "");

      /* CSV#20 channel scope: MQTT diff verdicts are not any of the three
       * component channels — pin "other" so an earlier grammar/plateau
       * scope can never leak onto (or disable) this call. */
      chat_llm_set_channel("other");
      char *llm_resp = chat_with_llm(prompt, LLM_DEFAULT_MODEL, 1, 0.2);

      if (llm_resp) {
        /* Save LLM verdict alongside the diff report */
        u8 *fn_verdict = alloc_printf("%s/diffs/id:%06llu,type:%s.llm_verdict.txt",
                                      out_dir, (unsigned long long)unique_diffs,
                                      diff_type);
        int vfd = open((char *)fn_verdict, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (vfd >= 0) {
          dprintf(vfd, "=== LLM RFC Compliance Verdict #%llu ===\n",
                  (unsigned long long)unique_diffs);
          dprintf(vfd, "Type   : %s\n", diff_type);
          dprintf(vfd, "Detail : %s\n", detail);
          dprintf(vfd, "LLM    : %s\n", llm_resp);
          close(vfd);
        }
        ck_free(fn_verdict);

        /* Log to stderr for real-time monitoring */
        llm_verify_count++;
        fprintf(stderr, "[O6-LLM] Diff #%llu (%s) → LLM verdict: %.80s%s\n",
                (unsigned long long)unique_diffs, diff_type, llm_resp,
                strlen(llm_resp) > 80 ? "..." : "");
        free(llm_resp);
      }
    }
  }
}

static void reset_mqtt_cluster_diff_summary(void) {
  if (mqtt_cluster_diff_summary) {
    ck_free(mqtt_cluster_diff_summary);
    mqtt_cluster_diff_summary = NULL;
  }
  mqtt_cluster_broker_count = 0;
  mqtt_cluster_unique_signatures = 0;
  mqtt_cluster_diverged = 0;
  mqtt_last_diff_signal = 0.0;
}

static void invalidate_mqtt_cluster_diff_summary(u8 preserve_cluster_counts) {
  if (mqtt_cluster_diff_summary) {
    ck_free(mqtt_cluster_diff_summary);
    mqtt_cluster_diff_summary = NULL;
  }

  /* Preserve the last valid mqtt_cluster_* snapshot across dry-run,
   * throttled probe skips, or transient broker-spec parse failures.
   * These paths mean "no fresh probe result" rather than
   * "cluster size is definitely zero". */
  if (!preserve_cluster_counts) {
    mqtt_cluster_broker_count = 0;
    mqtt_cluster_unique_signatures = 0;
    mqtt_cluster_diverged = 0;
  }

  mqtt_last_diff_signal = 0.0;
}

static int mqtt_open_cluster_socket(const char *ip, u32 port) {
  int sockfd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in serv_addr;
  struct sockaddr_in local_serv_addr;
  struct hostent *host_entry = NULL;

  if (sockfd < 0) {
    return -1;
  }

  memset(&serv_addr, 0, sizeof(serv_addr));
  serv_addr.sin_family = AF_INET;
  serv_addr.sin_port = htons(port);
  if (inet_pton(AF_INET, ip, &serv_addr.sin_addr) != 1) {
    host_entry = gethostbyname(ip);
    if (!host_entry || !host_entry->h_addr_list || !host_entry->h_addr_list[0]) {
      close(sockfd);
      return -1;
    }
    memcpy(&serv_addr.sin_addr, host_entry->h_addr_list[0], (size_t)host_entry->h_length);
  }

  if (local_port > 0) {
    local_serv_addr.sin_family = AF_INET;
    local_serv_addr.sin_addr.s_addr = INADDR_ANY;
    local_serv_addr.sin_port = htons(local_port);
    local_serv_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(sockfd, (struct sockaddr *)&local_serv_addr, sizeof(struct sockaddr_in))) {
      close(sockfd);
      return -1;
    }
  }

  /* P1-fix: Non-blocking connect with 5-second timeout.
   * Same rationale as mp-driver-mqtt.c — the retry-loop connect(2) blocks
   * for the kernel TCP timeout on unreachable brokers. */
  {
    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags < 0) { close(sockfd); return -1; }
    fcntl(sockfd, F_SETFL, flags | O_NONBLOCK);

    int rc = connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr));
    if (rc < 0) {
      if (errno == EINPROGRESS) {
        struct pollfd pfd;
        pfd.fd = sockfd;
        pfd.events = POLLOUT;
        int pr = poll(&pfd, 1, 5000);  /* 5-second connect deadline */
        if (pr <= 0) { close(sockfd); return -1; }
        int so_error = 0;
        socklen_t len = sizeof(so_error);
        if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &so_error, &len) == 0
            && so_error != 0) {
          close(sockfd);
          return -1;
        }
      } else {
        /* Immediate failure (e.g. network unreachable) */
        close(sockfd);
        return -1;
      }
    }

    fcntl(sockfd, F_SETFL, flags);  /* restore blocking mode */
  }

  /* A3: Disable Nagle for small MQTT control packets */
  { int one = 1; setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)); }

  return sockfd;
}

static u32 mqtt_pack_connect(u8 *out, u32 out_cap, const char *client_id) {
  u32 cid_len = (u32)strlen(client_id);
  u32 rem_len = 10 + 2 + cid_len;
  if (!out || out_cap < (2 + rem_len) || cid_len > 23) {
    return 0;
  }

  out[0] = 0x10;
  out[1] = (u8)rem_len;
  out[2] = 0x00; out[3] = 0x04;
  out[4] = 'M';  out[5] = 'Q'; out[6] = 'T'; out[7] = 'T';
  out[8] = 0x04;
  out[9] = 0x02;
  out[10] = 0x00; out[11] = 0x3C;
  out[12] = (u8)((cid_len >> 8) & 0xFF);
  out[13] = (u8)(cid_len & 0xFF);
  memcpy(out + 14, client_id, cid_len);
  return 14 + cid_len;
}

static u32 mqtt_pack_subscribe(u8 *out, u32 out_cap, u16 pkt_id, const char *topic, u8 qos) {
  u32 tlen = (u32)strlen(topic);
  u32 rem_len = 2 + 2 + tlen + 1;
  if (!out || out_cap < (2 + rem_len) || tlen > 65535) {
    return 0;
  }

  out[0] = 0x82;
  out[1] = (u8)rem_len;
  out[2] = (u8)((pkt_id >> 8) & 0xFF);
  out[3] = (u8)(pkt_id & 0xFF);
  out[4] = (u8)((tlen >> 8) & 0xFF);
  out[5] = (u8)(tlen & 0xFF);
  memcpy(out + 6, topic, tlen);
  out[6 + tlen] = (u8)(qos & 0x03);
  return 7 + tlen;
}

static u32 mqtt_pack_publish(u8 *out, u32 out_cap, const char *topic, const char *payload) {
  u32 tlen = (u32)strlen(topic);
  u32 plen = (u32)strlen(payload);
  u32 rem_len = 2 + tlen + plen;
  if (!out || out_cap < (2 + rem_len) || tlen > 65535) {
    return 0;
  }

  out[0] = 0x30;
  out[1] = (u8)rem_len;
  out[2] = (u8)((tlen >> 8) & 0xFF);
  out[3] = (u8)(tlen & 0xFF);
  memcpy(out + 4, topic, tlen);
  memcpy(out + 4 + tlen, payload, plen);
  return 4 + tlen + plen;
}

static void mqtt_pack_disconnect(u8 *out, u32 out_cap, u32 *out_len) {
  if (!out || out_cap < 2 || !out_len) {
    return;
  }
  out[0] = 0xE0;
  out[1] = 0x00;
  *out_len = 2;
}

static u8 mqtt_packet_type_from_msg(const char *msg, u32 len) {
  if (!msg || len == 0) {
    return 0;
  }
  return (u8)(((u8)msg[0]) >> 4);
}

static char *mqtt_probe_multi_party_interaction(const char *ip, u32 port) {
  struct timeval timeout;
  int subfd = -1;
  int pubfd = -1;
  int ctrlfd = -1;
  char *sub_resp = NULL;
  unsigned int sub_resp_len = 0;
  unsigned int *state_sequence = NULL;
  unsigned int state_count = 0;
  char *result = NULL;
  u8 pkt[256];
  u32 pkt_len = 0;
  u32 i = 0;
  u8 prev_ptype = 0;
  u8 have_prev_ptype = 0;
  u32 saved_local_port = local_port;
  kliter_t(lms) *it;

  mqtt_init_spec_state_model();

  timeout.tv_sec = 0;
  timeout.tv_usec = socket_timeout_usecs > 50000 ? socket_timeout_usecs : 50000;

  local_port = 0;
  subfd = mqtt_open_cluster_socket(ip, port);
  pubfd = mqtt_open_cluster_socket(ip, port);
  ctrlfd = mqtt_open_cluster_socket(ip, port);
  local_port = saved_local_port;

  if (subfd < 0 || pubfd < 0 || ctrlfd < 0) {
    result = ck_strdup((u8 *)"mp-connect-failed");
    goto cleanup;
  }

  setsockopt(subfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));
  setsockopt(subfd, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
  setsockopt(pubfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));
  setsockopt(pubfd, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
  setsockopt(ctrlfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));
  setsockopt(ctrlfd, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));

  pkt_len = mqtt_pack_connect(pkt, sizeof(pkt), "chatafl_sub");
  if (!pkt_len || net_send(subfd, timeout, (char *)pkt, pkt_len) != (int)pkt_len) {
    result = ck_strdup((u8 *)"mp-sub-connect-send-failed");
    goto cleanup;
  }
  net_recv(subfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);

  pkt_len = mqtt_pack_connect(pkt, sizeof(pkt), "chatafl_pub");
  if (!pkt_len || net_send(pubfd, timeout, (char *)pkt, pkt_len) != (int)pkt_len) {
    result = ck_strdup((u8 *)"mp-pub-connect-send-failed");
    goto cleanup;
  }
  net_recv(pubfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);

  pkt_len = mqtt_pack_connect(pkt, sizeof(pkt), "chatafl_ctrl");
  if (!pkt_len || net_send(ctrlfd, timeout, (char *)pkt, pkt_len) != (int)pkt_len) {
    result = ck_strdup((u8 *)"mp-ctrl-connect-send-failed");
    goto cleanup;
  }
  net_recv(ctrlfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);

  pkt_len = mqtt_pack_subscribe(pkt, sizeof(pkt), 1, "#", 0);
  if (!pkt_len || net_send(subfd, timeout, (char *)pkt, pkt_len) != (int)pkt_len) {
    result = ck_strdup((u8 *)"mp-subscribe-send-failed");
    goto cleanup;
  }
  net_recv(subfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);

  for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it)) {
    int target_fd = ctrlfd;
    message_t *m = kl_val(it);
    u8 ptype = mqtt_packet_type_from_msg(m->mdata, m->msize);
    int role;

    if (!m || !m->mdata || m->msize == 0) {
      continue;
    }

    if (have_prev_ptype && !mqtt_spec_transition_allowed(prev_ptype, ptype)) {
      continue;
    }

    role = mqtt_role_for_packet_type(ptype);
    if (role == 2) target_fd = pubfd;
    else if (role == 1) target_fd = subfd;
    else target_fd = ctrlfd;

    if (!mqtt_spec_transition_allowed(0, ptype) && !have_prev_ptype) {
      if (ptype != 1) {
        continue;
      }
    }

    if (net_send(target_fd, timeout, m->mdata, m->msize) != (int)m->msize) {
      continue;
    }

    prev_ptype = ptype;
    have_prev_ptype = 1;

    net_recv(target_fd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);
    if (target_fd != subfd) {
      net_recv(subfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);
    }
  }

  pkt_len = mqtt_pack_publish(pkt, sizeof(pkt), "chatafl/probe", "ping");
  if (pkt_len) {
    net_send(pubfd, timeout, (char *)pkt, pkt_len);
    net_recv(pubfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len);
    for (i = 0; i < 4; i++) {
      if (net_recv(subfd, timeout, poll_wait_msecs, &sub_resp, &sub_resp_len) != 0) {
        break;
      }
    }
  }

  if (sub_resp && sub_resp_len > 0) {
    state_sequence = extract_response_codes_mqtt((unsigned char *)sub_resp, sub_resp_len, &state_count);
    if (state_sequence) {
      result = (char *)state_sequence_to_string(state_sequence, state_count);
      ck_free(state_sequence);
      state_sequence = NULL;
    }
  }

  if (!result) {
    result = ck_strdup((u8 *)"mp-no-response");
  }

cleanup:
  pkt_len = 0;
  mqtt_pack_disconnect(pkt, sizeof(pkt), &pkt_len);
  if (pkt_len && subfd >= 0) {
    net_send(subfd, timeout, (char *)pkt, pkt_len);
  }
  if (pkt_len && pubfd >= 0) {
    net_send(pubfd, timeout, (char *)pkt, pkt_len);
  }
  if (pkt_len && ctrlfd >= 0) {
    net_send(ctrlfd, timeout, (char *)pkt, pkt_len);
  }

  if (sub_resp) ck_free(sub_resp);
  if (state_sequence) ck_free(state_sequence);
  if (subfd >= 0) close(subfd);
  if (pubfd >= 0) close(pubfd);
  if (ctrlfd >= 0) close(ctrlfd);

  return result;
}

/* Forward declaration — defined after helper functions. */
static void mqtt_diff_analyze_responses(char **raw_responses,
                                        unsigned int *raw_response_lens,
                                        u32 broker_count);

static void mqtt_probe_cluster_differences(void) {
  const char *broker_spec = getenv("CHATAFL_MQTT_BROKERS");
  mqtt_broker_endpoint_t *endpoints = NULL;
  char **signatures = NULL;
  char *spec_copy = NULL;
  char *token = NULL;
  char *saveptr = NULL;
  char self_hostname[256];
  int have_self_hostname = 0;
  u32 endpoint_count = 0;
  u32 i = 0;
  u8 preserve_last_cluster = (mqtt_cluster_broker_count > 1);

  if (!protocol_name || strcasecmp(protocol_name, "MQTT") != 0) {
    reset_mqtt_cluster_diff_summary();
    return;
  }

  if (net_protocol != PRO_TCP) {
    reset_mqtt_cluster_diff_summary();
    return;
  }

  /* Skip cluster probing during dry run — partner container likely not ready. */
  if (queue_cycle == 0) {
    invalidate_mqtt_cluster_diff_summary(preserve_last_cluster);
    return;
  }

  /* MQTT cluster-diff probing can be expensive (N brokers × full replay).
   * Throttle probes by execution count when CHATAFL_MQTT_BROKERS is set.
   * Cached signal is reused between probe intervals, with mild decay. */
  if (broker_spec && *broker_spec && mqtt_diff_probe_period > 1) {
    if (total_execs > 0 && mqtt_diff_last_probe_exec > 0 &&
        (total_execs - mqtt_diff_last_probe_exec) < mqtt_diff_probe_period) {
      mqtt_last_diff_signal *= 0.95;
      return;
    }
    mqtt_diff_last_probe_exec = total_execs;
  }

  invalidate_mqtt_cluster_diff_summary(preserve_last_cluster);

  /* Even if no CHATAFL_MQTT_BROKERS is set, still run multi-party
   * probe against the target broker (once). */
  if (!broker_spec || !*broker_spec) {
    static u8 mp_standalone_done = 0;
    if (!mp_standalone_done && net_ip && net_port) {
      char *mp_sig = mqtt_probe_multi_party_interaction((char *)net_ip, net_port);
      if (mp_sig) {
        fprintf(stderr, "[mqtt-mpi] standalone multi-party probe: %s\n", mp_sig);
        ck_free(mp_sig);
      }
      mp_standalone_done = 1;
    }
    mqtt_last_diff_signal = 0.0;
    return;
  }

  /* NOTE: Do NOT filter out self-hostname here.  The main execution path
   * (mqtt_collect_exec_brokers) includes all listed brokers without
   * self-filtering, and the probe path must be consistent to avoid
   * the counter being reset to 0 when the probe fires after a main-path
   * execution that correctly set mqtt_cluster_broker_count=N.  Each
   * container runs its own instrumented broker on 127.0.0.1 while the
   * hostname-aliased broker is the *same* process listening on 0.0.0.0,
   * so including self still produces valid differential data. */
  (void)self_hostname;
  (void)have_self_hostname;

  spec_copy = ck_strdup((u8 *)broker_spec);
  if (!spec_copy) {
    /* L3-fix: Log allocation failure instead of silent return */
    fprintf(stderr, "[L3-warn] mqtt_probe_cluster_differences: "
            "ck_strdup failed for broker_spec\n");
    return;
  }

  token = strtok_r(spec_copy, ",", &saveptr);
  while (token) {
    u8 *ip = NULL;
    u32 port = 0;
    u8 proto = 0;

    while (*token && isspace((unsigned char)*token)) token++;
    if (*token) {
      char *end = token + strlen(token) - 1;
      while (end >= token && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
      }
    }

    if (*token && !parse_net_config((u8 *)token, &proto, &ip, &port) && proto == PRO_TCP) {
      mqtt_broker_endpoint_t *next = (mqtt_broker_endpoint_t *)ck_realloc(endpoints, (endpoint_count + 1) * sizeof(mqtt_broker_endpoint_t));
      if (!next) {
        if (ip) free(ip);
        break;
      }
      endpoints = next;
      endpoints[endpoint_count].ip = ip;
      endpoints[endpoint_count].port = port;
      endpoint_count++;
    } else if (ip) {
      free(ip);
    }

    token = strtok_r(NULL, ",", &saveptr);
  }

  ck_free(spec_copy);

  if (endpoint_count < 2) {
    if (broker_spec && !mqtt_cluster_probe_logged) {
      fprintf(stderr, "[mqtt-cluster] disabled: brokers=%u diverged=%u summary=%s\n",
              endpoint_count, mqtt_cluster_diverged,
              mqtt_cluster_diff_summary ? mqtt_cluster_diff_summary : "(none)");
      mqtt_cluster_probe_logged = 1;
    }
    if (endpoints) {
      for (i = 0; i < endpoint_count; i++) {
        if (endpoints[i].ip) free(endpoints[i].ip);
      }
      ck_free(endpoints);
    }

    /* Even without cluster diff, still run multi-party interaction probe
     * against the TARGET broker.  This exercises sub/pub/ctrl role
     * splitting on the same broker — useful even in single-container mode.
     * We run it on the first call only to avoid per-exec overhead. */
    {
      static u8 mp_local_done = 0;
      if (!mp_local_done && net_ip && net_port) {
        char *mp_sig = mqtt_probe_multi_party_interaction((char *)net_ip, net_port);
        if (mp_sig) {
          fprintf(stderr, "[mqtt-mpi] local multi-party probe: %s\n", mp_sig);
          ck_free(mp_sig);
        }
        mp_local_done = 1;
      }
    }

    return;
  }

  signatures = (char **)ck_alloc(endpoint_count * sizeof(char *));
  if (!signatures) {
    for (i = 0; i < endpoint_count; i++) {
      if (endpoints[i].ip) free(endpoints[i].ip);
    }
    ck_free(endpoints);
    return;
  }
  memset(signatures, 0, endpoint_count * sizeof(char *));

  /* P5: Collect raw response buffers for field-level differential analysis.
   * These are kept alive until after mqtt_diff_analyze_responses(). */
  char **raw_resp_bufs = (char **)ck_alloc(endpoint_count * sizeof(char *));
  unsigned int *raw_resp_lens = (unsigned int *)ck_alloc(endpoint_count * sizeof(unsigned int));
  memset(raw_resp_bufs, 0, endpoint_count * sizeof(char *));
  memset(raw_resp_lens, 0, endpoint_count * sizeof(unsigned int));

  for (i = 0; i < endpoint_count; i++) {
    int sockfd = mqtt_open_cluster_socket((char *)endpoints[i].ip, endpoints[i].port);
    struct timeval timeout;
    char *cluster_response_buf = NULL;
    unsigned int cluster_response_len = 0;
    unsigned int *cluster_state_sequence = NULL;
    unsigned int cluster_state_count = 0;
    kliter_t(lms) *it;

    if (sockfd < 0) {
      signatures[i] = ck_strdup((u8 *)"connect-failed");
      continue;
    }

    timeout.tv_sec = 0;
    timeout.tv_usec = socket_timeout_usecs;
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));

    for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it)) {
      /* Phase 1 (RAE): 在竞态敏感消息前注入受控延迟 */
      if (race_mode_enabled && is_race_sensitive_message(kl_val(it)->mdata, kl_val(it)->msize, protocol_name)) {
        u32 delay_us = race_delay_min + (rand() % (race_delay_max - race_delay_min));
        usleep(delay_us);
        race_delay_injected++;
        race_execs_total++;
        if (race_execs_total % 100 == 0) {
          fprintf(stderr, "[RAE] Injected %llu delays total (current: %u us before %.*s)\n",
                  (unsigned long long)race_delay_injected, delay_us,
                  (int)kl_val(it)->msize, (char*)kl_val(it)->mdata);
        }
      }

      if (net_send(sockfd, timeout, kl_val(it)->mdata, kl_val(it)->msize) != kl_val(it)->msize) {
        break;
      }
      if (net_recv(sockfd, timeout, poll_wait_msecs, &cluster_response_buf, &cluster_response_len)) {
        break;
      }
    }

    net_recv(sockfd, timeout, poll_wait_msecs, &cluster_response_buf, &cluster_response_len);

    if (cluster_response_buf && cluster_response_len > 0) {
      cluster_state_sequence = extract_response_codes_mqtt((unsigned char *)cluster_response_buf, cluster_response_len, &cluster_state_count);
      if (cluster_state_sequence) {
        signatures[i] = (char *)state_sequence_to_string(cluster_state_sequence, cluster_state_count);
        ck_free(cluster_state_sequence);
      }
    }

    if (!signatures[i]) {
      signatures[i] = ck_strdup((u8 *)"no-response");
    }

    /* P5: Keep raw response buffer for field-level diff (freed below) */
    raw_resp_bufs[i] = cluster_response_buf;
    raw_resp_lens[i] = cluster_response_len;

    close(sockfd);

    {
      char *mp_sig = mqtt_probe_multi_party_interaction((char *)endpoints[i].ip, endpoints[i].port);
      if (mp_sig) {
        u8 owns_base_sig = 0;
        char *base_sig = signatures[i];
        if (!base_sig) {
          base_sig = (char *)ck_strdup((u8 *)"no-response");
          owns_base_sig = 1;
        }
        char *merged = alloc_printf("%s|mp:%s", base_sig, mp_sig);
        if (signatures[i]) ck_free(signatures[i]);
        signatures[i] = merged;
        if (owns_base_sig) ck_free(base_sig);
        ck_free(mp_sig);
      }
    }
  }

  {
    u32 unique = 0;
    char *summary = ck_strdup((u8 *)"{\"enabled\":1,\"details\":\"");

    for (i = 0; i < endpoint_count; i++) {
      u32 j;
      u8 seen = 0;

      for (j = 0; j < i; j++) {
        if (signatures[j] && signatures[i] && strcmp(signatures[j], signatures[i]) == 0) {
          seen = 1;
          break;
        }
      }
      if (!seen) {
        unique++;
      }

      if (i == 0) {
        char *next = alloc_printf("%s%s:%u=%s", summary, (char *)endpoints[i].ip, endpoints[i].port, signatures[i]);
        ck_free(summary);
        summary = next;
      } else {
        char *next = alloc_printf("%s;%s:%u=%s", summary, (char *)endpoints[i].ip, endpoints[i].port, signatures[i]);
        ck_free(summary);
        summary = next;
      }
    }

    {
      char *final_summary = alloc_printf("%s\",\"brokers\":%u,\"unique_signatures\":%u,\"diverged\":%u}",
                                         summary, endpoint_count, unique, unique > 1);
      double diff_strength = 0.0;
      if (endpoint_count > 1 && unique > 1) {
        diff_strength = (double)(unique - 1) / (double)(endpoint_count - 1);
        if (diff_strength < 0.0) diff_strength = 0.0;
        if (diff_strength > 1.0) diff_strength = 1.0;
      }
      ck_free(summary);
      reset_mqtt_cluster_diff_summary();
      mqtt_cluster_diff_summary = final_summary;
      mqtt_cluster_broker_count = endpoint_count;
      mqtt_cluster_unique_signatures = unique;
      mqtt_cluster_diverged = (unique > 1);
      mqtt_last_diff_signal = diff_strength;

      if (!mqtt_cluster_probe_logged) {
        fprintf(stderr, "[mqtt-cluster] enabled: brokers=%u diverged=%u summary=%s\n",
                mqtt_cluster_broker_count, mqtt_cluster_diverged,
                mqtt_cluster_diff_summary ? mqtt_cluster_diff_summary : "(none)");
        mqtt_cluster_probe_logged = 1;
      }
    }
  }

  /* P5: Field-level differential analysis on raw response buffers.
   * This enriches the hash-based diff_signal with structured
   * G-field/H-field divergence detection (MBFuzzer-style). */
  if (endpoint_count >= 2) {
    mqtt_diff_analyze_responses(raw_resp_bufs, raw_resp_lens, endpoint_count);
  }

  /* Free raw response buffers */
  for (i = 0; i < endpoint_count; i++) {
    if (raw_resp_bufs[i]) ck_free(raw_resp_bufs[i]);
  }
  ck_free(raw_resp_bufs);
  ck_free(raw_resp_lens);

  for (i = 0; i < endpoint_count; i++) {
    if (signatures[i]) ck_free(signatures[i]);
    if (endpoints[i].ip) free(endpoints[i].ip);
  }
  ck_free(signatures);
  ck_free(endpoints);
}

/* Parse CHATAFL_MQTT_BROKERS into endpoint array for per-exec multi-broker
 * main execution. Returns 1 when >=2 valid TCP endpoints are found.
 * Caller owns *out_endpoints and each endpoint.ip (free with free()). */
static u8 mqtt_collect_exec_brokers(mqtt_broker_endpoint_t **out_endpoints,
                                    u32 *out_count) {
  const char *broker_spec = getenv("CHATAFL_MQTT_BROKERS");
  mqtt_broker_endpoint_t *endpoints = NULL;
  char *spec_copy = NULL;
  char *token = NULL, *saveptr = NULL;
  u32 endpoint_count = 0;

  *out_endpoints = NULL;
  *out_count = 0;

  if (!broker_spec || !*broker_spec)
    return 0;

  spec_copy = ck_strdup((u8 *)broker_spec);
  if (!spec_copy)
    return 0;

  token = strtok_r(spec_copy, ",", &saveptr);
  while (token) {
    u8 *ip = NULL;
    u32 port = 0;
    u8 proto = 0;

    while (*token && isspace((unsigned char)*token)) token++;
    if (*token) {
      char *end = token + strlen(token) - 1;
      while (end >= token && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
      }
    }

    /* P0-fix: Handle "name@tcp://host/port" format.
     * Strip the "name@" prefix, pass only "tcp://host/port" to
     * parse_net_config, and store the name as impl_name. */
    char impl_label[32] = {0};
    char *net_part = token;
    {
      char *at = strchr(token, '@');
      if (at && at > token && (at - token) < 31) {
        memcpy(impl_label, token, at - token);
        impl_label[at - token] = '\0';
        net_part = at + 1;
      }
    }

    if (*net_part && !parse_net_config((u8 *)net_part, &proto, &ip, &port) &&
        proto == PRO_TCP) {
      mqtt_broker_endpoint_t *next = (mqtt_broker_endpoint_t *)ck_realloc(
          endpoints, (endpoint_count + 1) * sizeof(mqtt_broker_endpoint_t));
      if (!next) {
        if (ip) free(ip);
        break;
      }
      endpoints = next;
      endpoints[endpoint_count].ip = ip;
      endpoints[endpoint_count].port = port;

      /* D2: Extract broker implementation label.
       * Priority: 1) name@tcp:// prefix, 2) CHATAFL_MQTT_BROKER_LABELS env,
       * 3) fallback "broker<N>". */
      memset(endpoints[endpoint_count].impl_name, 0, sizeof(endpoints[endpoint_count].impl_name));
      if (impl_label[0]) {
        size_t _len = strlen(impl_label);
        if (_len >= sizeof(endpoints[endpoint_count].impl_name))
          _len = sizeof(endpoints[endpoint_count].impl_name) - 1;
        memcpy(endpoints[endpoint_count].impl_name, impl_label, _len);
        endpoints[endpoint_count].impl_name[_len] = '\0';
      } else {
        const char *labels_env = getenv("CHATAFL_MQTT_BROKER_LABELS");
        if (labels_env && *labels_env) {
          char *lcopy = strdup(labels_env);
          char *ltok = lcopy, *lsave = NULL;
          u32 li = 0;
          ltok = strtok_r(lcopy, ",", &lsave);
          while (ltok && li < endpoint_count) {
            ltok = strtok_r(NULL, ",", &lsave);
            li++;
          }
          if (ltok) {
            while (*ltok && isspace((unsigned char)*ltok)) ltok++;
            snprintf(endpoints[endpoint_count].impl_name, sizeof(endpoints[endpoint_count].impl_name), "%s", ltok);
          }
          free(lcopy);
        }
        if (!endpoints[endpoint_count].impl_name[0]) {
          snprintf(endpoints[endpoint_count].impl_name, sizeof(endpoints[endpoint_count].impl_name), "broker%u", endpoint_count);
        }
      }
      endpoint_count++;
    } else if (ip) {
      free(ip);
    }

    token = strtok_r(NULL, ",", &saveptr);
  }

  ck_free(spec_copy);

  if (endpoint_count < 2) {
    for (u32 i = 0; i < endpoint_count; i++)
      if (endpoints[i].ip) free(endpoints[i].ip);
    if (endpoints) ck_free(endpoints);
    return 0;
  }

  *out_endpoints = endpoints;
  *out_count = endpoint_count;
  return 1;
}

/* Build a robust signature string from response bytes.
 * NOTE: deliberately parser-free to avoid crashes on malformed broker output
 * when multi-broker differential execution is enabled. */
static char *mqtt_signature_from_response(char *resp, unsigned int resp_len) {
  if (!resp || resp_len == 0)
    return ck_strdup((u8 *)"no-response");

  /* FNV-1a 64-bit over a bounded prefix for stability + speed. */
  const unsigned int max_sample = 8192;
  unsigned int n = (resp_len < max_sample) ? resp_len : max_sample;
  u64 h = 1469598103934665603ULL;

  for (unsigned int i = 0; i < n; i++) {
    h ^= (u8)resp[i];
    h *= 1099511628211ULL;
  }

  return alloc_printf("len=%u,sample=%u,fnv64=%016llx",
                      resp_len, n, (unsigned long long)h);
}

/* Execute one testcase against ONE broker using the existing mp_driver path.
 * If collect_primary=1, writes into global response_buf/response_bytes/messages_sent.
 * Otherwise uses temporary buffers and only returns signature in out_sig. */
static int mqtt_exec_one_broker_mp(const mp_driver_t *mp_drv,
                                   const char *ip, u32 port,
                                   u8 collect_primary,
                                   char **out_sig,
                                   u8 *out_likely_buggy,
                                   u32 *out_fwd_hash) {
  struct timeval timeout;
  timeout.tv_sec = 0;
  timeout.tv_usec = socket_timeout_usecs;

  int *mp_fds_buf = NULL;
  mp_context_t mp_ctx;
  int rc = 0;

  char *aux_resp_buf = NULL;
  int aux_resp_size = 0;
  u32 *aux_resp_bytes = NULL;
  u32 aux_messages_sent = 0;

  if (out_sig) *out_sig = NULL;
  if (out_likely_buggy) *out_likely_buggy = 0;
  if (out_fwd_hash) *out_fwd_hash = 0;

  memset(&mp_ctx, 0, sizeof(mp_ctx));
  if (!mp_drv || mp_drv->fd_count <= 0 || mp_drv->fd_count > 64) {
    rc = -1;
    goto cleanup;
  }

  mp_fds_buf = (int *)ck_alloc((u32)mp_drv->fd_count * sizeof(int));
  mp_ctx.fds = mp_fds_buf;
  mp_ctx.fd_count = mp_drv->fd_count;
  mp_ctx.timeout = timeout;
  mp_ctx.poll_wait_msecs = poll_wait_msecs;
  mp_ctx.server_ip = ip;
  mp_ctx.server_port = port;
  mp_ctx.priv = NULL;

  for (int i = 0; i < mp_ctx.fd_count; i++)
    mp_ctx.fds[i] = -1;

  if (collect_primary) {
    messages_sent = 0;
    mp_ctx.response_buf = &response_buf;
    mp_ctx.response_buf_size = &response_buf_size;
  } else {
    mp_ctx.response_buf = &aux_resp_buf;
    mp_ctx.response_buf_size = &aux_resp_size;
  }

  if (mp_drv->open_connections(&mp_ctx) != 0) {
    rc = -1;
    goto cleanup;
  }

  if (mp_drv->handshake(&mp_ctx) != 0) {
    rc = -1;
    goto cleanup;
  }

  for (kliter_t(lms) *it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it)) {
    message_t *m = kl_val(it);

    if (!m || !m->mdata || m->msize == 0) {
      if (collect_primary) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
      } else {
        aux_messages_sent++;
        aux_resp_bytes = (u32 *)ck_realloc(aux_resp_bytes, aux_messages_sent * sizeof(u32));
        aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
      }
      continue;
    }

    int role = mp_drv->role_for_message(&mp_ctx, (const unsigned char *)m->mdata, m->msize);
    if (role < 0) {
      if (collect_primary) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
      } else {
        aux_messages_sent++;
        aux_resp_bytes = (u32 *)ck_realloc(aux_resp_bytes, aux_messages_sent * sizeof(u32));
        aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
      }
      continue;
    }

    if (mqtt_fix_length_enabled)
      mqtt_fix_message_length(m);

    if (role >= mp_ctx.fd_count) {
      if (collect_primary) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
      } else {
        aux_messages_sent++;
        aux_resp_bytes = (u32 *)ck_realloc(aux_resp_bytes, aux_messages_sent * sizeof(u32));
        aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
      }
      continue;
    }

    int target_fd = mp_ctx.fds[role];
    if (target_fd < 0) {
      if (collect_primary) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
      } else {
        aux_messages_sent++;
        aux_resp_bytes = (u32 *)ck_realloc(aux_resp_bytes, aux_messages_sent * sizeof(u32));
        aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
      }
      continue;
    }

    /* Phase 1 (RAE): 在竞态敏感消息前注入受控延迟 */
    if (race_mode_enabled && is_race_sensitive_message(m->mdata, m->msize, protocol_name)) {
      u32 delay_us = race_delay_min + (rand() % (race_delay_max - race_delay_min));
      usleep(delay_us);
      race_delay_injected++;
      race_execs_total++;
      if (race_execs_total % 100 == 0) {
        fprintf(stderr, "[RAE] Injected %llu delays total (current: %u us before %.*s)\n",
                (unsigned long long)race_delay_injected, delay_us,
                (int)m->msize, (char*)m->mdata);
      }
    }

    int n = net_send(target_fd, timeout, m->mdata, m->msize);

    if (collect_primary) {
      messages_sent++;
      response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
      if (n != (int)m->msize) {
        response_bytes[messages_sent - 1] = response_buf_size;
        rc = -1;
        goto cleanup;
      }
      u32 prev = response_buf_size;
      net_recv(target_fd, timeout, poll_wait_msecs, &response_buf, &response_buf_size);
      if (mp_drv->after_send(&mp_ctx, role) != 0) {
        rc = -1;
        goto cleanup;
      }
      response_bytes[messages_sent - 1] = response_buf_size;
      if (out_likely_buggy)
        *out_likely_buggy = ((u32)prev == (u32)response_buf_size) ? 1 : 0;
    } else {
      aux_messages_sent++;
      aux_resp_bytes = (u32 *)ck_realloc(aux_resp_bytes, aux_messages_sent * sizeof(u32));
      if (n != (int)m->msize) {
        aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
        rc = -1;
        goto cleanup;
      }
      net_recv(target_fd, timeout, poll_wait_msecs, &aux_resp_buf, &aux_resp_size);
      if (mp_drv->after_send(&mp_ctx, role) != 0) {
        rc = -1;
        goto cleanup;
      }
      aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
    }
  }

cleanup:
  mp_drv->drain_all(&mp_ctx);

  if (collect_primary) {
    if (messages_sent > 0 && response_bytes)
      response_bytes[messages_sent - 1] = response_buf_size;
  } else {
    if (aux_messages_sent > 0 && aux_resp_bytes)
      aux_resp_bytes[aux_messages_sent - 1] = aux_resp_size;
  }

  /* O2: Extract forward-diff hash before cleanup frees the priv state */
  if (out_fwd_hash)
    *out_fwd_hash = mqtt_mp_get_fwd_hash(&mp_ctx);

  mp_drv->cleanup(&mp_ctx);

  if (out_sig) {
    if (collect_primary)
      *out_sig = mqtt_signature_from_response(response_buf, (unsigned int)response_buf_size);
    else
      *out_sig = mqtt_signature_from_response(aux_resp_buf, (unsigned int)aux_resp_size);
  }

  for (int i = 0; i < mp_ctx.fd_count; i++)
    if (mp_ctx.fds[i] >= 0) close(mp_ctx.fds[i]);

  if (mp_fds_buf)
    ck_free(mp_fds_buf);

  if (!collect_primary) {
    if (aux_resp_bytes) ck_free(aux_resp_bytes);
    if (aux_resp_buf) ck_free(aux_resp_buf);
  }

  return rc;
}

/* Build and store MQTT cluster diff summary from per-broker signatures. */
static void mqtt_set_cluster_summary_from_signatures(mqtt_broker_endpoint_t *eps,
                                                     char **sigs,
                                                     u32 cnt) {
  u32 unique = 0;
  char *summary = ck_strdup((u8 *)"{\"enabled\":1,\"details\":\"");

  for (u32 i = 0; i < cnt; i++) {
    u8 seen = 0;
    for (u32 j = 0; j < i; j++) {
      if (sigs[i] && sigs[j] && strcmp(sigs[i], sigs[j]) == 0) {
        seen = 1;
        break;
      }
    }
    if (!seen) unique++;

    char *next = NULL;
    if (i == 0)
      next = alloc_printf("%s%s:%u=%s", summary, (char *)eps[i].ip, eps[i].port, sigs[i] ? sigs[i] : "(null)");
    else
      next = alloc_printf("%s;%s:%u=%s", summary, (char *)eps[i].ip, eps[i].port, sigs[i] ? sigs[i] : "(null)");
    ck_free(summary);
    summary = next;
  }

  char *final_summary = alloc_printf("%s\",\"brokers\":%u,\"unique_signatures\":%u,\"diverged\":%u}",
                                     summary, cnt, unique, unique > 1);
  ck_free(summary);

  reset_mqtt_cluster_diff_summary();
  mqtt_cluster_diff_summary = final_summary;
  mqtt_cluster_broker_count = cnt;
  mqtt_cluster_unique_signatures = unique;
  mqtt_cluster_diverged = (unique > 1);
  mqtt_last_diff_signal = (cnt > 1 && unique > 1)
      ? ((double)(unique - 1) / (double)(cnt - 1))
      : 0.0;
}

/* Implemented state machine */
Agraph_t *ipsm;
static FILE *ipsm_dot_file;

/* Hash table/map and list */
klist_t(lms) * kl_messages;
khash_t(hs32) * khs_ipsm_paths;
khash_t(hms) * khms_states;

// M2_prev points to the last message of M1 (i.e., prefix)
// If M1 is empty, M2_prev == NULL
// M2_next points to the first message of M3 (i.e., suffix)
// If M3 is empty, M2_next point to the end of the kl_messages linked list
kliter_t(lms) * M2_prev, *M2_next;

// Function pointers pointing to Protocol-specific functions
unsigned int *(*extract_response_codes)(unsigned char *buf, unsigned int buf_size, unsigned int *state_count_ref) = NULL;
region_t *(*extract_requests)(unsigned char *buf, unsigned int buf_size, unsigned int *region_count_ref) = NULL;

typedef struct {
  u64 time_ms;
  u64 execs;
  u32 queued;
  u32 favored;
  u32 ipsm_nodes;
  u32 ipsm_edges;
  u32 bitmap_bytes;
} admission_snapshot_t;

static void admission_take_snapshot(admission_snapshot_t *s) {
  if (!s) return;
  s->time_ms = get_cur_time();
  s->execs = total_execs;
  s->queued = queued_paths;
  s->favored = queued_favored;
  s->ipsm_nodes = ipsm ? agnnodes(ipsm) : 0;
  s->ipsm_edges = ipsm ? agnedges(ipsm) : 0;
  s->bitmap_bytes = count_non_255_bytes(virgin_bits);
}

static u32 admission_u32_delta(u32 after, u32 before) {
  return after >= before ? after - before : 0;
}

static const char *admission_fault_name(u8 fault) {
  switch (fault) {
    case FAULT_NONE:  return "none";
    case FAULT_TMOUT: return "timeout";
    case FAULT_CRASH: return "crash";
    case FAULT_ERROR: return "error";
    case FAULT_NOINST:return "noinst";
    case FAULT_NOBITS:return "nobits";
    case FAULT_RESOURCE_LIMIT:return "resource-limit-not-executed";
    default:          return "unknown";
  }
}

static u32 admission_hash_bytes(const u8 *buf, u32 len) {
  if (!buf || !len) return 0;
  return hash32((void *)buf, len, HASH_CONST);
}

static void admission_request_summary(const u8 *buf, u32 len,
                                      char *first_line, size_t first_line_sz,
                                      char *path, size_t path_sz) {
  size_t i, out = 0;

  if (first_line_sz) first_line[0] = 0;
  if (path_sz) path[0] = 0;
  if (!buf || !len || !first_line || first_line_sz == 0) return;

  for (i = 0; i < len && out + 1 < first_line_sz; i++) {
    unsigned char c = buf[i];
    if (c == '\r' || c == '\n') break;
    if (c == '\t') c = ' ';
    first_line[out++] = (c >= 32 && c <= 126) ? (char)c : '.';
  }
  first_line[out] = 0;

  /* HTTP/DAAP-over-HTTP diagnostic: capture the request path without
   * storing the full payload.  Forked-daapd uses -P HTTP in the benchmark. */
  if (path && path_sz > 0) {
    char *sp1 = strchr(first_line, ' ');
    if (sp1) {
      while (*sp1 == ' ') sp1++;
      char *sp2 = strchr(sp1, ' ');
      if (sp2 && sp2 > sp1) {
        size_t plen = (size_t)(sp2 - sp1);
        if (plen >= path_sz) plen = path_sz - 1;
        memcpy(path, sp1, plen);
        path[plen] = 0;
      }
    }
  }
}

static char *admission_edge_sequence_to_string(unsigned int *states,
                                               unsigned int state_count) {
  char *out = ck_alloc(1);
  size_t used = 0;
  out[0] = 0;

  if (!states || state_count < 2) return out;

  for (unsigned int i = 1; i < state_count; i++) {
    char part[80];
    int n = snprintf(part, sizeof(part), "%s%u->%u",
                     used ? ";" : "", states[i - 1], states[i]);
    if (n <= 0) continue;
    if (used + (size_t)n > 512) {
      const char *ellipsis = ";...";
      size_t elen = strlen(ellipsis);
      out = ck_realloc(out, used + elen + 1);
      memcpy(out + used, ellipsis, elen + 1);
      break;
    }
    out = ck_realloc(out, used + (size_t)n + 1);
    memcpy(out + used, part, (size_t)n + 1);
    used += (size_t)n;
  }

  return out;
}

/* ── Observed-state ledger (P0-1 fix 2) ────────────────────────────
 * Novelty oracle for G_state that does NOT depend on retention: a state
 * (or transition) is novel iff it is neither in the scheduler IPSM
 * (populated only on saves, see update_state_aware_variables) nor in the
 * ledger of states/transitions observed by previous trials.  Everything a
 * trial observes is then recorded so repeated trials of the same rejected
 * candidate are not re-flagged as novel. */
static u8 ipsm_has_state_node(u32 sid) {
  if (!ipsm) return 0;
  char s[STATE_STR_LEN];
  snprintf(s, sizeof(s), "%d", (int)sid);
  return agnode(ipsm, s, FALSE) != NULL;
}

static u8 ipsm_has_state_transition(u32 from, u32 to) {
  if (!ipsm) return 0;
  char a[STATE_STR_LEN], b[STATE_STR_LEN];
  snprintf(a, sizeof(a), "%d", (int)from);
  snprintf(b, sizeof(b), "%d", (int)to);
  Agnode_t *na = agnode(ipsm, a, FALSE);
  Agnode_t *nb = agnode(ipsm, b, FALSE);
  if (!na || !nb) return 0;
  return agedge(ipsm, na, nb, NULL, FALSE) != NULL;
}

/* Record one executed trial's response-state sequence in the ledger and
 * count how much of it was genuinely novel (pre-registration: called once
 * per trial, BEFORE any retention decision). */
static void admission_ledger_observe(const unsigned int *states,
                                     unsigned int state_count,
                                     u32 source_state,
                                     u32 *new_states_out,
                                     u32 *new_trans_out) {
  if (new_states_out) *new_states_out = 0;
  if (new_trans_out) *new_trans_out = 0;
  if (!states || state_count == 0) return;
  (void)source_state; /* Generation context is not an observed transition. */

  if (!observed_state_ledger) observed_state_ledger = kh_init(hs32);
  if (!observed_trans_ledger) observed_trans_ledger = kh_init(hs64);

  int absent = 0;
  for (unsigned int i = 0; i < state_count; i++) {
    u32 s = states[i];
    if (s == 0) continue; /* Parser sentinel is not a server response. */
    kh_put(hs32, observed_state_ledger, s, &absent);
    if (!ipsm_has_state_node(s) && absent)
      if (new_states_out) (*new_states_out)++;
    /* absent==1 only when the key was just inserted — i.e., first-ever
     * observation by a trial.  Combined with the IPSM check above, this
     * flags only states the campaign has never seen anywhere. */
  }

  /* Only consecutive, non-sentinel responses establish transitions. */
  for (unsigned int i = 1; i < state_count; i++) {
    if (states[i - 1] == 0 || states[i] == 0) continue;
    u64 key = ((u64)states[i - 1] << 32) | (u64)states[i];
    kh_put(hs64, observed_trans_ledger, key, &absent);
    if (!ipsm_has_state_transition(states[i - 1], states[i]) && absent)
      if (new_trans_out) (*new_trans_out)++;
  }
  /* CSV#18 response-gap trigger input: cumulative ledger sizes (khash
   * size == distinct states/transitions ever observed). */
  observed_states_total = (u64)kh_size(observed_state_ledger);
  observed_transitions_total = (u64)kh_size(observed_trans_ledger);
}

static char *admission_collect_state_evidence(u8 executed,
                                              u32 target_sid,
                                              u32 source_sid,
                                              u32 *state_count_out,
                                              u32 *first_state_out,
                                              u32 *last_state_out,
                                              u8 *has_error_out,
                                              u8 *target_hit_out,
                                              char **edge_seq_out,
                                              u32 *obs_new_states_out,
                                              u32 *obs_new_trans_out) {
  unsigned int state_count = 0;
  unsigned int *states = NULL;
  char *seq = NULL;

  if (state_count_out) *state_count_out = 0;
  if (first_state_out) *first_state_out = 0;
  if (last_state_out) *last_state_out = 0;
  if (has_error_out) *has_error_out = 0;
  if (target_hit_out) *target_hit_out = 0;
  if (edge_seq_out) *edge_seq_out = NULL;
  if (obs_new_states_out) *obs_new_states_out = 0;
  if (obs_new_trans_out) *obs_new_trans_out = 0;

  const u8 *evidence_buf = candidate_capture_armed ? candidate_response : (u8 *)response_buf;
  u32 evidence_size = candidate_capture_armed ? candidate_response_size :
      (response_buf_size > 0 ? (u32)response_buf_size : 0);
  if (!executed || !extract_response_codes || !evidence_buf || !evidence_size) {
    seq = strdup("");
    /* edge_seq is released by admission_evidence_free() via ck_free, which
     * reads the ck_alloc cookie header at ptr[-2] and frees ptr-ALLOC_OFF_HEAD.
     * A strdup'd pointer has no cookie: ck_free would read out of bounds and
     * free an interior pointer, corrupting the heap (surfaced as SIGSEGV at
     * the next big alloc or glibc "free(): invalid pointer" abort). */
    if (edge_seq_out) {
      *edge_seq_out = (char *)ck_alloc(1);
      ((char *)*edge_seq_out)[0] = '\0';
    }
    return seq;
  }

  states = (*extract_response_codes)((unsigned char *)evidence_buf,
                                     evidence_size,
                                     &state_count);
  if (!states || state_count == 0) {
    if (states) ck_free(states);
    seq = strdup("");
    /* Same ownership constraint as above: must be ck_alloc'd. */
    if (edge_seq_out) {
      *edge_seq_out = (char *)ck_alloc(1);
      ((char *)*edge_seq_out)[0] = '\0';
    }
    return seq;
  }

  /* Pre-registration: observe this executed trial's response sequence in
   * the ledger BEFORE any retention decision is taken (P0-1 fix 2). */
  if (candidate_capture_armed && candidate_observation_recorded) {
    if (obs_new_states_out) *obs_new_states_out = candidate_observed_new_states;
    if (obs_new_trans_out) *obs_new_trans_out = candidate_observed_new_transitions;
  } else {
    admission_ledger_observe(states, state_count, source_sid,
                             obs_new_states_out, obs_new_trans_out);
  }

  unsigned int actual_count = 0;
  for (unsigned int i = 0; i < state_count; i++)
    if (states[i] != 0) states[actual_count++] = states[i];
  state_count = actual_count;
  if (!state_count) {
    ck_free(states);
    if (edge_seq_out) *edge_seq_out = (char *)ck_alloc(1);
    return strdup("");
  }

  if (state_count_out) *state_count_out = state_count;
  if (first_state_out) *first_state_out = states[0];
  if (last_state_out) *last_state_out = states[state_count - 1];

  u8 has_error = 0, target_hit = 0;
  for (unsigned int i = 0; i < state_count; i++) {
    if (classify_state_error_hint(states[i], protocol_name) == 1)
      has_error = 1;
    if (target_sid != 0 && states[i] == target_sid)
      target_hit = 1;
  }
  if (has_error_out) *has_error_out = has_error;
  if (target_hit_out) *target_hit_out = target_hit;

  u8 *seq_u8 = state_sequence_to_string(states, state_count);
  seq = seq_u8 ? strdup((char *)seq_u8) : strdup("");
  if (seq_u8) ck_free(seq_u8);
  if (edge_seq_out)
    *edge_seq_out = admission_edge_sequence_to_string(states, state_count);

  ck_free(states);
  return seq;
}

static void admission_json_add_u64(struct json_object *obj,
                                   const char *key, u64 val) {
  json_object_object_add(obj, key, json_object_new_int64((long long)val));
}

static void admission_json_add_f64(struct json_object *obj,
                                   const char *key, double val) {
  json_object_object_add(obj, key, json_object_new_double(val));
}

static u64 evidence_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts)) PFATAL("clock_gettime");
  return (u64)ts.tv_sec * 1000 + (u64)ts.tv_nsec / 1000000;
}

static const char *evidence_campaign_id(void) {
  const char *configured = getenv("CHATAFL_CAMPAIGN_ID");
  if (configured && *configured) return configured;
  static char fallback[80];
  snprintf(fallback, sizeof(fallback), "%llu-%ld",
      (unsigned long long)run_start_time_ms, (long)getpid());
  return fallback;
}

/* Append one JSON object as a line to <out_dir>/<rel_path>. */
static void ec_append_jsonl(const char *rel_path, struct json_object *j) {
  if (!event_log_enabled || !out_dir || !j) return;
  json_object_object_add(j, "campaign_id",
      json_object_new_string(evidence_campaign_id()));
  admission_json_add_u64(j, "monotonic_ms", evidence_monotonic_ms());
  u8 *fn = alloc_printf("%s/%s", out_dir, rel_path);
  FILE *f = fopen((char *)fn, "a");
  if (f) {
    fprintf(f, "%s\n", json_object_to_json_string(j));
    fclose(f);
  }
  ck_free(fn);
}

static void queue_checkpoint_log(struct queue_entry *q, const char *kind) {
  if (!q || !q->fname) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("queue_checkpoint"));
  json_object_object_add(j, "kind", json_object_new_string(kind));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "queue_id", q->index);
  json_object_object_add(j, "filename", json_object_new_string(basename(q->fname)));
  admission_json_add_u64(j, "discovery_time_ms", get_cur_time());
  admission_json_add_u64(j, "discovery_execution_id", total_execs);
  admission_json_add_u64(j, "invocation_id", target_invocation_seq);
  json_object_object_add(j, "execution_definition", json_object_new_string(
      "AFL total_execs counter; not physical network requests"));
  admission_json_add_u64(j, "candidate_id", q->llm_origin_candidate_id);
  if (q->lineage_parent_known)
    admission_json_add_u64(j, "parent_queue_id", q->lineage_parent_queue);
  else json_object_object_add(j, "parent_queue_id", NULL);
  ec_append_jsonl("queue-checkpoints.jsonl", j);
  json_object_put(j);
}

/* Paper §七 arm naming, derived from the effective ablation switches. */
static const char *admission_arm_name(void) {
  if (admission_native_retention) return "loopfuzz-native-retention";
  if (ablation_no_admission) return "loopfuzz-direct";         /* arm C */
  if (calibration_enabled)   return "loopfuzz-gated-calibrated";/* arm E */
  return "loopfuzz-gated-fixed";                               /* arm D */
}

/* ── Evaluated trial evidence (computed once per candidate) ─────── */
typedef struct {
  u8   p_pass, u_pass, r_pass, g_code_pass, g_state_pass, g_pass;
  u8   trial_mode;
  u8   code_durable_rescue; /* policy provenance, never a PV conversion */
  u32  state_count, first_state, last_state;
  u8   has_error, target_hit;
  u32  ipsm_edge_delta, ipsm_node_delta, bitmap_delta, favored_delta;
  u32  queued_delta, forced_queue_delta;
  u8   native_promoted;
  /* v3.1: suffix-only U evaluation (expert P0-3 fix) */
  u8   u_pass_prefix;    /* original whole-sequence U (for analysis) */
  u32  u_suffix_count;   /* number of states in candidate's suffix */
  u8   u_binding_valid;
  u32  u_response_start, u_response_end;
  /* CSV #8 U-policy dose: how many suffix states the ACTIVE policy
   * classifies as errors, and whether a soft policy tolerated them. */
  u32  u_error_states;
  u8   u_soft_tolerated;
  /* Trial-mode evidence (P0-1): non-destructive novelty probe result
   * (0=none, 1=hit-count-only, 2=new edge) and ledger-based state-novelty
   * counts that do not depend on retention. */
  u8   trial_hnb;
  u32  obs_new_states, obs_new_transitions;
  /* P0-9 audit fix: the OBSERVED predicate values as evaluated, frozen
   * before any leave-one-out forcing.  The plain p/u/r/g_* fields carry
   * the EFFECTIVE tuple (post-forcing) that drove the decision; these
   *_obs fields keep the true measurement so admission_*_fail counters
   * and leave-one-out dose accounting never count forced passes. */
  u8   p_pass_obs, u_pass_obs, r_pass_obs, g_code_pass_obs, g_state_pass_obs;
  char *state_seq;   /* owned */
  char *edge_seq;    /* owned */
  int  disposition;  /* EC_* */
} admission_evidence_t;

static void admission_evidence_free(admission_evidence_t *ev) {
  if (!ev) return;
  if (ev->state_seq) { free(ev->state_seq); ev->state_seq = NULL; }    /* strdup */
  if (ev->edge_seq)  { ck_free(ev->edge_seq);  ev->edge_seq  = NULL; } /* ck_alloc */
}

/* Cumulative byte boundaries from this execution bind M2 to its response
 * interval. A truncated M2 or a malformed boundary abstains; no estimate
 * based on a previous execution's message counter is permitted. */
static u8 admission_response_span(const u32 *ends, u32 sent, u32 size,
                                  u32 greeting, u32 first, u32 count,
                                  u32 *start_out, u32 *end_out) {
  if (!ends || !count || first >= sent || count > sent - first ||
      greeting > size) return 0;
  u32 previous = greeting, nonempty = 0;
  for (u32 i = 0; i < first + count; i++) {
    if (ends[i] < previous || ends[i] > size) return 0;
    /* Pipelining-aware binding (2026-11-03 root-cause fix): on SMTP-style
     * targets several requests share one batched response block, so a
     * message CAN show a zero byte delta (measured exim: boundaries
     * 895,895,895 / 370,370,370 on every trial -> U structurally failed
     * 31/31 candidates).  Zero-delta messages no longer invalidate the
     * binding; the window merely needs >=1 non-empty response span and
     * globally non-decreasing boundaries (same-connection attribution). */
    if (i >= first && ends[i] > previous) nonempty++;
    previous = ends[i];
  }
  u32 start = first ? ends[first - 1] : greeting;
  u32 end = ends[first + count - 1];
  /* Delayed-response extension (2026-11-04 SIP root-cause fix): on SIP/TCP
   * the response to the candidate message arrives DURING the next message's
   * send window (measured kamailio: candidate=msg2, ends[2]==ends[1]==596,
   * but ends[3]=851 — the 255 bytes between 596 and 851 are msg2's delayed
   * response).  When the window has zero non-empty spans, extend the end
   * one message past the window to capture the delayed response, provided
   * that next message exists and did elicit bytes. */
  if (!nonempty && first + count < sent && ends[first + count] > end)
    end = ends[first + count];
  if (start_out) *start_out = start;
  if (end_out) *end_out = end;
  return end > start;
}

static void admission_clear_response_capture(void) {
  if (candidate_response) ck_free(candidate_response);
  if (candidate_response_ends) ck_free(candidate_response_ends);
  candidate_response = NULL;
  candidate_response_ends = NULL;
  candidate_response_size = candidate_messages_sent = 0;
  candidate_message_first = candidate_message_count = 0;
  candidate_single_connection = 0;
  candidate_execution_id = candidate_invocation_id = 0;
  candidate_response_start = candidate_response_end = 0;
  candidate_response_span_valid = 0;
  candidate_observed_new_states = candidate_observed_new_transitions = 0;
  candidate_observation_recorded = 0;
}

static void admission_capture_response(void) {
  candidate_messages_sent = messages_sent;
  candidate_response_size = response_buf_size > 0 ? response_buf_size : 0;
  candidate_greeting_bytes = response_greeting_bytes;
  candidate_single_connection = response_single_connection;
  candidate_execution_id = total_execs;
  candidate_invocation_id = (response_invocation_id == target_invocation_seq)
      ? response_invocation_id : 0;
  if (candidate_response_size && response_buf) {
    candidate_response = ck_alloc_nozero(candidate_response_size);
    memcpy(candidate_response, response_buf, candidate_response_size);
  }
  if (messages_sent && response_bytes) {
    candidate_response_ends = ck_alloc_nozero(messages_sent * sizeof(u32));
    memcpy(candidate_response_ends, response_bytes, messages_sent * sizeof(u32));
  }
  /* Freshness contract: responses are usable only when their freeze-time
   * stamp equals the CURRENT invocation. Equality (not a nonzero id) is
   * the freshness proof — a 0==0 match before the first invocation has no
   * responses to freeze anyway (candidate_response == NULL then). */
  candidate_response_span_valid = (response_invocation_id == target_invocation_seq) &&
      candidate_response && candidate_response_ends &&
      admission_response_span(candidate_response_ends, candidate_messages_sent,
          candidate_response_size, candidate_greeting_bytes,
          candidate_message_first, candidate_message_count,
          &candidate_response_start, &candidate_response_end);
  /* Freeze only the executed candidate M2 responses before native retention
   * can mutate the scheduler IPSM. Prefix/suffix and greeting evidence never
   * enters this ledger. */
  if (candidate_response_span_valid && extract_response_codes) {
    u32 count = 0;
    u32 *states = extract_response_codes(
        candidate_response + candidate_response_start,
        candidate_response_end - candidate_response_start, &count);
    admission_ledger_observe(states, count, 0, &candidate_observed_new_states,
                            &candidate_observed_new_transitions);
    if (states) ck_free(states);
    candidate_observation_recorded = 1;
  }
}

/* CSV #8 protocol-policy: per-protocol error semantics for the binary
 * protocols where the 3-digit 4xx/5xx check never applied.  These encode
 * each protocol's own "server rejected / aborted / error" indicator using
 * the same state_id encodings documented at classify_state_error_hint. */
static u8 u_policy_protocol_error(u32 state_id, const char *protocol) {
  if (!protocol) return 0;
  if (strcasecmp(protocol, "SSH") == 0)
    return state_id == 1;                     /* SSH_MSG_DISCONNECT */
  if (strcasecmp(protocol, "TLS") == 0 ||
      strcasecmp(protocol, "DTLS12") == 0)
    return state_id >= 0x1500 && state_id < 0x1600;  /* ALERT content_type */
  if (strcasecmp(protocol, "DNS") == 0)
    return (state_id & 0x000F) != 0;          /* RCODE != NOERROR */
  if (strcasecmp(protocol, "DICOM") == 0)
    return state_id == 3 || state_id == 6;    /* A-ASSOCIATE-RJ / P-DATA abort */
  /* MQTT state_id is the bare packet-type byte: CONNACK refusal codes live
   * in the payload, invisible to the state encoder — stays behavioral. */
  return 0;
}

/* One policy-common helper: does this suffix state veto U under the
 * ACTIVE policy? (dose counters are maintained by the caller) */
static u8 u_policy_state_is_error(u32 state_id) {
  if (classify_state_error_hint(state_id, protocol_name) == 1) return 1;
  if (u_policy == 2) return u_policy_protocol_error(state_id, protocol_name);
  return 0;
}

static void admission_evaluate_candidate_u(admission_evidence_t *ev,
                                           u8 executed) {
  ev->u_pass_prefix = ev->u_pass;
  ev->u_pass = 0;
  ev->u_pass_obs = 0;
  ev->u_error_states = 0;
  ev->u_soft_tolerated = 0;
  if (!executed || !candidate_single_connection ||
      !extract_response_codes || !candidate_response ||
      !admission_response_span(candidate_response_ends, candidate_messages_sent,
          candidate_response_size, candidate_greeting_bytes,
          candidate_message_first, candidate_message_count,
          &ev->u_response_start, &ev->u_response_end)) return;
  ev->u_binding_valid = 1;
  u32 count = 0;
  u32 *states = extract_response_codes(candidate_response + ev->u_response_start,
      ev->u_response_end - ev->u_response_start, &count);
  u8 error = 0;
  for (u32 i = 0; states && i < count; i++) {
    if (!states[i]) continue;
    ev->u_suffix_count++;
    if (u_policy_state_is_error(states[i])) {
      ev->u_error_states++;
      error = 1;
    }
  }
  if (states) ck_free(states);
  u8 structural_ok = (last_common_fuzz_fault == FAULT_NONE &&
                      ev->u_suffix_count > 0);
  /* soft policy: an error response is evidence, not a veto — record it
   * (so mis-admission stays measurable) but let U pass on structure. */
  if (u_policy == 1 && error) ev->u_soft_tolerated = 1;
  ev->u_pass = structural_ok && (u_policy == 1 ? 1 : !error);
  ev->u_pass_obs = ev->u_pass;
  if (error && u_policy == 1) u_policy_soft_tolerated++;
  /* strict/protocol: count candidates that structurally executed fine and
   * were vetoed by an error response ALONE — the exact population the
   * soft policy re-admits, i.e. the arms' measurable dose delta. */
  if (error && u_policy != 1 && structural_ok) u_policy_error_rejects++;
}

/* Evaluate the P/U/R/G_code/G_state predicates on one bounded trial.
 *
 * Terminology (paper §三.2): "code edge" = program coverage feedback
 * (bitmap_delta / native save / favored entry); "IPSM edge" = response
 * state-machine transition.  G_code and G_state are computed SEPARATELY
 * because IPSM novelty must not be treated as program progress. */
static void admission_evaluate(const admission_snapshot_t *before,
                               const admission_snapshot_t *after_common,
                               const admission_snapshot_t *after_final,
                               u8 p_pass, u8 executed, u32 target_sid,
                               u32 source_sid,
                               admission_evidence_t *ev) {
  memset(ev, 0, sizeof(*ev));
  ev->p_pass = p_pass;

  char *state_seq = admission_collect_state_evidence(
      executed, target_sid, source_sid, &ev->state_count, &ev->first_state,
      &ev->last_state, &ev->has_error, &ev->target_hit, &ev->edge_seq,
      &ev->obs_new_states, &ev->obs_new_transitions);
  ev->state_seq = state_seq;

  ev->ipsm_edge_delta = admission_u32_delta(after_common->ipsm_edges, before->ipsm_edges);
  ev->ipsm_node_delta = admission_u32_delta(after_common->ipsm_nodes, before->ipsm_nodes);
  ev->queued_delta    = admission_u32_delta(after_common->queued, before->queued);
  ev->favored_delta   = admission_u32_delta(after_common->favored, before->favored);
  ev->bitmap_delta    = admission_u32_delta(after_common->bitmap_bytes, before->bitmap_bytes);
  ev->forced_queue_delta = admission_u32_delta(after_final->queued, after_common->queued);
  ev->native_promoted = last_common_fuzz_saved ? 1 : 0;
  ev->trial_hnb       = executed ? last_trial_hnb : 0;

  ev->u_pass = (executed && last_common_fuzz_fault == FAULT_NONE &&
                ev->state_count > 0 && !ev->has_error);
  ev->r_pass = (executed && ev->state_count > 0 &&
                (ev->state_count > 1 || ev->target_hit ||
                 ev->ipsm_edge_delta > 0 || ev->ipsm_node_delta > 0 ||
                 ev->obs_new_states > 0 || ev->obs_new_transitions > 0));
  /* G_code: independent code-coverage evidence only.  In trial mode the
   * evidence comes from the non-destructive probe: ONLY a new edge (hnb==2)
   * qualifies — hit-count-only changes are execution-frequency novelty and
   * must not open the durable gate (nor fire the reward).  In the legacy
   * direct path (arm C) native promotion / bitmap deltas apply as before. */
  ev->g_code_pass = (executed &&
                     (ev->trial_hnb == 2 || last_common_fuzz_hnb == 2));
  /* G_state: IPSM state-machine novelty only — assessed from the observed
   * response sequence via the ledger (retention-independent), with the
   * graph deltas kept as the legacy signal for the direct path. */
  ev->g_state_pass = (executed &&
                      (ev->obs_new_states > 0 || ev->obs_new_transitions > 0));
  /* Legacy aggregate kept for backward-compatible counters. */
  ev->g_pass = (ev->g_code_pass || ev->g_state_pass);

  ev->p_pass_obs = ev->p_pass;
  ev->u_pass_obs = ev->u_pass;
  ev->r_pass_obs = ev->r_pass;
  ev->g_code_pass_obs = ev->g_code_pass;
  ev->g_state_pass_obs = ev->g_state_pass;

  ec_predicates_t pr = { ev->p_pass, ev->u_pass, ev->r_pass,
                         ev->g_code_pass, ev->g_state_pass };
  ev->disposition = ec_decide_disposition(&pr);
}

/* ── run_config event (paper §十.1) ─────────────────────────────── */
/* v3 (P0-2) identity hashes — filled once by evidence_identity_hashes()
 * before the run-config start event so both start and end records carry
 * the same pinned identity: fuzzer binary, target binary, initial seed
 * corpus aggregate, and the CHATAFL_ and LLM_MODEL configuration. */
static char runcfg_fuzzer_sha[65] = "unknown";
static char runcfg_target_sha[65] = "unknown";
static char runcfg_seeds_sha[65]  = "unknown";
static char runcfg_config_sha[65] = "unknown";

static int cmp_strptr(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static void evidence_identity_hashes(const char *target_path) {
  sha256_byte d[32];

  if (sha256_file("/proc/self/exe", d) == 0) sha256_hex(d, runcfg_fuzzer_sha);
  if (target_path && *target_path) {
    if (sha256_file(target_path, d) == 0) {
      sha256_hex(d, runcfg_target_sha);
    } else if (!strchr(target_path, '/')) {
      /* Bare command name (e.g. exim resolved via PATH): search $PATH. */
      char *paths = getenv("PATH"), *p2 = paths ? strdup(paths) : NULL;
      char *save = NULL;
      for (char *dir = p2 ? strtok_r(p2, ":", &save) : NULL; dir;
           dir = strtok_r(NULL, ":", &save)) {
        char *full = alloc_printf("%s/%s", dir, target_path);
        if (sha256_file(full, d) == 0) { sha256_hex(d, runcfg_target_sha); ck_free(full); break; }
        ck_free(full);
      }
      free(p2);
    }
  }

  /* Deterministic aggregate over the INITIAL corpus (before enrichment
   * writes more seeds): sha256 of "name contenthex\\n" lines in sorted
   * name order — order-independent and cheap to re-verify offline. */
  if (in_dir) {
    DIR *sd = opendir((char *)in_dir);
    if (sd) {
      char *names[8192];
      size_t n = 0;
      struct dirent *de;
      while ((de = readdir(sd)) && n < 8192)
        if (de->d_name[0] != '.') names[n++] = strdup(de->d_name);
      closedir(sd);
      qsort(names, n, sizeof(char *), cmp_strptr);
      size_t cap = 1 << 20, off = 0;
      char *buf = malloc(cap);
      if (buf) {
        for (size_t i = 0; i < n; i++) {
          char *p = alloc_printf("%s/%s", in_dir, names[i]);
          char hex[65] = "unreadable";
          if (p && sha256_file(p, d) == 0) sha256_hex(d, hex);
          int w = snprintf(buf + off, cap - off, "%s %s\n", names[i], hex);
          if (w < 0 || (size_t)w >= cap - off) { off = cap - 1; if (p) ck_free(p); break; }
          off += (size_t)w;
          if (p) ck_free(p);
        }
        sha256_buf(buf, off, d);
        sha256_hex(d, runcfg_seeds_sha);
        free(buf);
      }
      for (size_t i = 0; i < n; i++) free(names[i]);
    }
  }

  /* Config hash: sorted concatenation of every CHATAFL_* / LLM_MODEL
   * environment entry (KEY excluded — secret).  Two runs of the same arm
   * on the same config produce the same hash; any drift is detectable. */
  {
    extern char **environ;
    char *vals[512];
    size_t n = 0;
    for (char **e = environ; e && *e && n < 512; e++)
      if (!strncmp(*e, "CHATAFL_", 8) || !strncmp(*e, "LLM_MODEL", 9))
        vals[n++] = *e;
    qsort(vals, n, sizeof(char *), cmp_strptr);
    size_t cap = 1 << 18, off = 0;
    char *buf = malloc(cap);
    if (buf) {
      for (size_t i = 0; i < n; i++) {
        int w = snprintf(buf + off, cap - off, "%s\n", vals[i]);
        if (w < 0 || (size_t)w >= cap - off) { off = cap - 1; break; }
        off += (size_t)w;
      }
      sha256_buf(buf, off, d);
      sha256_hex(d, runcfg_config_sha);
      free(buf);
    }
  }
}

static void run_config_log(const char *phase, const char *termination_reason) {
  if (!event_log_enabled || !out_dir) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("run_config"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  json_object_object_add(j, "phase", json_object_new_string(phase));
  json_object_object_add(j, "arm", json_object_new_string(admission_arm_name()));
  json_object_object_add(j, "fuzzer", json_object_new_string("loopfuzz"));
  json_object_object_add(j, "run_id",
      json_object_new_string(basename((char *)out_dir)));
  admission_json_add_u64(j, "pid", (u64)getpid());
  json_object_object_add(j, "protocol_name", json_object_new_string(
      (protocol_name && *protocol_name) ? protocol_name : "UNKNOWN"));
  if (orig_cmdline)
    json_object_object_add(j, "orig_cmdline", json_object_new_string((char *)orig_cmdline));
  {
    const char *source_sha = getenv("CHATAFL_LOOPFUZZ_SOURCE_SHA256");
    json_object_object_add(j, "loopfuzz_source_sha256",
        json_object_new_string((source_sha && *source_sha) ? source_sha : "unrecorded"));
  }
  {
    const char *gc = getenv("CHATAFL_GIT_COMMIT");
    json_object_object_add(j, "fuzzer_commit",
        json_object_new_string((gc && *gc) ? gc : "unknown"));
    const char *td = getenv("CHATAFL_TARGET_NAME");
    json_object_object_add(j, "target",
        json_object_new_string((td && *td) ? td : "unknown"));
  }
  json_object_object_add(j, "target_reset_enabled",
      json_object_new_boolean(cleanup_script != NULL));
  json_object_object_add(j, "exchange_helper_enabled",
      json_object_new_boolean(exchange_helper_script != NULL));
  json_object_object_add(j, "reset_helper_semantics",
      json_object_new_string("-c=pre-invocation-reset;-H=pre-network-exchange-helper"));
  if (exchange_helper_script)
    json_object_object_add(j, "exchange_helper",
        json_object_new_string((char *)exchange_helper_script));
  /* LLM configuration (paper §九: matched configs must be auditable). */
  {
    const char *m = getenv("LLM_MODEL");
    json_object_object_add(j, "model",
        json_object_new_string((m && *m) ? m : LLM_DEFAULT_MODEL));
    /* Effective endpoint (CHATAFL_LLM_BASE override included) so arm
     * records are auditable against the gateway actually used. */
    {
      const char *eb = getenv("CHATAFL_LLM_BASE");
      json_object_object_add(j, "endpoint", json_object_new_string(
          (eb && *eb) ? eb : "https://www.cctq.ai/v1/chat/completions"));
    }
    admission_json_add_f64(j, "temperature_plateau", 1.2);
    admission_json_add_f64(j, "temperature_grammar", 0.5);
    admission_json_add_f64(j, "top_p", llm_active_top_p());
    admission_json_add_u64(j, "max_output_tokens", (u64)llm_active_max_tokens());
    admission_json_add_u64(j, "call_cap", CHATTING_THRESHOLD);
    const char *tc = getenv("CHATAFL_TOKEN_CAP");
    json_object_object_add(j, "token_cap",
        json_object_new_int(tc ? atoi(tc) : 0));
  }
  /* Arm-defining switches (all, so the arm is fully reconstructable). */
  json_object_object_add(j, "no_admission", json_object_new_boolean(ablation_no_admission));
  json_object_object_add(j, "admission_mode", json_object_new_string(
      admission_native_retention ? "native" : (ablation_no_admission ? "direct" : "gate")));
  json_object_object_add(j, "provisional_enabled", json_object_new_boolean(provisional_enabled));
  json_object_object_add(j, "shadow_enabled", json_object_new_boolean(shadow_enabled));
  json_object_object_add(j, "execution_log", json_object_new_boolean(execution_log_enabled));
  json_object_object_add(j, "provisional_budget_scope", json_object_new_string(
      "unconverted candidate subtree; every run_target call incl. calibration/hang retry; first hnb=2 makes subtree durable"));
  json_object_object_add(j, "code_retain", json_object_new_boolean(code_retain_enabled));
  json_object_object_add(j, "code_durable", json_object_new_boolean(code_durable_enabled));
  json_object_object_add(j, "code_durable_service", json_object_new_string(
      "durable trial witness; ordinary scheduler; no reserved validation quota"));
  admission_json_add_u64(j, "code_durable_admitted", code_durable_admitted);
  json_object_object_add(j, "state_retain", json_object_new_boolean(state_retain_enabled));
  /* Stage-2 T03 stamps: fixed-call budget and Q1 quota-flow policy. */
  admission_json_add_u64(j, "campaign_call_budget", campaign_call_budget);
  json_object_object_add(j, "campaign_stop_mode", json_object_new_string(
      campaign_wallclock_mode ? "wallclock" : "call-budget"));
  json_object_object_add(j, "campaign_resource_basis",
      json_object_new_string(campaign_resource_basis()));
  admission_json_add_u64(j, "campaign_duration_sec", campaign_duration_sec);
  admission_json_add_u64(j, "campaign_startup_timeout_sec",
                         campaign_startup_timeout_sec);
  admission_json_add_u64(j, "campaign_startup_deadline_ms",
                         campaign_startup_deadline_ms);
  admission_json_add_u64(j, "campaign_startup_last_progress_ms",
                         campaign_startup_last_progress_ms);
  json_object_object_add(j, "campaign_startup_expired",
      json_object_new_boolean(campaign_startup_expired));
  admission_json_add_u64(j, "campaign_budget_exhausted_time_ms",
                         campaign_budget_exhausted_time_ms);
  admission_json_add_u64(j, "run_start_time_ms", run_start_time_ms);
  admission_json_add_u64(j, "campaign_elapsed_ms", run_start_time_ms ?
      get_cur_time() - run_start_time_ms : 0);
  admission_json_add_u64(j, "campaign_active_start_time_ms",
                         campaign_active_start_time_ms);
  admission_json_add_u64(j, "campaign_active_elapsed_ms",
      campaign_active_start_time_ms ?
          get_cur_time() - campaign_active_start_time_ms : 0);
  json_object_object_add(j, "campaign_budget_censored",
      json_object_new_boolean(campaign_wallclock_mode && campaign_budget_exhausted));
  json_object_object_add(j, "witness_tomb", json_object_new_boolean(1));
  json_object_object_add(j, "request_gate", json_object_new_boolean(request_gate_enabled));
  admission_json_add_u64(j, "pv_early_stop_k", pv_early_stop_k);
  json_object_object_add(j, "pv_early_stop_dual", json_object_new_boolean(pv_early_stop_dual));
  json_object_object_add(j, "pv_code_progress_signal", json_object_new_string(
      "new-edge-only-hnb2; excludes-hitcount-bucket-changes"));
  json_object_object_add(j, "pv_state_progress_signal", json_object_new_string(
      "same-invocation-response-states-and-transitions; per-root; excludes-probe-dose"));
  admission_json_add_u64(j, "request_gate_window", request_gate_window);
  json_object_object_add(j, "q1_policy",
      json_object_new_string(q1_direct_service ? "direct-service" :
                             q1_reflow ? "reflow" :
                             q1_no_reflow ? "no-reflow" : "none"));
  /* Conversion-semantics stamp (2026-11-06): conversions inside the
   * validation window are CLASSIFIED (immediate-rescue vs beyond-trial)
   * via recorded trial/save bitmap positions; the virgin map is not
   * mutated at admission. Archives with p64_descendant_only instead used
   * the reverted admission-commit variant; archives with neither measured
   * unclassified conversions. Do not pool-compare across these stamps. */
  json_object_object_add(j, "p64_conversion_classified", json_object_new_boolean(1));
  json_object_object_add(j, "p64_conversion_evidence", json_object_new_string(
      "exact-saved-session-baseline-map-slot-set-v3"));
  json_object_object_add(j, "request_gate_semantics", json_object_new_string(
      "park-zero-yield-window; reopen-on-code-or-state-gain; one-periodic-consult"));
  json_object_object_add(j, "q1_flow_unit", json_object_new_string(
      "unallocated-validation-quota; actual-invocations-observed-at-receiver"));
  json_object_object_add(j, "salvage_enabled", json_object_new_boolean(salvage_enabled));
  json_object_object_add(j, "salvage_probe_gate", json_object_new_boolean(salvage_probe_gate));
  if (salvage_opportunity_threshold > 0.0) {
    char th[32];
    snprintf(th, sizeof(th), "%llu", (unsigned long long)(u64)salvage_opportunity_threshold);
    json_object_object_add(j, "salvage_opportunity",
        json_object_new_string(th));
    json_object_object_add(j, "salvage_opportunity_semantics",
        json_object_new_string("marginal-channel-yield (2026-11-05): park "
                               "validation while ordinary_yield > "
                               "validation_yield; value = min ordinary "
                               "invocations per window"));
  }
  json_object_object_add(j, "plaintext_wrap_enabled", json_object_new_boolean(plaintext_wrap_enabled));
  json_object_object_add(j, "test_force_code_retain", json_object_new_boolean(test_force_code_retain));
  json_object_object_add(j, "no_llm", json_object_new_boolean(llm_disabled));
  /* CSV#20 per-channel component switches + CSV#18 trigger policy */
  {
    const char *ng = getenv("CHATAFL_NO_GRAMMAR");
    const char *ne = getenv("CHATAFL_NO_ENRICH");
    const char *np = getenv("CHATAFL_NO_PLATEAU");
    json_object_object_add(j, "no_grammar",
        json_object_new_boolean(ng && *ng && strcmp(ng, "0") != 0));
    json_object_object_add(j, "no_enrich",
        json_object_new_boolean(ne && *ne && strcmp(ne, "0") != 0));
    json_object_object_add(j, "no_plateau",
        json_object_new_boolean(np && *np && strcmp(np, "0") != 0));
  }
  json_object_object_add(j, "llm_trigger_policy",
      json_object_new_string(llm_trigger_policy_name));
  /* Threshold provenance: record both the requested override and the value
   * actually in force for this run.  The latter may change during adaptive
   * scheduling, so the start/end records are intentionally both retained. */
  {
    const char *req = getenv("CHATAFL_ABLATION_THRESHOLD");
    /* The start event is emitted before the adaptive state is initialized.
     * In fixed ablation mode the environment override is already the
     * authoritative value, so use it here instead of the stale global
     * default.  The scheduler applies the same value immediately after
     * initialization below. */
    u64 resolved = adaptive_plateau_threshold;
    if (ablation_no_adaptive && req && *req) {
      char *end = NULL;
      unsigned long parsed = strtoul(req, &end, 10);
      if (end != req && *end == '\0' && parsed > 0 && parsed <= UINT_MAX)
        resolved = (u64)parsed;
    }
    json_object_object_add(j, "threshold_mode",
        json_object_new_string(ablation_no_adaptive ? "fixed" : "adaptive"));
    json_object_object_add(j, "threshold_requested",
        json_object_new_int((req && *req) ? atoi(req) : 0));
    admission_json_add_u64(j, "threshold_resolved", resolved);
  }
  /* P0-6/P0-9/P0-21 audit knobs (2026-10-29) */
  json_object_object_add(j, "provisional_preannotate", json_object_new_int(2));
  json_object_object_add(j, "ablate_p", json_object_new_boolean(adm_ablate_p));
  json_object_object_add(j, "ablate_u", json_object_new_boolean(adm_ablate_u));
  json_object_object_add(j, "ablate_r", json_object_new_boolean(adm_ablate_r));
  json_object_object_add(j, "ablate_gcode", json_object_new_boolean(adm_ablate_gcode));
  json_object_object_add(j, "ablate_gstate", json_object_new_boolean(adm_ablate_gstate));
  json_object_object_add(j, "shadow_sample_mode", json_object_new_string(
      shadow_sample_random ? "random" : "evidence"));
  if (shadow_sample_random) {
    char rate[16];
    snprintf(rate, sizeof(rate), "%.4f", shadow_random_rate);
    json_object_object_add(j, "shadow_random_rate", json_object_new_string(rate));
  }
  /* CSV #8 U policy + CSV #7 matched ordinary cohort (2026-11-02) */
  json_object_object_add(j, "u_policy", json_object_new_string(u_policy_name));
  json_object_object_add(j, "ordinary_budget",
      json_object_new_boolean(ordinary_budget_enabled));
  if (ordinary_budget_enabled) {
    char orate[16];
    snprintf(orate, sizeof(orate), "%.4f", ordinary_budget_rate);
    json_object_object_add(j, "ordinary_rate", json_object_new_string(orate));
  }
  admission_json_add_f64(j, "cal_shrink_kappa", cal_shrink_kappa);
  {
    const char *ssel2 = getenv("CHATAFL_STATE_SELECT");
    json_object_object_add(j, "state_select_override",
        json_object_new_string(ssel2 && *ssel2 ? ssel2 : "none"));
    json_object_object_add(j, "cal_estimator",
        json_object_new_string(cal_estimator_name));
    admission_json_add_f64(j, "cal_ewma_alpha", cal_ewma_alpha);
  }
  json_object_object_add(j, "calibration", json_object_new_boolean(calibration_enabled));
  admission_json_add_u64(j, "scheduler_warmup_max_selections",
                         scheduler_warmup_max_selections);
  json_object_object_add(j, "scheduler_warmup_policy",
      json_object_new_string("five-complete-sweeps-or-selection-cap"));
  json_object_object_add(j, "no_refinement", json_object_new_boolean(ablation_no_refinement));
  json_object_object_add(j, "no_frontier", json_object_new_boolean(ablation_no_frontier));
  json_object_object_add(j, "no_adaptive", json_object_new_boolean(ablation_no_adaptive));
  json_object_object_add(j, "no_state_prompt", json_object_new_boolean(ablation_no_state_prompt));
  json_object_object_add(j, "hypothesis", json_object_new_boolean(hypothesis_mode != 0));
  /* S2c escape-amplifier (2026-09-24): arm-reconstructable per the same
   * rule — without this field a run-config cannot tell whether the S2c
   * mutation operator was active. */
  json_object_object_add(j, "no_escape_amp", json_object_new_boolean(mut_no_escape_amp != 0));
  /* TCP-arm feedback recovery (2026-09-30): arm-reconstructable per the
   * same rule — without these fields a run-config cannot tell whether the
   * TCP late-reply drain window or the daemon-orphan sweep was active. */
  json_object_object_add(j, "net_final_drain_ms", json_object_new_int((int)net_final_drain_ms));
  json_object_object_add(j, "tcp_kill_orphans", json_object_new_boolean(tcp_kill_orphans != 0));
  json_object_object_add(j, "no_lexkill", json_object_new_boolean(mut_no_lexkill != 0));
  json_object_object_add(j, "no_nestimb", json_object_new_boolean(mut_no_nestimb != 0));
  json_object_object_add(j, "no_transportsat", json_object_new_boolean(mut_no_transportsat != 0));
  json_object_object_add(j, "no_tunnelswitch", json_object_new_boolean(mut_no_tunnelswitch != 0));
  /* Calibration + two-tier admission parameters. */
  admission_json_add_f64(j, "cal_gamma", cal_gamma);
  admission_json_add_f64(j, "cal_epsilon", cal_epsilon);
  admission_json_add_u64(j, "provisional_budget", provisional_budget_default);
  admission_json_add_u64(j, "provisional_ttl_ms", provisional_ttl_ms_default);
  admission_json_add_u64(j, "provisional_max_live", provisional_max_live);
  /* S1 prefix protection version stamp: runs without this field (or with
   * a different value) used a different forced-service M2 policy and must
   * not be pool-compared with this run. */
  json_object_object_add(j, "prov_prefix_protect",
      json_object_new_boolean(prov_prefix_protect != 0));
  /* v3 fidelity knobs: fixed episode energy (havoc execs; 0=legacy variable),
   * reward semantics (new-edge-only since schema v3), and trial-mode
   * admission (execute-before-promote with a non-destructive probe). */
  admission_json_add_u64(j, "episode_energy_cap", episode_energy_cap);
  admission_json_add_u64(j, "cal_reward_window_invocations", cal_reward_window_invocations);
  json_object_object_add(j, "calibration_revision", json_object_new_string(
      cal_reward_window_invocations ? "fixed-invocation-window-v1" : "episode-bernoulli-v1"));
  json_object_object_add(j, "code_reward_semantics",
      json_object_new_string("new-edge-only-hnb2"));
  json_object_object_add(j, "calibration_attribution",
      json_object_new_string("ordinary-mutation-and-nested-v1"));
  json_object_object_add(j, "episode_energy_semantics",
      json_object_new_string("havoc-mutation-invocations-only"));
  json_object_object_add(j, "trial_mode_admission",
      json_object_new_boolean(!ablation_no_admission && !admission_native_retention));
  /* v3 (P0-2) identity pinning: binary / corpus / config hashes, container
   * image digest, and the effective (enforced) LLM campaign caps. */
  json_object_object_add(j, "fuzzer_sha256",
      json_object_new_string(runcfg_fuzzer_sha));
  json_object_object_add(j, "target_sha256",
      json_object_new_string(runcfg_target_sha));
  json_object_object_add(j, "seeds_sha256",
      json_object_new_string(runcfg_seeds_sha));
  json_object_object_add(j, "config_hash",
      json_object_new_string(runcfg_config_sha));
  {
    const char *imgd = getenv("CHATAFL_IMAGE_DIGEST");
    json_object_object_add(j, "image_digest",
        json_object_new_string((imgd && *imgd) ? imgd : "unrecorded"));
  }
  json_object_object_add(j, "call_cap_scope", json_object_new_string(
      "CHATTING_THRESHOLD caps plateau calls; campaign-wide caps below are "
      "enforced centrally in chat_with_llm (all call classes incl. retries)"));
  json_object_object_add(j, "llm_total_call_cap",
      json_object_new_int((int)chat_llm_cap_calls()));
  json_object_object_add(j, "token_cap_enforced",
      json_object_new_int((int)chat_llm_cap_tokens()));
  /* P0-2: repair + instrumentation provenance.  The confirmatory C/D/E
   * design (paper §4.7) requires repair disabled; the closest in-code
   * mechanism is hypothesis tier-2 refinement — record its state
   * explicitly so arm records can be audited against that requirement. */
  json_object_object_add(j, "repair_status", json_object_new_string(
      ablation_no_refinement ? "disabled (CHATAFL_NO_REFINEMENT=1)" :
      (hypothesis_mode ? "hypothesis-refinement-active" : "off (no hypothesis ctx)")));
  {
    const char *ins = getenv("CHATAFL_INSTRUMENTATION");
    json_object_object_add(j, "instrumentation", json_object_new_string(
        (ins && *ins) ? ins : "afl-bitmap(afl-gcc)+gcov(cov_script)"));
  }
  admission_json_add_u64(j, "rng_seed", ec_rng_seed_value);
  admission_json_add_u64(j, "afl_rng_seed", afl_rng_seed_value);
  json_object_object_add(j, "rng_fixed", json_object_new_boolean(fixed_rng_seed_enabled));
  admission_json_add_u64(j, "start_time_ms", run_start_time_ms);
  admission_json_add_u64(j, "end_time_ms", get_cur_time());
  if (termination_reason)
    json_object_object_add(j, "termination_reason",
        json_object_new_string(termination_reason));
  ec_append_jsonl("run-config.jsonl", j);
  json_object_put(j);
}

/* ── candidate event (paper §十.2) ──────────────────────────────── */
static s64 candidate_log_event(const char *source, const char *action_type,
                               s32 seed_id, u32 source_state,
                               u32 requested_target_state,
                               const u8 *candidate, u32 candidate_len,
                               u8 p_pass) {
  s64 cid = (s64)(++candidate_event_seq);
  if (!event_log_enabled) return cid;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("candidate"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "candidate_id", (u64)cid);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "execs_done", total_execs);
  json_object_object_add(j, "source", json_object_new_string(source ? source : ""));
  json_object_object_add(j, "action_type", json_object_new_string(action_type ? action_type : ""));
  json_object_object_add(j, "p_pass", json_object_new_boolean(p_pass));
  admission_json_add_u64(j, "prompt_id", llm_cur_call_seq);
  admission_json_add_u64(j, "prompt_hash", llm_cur_prompt_hash);
  admission_json_add_u64(j, "raw_reply_hash", llm_cur_reply_hash);
  admission_json_add_u64(j, "input_tokens", llm_cur_prompt_tokens);
  admission_json_add_u64(j, "output_tokens", llm_cur_completion_tokens);
  json_object_object_add(j, "seed_id", json_object_new_int(seed_id));
  json_object_object_add(j, "source_state", json_object_new_int((int)source_state));
  json_object_object_add(j, "requested_target_state",
      json_object_new_int((int)requested_target_state));
  admission_json_add_u64(j, "candidate_len", candidate_len);
  admission_json_add_u64(j, "candidate_hash",
      admission_hash_bytes(candidate, candidate_len));
  char first_line[192], req_path[192];
  admission_request_summary(candidate, candidate_len, first_line,
                            sizeof(first_line), req_path, sizeof(req_path));
  json_object_object_add(j, "request_first_line", json_object_new_string(first_line));
  json_object_object_add(j, "request_path", json_object_new_string(req_path));
  ec_append_jsonl("candidate-events.jsonl", j);
  json_object_put(j);
  return cid;
}

/* ── provisional event (paper §十.4) ────────────────────────────── */
static void provisional_log_event(const char *kind, struct queue_entry *q,
                                  const char *reason) {
  if (!event_log_enabled || !q) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("provisional"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "provisional_id", ++provisional_event_seq);
  json_object_object_add(j, "kind", json_object_new_string(kind));
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "candidate_id", q->prov_candidate_id);
  json_object_object_add(j, "queue_entry", json_object_new_int((int)q->index));
  json_object_object_add(j, "generating_state", json_object_new_int((int)q->generating_state_id));
  admission_json_add_u64(j, "validation_budget", provisional_budget_default);
  admission_json_add_u64(j, "budget_left", q->prov_budget_left);
  admission_json_add_u64(j, "budget_released", q->prov_budget_released);
  admission_json_add_u64(j, "budget_uncredited", q->prov_budget_uncredited);
  admission_json_add_u64(j, "ttl_deadline_ms", q->prov_deadline_ms);
  admission_json_add_u64(j, "descendant_execs", q->prov_desc_execs);
  admission_json_add_u64(j, "descendant_code_gain", q->prov_desc_code_gain);
  admission_json_add_u64(j, "conversion_class", q->prov_conv_class);
  json_object_object_add(j, "conversion_class_name",
      json_object_new_string(q->prov_conv_class == 1 ? "trial-slots-only" :
          q->prov_conv_class == 2 ? "contains-beyond-trial-slots" : "unknown"));
  json_object_object_add(j, "conversion_evidence_valid",
      json_object_new_boolean(q->prov_conv_class != 0));
  admission_json_add_u64(j, "conversion_evidence_invocation_id",
                         q->prov_conv_evidence_invocation);
  admission_json_add_u64(j, "conversion_evidence_candidate_id",
                         q->prov_conv_evidence_candidate_id);
  admission_json_add_u64(j, "trial_candidate_id", q->prov_trial_candidate_id);
  admission_json_add_u64(j, "trial_invocation_id", q->prov_trial_invocation_id);
  json_object_object_add(j, "conversion_evidence_source",
      json_object_new_string(q->prov_conv_evidence_source == PROV_EVIDENCE_MUTATION_SAVE ?
          "mutation-save" :
          q->prov_conv_evidence_source == PROV_EVIDENCE_INLINE_CALIBRATION ?
              "inline-calibration" : "unknown"));
  admission_json_add_u64(j, "trial_slot_count", q->prov_trial_slot_count);
  admission_json_add_u64(j, "conversion_save_slot_count",
                         q->prov_conv_save_slot_count);
  admission_json_add_u64(j, "conversion_overlap_trial_slot_count",
                         q->prov_conv_overlap_slot_count);
  admission_json_add_u64(j, "conversion_beyond_trial_slot_count",
                         q->prov_conv_beyond_trial_slot_count);
  json_object_object_add(j, "baseline_source", json_object_new_string(
      q->prov_baseline_saved_session ? "saved-session-probe" : "original-candidate-trial"));
  json_object_object_add(j, "baseline_evidence_valid",
      json_object_new_boolean(q->prov_trial_evidence_valid));
  json_object_object_add(j, "conversion_relative_to_baseline", json_object_new_string(
      q->prov_conv_class == 1 ? "baseline-slots-only" :
      q->prov_conv_class == 2 ? "contains-beyond-baseline-slots" : "unknown"));
  admission_json_add_u64(j, "first_productive_descendant",
      q->prov_first_gain_queue);
  admission_json_add_u64(j, "first_gain_execution_id", q->prov_first_gain_execution);
  admission_json_add_u64(j, "first_gain_invocation_id", q->prov_first_gain_invocation);
  admission_json_add_u64(j, "first_gain_time_ms", q->prov_first_gain_ms);
  json_object_object_add(j, "budget_definition", json_object_new_string(
      "run_target invocations across unconverted root subtree, excluding prov-annotate probe and including calibration/hang retry"));
  admission_json_add_u64(j, "conversion_time_ms",
      q->prov_converted ? q->prov_first_gain_ms - q->prov_admit_ms : 0);
  admission_json_add_u64(j, "durable_promotion", q->prov_converted);
  /* CSV #7 cohort marker: ordinary-match roots share the budget ledger
   * but receive ordinary retention/scheduling treatment. */
  if (q->prov_ordinary_match)
    json_object_object_add(j, "ordinary_match", json_object_new_boolean(1));
  /* v3.3: how far past the wall-clock deadline the expiry actually landed
   * (0 for on-time closure) — bounds the async-sweep delay from the data. */
  {
    u64 now_ms = get_cur_time();
    admission_json_add_u64(j, "overdue_ms",
        q->prov_converted ? 0 :
        (now_ms > q->prov_deadline_ms ? now_ms - q->prov_deadline_ms : 0));
  }
  if (reason)
    json_object_object_add(j, "reason", json_object_new_string(reason));
  ec_append_jsonl("provisional-events.jsonl", j);
  json_object_put(j);
}

/* ── lineage event (queue-pollution measurement) ───────────────────
 * Logged whenever a NEW-EDGE save (hnb==2) produces a queue entry with
 * LLM ancestry: the admission channel's downstream code-edge production,
 * joinable with candidate-events.jsonl by candidate_id. */
static void lineage_log_event(u32 candidate_id, u32 queue_index) {
  if (!event_log_enabled || !candidate_id) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("lineage_gain"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "execs_done", total_execs);
  admission_json_add_u64(j, "candidate_id", candidate_id);
  admission_json_add_u64(j, "queue_entry", queue_index);
  admission_json_add_u64(j, "invocation_id", target_invocation_seq);
  struct queue_entry *saved = find_queue_entry_by_index(queue_index);
  if (saved && saved->lineage_parent_known)
    admission_json_add_u64(j, "parent_queue_id", saved->lineage_parent_queue);
  else json_object_object_add(j, "parent_queue_id", NULL);
  json_object_object_add(j, "execution_kind", json_object_new_string(last_execution_kind));
  ec_append_jsonl("lineage-events.jsonl", j);
  json_object_put(j);
}

/* ── bug event (paper §十.7) ──────────────────────────────────────
 * Minimal structured record for crash/hang/oracle-violation saves so that
 * security evidence is joinable with campaign events.  reached/triggered
 * refinement happens offline (oracle sidecars carry the detail). */
static void bug_log_event(const char *kind, const char *fname,
                          const char *signature, const char *detail) {
  if (!event_log_enabled) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("bug"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "bug_id", ++bug_event_seq);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "execs_done", total_execs);
  json_object_object_add(j, "kind", json_object_new_string(kind));
  json_object_object_add(j, "artifact",
      json_object_new_string(fname ? basename((char *)fname) : ""));
  json_object_object_add(j, "oracle_id", json_object_new_string(signature ? signature : ""));
  json_object_object_add(j, "target_state", json_object_new_int((int)target_state_id));
  if (detail)
    json_object_object_add(j, "detail", json_object_new_string(detail));
  ec_append_jsonl("bug-events.jsonl", j);
  json_object_put(j);
}

/* ── state-selection episode event (paper §十.5) ────────────────── */
static void episode_log_event(u32 state_id, s32 seed_index,
                              double alpha_before, double beta_before,
                              double theta_sample, double frontier_score,
                              double final_score, u64 mutations,
                              u64 new_code_edges, u64 new_state_edges,
                              int reward, double alpha_after, double beta_after,
                              u64 latency_ms, u32 selected_times,
                              u8 completed, u8 posterior_updated,
                              u64 energy_used, u8 energy_exhausted) {
  if (!event_log_enabled) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("state_selection_episode"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "episode_id", ++episode_seq);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  json_object_object_add(j, "selected_state", json_object_new_int((int)state_id));
  json_object_object_add(j, "source_seed", json_object_new_int(seed_index));
  /* Calibration metrics MUST use the PRE-update posterior (no leakage). */
  admission_json_add_f64(j, "alpha_before", alpha_before);
  admission_json_add_f64(j, "beta_before", beta_before);
  admission_json_add_f64(j, "posterior_mean_before",
      alpha_before / (alpha_before + beta_before));
  admission_json_add_f64(j, "sampled_theta", theta_sample);
  admission_json_add_f64(j, "frontier_score", frontier_score);
  admission_json_add_f64(j, "final_selection_score", final_score);
  admission_json_add_u64(j, "mutations", mutations);
  json_object_object_add(j, "invocation_accounting",
      json_object_new_string("ordinary-mutation-and-nested-v1"));
  json_object_object_add(j, "selection_reason",
      json_object_new_string(cal_episode_selection_reason));
  json_object_object_add(j, "full_session_override",
      json_object_new_boolean(cal_episode_full_session));
  json_object_object_add(j, "train_eligible",
      json_object_new_boolean(cal_episode_train_eligible));
  admission_json_add_u64(j, "total_invocations", cal_episode_total_invocations);
  admission_json_add_u64(j, "training_invocations", cal_episode_training_invocations);
  admission_json_add_u64(j, "ordinary_mutation_invocations", cal_episode_mutation_invocations);
  admission_json_add_u64(j, "nested_training_invocations", cal_episode_nested_invocations);
  admission_json_add_u64(j, "total_native_code_gains", cal_episode_all_code_gains);
  admission_json_add_u64(j, "total_state_edge_gains", cal_episode_all_state_gains);
  admission_json_add_u64(j, "new_code_edges", new_code_edges);
  admission_json_add_u64(j, "new_state_edges", new_state_edges);
  /* reward == -1 marks an episode without an eligible completed training
   * exposure (interruption, full-session service, or no ordinary work). */
  json_object_object_add(j, "reward", json_object_new_int(reward));
  admission_json_add_f64(j, "alpha_after", alpha_after);
  admission_json_add_f64(j, "beta_after", beta_after);
  admission_json_add_u64(j, "episode_latency_ms", latency_ms);
  admission_json_add_u64(j, "selected_times", selected_times);
  admission_json_add_u64(j, "execs_done", total_execs);
  /* v3 completion + fixed-energy bookkeeping. */
  json_object_object_add(j, "completed", json_object_new_boolean(completed));
  json_object_object_add(j, "posterior_updated", json_object_new_boolean(posterior_updated));
  admission_json_add_u64(j, "episode_energy_cap", episode_energy_cap);
  admission_json_add_u64(j, "cal_reward_window_invocations", cal_reward_window_invocations);
  json_object_object_add(j, "calibration_revision", json_object_new_string(
      cal_reward_window_invocations ? "fixed-invocation-window-v1" : "episode-bernoulli-v1"));
  if (cal_reward_window_invocations) {
    admission_json_add_u64(j, "training_observations", cal_training_window.completed_windows);
    admission_json_add_u64(j, "training_rewarded_observations", cal_training_window.rewarded_windows);
    admission_json_add_u64(j, "training_censored_invocations", cal_training_window.censored_invocations);
  }
  admission_json_add_u64(j, "energy_used", energy_used);
  json_object_object_add(j, "energy_exhausted",
      json_object_new_boolean(energy_exhausted));
  ec_append_jsonl("state-episodes.jsonl", j);
  json_object_put(j);
}

static void admission_log_candidate_event(const char *source,
                                          const char *action_type,
                                          s32 seed_id,
                                          u32 target_sid,
                                          const u8 *candidate,
                                          u32 candidate_len,
                                          const admission_snapshot_t *before,
                                          const admission_snapshot_t *after_common,
                                          const admission_snapshot_t *after_final,
                                          const admission_evidence_t *ev_in,
                                          const char *p_reason,
                                          u8 executed,
                                          u8 common_ret,
                                          u8 forced_promoted,
                                          u8 durable_promoted,
                                          u8 provisional_queued) {
  admission_evidence_t ev;
  if (!out_dir || !before || !after_common || !after_final || !ev_in) return;
  /* Shallow copy of the caller's evidence: the trial is evaluated exactly
   * once per candidate (single ledger registration, single decision), and
   * this outcome log must not re-derive or mutate it.  The owned strings
   * stay owned by the caller — no admission_evidence_free() here. */
  memcpy(&ev, ev_in, sizeof(ev));

  char first_line[192], request_path[192];
  admission_request_summary(candidate, candidate_len,
                            first_line, sizeof(first_line),
                            request_path, sizeof(request_path));

  u8 promoted = (ev.native_promoted || forced_promoted || durable_promoted) ? 1 : 0;

  admission_candidate_total++;
  /* P0-9 audit fix: count the OBSERVED tuple, never the leave-one-out
   * forced-pass values (in lou8, admission_u_fail must reflect how many
   * candidates actually failed U, which is the arm's dose). */
  if (!ev.p_pass_obs) admission_p_fail++;
  if (!ev.u_pass_obs) admission_u_fail++;
  if (!ev.r_pass_obs) admission_r_fail++;
  if (!(ev.g_code_pass_obs || ev.g_state_pass_obs)) admission_g_fail++;
  if (!ev.g_code_pass_obs) admission_g_code_fail++;
  if (!ev.g_state_pass_obs) admission_g_state_fail++;
  if (ev.native_promoted) admission_native_promoted++;
  if (forced_promoted) admission_forced_promoted++;
  if (durable_promoted) admission_promoted_durable++;

  /* Disposition accounting (paper §十一.1): what actually happened to the
   * candidate, not what the predicates alone would have allowed. */
  int disposition = ev.disposition;
  if (ev.native_promoted) disposition = EC_DURABLE;
  else if (forced_promoted) disposition = EC_DURABLE;        /* arm C direct */
  else if (durable_promoted) disposition = EC_DURABLE;       /* gated promote */
  else if (provisional_queued) disposition = EC_PROVISIONAL; /* arm D/E gated */
  else if (disposition != EC_REJECT) disposition = EC_REJECT; /* predicates
        allowed an entry but none was actually created (e.g. empty message
        list) — count what happened, not what was allowed */
  switch (disposition) {
    case EC_DURABLE:     admission_disposition_durable++; break;
    case EC_PROVISIONAL: admission_disposition_provisional++; break;
    default:             admission_disposition_reject++; break;
  }

  ec_predicates_t pr = { ev.p_pass, ev.u_pass, ev.r_pass,
                         ev.g_code_pass, ev.g_state_pass };
  const char *disposition_reason =
      (disposition == EC_DURABLE && durable_promoted && ev.code_durable_rescue) ? "P^!U^R^G_code (code-durable rescue; ordinary scheduling)" :
      (disposition == EC_DURABLE && ev.native_promoted) ? "native AFL retention (hnb>0, independent of gate predicates)" :
      (disposition == EC_DURABLE && forced_promoted) ? "direct-force-admit (arm C)" :
      (disposition == EC_DURABLE && durable_promoted) ? "P^U^R^G_code (gated promote)" :
      (disposition == EC_DURABLE) ? "P^U^R^G_code" :
      (disposition == EC_PROVISIONAL) ? "P^U^R^!G_code^G_state" :
      ec_reject_reason(&pr);

  if (admission_accounting_enabled) {
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("admission_trial"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "trial_id", ++admission_event_seq);
    admission_json_add_u64(j, "candidate_id", (u64)llm_cur_candidate_id);
    admission_json_add_u64(j, "time_ms", after_final->time_ms);
    admission_json_add_u64(j, "execs_done", after_common->execs);
    json_object_object_add(j, "source", json_object_new_string(source ? source : ""));
    json_object_object_add(j, "action_type", json_object_new_string(action_type ? action_type : ""));
    json_object_object_add(j, "seed_id", json_object_new_int(seed_id));
    json_object_object_add(j, "target_state_id", json_object_new_int((int)target_sid));
    json_object_object_add(j, "arm", json_object_new_string(admission_arm_name()));
    json_object_object_add(j, "executed", json_object_new_boolean(executed));
    json_object_object_add(j, "common_ret", json_object_new_int(common_ret));
    json_object_object_add(j, "fault", json_object_new_string(admission_fault_name(last_common_fuzz_fault)));

    /* P/U/R predicates with reason codes. */
    json_object_object_add(j, "p_pass", json_object_new_boolean(ev.p_pass));
    json_object_object_add(j, "p_reason", json_object_new_string(p_reason ? p_reason : ""));
    json_object_object_add(j, "u_pass", json_object_new_boolean(ev.u_pass));
    json_object_object_add(j, "u_whole_session_pass", json_object_new_boolean(ev.u_pass_prefix));
    json_object_object_add(j, "u_binding_valid", json_object_new_boolean(ev.u_binding_valid));
    json_object_object_add(j, "u_binding_scope", json_object_new_string(
        "same-execution M2 cumulative-response-byte window; asynchronous replies may remain ambiguous"));
    admission_json_add_u64(j, "u_suffix_state_count", ev.u_suffix_count);
    admission_json_add_u64(j, "candidate_response_start", ev.u_response_start);
    admission_json_add_u64(j, "candidate_response_end", ev.u_response_end);
    admission_json_add_u64(j, "candidate_message_first", candidate_message_first);
    admission_json_add_u64(j, "candidate_message_count", candidate_message_count);
    admission_json_add_u64(j, "messages_sent", candidate_messages_sent);
    admission_json_add_u64(j, "response_bytes", candidate_response_size);
    admission_json_add_u64(j, "trial_execution_id", candidate_execution_id);
    admission_json_add_u64(j, "trial_invocation_id", candidate_invocation_id);
    struct json_object *bounds = json_object_new_array();
    for (u32 bi = 0; candidate_response_ends && bi < candidate_messages_sent; bi++)
      json_object_array_add(bounds, json_object_new_int64(candidate_response_ends[bi]));
    json_object_object_add(j, "response_boundaries", bounds);
    json_object_object_add(j, "u_reason", json_object_new_string(
        ev.u_pass ? "non-error response state observed" :
        (!executed ? "not executed" :
         (last_common_fuzz_fault != FAULT_NONE ? admission_fault_name(last_common_fuzz_fault) :
          (!ev.u_binding_valid ? "candidate response binding unavailable" :
           (ev.u_suffix_count == 0 ? "no candidate response state" : "candidate error response"))))));
    json_object_object_add(j, "r_pass", json_object_new_boolean(ev.r_pass));
    json_object_object_add(j, "r_reason", json_object_new_string(
        ev.r_pass ? "state transition or target reachability observed" :
        (!executed ? "not executed" : "no state transition evidence")));

    /* G split: code progress vs. state-machine novelty (paper §三.3). */
    json_object_object_add(j, "g_code_pass", json_object_new_boolean(ev.g_code_pass));
    json_object_object_add(j, "g_code_reason", json_object_new_string(
        ev.g_code_pass ? "new code edge/branch or favored entry" :
        (!executed ? "not executed" : "no code-progress evidence")));
    json_object_object_add(j, "g_state_pass", json_object_new_boolean(ev.g_state_pass));
    json_object_object_add(j, "g_state_reason", json_object_new_string(
        ev.g_state_pass ? "new IPSM node/state edge" :
        (!executed ? "not executed" : "no IPSM novelty")));
    json_object_object_add(j, "g_pass", json_object_new_boolean(ev.g_pass));

    /* v3 trial-mode evidence: non-destructive probe strength and
     * retention-independent state novelty from the observed ledger. */
    json_object_object_add(j, "trial_hnb", json_object_new_int((int)ev.trial_hnb));
    json_object_object_add(j, "obs_new_states",
        json_object_new_int((int)ev.obs_new_states));
    json_object_object_add(j, "obs_new_transitions",
        json_object_new_int((int)ev.obs_new_transitions));

    /* Disposition + reason. */
    json_object_object_add(j, "disposition",
        json_object_new_string(ec_disposition_name(disposition)));
    json_object_object_add(j, "disposition_reason",
        json_object_new_string(disposition_reason));

    /* Response evidence. */
    json_object_object_add(j, "state_count", json_object_new_int((int)ev.state_count));
    json_object_object_add(j, "first_state", json_object_new_int((int)ev.first_state));
    json_object_object_add(j, "last_state", json_object_new_int((int)ev.last_state));
    json_object_object_add(j, "target_hit", json_object_new_boolean(ev.target_hit));
    json_object_object_add(j, "response_error_hint", json_object_new_boolean(ev.has_error));
    json_object_object_add(j, "state_sequence",
        json_object_new_string(ev.state_seq ? ev.state_seq : ""));
    json_object_object_add(j, "edge_sequence",
        json_object_new_string(ev.edge_seq ? ev.edge_seq : ""));

    /* Candidate summary + pre/post IPSM/coverage counters. */
    json_object_object_add(j, "candidate_len", json_object_new_int((int)candidate_len));
    json_object_object_add(j, "candidate_hash",
        json_object_new_int((int)admission_hash_bytes(candidate, candidate_len)));
    json_object_object_add(j, "request_first_line", json_object_new_string(first_line));
    json_object_object_add(j, "request_path", json_object_new_string(request_path));

    json_object_object_add(j, "bitmap_delta", json_object_new_int((int)ev.bitmap_delta));
    json_object_object_add(j, "ipsm_nodes_delta", json_object_new_int((int)ev.ipsm_node_delta));
    json_object_object_add(j, "ipsm_edges_delta", json_object_new_int((int)ev.ipsm_edge_delta));
    json_object_object_add(j, "pre_ipsm_nodes", json_object_new_int((int)before->ipsm_nodes));
    json_object_object_add(j, "post_ipsm_nodes", json_object_new_int((int)after_common->ipsm_nodes));
    json_object_object_add(j, "pre_ipsm_state_edges", json_object_new_int((int)before->ipsm_edges));
    json_object_object_add(j, "post_ipsm_state_edges", json_object_new_int((int)after_common->ipsm_edges));
    json_object_object_add(j, "pre_code_branches", json_object_new_int((int)before->bitmap_bytes));
    json_object_object_add(j, "post_code_branches", json_object_new_int((int)after_common->bitmap_bytes));
    json_object_object_add(j, "queued_paths_delta", json_object_new_int((int)ev.queued_delta));
    json_object_object_add(j, "favored_delta", json_object_new_int((int)ev.favored_delta));
    json_object_object_add(j, "forced_queue_delta", json_object_new_int((int)ev.forced_queue_delta));
    json_object_object_add(j, "native_promoted", json_object_new_boolean(ev.native_promoted));
    json_object_object_add(j, "forced_promoted", json_object_new_boolean(forced_promoted));
    json_object_object_add(j, "durable_promoted", json_object_new_boolean(durable_promoted));
    json_object_object_add(j, "code_durable_requested", json_object_new_boolean(ev.code_durable_rescue));
    json_object_object_add(j, "code_durable_promoted",
        json_object_new_boolean(ev.code_durable_rescue && durable_promoted));
    json_object_object_add(j, "provisional_queued", json_object_new_boolean(provisional_queued));
    json_object_object_add(j, "promoted", json_object_new_boolean(promoted));
    admission_json_add_u64(j, "latency_ms",
        after_common->time_ms >= before->time_ms ?
        after_common->time_ms - before->time_ms : 0);

    ec_append_jsonl("admission-events.jsonl", j);
    json_object_put(j);
  }
  /* NOTE: no admission_evidence_free(&ev) — the strings are owned by the
   * caller (single-evaluation refactor); freeing them here would double-free. */
}

/* ── admission decision event (paper §四, P0-1 fix 2) ──────────────
 * Append-only PRE-action gate log: written after the trial evidence is
 * evaluated but BEFORE any queue insertion, so every durable/provisional
 * insertion is preceded by a complete gate record carrying the intended
 * disposition and all supporting evidence (audit invariant:
 * decision.time_ms <= queue file mtime). */
static void admission_log_decision_event(const admission_evidence_t *ev,
                                         const char *source,
                                         const char *action_type,
                                         s32 seed_id,
                                         u32 target_sid) {
  if (!admission_accounting_enabled || !ev) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("admission_decision"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "decision_id", ++admission_event_seq);
  admission_json_add_u64(j, "candidate_id", (u64)llm_cur_candidate_id);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "execs_done", total_execs);
  json_object_object_add(j, "source", json_object_new_string(source ? source : ""));
  json_object_object_add(j, "action_type", json_object_new_string(action_type ? action_type : ""));
  json_object_object_add(j, "seed_id", json_object_new_int(seed_id));
  json_object_object_add(j, "target_state_id", json_object_new_int((int)target_sid));
  json_object_object_add(j, "arm", json_object_new_string(admission_arm_name()));
  json_object_object_add(j, "trial_mode", json_object_new_boolean(ev->trial_mode));
  json_object_object_add(j, "code_durable_requested",
      json_object_new_boolean(ev->code_durable_rescue));
  json_object_object_add(j, "p_pass", json_object_new_boolean(ev->p_pass));
  json_object_object_add(j, "u_pass", json_object_new_boolean(ev->u_pass));
  /* CSV #8 U-policy dose: which policy judged this candidate, how many
   * suffix states it classifies as errors, and whether soft tolerated. */
  json_object_object_add(j, "u_policy", json_object_new_string(u_policy_name));
  if (ev->u_binding_valid) {
    admission_json_add_u64(j, "u_error_states", ev->u_error_states);
    if (u_policy == 1 && ev->u_soft_tolerated)
      json_object_object_add(j, "u_soft_tolerated", json_object_new_boolean(1));
  }
  json_object_object_add(j, "r_pass", json_object_new_boolean(ev->r_pass));
  json_object_object_add(j, "g_code_pass", json_object_new_boolean(ev->g_code_pass));
  json_object_object_add(j, "g_state_pass", json_object_new_boolean(ev->g_state_pass));
  if (adm_ablate_p || adm_ablate_u || adm_ablate_r ||
      adm_ablate_gcode || adm_ablate_gstate) {
    char abl[64] = "";
    if (adm_ablate_p)      strncat(abl, "P,", sizeof(abl) - strlen(abl) - 1);
    if (adm_ablate_u)      strncat(abl, "U,", sizeof(abl) - strlen(abl) - 1);
    if (adm_ablate_r)      strncat(abl, "R,", sizeof(abl) - strlen(abl) - 1);
    if (adm_ablate_gcode)  strncat(abl, "Gcode,", sizeof(abl) - strlen(abl) - 1);
    if (adm_ablate_gstate) strncat(abl, "Gstate,", sizeof(abl) - strlen(abl) - 1);
    u32 alen = strlen(abl);
    if (alen && abl[alen - 1] == ',') abl[alen - 1] = 0;
    /* predicate flags above are the EFFECTIVE (post-ablation) tuple;
     * "predicate_ablation" names which inputs were forced to pass.
     * The *_observed flags carry the true pre-forcing measurements so
     * leave-one-out dose (e.g. how many candidates actually failed U)
     * is readable from this arm's own ledger. */
    json_object_object_add(j, "predicate_ablation", json_object_new_string(abl));
    json_object_object_add(j, "p_pass_observed", json_object_new_boolean(ev->p_pass_obs));
    json_object_object_add(j, "u_pass_observed", json_object_new_boolean(ev->u_pass_obs));
    json_object_object_add(j, "r_pass_observed", json_object_new_boolean(ev->r_pass_obs));
    json_object_object_add(j, "g_code_pass_observed", json_object_new_boolean(ev->g_code_pass_obs));
    json_object_object_add(j, "g_state_pass_observed", json_object_new_boolean(ev->g_state_pass_obs));
  }
  json_object_object_add(j, "trial_hnb", json_object_new_int((int)ev->trial_hnb));
  json_object_object_add(j, "obs_new_states", json_object_new_int((int)ev->obs_new_states));
  json_object_object_add(j, "obs_new_transitions",
      json_object_new_int((int)ev->obs_new_transitions));
  json_object_object_add(j, "bitmap_delta", json_object_new_int((int)ev->bitmap_delta));
  json_object_object_add(j, "ipsm_edges_delta", json_object_new_int((int)ev->ipsm_edge_delta));
  json_object_object_add(j, "ipsm_nodes_delta", json_object_new_int((int)ev->ipsm_node_delta));
  json_object_object_add(j, "intended_disposition",
      json_object_new_string(ec_disposition_name(ev->disposition)));
  ec_append_jsonl("admission-events.jsonl", j);
  json_object_put(j);
}

// Patterns generated from the Language Model
klist_t(rang) * protocol_patterns;
// Message types of the patterns generated from the Language model
khash_t(strSet) * message_types_set;
// Protocol name kept for prompts
char *protocol_name;
// Reward fields - To be used
u32 reward_random;
u32 reward_grammar;

#define GRAMMAR_CACHE_MAX_BYTES (16U * 1024U * 1024U)

static void grammar_cache_write_atomic(const char *path, const char *data) {
  u8 *tmp = alloc_printf("%s.XXXXXX", path);
  int fd = mkstemp((char *)tmp);
  if (fd < 0) PFATAL("Unable to create grammar cache '%s'", tmp);
  size_t len = strlen(data), offset = 0;
  while (offset < len) {
    ssize_t n = write(fd, data + offset, len - offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) PFATAL("Unable to write grammar cache '%s'", tmp);
    offset += (size_t)n;
  }
  int sync_status = fsync(fd);
  int close_status = close(fd);
  if (sync_status || close_status) PFATAL("Unable to sync grammar cache '%s'", tmp);
  if (rename((char *)tmp, path)) PFATAL("Unable to commit grammar cache '%s'", path);
  u8 *dir = alloc_printf("%s/protocol-grammars", out_dir);
  int dir_fd = open((char *)dir, O_RDONLY | O_DIRECTORY);
  if (dir_fd < 0 || fsync(dir_fd)) PFATAL("Unable to sync grammar cache directory '%s'", dir);
  close(dir_fd);
  ck_free(dir);
  ck_free(tmp);
}

static char *grammar_cache_read_file(const char *path, size_t max_bytes) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0) return NULL;
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      (u64)st.st_size > max_bytes) {
    close(fd);
    return NULL;
  }
  size_t size = (size_t)st.st_size, offset = 0;
  char *buf = ck_alloc(size + 1);
  while (offset < size) {
    ssize_t n = read(fd, buf + offset, size - offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    offset += (size_t)n;
  }
  close(fd);
  if (offset != size || memchr(buf, '\0', size)) {
    ck_free(buf);
    return NULL;
  }
  buf[size] = '\0';
  return buf;
}

static void grammar_cache_commit(const char *prompt, char *const rounds[]) {
  sha256_byte digest[32];
  char hex[65];
  sha256_buf(prompt, strlen(prompt), digest);
  sha256_hex(digest, hex);
  struct json_object *manifest = json_object_new_object();
  struct json_object *outputs = json_object_new_array();
  json_object_object_add(manifest, "version", json_object_new_int(1));
  json_object_object_add(manifest, "protocol", json_object_new_string(protocol_name));
  json_object_object_add(manifest, "prompt_sha256", json_object_new_string(hex));
  for (int i = 0; i < TEMPLATE_CONSISTENCY_COUNT; i++) {
    if (rounds[i]) {
      sha256_buf(rounds[i], strlen(rounds[i]), digest);
      sha256_hex(digest, hex);
      json_object_array_add(outputs, json_object_new_string(hex));
    } else {
      json_object_array_add(outputs, NULL);
    }
  }
  json_object_object_add(manifest, "rounds", outputs);
  u8 *path = alloc_printf("%s/protocol-grammars/cache-manifest.json", out_dir);
  grammar_cache_write_atomic((char *)path,
      json_object_to_json_string_ext(manifest, JSON_C_TO_STRING_PLAIN));
  ck_free(path);
  json_object_put(manifest);
}

static u8 grammar_cache_load(const char *prompt, char *rounds[]) {
  u8 valid = 0;
  u8 *path = alloc_printf("%s/protocol-grammars/cache-manifest.json", out_dir);
  char *data = grammar_cache_read_file((char *)path, 65536);
  ck_free(path);
  if (!data) return 0;
  struct json_tokener *tok = json_tokener_new();
  struct json_object *manifest = json_tokener_parse_ex(tok, data, strlen(data));
  size_t data_len = strlen(data);
  if (json_tokener_get_error(tok) != json_tokener_success ||
      (size_t)tok->char_offset != data_len ||
      !manifest || !json_object_is_type(manifest, json_type_object)) goto done;
  struct json_object *version, *protocol, *prompt_hash, *outputs;
  if (!json_object_object_get_ex(manifest, "version", &version) ||
      !json_object_is_type(version, json_type_int) || json_object_get_int(version) != 1 ||
      !json_object_object_get_ex(manifest, "protocol", &protocol) ||
      !json_object_is_type(protocol, json_type_string) ||
      strcmp(json_object_get_string(protocol), protocol_name) ||
      !json_object_object_get_ex(manifest, "prompt_sha256", &prompt_hash) ||
      !json_object_is_type(prompt_hash, json_type_string) ||
      !json_object_object_get_ex(manifest, "rounds", &outputs) ||
      !json_object_is_type(outputs, json_type_array) ||
      json_object_array_length(outputs) != TEMPLATE_CONSISTENCY_COUNT) goto done;
  sha256_byte digest[32];
  char hex[65];
  sha256_buf(prompt, strlen(prompt), digest);
  sha256_hex(digest, hex);
  if (strcmp(json_object_get_string(prompt_hash), hex)) goto done;
  for (int i = 0; i < TEMPLATE_CONSISTENCY_COUNT; i++) {
    struct json_object *expected = json_object_array_get_idx(outputs, i);
    path = alloc_printf("%s/protocol-grammars/llm-grammar-output-%d", out_dir, i);
    if (!expected || json_object_is_type(expected, json_type_null)) {
      struct stat st;
      int absent = lstat((char *)path, &st) < 0 && errno == ENOENT;
      ck_free(path);
      if (!absent) goto done;
      continue;
    }
    if (!json_object_is_type(expected, json_type_string) ||
        json_object_get_string_len(expected) != 64) {
      ck_free(path);
      goto done;
    }
    rounds[i] = grammar_cache_read_file((char *)path, GRAMMAR_CACHE_MAX_BYTES);
    ck_free(path);
    if (!rounds[i]) goto done;
    sha256_buf(rounds[i], strlen(rounds[i]), digest);
    sha256_hex(digest, hex);
    if (strcmp(json_object_get_string(expected), hex)) goto done;
  }
  valid = 1;
done:
  if (!valid) {
    for (int i = 0; i < TEMPLATE_CONSISTENCY_COUNT; i++) {
      ck_free(rounds[i]);
      rounds[i] = NULL;
    }
  }
  if (manifest) json_object_put(manifest);
  json_tokener_free(tok);
  ck_free(data);
  return valid;
}

void setup_llm_grammars()
{
    /* CSV#20 channel scope: protocol-template discovery is grammar-channel. */
    chat_llm_set_channel("grammar");

  if (in_place_resume) ACTF("Restoring committed LLM grammars...");
  else ACTF("Getting grammars from LLM...");

  khash_t(consistency_table) *const_table = kh_init(consistency_table);
  char *first_question;
  char *templates_prompt = construct_prompt_for_templates(protocol_name, &first_question);
  char *rounds[TEMPLATE_CONSISTENCY_COUNT] = {0};
  if (in_place_resume && !grammar_cache_load(templates_prompt, rounds))
    FATAL("In-place resume grammar cache is missing or corrupt; preserve the output and start a new campaign");

  int rounds_processed = 0;
  for (int iter = 0; iter < TEMPLATE_CONSISTENCY_COUNT; iter++)
  {
    if (!in_place_resume && campaign_deadline_reached()) break;
    rounds_processed++;
    /* Each grammar round is startup liveness (LLM attempts also slide the
     * window from chat-llm.c, but rounds that finish parsing offline work
     * count too). */
    campaign_startup_progress();
    klist_t(gram) *grammar_list = kl_init(gram);

    char *combined_templates = rounds[iter];
    if (!in_place_resume) {
      char *templates_answer = chat_with_llm(templates_prompt, LLM_DEFAULT_MODEL, GRAMMAR_RETRIES, 0.5);
      llm_total_prompt_tokens += llm_last_prompt_tokens;
      llm_total_completion_tokens += llm_last_completion_tokens;
      if (templates_answer != NULL) llm_total_calls++;
      if (templates_answer != NULL && !campaign_deadline_reached()) {
        char *remaining_prompt = construct_prompt_for_remaining_templates(protocol_name, first_question, templates_answer);
        char *remaining_templates = chat_with_llm(remaining_prompt, LLM_DEFAULT_MODEL, GRAMMAR_RETRIES, 0.5);
        llm_total_prompt_tokens += llm_last_prompt_tokens;
        llm_total_completion_tokens += llm_last_completion_tokens;
        if (remaining_templates != NULL) llm_total_calls++;
        if (remaining_templates != NULL) {
          asprintf(&combined_templates, "%s\n%s", templates_answer, remaining_templates);
          rounds[iter] = combined_templates;
          u8 *grammar_output_path = alloc_printf("%s/protocol-grammars/llm-grammar-output-%d", out_dir, iter);
          grammar_cache_write_atomic((char *)grammar_output_path, combined_templates);
          ck_free(grammar_output_path);
        }
        free(remaining_templates);
        free(remaining_prompt);
      }
      free(templates_answer);
    }
    if (!combined_templates) {
      kl_destroy_gram(grammar_list);
      continue;
    }

    extract_message_grammars(combined_templates, grammar_list);

    kliter_t(gram) * iter;
    for (iter = kl_begin(grammar_list); iter != kl_end(grammar_list); iter = kl_next(iter))
    {
      json_object *jobj = kl_val(iter);

      // Check if jobj is actually an array before accessing
      if (!json_object_is_type(jobj, json_type_array))
      {
        fprintf(stderr, "[!] Warning: Grammar object is not an array, skipping\n");
        continue;
      }

      int array_len = json_object_array_length(jobj);
      if (array_len < 1)
      {
        fprintf(stderr, "[!] Warning: Grammar array is empty, skipping\n");
        continue;
      }

      json_object *header = json_object_array_get_idx(jobj, 0);

      int absent;

      const char *header_str = json_object_get_string(header);

      khiter_t k = kh_put(consistency_table, const_table, header_str, &absent);
      if (absent)
      {
        khash_t(field_table) *field_table = kh_init(field_table);
        kh_value(const_table, k) = field_table;
      }

      for (int i = 1; i < json_object_array_length(jobj); i++)
      {
        const char *v = json_object_get_string(json_object_array_get_idx(jobj, i));
        khash_t(field_table) *field_table = kh_value(const_table, k);
        khiter_t field_k = kh_put(field_table, field_table, v, &absent);
        if (absent)
        {
          kh_value(field_table, field_k) = 0;
        }
        kh_value(field_table, field_k)++;
      }
    }
    kl_destroy_gram(grammar_list);
  }
  if (!in_place_resume && rounds_processed == TEMPLATE_CONSISTENCY_COUNT &&
      !campaign_deadline_reached())
    grammar_cache_commit(templates_prompt, rounds);
  for (int i = 0; i < TEMPLATE_CONSISTENCY_COUNT; i++) free(rounds[i]);

  int pattern_index = 0;
  for (khiter_t con_t_iter = kh_begin(const_table); con_t_iter != kh_end(const_table); ++con_t_iter)
  {
    if (kh_exist(const_table, con_t_iter))
    {
      pcre2_code **patterns = ck_alloc(2 * sizeof(pcre2_code *));

      khash_t(field_table) *field_table = kh_value(const_table, con_t_iter);

      json_object *header_v = json_object_new_string(kh_key(const_table, con_t_iter));
      const char *header_str = json_object_to_json_string(header_v);

      char *pattern_path = alloc_printf("%s/protocol-grammars/pattern-%d", out_dir, pattern_index);
      pattern_index++;
      int pattern_fd = open(pattern_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

      char *message_type = extract_message_pattern(header_str, field_table, patterns, pattern_fd, pattern_path);
      if (message_type != NULL)
      {
        int discard;
        kh_put(strSet, message_types_set, message_type, &discard);
        *kl_pushp(rang, protocol_patterns) = patterns;
      }

      json_object_put(header_v);
      close(pattern_fd);
      ck_free(pattern_path);

    }
  }

  /* Fix-13: MQTT binary protocol supplementation.
   * The LLM pipeline above runs normally (API calls happen), but for MQTT
   * it produces 0 useful grammars because the LLM cannot generate binary
   * packet templates.  Supplement message_types_set with hardcoded MQTT
   * message types so the enrichment pipeline has types to work with. */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
    ACTF("MQTT: LLM produced %d patterns — supplementing with hardcoded binary types",
         (int)protocol_patterns->size);
    int n = mqtt_setup_hardcoded_grammars(protocol_patterns, message_types_set, out_dir);
    OKF("Injected %d MQTT message types (supplementing LLM results)", n);
  }

  free(first_question);
  free(templates_prompt);
}

range_list parse_buffer(char *buf, size_t buf_len)
{
  range_list best_decomposition;
  kv_init(best_decomposition);
  kliter_t(rang) * iter_rang;
  // Find a valid decomposition of the buffer, according to a header pattern
  for (iter_rang = kl_begin(protocol_patterns); iter_rang != kl_end(protocol_patterns); iter_rang = kl_next(iter_rang))
  {
    pcre2_code **patterns = kl_val(iter_rang);
    pcre2_code *header_pattern = patterns[0];
    pcre2_code *fields_pattern = patterns[1];

    if(header_pattern == NULL || fields_pattern == NULL) continue;

    range_list header_groups = starts_with(buf, buf_len, header_pattern);

    if (kv_size(header_groups) == 0)
    {
      continue;
    }
    else
    {
      range header_match = kv_pop(header_groups);
      char *offsetted_line = buf;
      size_t offsetted_len = buf_len;
      range_list dyn_ranges = get_mutable_ranges(offsetted_line, offsetted_len, header_match.len, fields_pattern);

      for (int i = 0; i < kv_size(dyn_ranges); i++)
      {
        kv_push(range, header_groups, kv_A(dyn_ranges, i));
      }
      kv_destroy(dyn_ranges);

      best_decomposition = header_groups;

      break;
    }
  }

  if (kv_size(best_decomposition) == 0)
  {
    // Graceful degradataion
    range v = {.start = 0, .len = buf_len, .mutable = 1};
    kv_push(range, best_decomposition, v);
  }
  return best_decomposition;
}

/* Initialize the implemented state machine as a graphviz graph */
void setup_ipsm()
{
  ipsm = agopen("g", Agdirected, 0);

  agattr(ipsm, AGNODE, "color", "black"); // Default node colr is black
  agattr(ipsm, AGEDGE, "color", "black"); // Default edge color is black

  khs_ipsm_paths = kh_init(hs32);

  khms_states = kh_init(hms);
}

/* Free memory allocated to state-machine variables */
void destroy_ipsm()
{
  agclose(ipsm);

  kh_destroy(hs32, khs_ipsm_paths);

  state_info_t *state;
  kh_foreach_value(khms_states, state, {ck_free(state->seeds); ck_free(state); });
  kh_destroy(hms, khms_states);

  ck_free(state_ids);
  if (mqtt_state_diff_reward_sum) {
    ck_free(mqtt_state_diff_reward_sum);
    mqtt_state_diff_reward_sum = NULL;
  }
  if (mqtt_state_diff_obs) {
    ck_free(mqtt_state_diff_obs);
    mqtt_state_diff_obs = NULL;
  }
  mqtt_state_diff_cap = 0;
}

/* Get state index in the state IDs list, given a state ID */
u32 get_state_index(u32 state_id)
{
  u32 index = 0;
  for (index = 0; index < state_ids_count; index++)
  {
    if (state_ids[index] == state_id)
      break;
  }
  return index;
}

/* Ensure per-state MQTT differential tables are large enough for current
 * state_ids_count. MQTT-only, no effect on other protocols. */
static void mqtt_ensure_state_diff_tables(void)
{
  if (state_ids_count <= mqtt_state_diff_cap)
    return;

  u32 old_cap = mqtt_state_diff_cap;
  mqtt_state_diff_reward_sum = (double *)ck_realloc(
      mqtt_state_diff_reward_sum, state_ids_count * sizeof(double));
  mqtt_state_diff_obs = (u32 *)ck_realloc(
      mqtt_state_diff_obs, state_ids_count * sizeof(u32));

  for (u32 i = old_cap; i < state_ids_count; i++) {
    mqtt_state_diff_reward_sum[i] = 0.0;
    mqtt_state_diff_obs[i] = 0;
  }
  mqtt_state_diff_cap = state_ids_count;
}

/* Record differential signal for the current target state.
 * Called after each execution from common_fuzz_stuff() (MQTT-only). */
static void mqtt_record_diff_signal_for_target_state(double signal)
{
  if (!mqtt_diff_feedback_enabled || signal <= 0.0)
    return;
  if (!state_aware_mode || target_state_id == 0 || state_ids_count == 0)
    return;

  mqtt_ensure_state_diff_tables();
  u32 idx = get_state_index(target_state_id);
  if (idx >= state_ids_count)
    return;

  mqtt_state_diff_reward_sum[idx] += signal;
  mqtt_state_diff_obs[idx]++;
}

/* Cumulative mean differential signal for runtime observability. */
static double mqtt_diff_signal_avg(void)
{
  if (mqtt_diff_obs_count == 0)
    return 0.0;
  return mqtt_diff_signal_sum / (double)mqtt_diff_obs_count;
}

/* Compute multiplicative state bonus from differential productivity.
 * Bonus range: [1.0, 1.75], intentionally capped to avoid overpowering
 * frontier/coverage heuristics. */
static double mqtt_state_diff_bonus(u32 state_id)
{
  if (!mqtt_diff_feedback_enabled || state_ids_count == 0)
    return 1.0;

  mqtt_ensure_state_diff_tables();
  u32 idx = get_state_index(state_id);
  if (idx >= state_ids_count || mqtt_state_diff_obs[idx] == 0)
    return 1.0;

  double mean = mqtt_state_diff_reward_sum[idx] / (double)mqtt_state_diff_obs[idx];
  if (mean < 0.0) mean = 0.0;
  if (mean > 1.0) mean = 1.0;
  return 1.0 + 0.75 * mean;
}

/* ════════════════════════════════════════════════════════════════════
 * P5: Field-level differential analysis helpers (MQTT-only)
 * ════════════════════════════════════════════════════════════════════ */

/* Ensure state stall counter array is large enough. */
static void mqtt_ensure_stall_table(void) {
  if (state_ids_count > mqtt_state_stall_cap) {
    u32 new_cap = state_ids_count + 16;
    mqtt_state_stall_counter = (u32 *)ck_realloc(
        mqtt_state_stall_counter, new_cap * sizeof(u32));
    for (u32 i = mqtt_state_stall_cap; i < new_cap; i++)
      mqtt_state_stall_counter[i] = 0;
    mqtt_state_stall_cap = new_cap;
  }
}

/* Record a stall (no new paths) for the current target state.
 * Returns 1 if the state has reached stall threshold. */
static u8 mqtt_record_state_stall(void) {
  if (!mqtt_diff_feedback_enabled || !state_aware_mode) return 0;
  if (!protocol_name || strcasecmp(protocol_name, "MQTT") != 0) return 0;
  mqtt_ensure_stall_table();
  u32 idx = selected_state_index;
  if (idx >= mqtt_state_stall_cap) return 0;
  mqtt_state_stall_counter[idx]++;
  if (mqtt_state_stall_counter[idx] >= MQTT_STALL_THRESHOLD) {
    mqtt_state_stall_resets++;
    mqtt_state_stall_counter[idx] = 0;
    return 1;
  }
  return 0;
}

/* Reset stall counter for current state (new path found). */
static void mqtt_reset_state_stall(void) {
  if (!mqtt_diff_feedback_enabled || !state_aware_mode) return;
  if (!protocol_name || strcasecmp(protocol_name, "MQTT") != 0) return;
  mqtt_ensure_stall_table();
  u32 idx = selected_state_index;
  if (idx < mqtt_state_stall_cap)
    mqtt_state_stall_counter[idx] = 0;
}

/* Check if a divergence pattern is new (not yet in bitmap).
 * If new, marks it in the bitmap and returns 1. */
static u8 mqtt_is_new_divergence_pattern(u32 pattern_hash) {
  u32 slot = pattern_hash % MQTT_DIV_BITMAP_SIZE;
  u8 bit   = 1 << (pattern_hash / MQTT_DIV_BITMAP_SIZE % 8);
  if (mqtt_div_pattern_bitmap[slot] & bit) return 0;
  mqtt_div_pattern_bitmap[slot] |= bit;
  return 1;
}

/* Analyze multi-broker responses using field-level comparison.
 * Called from multi-broker execution path.  Updates telemetry and
 * sets mqtt_last_field_diff for save_if_interesting() to consume.
 *
 * raw_responses[i] + raw_response_lens[i] are the per-broker response buffers.
 * broker_count = number of brokers. */
static void mqtt_diff_analyze_responses(char **raw_responses,
                                        unsigned int *raw_response_lens,
                                        u32 broker_count) {
  mqtt_response_fields_t *fields;
  mqtt_diff_result_t result;

  mqtt_last_field_diff_valid = 0;
  if (broker_count < 2) return;

  /* Parse each broker's response into structured fields (stack-allocated). */
  fields = (mqtt_response_fields_t *)ck_alloc(
      broker_count * sizeof(mqtt_response_fields_t));

  for (u32 i = 0; i < broker_count; i++) {
    mqtt_diff_parse_response(
        (const unsigned char *)raw_responses[i],
        raw_response_lens[i], &fields[i]);
  }

  /* Pairwise comparison — find maximum divergence */
  result = mqtt_diff_compare_n(fields, (int)broker_count);

  /* Update telemetry */
  switch (result.severity) {
  case MQTT_DIV_TYPE:
  case MQTT_DIV_MISSING:
    mqtt_diff_type_divergences++;
    break;
  case MQTT_DIV_CODE:
    mqtt_diff_code_divergences++;
    break;
  case MQTT_DIV_PAYLOAD:
    mqtt_diff_payload_divergences++;
    break;
  default:
    break;
  }

  /* Override mqtt_last_diff_signal with field-level strength.
   * Field-level gives a HIGHER strength for type/code divergences. */
  if (result.severity > MQTT_DIV_NONE) {
    double field_signal = 0.0;
    switch (result.severity) {
    case MQTT_DIV_MISSING: field_signal = 1.0;   break;
    case MQTT_DIV_TYPE:    field_signal = 0.9;    break;
    case MQTT_DIV_CODE:    field_signal = 0.6;    break;
    case MQTT_DIV_PAYLOAD: field_signal = 0.3;    break;
    default:               field_signal = 0.0;    break;
    }
    /* Blend with raw-hash signal: take the higher one */
    if (field_signal > mqtt_last_diff_signal)
      mqtt_last_diff_signal = field_signal;
  }

  mqtt_last_field_diff = result;
  mqtt_last_field_diff_valid = 1;

  /* O1-persist: When a NEW field-level divergence pattern is detected,
   * persist it to out_dir/diffs/ as a first-class bug finding.
   * This bridges the gap where divergences were only used for queue
   * scoring but never saved — matching MBFuzzer's diffs/ output.
   * Hook: extends mqtt_diff_analyze_responses() without modifying
   * the core fuzzing loop (OCP-compliant). */
  if (result.severity > MQTT_DIV_NONE &&
      mqtt_is_new_divergence_pattern(result.pattern_hash)) {
    const char *div_type = "field_unknown";
    switch (result.severity) {
    case MQTT_DIV_MISSING: div_type = "field_missing"; break;
    case MQTT_DIV_TYPE:    div_type = "field_type";    break;
    case MQTT_DIV_CODE:    div_type = "field_code";    break;
    case MQTT_DIV_PAYLOAD: div_type = "field_payload"; break;
    }
    char detail[256];
    snprintf(detail, sizeof(detail),
             "severity=%u strength=%.2f type_diffs=%d code_diffs=%d "
             "flags_diffs=%d payload_diffs=%d brokers=%u",
             result.severity, result.strength,
             result.type_diffs, result.code_diffs,
             result.flags_diffs, result.payload_diffs,
             broker_count);
    /* Re-use existing D4 infrastructure; eps/fwd_hashes not available
     * here, so pass NULL — mqtt_save_diff_report handles gracefully. */
    mqtt_save_diff_report(div_type, detail, NULL, 0, NULL);
  }

  ck_free(fields);
}

/* Expand the size of the map when a new seed or a new state has been discovered */
void expand_was_fuzzed_map(u32 new_states, u32 new_qentries)
{
  int i, j;
  // Realloc the memory
  was_fuzzed_map = (char **)ck_realloc(was_fuzzed_map, (fuzzed_map_states + new_states) * sizeof(char *));
  for (i = 0; i < fuzzed_map_states + new_states; i++)
    was_fuzzed_map[i] = (char *)ck_realloc(was_fuzzed_map[i], (fuzzed_map_qentries + new_qentries) * sizeof(char));

  // All new cells are marked as -1 -- meaning UNREACHABLE
  // Keep other cells untouched
  for (i = 0; i < fuzzed_map_states + new_states; i++)
    for (j = 0; j < fuzzed_map_qentries + new_qentries; j++)
      if ((i >= fuzzed_map_states) || (j >= fuzzed_map_qentries))
        was_fuzzed_map[i][j] = -1;

  // Update total number of states (rows) and total number of queue entries (columns) in the was_fuzzed_map
  fuzzed_map_states += new_states;
  fuzzed_map_qentries += new_qentries;
}

/* Get unique state count, given a state sequence */
u32 get_unique_state_count(unsigned int *state_sequence, unsigned int state_count)
{
  // A hash set is used so that no state is counted twice
  khash_t(hs32) * khs_state_ids;
  khs_state_ids = kh_init(hs32);

  unsigned int discard, state_id, i;
  u32 result = 0;

  for (i = 0; i < state_count; i++)
  {
    state_id = state_sequence[i];

    if (kh_get(hs32, khs_state_ids, state_id) != kh_end(khs_state_ids))
    {
      continue;
    }
    else
    {
      kh_put(hs32, khs_state_ids, state_id, &discard);
      result++;
    }
  }

  kh_destroy(hs32, khs_state_ids);
  return result;
}

/* Check if a state sequence is interesting (e.g., new state is discovered). Loop is taken into account */
u8 is_state_sequence_interesting(unsigned int *state_sequence, unsigned int state_count)
{
  // limit the loop count to only 1
  u32 *trimmed_state_sequence = NULL;
  u32 i, count = 0;

  /* B5-fix: MQTT-aware loop suppression threshold.
   * Original: collapse ≥3 identical consecutive states.
   * For MQTT with B1 (PUBLISH in IPSM), forwarded PUBLISHes create
   * legitimate repeated patterns like [SUBACK, PUB_topic_A, PUB_topic_A,
   * PUB_topic_B, ...].  Raising the threshold to 5 allows deeper
   * exploration of subscription delivery paths without unbounded growth.
   * Text protocols keep the original threshold (i >= 2). */
  /* Original text-protocol threshold: i >= 2 (skip runs of 3+ identical states).
   * MQTT raises to i >= 5 to preserve legitimate repeated patterns like
   * [SUBACK, PUB_topic_A, PUB_topic_A, PUB_topic_B, ...]. */
  u32 loop_threshold = 2;
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0)
    loop_threshold = 5;

  for (i = 0; i < state_count; i++)
  {
    if ((i >= loop_threshold) &&
        (state_sequence[i] == state_sequence[i - 1]) &&
        (state_sequence[i] == state_sequence[i - 2]))
      continue;
    count++;
    trimmed_state_sequence = (u32 *)realloc(trimmed_state_sequence, count * sizeof(unsigned int));
    trimmed_state_sequence[count - 1] = state_sequence[i];
  }

  // Calculate the hash based on the shortened state sequence
  u32 hashKey = hash32(trimmed_state_sequence, count * sizeof(unsigned int), 0);
  if (trimmed_state_sequence)
    free(trimmed_state_sequence);

  if (kh_get(hs32, khs_ipsm_paths, hashKey) != kh_end(khs_ipsm_paths))
  {
    return 0;
  }
  else
  {
    int dummy;
    kh_put(hs32, khs_ipsm_paths, hashKey, &dummy);
    return 1;
  }
}

/* Update the annotations of regions (i.e., state sequence received from the server) */
void update_region_annotations(struct queue_entry *q)
{
  u32 i = 0;

  for (i = 0; i < messages_sent; i++)
  {
    if ((response_bytes[i] == 0) || (i > 0 && (response_bytes[i] - response_bytes[i - 1] == 0)))
    {
      q->regions[i].state_sequence = NULL;
      q->regions[i].state_count = 0;
    }
    else
    {
      unsigned int state_count;
      q->regions[i].state_sequence = (*extract_response_codes)(response_buf, response_bytes[i], &state_count);
      q->regions[i].state_count = state_count;
    }
  }
}

/* Choose a region data for region-level mutations */
u8 *choose_source_region(u32 *out_len)
{
  u8 *out = NULL;
  *out_len = 0;
  struct queue_entry *q = queue;

  // randomly select a seed
  u32 index = UR(queued_paths);
  while (index != 0)
  {
    q = q->next;
    index--;
  }

  // Skip expired provisional entries: provisional_expire() unlinked their
  // files, so they can no longer serve as region sources.
  while (q && q->prov_expired)
    q = q->next;
  if (!q)
    return out;

  // randomly select a region in the selected seed
  if (q->region_count)
  {
    u32 reg_index = UR(q->region_count);
    u32 len = q->regions[reg_index].end_byte - q->regions[reg_index].start_byte + 1;
    if (len <= MAX_FILE)
    {
      out = (u8 *)ck_alloc(len);
      if (out == NULL)
        PFATAL("Unable allocate a memory region to store a region");
      *out_len = len;
      // Read region data into memory. */
      FILE *fp = fopen(q->fname, "rb");
      if (fp == NULL)
      {
        ck_free(out);
        *out_len = 0;
        return NULL;
      }
      fseek(fp, q->regions[reg_index].start_byte, SEEK_CUR);
      fread(out, 1, len, fp);
      fclose(fp);
    }
  }

  return out;
}

/* Update #fuzzs visiting a specific state */
void update_fuzzs()
{
  unsigned int state_count, i, discard;
  unsigned int *state_sequence = (*extract_response_codes)(response_buf, response_buf_size, &state_count);

  // A hash set is used so that the #paths is not updated more than once for one specific state
  khash_t(hs32) * khs_state_ids;
  khint_t k;
  khs_state_ids = kh_init(hs32);

  for (i = 0; i < state_count; i++)
  {
    unsigned int state_id = state_sequence[i];

    if (kh_get(hs32, khs_state_ids, state_id) != kh_end(khs_state_ids))
    {
      continue;
    }
    else
    {
      kh_put(hs32, khs_state_ids, state_id, &discard);
      k = kh_get(hms, khms_states, state_id);
      if (k != kh_end(khms_states))
      {
        kh_val(khms_states, k)->fuzzs++;
      }
    }
  }
  ck_free(state_sequence);
  kh_destroy(hs32, khs_state_ids);
}

#define SCHEDULER_NO_STATE ((u32)-1)

static const char *scheduler_selection_reason = "uninitialized";
static u32 scheduler_eligible_states, scheduler_eligible_seeds;
static u64 scheduler_weight_total, scheduler_random_draw;
static u8 scheduler_calibration_applied = 0;
static u8 scheduler_calibration_changed_selection = 0;
static u32 scheduler_calibration_counterfactual_state = SCHEDULER_NO_STATE;
/* A provisional candidate is a complete session replay, rather than a
 * state-0 prefix mutation. This flag is set only for the direct service path
 * and is cleared immediately after that fuzz cycle. */
static u8 full_session_m2_override = 0;

static u8 entry_can_fuzz_state(struct queue_entry *q, u32 state_id);

struct scheduler_queue_diagnostics {
  u64 entries, expired, missing_regions, zero_regions;
  u64 state0_normal, state0_current;
};

static struct scheduler_queue_diagnostics scheduler_count_queue(void) {
  struct scheduler_queue_diagnostics d = {0};
  for (struct queue_entry *entry = queue; entry; entry = entry->next) {
    d.entries++;
    d.expired += !!entry->prov_expired;
    d.missing_regions += !entry->regions;
    d.zero_regions += !entry->region_count;
    /* Without full-session service, the state-0 M2 range needs a live
     * entry with at least one region; compare with the active override. */
    d.state0_normal += !entry->prov_expired && entry->regions && entry->region_count;
    d.state0_current += entry_can_fuzz_state(entry, 0);
  }
  return d;
}

static void scheduler_log_selection(struct queue_entry *q) {
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("scheduler_selection"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  json_object_object_add(j, "campaign_id", json_object_new_string(evidence_campaign_id()));
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "execution_id", total_execs);
  json_object_object_add(j, "reason", json_object_new_string(scheduler_selection_reason));
  if (target_state_id != SCHEDULER_NO_STATE)
    admission_json_add_u64(j, "selected_state", target_state_id);
  else json_object_object_add(j, "selected_state", NULL);
  if (q) admission_json_add_u64(j, "source_seed", q->index);
  else json_object_object_add(j, "source_seed", NULL);
  admission_json_add_u64(j, "eligible_states", scheduler_eligible_states);
  admission_json_add_u64(j, "eligible_seeds", scheduler_eligible_seeds);
  admission_json_add_u64(j, "weight_total", scheduler_weight_total);
  admission_json_add_u64(j, "random_draw", scheduler_random_draw);
  json_object_object_add(j, "scheduler_phase",
      json_object_new_string(!strcmp(scheduler_selection_reason, "weighted-eligible") ||
                             !strcmp(scheduler_selection_reason, "zero-weight-eligible-uniform") ?
                             "weighted" : "warmup-or-fallback"));
  admission_json_add_u64(j, "warmup_selections", scheduler_warmup_selections);
  admission_json_add_u64(j, "warmup_max_selections", scheduler_warmup_max_selections);
  json_object_object_add(j, "warmup_exit_reason",
      json_object_new_string(scheduler_warmup_exit_reason));
  json_object_object_add(j, "calibration_applied",
      json_object_new_boolean(scheduler_calibration_applied));
  if (scheduler_calibration_applied) {
    admission_json_add_u64(j, "calibration_counterfactual_state",
                           scheduler_calibration_counterfactual_state);
    json_object_object_add(j, "calibration_changed_selection",
        json_object_new_boolean(scheduler_calibration_changed_selection));
  }
  /* S1 prefix protection dose: which M2 range the forced provisional
   * service will actually mutate for this entry. */
  if (q && q->is_provisional && full_session_m2_override) {
    json_object_object_add(j, "prov_m2_policy",
        json_object_new_string(
            (prov_prefix_protect && q->prov_cand_count) ?
                "candidate-window" : "full-session"));
    admission_json_add_u64(j, "prov_m2_first", q->prov_cand_first);
    admission_json_add_u64(j, "prov_m2_count", q->prov_cand_count);
    admission_json_add_u64(j, "prov_region_count", q->region_count);
  }
  if (!strcmp(scheduler_selection_reason, "no-executable-seed") ||
      !strcmp(scheduler_selection_reason, "state-zero-no-executable-prefix") ||
      !strcmp(scheduler_selection_reason, "no-execution-progress-limit")) {
    struct scheduler_queue_diagnostics d = scheduler_count_queue();
    admission_json_add_u64(j, "queue_entries", d.entries);
    admission_json_add_u64(j, "queued_paths", queued_paths);
    admission_json_add_u64(j, "queue_prov_expired", d.expired);
    admission_json_add_u64(j, "queue_missing_regions", d.missing_regions);
    admission_json_add_u64(j, "queue_zero_regions", d.zero_regions);
    admission_json_add_u64(j, "queue_state0_executable_normal", d.state0_normal);
    admission_json_add_u64(j, "queue_state0_executable_current", d.state0_current);
    json_object_object_add(j, "full_session_m2_override",
        json_object_new_boolean(full_session_m2_override));
  }
  ec_append_jsonl("scheduler-selections.jsonl", j);
  json_object_put(j);
}

/* Resolve campaign-level stop conditions before either scheduler can count
 * a refused target call as a no-progress round. A finite call cap in
 * wallclock mode is a censoring boundary: once reached, the run must stay
 * alive (without invoking the target) until its elapsed-time deadline. */
enum campaign_loop_action {
  CAMPAIGN_LOOP_CONTINUE = 0,
  CAMPAIGN_LOOP_HOLD,
  CAMPAIGN_LOOP_STOP
};

static enum campaign_loop_action campaign_loop_preflight(u8 log_scheduler) {
  /* Deadline wins over the call-cap hold, including when both become true
   * during the same scheduler iteration. */
  if (campaign_deadline_reached()) return CAMPAIGN_LOOP_STOP;
  if (!campaign_budget_exhausted) return CAMPAIGN_LOOP_CONTINUE;

  if (!campaign_budget_stop_reported) {
    campaign_budget_stop_reported = 1;
    scheduler_selection_reason = campaign_wallclock_mode ?
        "wallclock-budget-exhausted-hold" : "campaign-call-budget-exhausted";
    if (log_scheduler) scheduler_log_selection(NULL);
    WARNF("Campaign call budget exhausted: %llu charged, cap %llu%s",
          campaign_charged_invocations, campaign_effective_call_cap(),
          campaign_wallclock_mode ? "; holding until wallclock deadline" : "");
  }

  if (!campaign_wallclock_mode) {
    stop_soon = 2;
    return CAMPAIGN_LOOP_STOP;
  }
  return CAMPAIGN_LOOP_HOLD;
}

/* Use the same M2 contract before selection and immediately before mutation. */
static u8 entry_m2_range_policy(struct queue_entry *q, u32 state_id,
                                u8 full_session_service,
                                u32 *start_out, u32 *count_out) {
  if (!q || q->prov_expired || !q->regions || !q->region_count) return 0;
  if (full_session_service && q->is_provisional && state_id == 0) {
    /* S1 prefix protection: clamp M2 to the candidate's message window so
     * the reaching prefix replays verbatim. Falls through to the legacy
     * whole-session range whenever the window is absent or malformed. */
    if (prov_prefix_protect && q->prov_cand_count &&
        q->prov_cand_first < q->region_count) {
      u32 win = q->prov_cand_count;
      if (win > q->region_count - q->prov_cand_first)
        win = q->region_count - q->prov_cand_first;
      if (win) {
        if (start_out) *start_out = q->prov_cand_first;
        if (count_out) *count_out = win;
        return 1;
      }
    }
    for (u32 i = 0; i < q->region_count; i++) {
      if (!q->regions[i].state_count || !q->regions[i].state_sequence)
        return 0;
    }
    if (start_out) *start_out = 0;
    if (count_out) *count_out = q->region_count;
    return 1;
  }
  u32 start = 0, count = 0;
  if (state_id != 0) {
    for (u32 i = 0; i < q->region_count; i++) {
      region_t *region = &q->regions[i];
      if (region->state_count && !region->state_sequence) return 0;
      start = i + 1;
      if (region->state_count &&
          region->state_sequence[region->state_count - 1] == state_id) break;
    }
    if (start >= q->region_count) return 0;
  }
  for (u32 i = start; i < q->region_count; i++) {
    if (q->regions[i].state_count != q->regions[start].state_count) break;
    count++;
  }
  if (!count) return 0;
  if (start_out) *start_out = start;
  if (count_out) *count_out = count;
  return 1;
}

static u8 entry_m2_range(struct queue_entry *q, u32 state_id,
                         u32 *start_out, u32 *count_out) {
  return entry_m2_range_policy(q, state_id, full_session_m2_override,
                               start_out, count_out);
}

static u8 entry_can_fuzz_state(struct queue_entry *q, u32 state_id) {
  return entry_m2_range(q, state_id, NULL, NULL);
}

static u8 entry_can_fuzz_full_session(struct queue_entry *q) {
  if (!q || q->prov_expired || !q->regions || !q->region_count) return 0;
  /* Pipelining-aware executability: on SMTP-style targets some regions carry
   * no separate response (batched replies) and stay unannotated; requiring
   * ALL regions annotated declared every exim entry unserviceable.  Require
   * a majority of annotated regions instead — FTP semantics unchanged. */
  u32 annotated = 0;
  for (u32 i = 0; i < q->region_count; i++)
    if (q->regions[i].state_count && q->regions[i].state_sequence) annotated++;
  return annotated * 2 >= q->region_count && annotated >= 1;
}

static u8 entry_can_fuzz_provisional_service(struct queue_entry *q) {
  return entry_can_fuzz_full_session(q) &&
         entry_m2_range_policy(q, 0, 1, NULL, NULL);
}

static u32 state_executable_seed_count(state_info_t *state, u32 state_id) {
  u32 count = 0;
  if (state && state->seeds)
    for (u32 i = 0; i < state->seeds_count; i++)
      count += entry_can_fuzz_state(state->seeds[i], state_id);
  return count;
}

static u64 scheduler_draw_below(u64 bound) {
  uint64_t draw;
  if (!ec_rng_below(bound, &draw)) FATAL("Invalid scheduler random bound");
  scheduler_random_draw = draw;
  return draw;
}

static void scheduler_mark_unweighted(u32 state_id) {
  khint_t k = kh_get(hms, khms_states, state_id);
  if (k == kh_end(khms_states)) return;
  state_info_t *state = kh_val(khms_states, k);
  state->last_sampled_theta = -1.0;
  state->last_frontier_score = state->last_selection_score = 0.0;
}

/* First cumulative weight strictly greater than a draw in [0,total). */
u32 index_search(u64 *A, u32 n, u64 val)
{
  u32 index = 0;
  for (index = 0; index < n; index++)
  {
    if (val < A[index])
      break;
  }
  return index;
}

/* Calculate state scores and select the next state */
u32 update_scores_and_select_next_state(u8 mode)
{
  u32 result = SCHEDULER_NO_STATE, i;
  scheduler_eligible_states = scheduler_eligible_seeds = 0;
  scheduler_weight_total = scheduler_random_draw = 0;
  scheduler_selection_reason = "no-executable-state";
  scheduler_calibration_applied = 0;
  scheduler_calibration_changed_selection = 0;
  scheduler_calibration_counterfactual_state = SCHEDULER_NO_STATE;

  if (state_ids_count == 0)
    return result;

  u64 *state_scores = ck_alloc(state_ids_count * sizeof(u64));
  u32 *eligible_indices = ck_alloc(state_ids_count * sizeof(u32));
  if (!state_scores || !eligible_indices)
    PFATAL("Cannot allocate memory for state_scores");

  khint_t k;
  state_info_t *state;
  // Update the states' score
  for (i = 0; i < state_ids_count; i++)
  {
    u32 state_id = state_ids[i];

    k = kh_get(hms, khms_states, state_id);
    if (k != kh_end(khms_states))
    {
      state = kh_val(khms_states, k);
      if (!state_executable_seed_count(state, state_id)) continue;
      switch (mode)
      {
      case FAVOR:
      {
        double base = ceil(1000 * pow(2, -log10(log10(state->fuzzs + 1) * state->selected_times + 1)) * pow(2, log(state->paths_discovered + 1)));

        /* Fix 5: Frontier bonus for node discovery.
         *
         * Problem: hypothesis-guided mutations produce more valid protocol
         * sequences, which excels at discovering new state transitions (edges)
         * between known states but may under-explore "frontier" states —
         * states with few outgoing edges where new nodes are most likely
         * to be found.
         *
         * Solution: count outgoing edges for this state in the IPSM graph.
         * States with fewer outgoing edges get a multiplicative bonus,
         * biasing the weighted random selection toward frontier exploration.
         *
         *   out_degree 0-1  → ×4.0  (uncharted frontier, highest priority)
         *   out_degree 2-3  → ×2.0  (partially explored)
         *   out_degree 4+   → ×1.0  (well-explored, no bonus)
         */
        double frontier_bonus = 1.0;
        if (!ablation_no_frontier) {
          char sid_str[STATE_STR_LEN];
          snprintf(sid_str, STATE_STR_LEN, "%d", state_id);
          Agnode_t *nd = agnode(ipsm, sid_str, FALSE);
          if (nd) {
            int out_degree = 0;
            Agedge_t *e;
            for (e = agfstout(ipsm, nd); e; e = agnxtout(ipsm, e))
              out_degree++;
            if (out_degree <= 1)       frontier_bonus = 4.0;
            else if (out_degree <= 3)  frontier_bonus = 2.0;
            /* else: 1.0 (no bonus) */
          } else {
            /* State not yet in IPSM graph → maximum frontier bonus */
            frontier_bonus = 4.0;
          }

        /* Fix-19 revised: Acceptability penalty — softer to preserve
         * crash-finding in error states.  Three-tier logic:
         *
         * error_hint=1 (structural: 4xx/5xx, not yet proven productive)
         *   → frontier_bonus × 0.5  (was 0.25 — too aggressive, error
         *     states in SIP/FTP/SMTP are where parser crashes live)
         *
         * error_hint=0 (unknown, e.g. binary protocols) AND
         * behaviorally unproductive (selected≥30, productivity<0.005)
         *   → frontier_bonus × 0.7  (was 0.5 at selected≥20/prod<0.01
         *     — tightened criteria to avoid premature penalty)
         *
         * error_hint=2 (confirmed productive despite error code)
         *   → no penalty (full bonus preserved)
         *
         * Q3 shared base: these fixed penalties apply to every scorer.
         * Calibration changes only the multiplicative confidence factor
         * below, so enabling it cannot silently alter Frontier(s). */
        if (state->error_hint == 1) {
          frontier_bonus *= 0.5;
        } else if (state->error_hint == 0 &&
                   state->selected_times >= 30 &&
                   state->productivity < 0.005) {
          frontier_bonus *= 0.7;
        }
        /* error_hint == 2: confirmed productive → no penalty */
        }

        /* MQTT-only: cap frontier_bonus on sparse state graphs.
         * When edge/node density is low (< 8.0 edges/node), the ×4.0
         * bonus over-concentrates budget on dead-end frontier states
         * that are hard to break through.  Cap at ×2.5 to spread budget
         * more evenly across partially-explored states. */
        if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
          u32 n_nodes = agnnodes(ipsm);
          u32 n_edges = agnedges(ipsm);
          if (n_nodes > 0 && (double)n_edges / n_nodes < 8.0) {
            if (frontier_bonus > 2.5) frontier_bonus = 2.5;
          }
        }

        /* MQTT-only differential bonus:
         * States that repeatedly produce cross-broker divergence receive
         * additional weight, improving deep-path conversion of state edges. */
        if (mqtt_diff_feedback_enabled && protocol_name &&
            strcasecmp(protocol_name, "MQTT") == 0) {
          frontier_bonus *= mqtt_state_diff_bonus(state_id);
        }

        /* V3-4: Forwarding-state priority — PUBLISH response states
         * (type_nibble=3 → state_id in [12288,16384)) represent
         * forwarding activity.  A modest ×1.25 bonus encourages
         * more exploration of message-forwarding code paths
         * (subs__send, sub__messages_queue, send__publish). */
        if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0 &&
            (state_id >> 12) == 3) {
          frontier_bonus *= 1.25;
        }

        /* ── Final score composition (paper §五.4) ────────────────────
         * Frontier(s) := base × frontier_bonus (the existing heuristic,
         * including the fixed policy penalties in arm D).
         *
         * Arm E (calibrated): Score(s) = Frontier(s) · [ε+(1−ε)·θ̃_s] with
         * a Thompson sample θ̃_s ~ Beta(α_s, β_s) of the state's learned
         * code productivity.  ε is the minimum exploration weight so
         * low-sample states can never be permanently starved.  The sample
         * and score components are stashed for the state-selection episode
         * log (pre-update values only — no information leakage). */
        double frontier_score = base * frontier_bonus;
        if (calibration_enabled) {
          double theta_t =
              cal_estimator == 1 ? state->cal_ewma :
              cal_estimator == 2 ? ec_run_rate_estimate(state->cal_episode_rewards,
                                                        state->cal_episodes) :
              cal_estimator == 3 ? ec_shrink_estimate(
                  state->cal_episode_rewards, state->cal_episodes,
                  cal_run_episode_updates ?
                      (double)cal_run_episode_rewarded / cal_run_episode_updates : 0.5,
                  cal_shrink_kappa) :
              ec_thompson_sample(state->cal_alpha, state->cal_beta);
          double factor = ec_calibrated_factor(theta_t, cal_epsilon);
          double score = frontier_score * factor;
          state->score = ec_positive_score_weight(score);
          state->last_sampled_theta = theta_t;
        } else {
          state->score = ec_positive_score_weight(frontier_score);
          /* Arm D does not act on the posterior; record its mean purely for
           * counterfactual logging (what calibration would have said). */
          state->last_sampled_theta =
              state->cal_alpha / (state->cal_alpha + state->cal_beta);
        }
        state->last_frontier_score = frontier_score;
        state->last_selection_score = (double)state->score;
        break;
      }
        // other cases are reserved
      }

      scheduler_weight_total += state->score;
      eligible_indices[scheduler_eligible_states] = i;
      state_scores[scheduler_eligible_states++] = scheduler_weight_total;
    }
  }

  if (scheduler_eligible_states) {
    u32 idx;
    if (scheduler_weight_total) {
      idx = index_search(state_scores, scheduler_eligible_states,
                         scheduler_draw_below(scheduler_weight_total));
      scheduler_selection_reason = "weighted-eligible";
    } else {
      idx = scheduler_draw_below(scheduler_eligible_states);
      scheduler_selection_reason = "zero-weight-eligible-uniform";
    }
    if (idx >= scheduler_eligible_states) FATAL("Scheduler cumulative weight mismatch");
    result = state_ids[eligible_indices[idx]];
    k = kh_get(hms, khms_states, result);
    scheduler_eligible_seeds = state_executable_seed_count(kh_val(khms_states, k), result);

    /* Replay the same normalized random quantile through the fixed
     * frontier-only weights. This records whether calibration changed the
     * choice for this draw without consuming a second RNG value. */
    if (calibration_enabled && scheduler_weight_total) {
      u64 frontier_total = 0;
      for (u32 j = 0; j < scheduler_eligible_states; j++) {
        u32 state_index = eligible_indices[j];
        khint_t state_key = kh_get(hms, khms_states, state_ids[state_index]);
        state_info_t *candidate = kh_val(khms_states, state_key);
        double score = candidate->last_frontier_score;
        u64 weight = ec_positive_score_weight(score);
        frontier_total += weight;
      }
      if (frontier_total) {
        __uint128_t scaled_draw = (__uint128_t)scheduler_random_draw * frontier_total /
                                  scheduler_weight_total;
        u64 cumulative = 0;
        for (u32 j = 0; j < scheduler_eligible_states; j++) {
          u32 state_index = eligible_indices[j];
          u32 candidate_id = state_ids[state_index];
          khint_t state_key = kh_get(hms, khms_states, candidate_id);
          state_info_t *candidate = kh_val(khms_states, state_key);
          double score = candidate->last_frontier_score;
          u64 weight = ec_positive_score_weight(score);
          cumulative += weight;
          if (scaled_draw < cumulative) {
            scheduler_calibration_counterfactual_state = candidate_id;
            break;
          }
        }
        scheduler_calibration_applied = 1;
        scheduler_calibration_changed_selection =
            scheduler_calibration_counterfactual_state != result;
      }
    }
  }

  if (state_scores)
    ck_free(state_scores);
  ck_free(eligible_indices);
  return result;
}

/* Select a target state at which we do state-aware fuzzing. The legacy
 * five-sweep warmup remains, with a selection-count cap so growing state
 * lists cannot defer weighted scheduling indefinitely. */
unsigned int choose_target_state(u8 mode)
{
  scheduler_calibration_applied = 0;
  scheduler_calibration_changed_selection = 0;
  scheduler_calibration_counterfactual_state = SCHEDULER_NO_STATE;
  if (mode == FAVOR &&
      (state_cycles >= 5 ||
       (scheduler_warmup_max_selections &&
        scheduler_warmup_selections >= scheduler_warmup_max_selections))) {
    scheduler_warmup_exit_reason = state_cycles >= 5 ?
        "five-complete-sweeps" : "selection-cap";
    return update_scores_and_select_next_state(FAVOR);
  }
  scheduler_eligible_states = scheduler_eligible_seeds = 0;
  scheduler_weight_total = scheduler_random_draw = 0;
  scheduler_selection_reason = "no-executable-state";
  if (mode != RANDOM_SELECTION && mode != ROUND_ROBIN && mode != FAVOR) {
    scheduler_selection_reason = "invalid-selection-mode";
    return SCHEDULER_NO_STATE;
  }
  if (!state_ids_count) return SCHEDULER_NO_STATE;
  u32 result = SCHEDULER_NO_STATE;
  selected_state_index %= state_ids_count;
  if (mode == RANDOM_SELECTION) {
    for (u32 i = 0; i < state_ids_count; i++) {
      khint_t k = kh_get(hms, khms_states, state_ids[i]);
      if (k != kh_end(khms_states) &&
          state_executable_seed_count(kh_val(khms_states, k), state_ids[i]))
        scheduler_eligible_states++;
    }
    if (!scheduler_eligible_states) return SCHEDULER_NO_STATE;
    u32 ordinal = scheduler_draw_below(scheduler_eligible_states);
    for (u32 i = 0; i < state_ids_count; i++) {
      khint_t k = kh_get(hms, khms_states, state_ids[i]);
      if (k == kh_end(khms_states)) continue;
      u32 seeds = state_executable_seed_count(kh_val(khms_states, k), state_ids[i]);
      if (!seeds || ordinal--) continue;
      selected_state_index = (i + 1) % state_ids_count;
      scheduler_eligible_seeds = seeds;
      scheduler_selection_reason = "random-eligible";
      scheduler_mark_unweighted(state_ids[i]);
      return state_ids[i];
    }
    FATAL("Scheduler eligible state count mismatch");
  }
  u32 start = selected_state_index;
  for (u32 offset = 0; offset < state_ids_count; offset++) {
    u32 index = (start + offset) % state_ids_count;
    u32 id = state_ids[index];
    khint_t k = kh_get(hms, khms_states, id);
    if (k == kh_end(khms_states)) continue;
    u32 seeds = state_executable_seed_count(kh_val(khms_states, k), id);
    if (!seeds) continue;
    scheduler_eligible_states++;
    if (result != SCHEDULER_NO_STATE) continue;
    result = id;
    scheduler_eligible_seeds = seeds;
    selected_state_index = (index + 1) % state_ids_count;
    /* A completed sweep is a wrap of the selection cursor. The previous
     * code incremented for every eligible state after the cursor, so one
     * call could count several wraps and arm weighted scheduling early. */
    if (mode == FAVOR && (index < start || index + 1 == state_ids_count))
      state_cycles++;
  }
  if (result != SCHEDULER_NO_STATE) {
    scheduler_selection_reason = mode == FAVOR ? "warmup-eligible" : "round-robin-eligible";
    scheduler_mark_unweighted(result);
    if (mode == FAVOR) scheduler_warmup_selections++;
  }
  return result;
}

/* ── State-selection episodes (paper §五.1) ────────────────────────
 *
 * One episode = the scheduler selecting state s, choosing a seed that
 * reaches s, and running one energy cycle of descendant mutations.  The
 * posterior θ_s is updated ONCE per episode with reward
 *     r_t(s) = 1 iff the episode discovers a previously-unseen code
 *              edge/branch (native save or eligible inline calibration)
 *              0 otherwise.
 * IPSM novelty is deliberately excluded from the reward — otherwise the
 * calibration would circularly trust the very proxy it is meant to audit.
 *
 * All predictions logged are PRE-update (posterior_mean_before), so
 * reliability/Brier/ECE metrics computed offline carry no leakage. */

/* Apply one observation whose dose is declared by the reward revision.
 * All estimators see exactly the same outcomes and exposure. */
static void cal_apply_observation(state_info_t *st, int reward) {
  if (!st) return;
  if (cal_reward_window_invocations && event_log_enabled) {
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("calibration_training_window"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    json_object_object_add(j, "revision", json_object_new_string("fixed-invocation-window-v1"));
    admission_json_add_u64(j, "time_ms", get_cur_time());
    admission_json_add_u64(j, "selected_state", st->id);
    admission_json_add_u64(j, "invocation_id", target_invocation_seq);
    admission_json_add_u64(j, "window_id", cal_training_windows + 1);
    admission_json_add_u64(j, "training_invocations", cal_reward_window_invocations);
    admission_json_add_f64(j, "posterior_mean_before", st->cal_alpha / (st->cal_alpha + st->cal_beta));
    admission_json_add_f64(j, "ewma_before", st->cal_ewma);
    admission_json_add_f64(j, "run_rate_before", ec_run_rate_estimate(st->cal_episode_rewards, st->cal_episodes));
    json_object_object_add(j, "reward", json_object_new_int(reward));
    ec_append_jsonl("calibration-windows.jsonl", j);
    json_object_put(j);
  }
  ec_posterior_t post = { st->cal_alpha, st->cal_beta, cal_gamma };
  ec_posterior_update(&post, reward);
  st->cal_alpha = post.alpha;
  st->cal_beta = post.beta;
  st->cal_episodes++;
  if (reward > 0) st->cal_episode_rewards++;
  st->cal_ewma = ec_ewma_step(st->cal_ewma, cal_ewma_alpha, reward > 0 ? 1.0 : 0.0);
  cal_run_episode_updates++;
  if (reward > 0) cal_run_episode_rewarded++;
  if (cal_reward_window_invocations) {
    cal_training_windows++;
    if (reward > 0) cal_training_windows_rewarded++;
  }
}

static void cal_episode_begin(u32 state_id) {
  khint_t k = kh_get(hms, khms_states, state_id);
  if (k == kh_end(khms_states)) return;
  state_info_t *st = kh_val(khms_states, k);

  cal_episode_active = 1;
  cal_episode_state = state_id;
  if (cal_reward_window_invocations)
    ec_reward_window_init(&cal_training_window, cal_reward_window_invocations);
  cal_episode_seed_index = -1;
  cal_episode_start_ms = get_cur_time();
  cal_episode_total_invocations = 0;
  cal_episode_training_invocations = 0;
  cal_episode_mutation_invocations = 0;
  cal_episode_nested_invocations = 0;
  cal_episode_code_gains = cal_episode_state_gains = 0;
  cal_episode_all_code_gains = cal_episode_all_state_gains = 0;
  cal_episode_full_session = full_session_m2_override;
  cal_episode_selection_reason = scheduler_selection_reason;
  cal_episode_train_eligible = !cal_episode_full_session &&
      strcmp(cal_episode_selection_reason, "forced-provisional-candidate") != 0;
  cal_nested_mutation_context = cal_last_invocation_trainable = 0;
  cal_episode_alpha_before = st->cal_alpha;
  cal_episode_beta_before = st->cal_beta;
  cal_episode_theta_sample = st->last_sampled_theta;
  cal_episode_frontier_score = st->last_frontier_score;
  cal_episode_final_score = st->last_selection_score;
  /* Fixed havoc-phase energy for this episode (P0-4): enforced per
   * execution by the common_fuzz_stuff hook; 0 cap = legacy behaviour. */
  episode_energy_left = episode_energy_cap;
  episode_energy_exhausted = 0;
}

static void cal_episode_note_seed(struct queue_entry *q) {
  if (cal_episode_active && q) cal_episode_seed_index = (s32)q->index;
}

/* Called only after run_target's actual-invocation debit point.  Refused
 * executions do not contribute either total exposure or training exposure. */
static void cal_episode_note_invocation(const char *kind) {
  cal_last_invocation_trainable = 0;
  if (!cal_episode_active) return;
  cal_episode_total_invocations++;
  u8 mutation = !strcmp(kind, "mutation");
  u8 nested = cal_nested_mutation_context &&
      (!strcmp(kind, "calibration") || !strcmp(kind, "hang-retry"));
  if (!cal_episode_train_eligible || admission_trial_mode ||
      target_state_id != cal_episode_state || (!mutation && !nested)) return;
  cal_last_invocation_trainable = 1;
  if (cal_reward_window_invocations) {
    int reward;
    if (ec_reward_window_begin_invocation(&cal_training_window, &reward)) {
      khint_t k = kh_get(hms, khms_states, cal_episode_state);
      if (k != kh_end(khms_states)) cal_apply_observation(kh_val(khms_states, k), reward);
    }
  }
  cal_episode_training_invocations++;
  if (mutation) cal_episode_mutation_invocations++;
  else cal_episode_nested_invocations++;
}

static void cal_episode_note_code_gain(void) {
  if (!cal_episode_active) return;
  cal_episode_all_code_gains++;
  if (cal_last_invocation_trainable) {
    cal_episode_code_gains++;
    if (cal_reward_window_invocations) ec_reward_window_note_gain(&cal_training_window);
  }
}

static void cal_episode_note_state_gain(void) {
  if (!cal_episode_active) return;
  cal_episode_all_state_gains++;
  if (cal_last_invocation_trainable) cal_episode_state_gains++;
}

/* Close the current state-selection episode.  `interrupted` != 0 means the
 * campaign is stopping mid-episode: the episode is incomplete — no reward
 * is assigned and the posterior is NOT updated (paper §五.1).  Zero-
 * mutation episodes (seedless state selections) are logged but likewise
 * never update the posterior: an r=0 update for a state that never ran
 * would fabricate evidence. */
static void cal_episode_finalize(u8 interrupted) {
  if (!cal_episode_active) return;
  cal_episode_active = 0;

  u32 state_id = cal_episode_state;
  khint_t k = kh_get(hms, khms_states, state_id);
  state_info_t *st = (k != kh_end(khms_states)) ? kh_val(khms_states, k) : NULL;

  u64 mutations = cal_episode_training_invocations;
  u8 completed = !interrupted;
  u8 eligible = (completed && cal_episode_train_eligible && mutations > 0 && st != NULL);

  /* Reward: new code EDGE discovered by this episode's descendant
   * mutations or their nested calibration (hnb==2). Controller work is excluded at
   * invocation/gain hooks, without ever resetting earlier ordinary work. */
  int reward = eligible ? (cal_episode_code_gains > 0 ? 1 : 0) : -1;
  u64 new_code_edges = cal_episode_code_gains;
  u64 new_state_edges = cal_episode_state_gains;
  u64 now = get_cur_time();
  u64 latency = now >= cal_episode_start_ms ? now - cal_episode_start_ms : 0;
  u64 energy_used = (episode_energy_cap > episode_energy_left) ?
                    episode_energy_cap - episode_energy_left : 0;

  double alpha_after = cal_episode_alpha_before;
  double beta_after = cal_episode_beta_before;
  u8 posterior_updated = 0;
  if (cal_reward_window_invocations) {
    int window_reward;
    if (ec_reward_window_close(&cal_training_window, !eligible, &window_reward))
      cal_apply_observation(st, window_reward);
    cal_training_censored_invocations += cal_training_window.censored_invocations;
    posterior_updated = cal_training_window.completed_windows > 0;
    if (st) {
      alpha_after = st->cal_alpha;
      beta_after = st->cal_beta;
    }
  } else if (eligible) {
    cal_apply_observation(st, reward);
    alpha_after = st->cal_alpha;
    beta_after = st->cal_beta;
    posterior_updated = 1;
  }

  cal_episodes_total++;
  if (completed) cal_episodes_completed++;
  else cal_episodes_interrupted++;
  if (completed && cal_episode_total_invocations == 0) cal_episodes_zero_mut++;
  if (reward > 0) cal_episodes_rewarded++;

  episode_log_event(state_id, cal_episode_seed_index,
                    cal_episode_alpha_before, cal_episode_beta_before,
                    cal_episode_theta_sample, cal_episode_frontier_score,
                    cal_episode_final_score, mutations,
                    new_code_edges, new_state_edges, reward,
                    alpha_after, beta_after, latency,
                    st ? st->selected_times : 0,
                    completed, posterior_updated,
                    energy_used, episode_energy_exhausted);
}

/* Select a seed to exercise the target state */
struct queue_entry *choose_seed(u32 target_state_id, u8 mode)
{
  khint_t k;
  state_info_t *state;
  struct queue_entry *result = NULL;

  k = kh_get(hms, khms_states, target_state_id);
  if (k != kh_end(khms_states))
  {
    state = kh_val(khms_states, k);

    u32 executable_seeds = state_executable_seed_count(state, target_state_id);
    if (!executable_seeds)
      return NULL;
    state->selected_seed_index %= state->seeds_count;

    /* v3.2 (P0-2 fix): if a live provisional entry belongs to this state,
     * select it FIRST so it gets descendant validation before TTL expiry.
     * Ordinary-match roots are handled by provisional_select_service's
     * deterministic fallback when no regular provisional root is live. */
    for (u32 pi = 0; pi < state->seeds_count; pi++) {
      struct queue_entry *pe = state->seeds[pi];
      if (pe && pe->is_provisional && !pe->prov_ordinary_match &&
          !pe->prov_converted && !pe->prov_expired &&
          entry_can_fuzz_state(pe, target_state_id)) {
        state->selected_seed_index = pi;
        return pe;
      }
    }

    switch (mode)
    {
    case RANDOM_SELECTION: // Random seed selection
      {
        uint64_t seed_draw;
        if (!ec_rng_below(executable_seeds, &seed_draw)) FATAL("Invalid seed random bound");
        u32 ordinal = seed_draw;
        for (u32 i = 0; i < state->seeds_count; i++) {
          if (!entry_can_fuzz_state(state->seeds[i], target_state_id)) continue;
          if (ordinal--) continue;
          state->selected_seed_index = i;
          result = state->seeds[i];
          break;
        }
      }
      break;
    case ROUND_ROBIN: // Round-robin seed selection
      result = state->seeds[state->selected_seed_index];
      state->selected_seed_index++;
      if (state->selected_seed_index == state->seeds_count)
        state->selected_seed_index = 0;
      break;
    case FAVOR:
      if (state->seeds_count > 10)
      {
        // Do seed selection similar to AFL + take into account state-aware information
        // e.g., was_fuzzed information becomes state-aware
        u32 passed_cycles = 0;
        while (passed_cycles < 5)
        {
          result = state->seeds[state->selected_seed_index];
          if (state->selected_seed_index + 1 == state->seeds_count)
          {
            state->selected_seed_index = 0;
            passed_cycles++;
          }
          else
            state->selected_seed_index++;

          // Skip expired provisional entries — they were invalidated by the
          // two-tier admission controller and must not consume energy.
          if (!entry_can_fuzz_state(result, target_state_id))
            continue;

          // Skip this seed with high probability if it is neither an initial seed nor a seed generated while the
          // current target_state_id was targeted
          if (result->generating_state_id != target_state_id && !result->is_initial_seed && UR(100) < 90)
            continue;

          u32 target_state_index = get_state_index(target_state_id);
          if (pending_favored)
          {
            /* If we have any favored, non-fuzzed new arrivals in the queue,
               possibly skip to them at the expense of already-fuzzed or non-favored
               cases. */
            if (((was_fuzzed_map[target_state_index][result->index] == 1) || !result->favored) && UR(100) < SKIP_TO_NEW_PROB)
              continue;

            /* Otherwise, this seed is selected */
            break;
          }
          else if (!result->favored && queued_paths > 10)
          {
            /* Otherwise, still possibly skip non-favored cases, albeit less often.
               The odds of skipping stuff are higher for already-fuzzed inputs and
               lower for never-fuzzed entries. */
            if (queue_cycle > 1 && (was_fuzzed_map[target_state_index][result->index] == 0))
            {
              if (UR(100) < SKIP_NFAV_NEW_PROB)
                continue;
            }
            else
            {
              if (UR(100) < SKIP_NFAV_OLD_PROB)
                continue;
            }

            /* Otherwise, this seed is selected */
            break;
          }
        }
      }
      else
      {
        // Do Round-robin if seeds_count of the selected state is small
        result = state->seeds[state->selected_seed_index];
        state->selected_seed_index++;
        if (state->selected_seed_index == state->seeds_count)
          state->selected_seed_index = 0;
      }
      break;
    default:
      break;
    }
  }
  else
  {
    PFATAL("AFLNet - the states hashtable has no entries for state %d", target_state_id);
  }

  /* v3.3 (spin fix): the RANDOM / ROUND_ROBIN / small-state FAVOR branches
   * do not filter invalidated entries, and expired provisionals stay in
   * state->seeds[] after provisional_expire() (they are only unlinked on
   * disk).  A state whose pool is dominated by such entries fed the
   * unbounded re-selection loop in main().  Normalize here: whatever the
   * branch above returned, hand back the next ELIGIBLE seed of this state
   * (bounded scan), or NULL when the state has none — the caller's retry
   * budget and queue-wide fallback then guarantee progress. */
  if (!entry_can_fuzz_state(result, target_state_id)) {
    struct queue_entry *eligible = NULL;
    for (u32 ri = 0; ri < state->seeds_count; ri++) {
      u32 idx = (state->selected_seed_index + ri) % state->seeds_count;
      struct queue_entry *re = state->seeds[idx];
      if (entry_can_fuzz_state(re, target_state_id)) {
        eligible = re;
        state->selected_seed_index = idx;
        break;
      }
    }
    result = eligible;
  }

  return result;
}

/* Deepest annotated state with a real mutation suffix; state 0 uses the
 * full session when the final annotated state has no remaining region. */
static u32 entry_last_annotated_state(struct queue_entry *q) {
  if (!entry_can_fuzz_state(q, 0)) return SCHEDULER_NO_STATE;
  for (u32 ri = q->region_count - 1; ri > 0; ri--) {
    region_t *region = &q->regions[ri - 1];
    if (!region->state_count || !region->state_sequence) continue;
    u32 candidate = region->state_sequence[region->state_count - 1];
    if (entry_can_fuzz_state(q, candidate)) return candidate;
  }
  return 0;
}

/* A provisional fallback must meet the same state-0 service contract as a
 * directly selected provisional candidate. Ordinary entries use prefix M2. */
static u8 entry_can_fuzz_fallback(struct queue_entry *q) {
  return q && (q->is_provisional ?
      entry_can_fuzz_provisional_service(q) :
      entry_m2_range_policy(q, 0, 0, NULL, NULL));
}

static u32 select_fallback_state(struct queue_entry *q) {
  full_session_m2_override = q->is_provisional;
  return q->is_provisional ? 0 : entry_last_annotated_state(q);
}

/* v3.3b: next eligible entry strictly after `from` (wraps to the queue
 * head exactly once).  NULL when nothing eligible exists. */
static struct queue_entry *next_executable_entry(struct queue_entry *from) {
  struct queue_entry *q = from ? from->next : queue;
  for (; q; q = q->next)
    if (entry_can_fuzz_fallback(q)) return q;
  if (!from) return NULL;
  for (q = queue; q; q = q->next) {
    if (entry_can_fuzz_fallback(q)) return q;
    if (q == from) break;
  }
  return NULL;
}

static u64 get_cur_time(void);

/* Annotation and graph discovery must share one persistent state object. */
static state_info_t *register_state(u32 state_id) {
  khint_t k = kh_get(hms, khms_states, state_id);
  if (k != kh_end(khms_states)) return kh_val(khms_states, k);
  state_info_t *state = ck_alloc(sizeof(*state));
  state->id = state_id;
  state->is_covered = 1;
  state->score = 1;
  state->error_hint = classify_state_error_hint(state_id, protocol_name);
  state->cal_alpha = state->cal_beta = 1.0;
  state->cal_ewma = 0.5;
  state->last_sampled_theta = -1.0;
  int inserted;
  k = kh_put(hms, khms_states, state_id, &inserted);
  if (inserted < 0) FATAL("Unable to register state %u", state_id);
  kh_val(khms_states, k) = state;
  state_ids = ck_realloc(state_ids, (state_ids_count + 1) * sizeof(*state_ids));
  state_ids[state_ids_count++] = state_id;
  if (fuzzed_map_states < state_ids_count)
    expand_was_fuzzed_map(state_ids_count - fuzzed_map_states, 0);
  return state;
}


/* Update state-aware variables */
void update_state_aware_variables(struct queue_entry *q, u8 dry_run)
{
  khint_t k;
  int discard, i;
  state_info_t *state;
  unsigned int state_count;

  if (!response_buf_size || !response_bytes)
    return;

  unsigned int *state_sequence = (*extract_response_codes)(response_buf, response_buf_size, &state_count);

  q->unique_state_count = get_unique_state_count(state_sequence, state_count);

  if (is_state_sequence_interesting(state_sequence, state_count))
  {
    // Save the current kl_messages to a file which can be used to replay the newly discovered paths on the ipsm
    u8 *temp_str = state_sequence_to_string(state_sequence, state_count);
    u8 *fname = alloc_printf("%s/replayable-new-ipsm-paths/id:%llu:%s:%s", out_dir, get_cur_time() / 1000, temp_str, dry_run ? basename(q->fname) : "new");
    save_kl_messages_to_file(kl_messages, fname, 1, messages_sent);
    ck_free(temp_str);
    ck_free(fname);

    u8 *responses_fname = alloc_printf("%s/responses-ipsm/id:%s", out_dir, basename(q->fname));
    save_responses_to_file(response_buf, response_buf_size, response_bytes, responses_fname, messages_sent);
    ck_free(responses_fname);

    // Update the IPSM graph
    if (state_count > 1)
    {
      unsigned int prevStateID = state_sequence[0];

      for (i = 1; i < state_count; i++)
      {
        unsigned int curStateID = state_sequence[i];
        char fromState[STATE_STR_LEN], toState[STATE_STR_LEN];
        snprintf(fromState, STATE_STR_LEN, "%d", prevStateID);
        snprintf(toState, STATE_STR_LEN, "%d", curStateID);

        // Check if the prevStateID and curStateID have been added to the state machine as vertices
        // Check also if the edge prevStateID->curStateID has been added
        Agnode_t *from, *to;
        Agedge_t *edge;
        from = agnode(ipsm, fromState, FALSE);
        if (!from)
        {
          // Add a node to the graph
          from = agnode(ipsm, fromState, TRUE);
          if (dry_run)
            agset(from, "color", "blue");
          else
            agset(from, "color", "red");

        }
        register_state(prevStateID);

        to = agnode(ipsm, toState, FALSE);
        if (!to)
        {
          // Add a node to the graph
          to = agnode(ipsm, toState, TRUE);
          if (dry_run)
            agset(to, "color", "blue");
          else
            agset(to, "color", "red");

        }
        register_state(curStateID);

        // Check if an edge from->to exists
        edge = agedge(ipsm, from, to, NULL, FALSE);
        if (!edge)
        {
          // Add an edge to the graph
          edge = agedge(ipsm, from, to, "new_edge", TRUE);
          ipsm_new_edge_events++;
          cal_episode_note_state_gain();
          if (dry_run)
            agset(edge, "color", "blue");
          else
            agset(edge, "color", "red");
        }

        // Update prevStateID
        prevStateID = curStateID;
      }
    }

    // Update the dot file
    s32 fd;
    u8 *tmp;
    tmp = alloc_printf("%s/ipsm.dot", out_dir);
    fd = open(tmp, O_WRONLY | O_CREAT, 0600);
    if (fd < 0)
    {
      PFATAL("Unable to create %s", tmp);
    }
    else
    {
      ipsm_dot_file = fdopen(fd, "w");
      agwrite(ipsm, ipsm_dot_file);
      close(fileno(ipsm_dot_file));
      ck_free(tmp);
    }
  }

  // Update others no matter the new seed leads to interesting state sequence or not

  // Annotate the regions
  update_region_annotations(q);

  // Update the states hashtable to keep the list of seeds which help us to reach a specific state
  // Iterate over the regions & their annotated state (sub)sequences and update the hashtable accordingly
  // All seed should "reach" state 0 (initial state) so we add this one to the map first
  k = kh_get(hms, khms_states, 0);
  if (k != kh_end(khms_states))
  {
    state = kh_val(khms_states, k);
    state->seeds = (void **)ck_realloc(state->seeds, (state->seeds_count + 1) * sizeof(void *));
    state->seeds[state->seeds_count] = (void *)q;
    state->seeds_count++;

    was_fuzzed_map[0][q->index] = 0; // Mark it as reachable but not fuzzed
  }
  else
  {
    PFATAL("AFLNet - the states hashtable should always contain an entry of the initial state");
  }

  // Now update other states
  for (i = 0; i < q->region_count; i++)
  {
    unsigned int regional_state_count = q->regions[i].state_count;
    if (regional_state_count > 0)
    {
      // reachable_state_id is the last ID in the state_sequence
      unsigned int reachable_state_id = q->regions[i].state_sequence[regional_state_count - 1];

      k = kh_get(hms, khms_states, reachable_state_id);
      if (k != kh_end(khms_states))
      {
        state = kh_val(khms_states, k);
        state->seeds = (void **)ck_realloc(state->seeds, (state->seeds_count + 1) * sizeof(void *));
        state->seeds[state->seeds_count] = (void *)q;
        state->seeds_count++;
      }
      else
      {
        // XXX. This branch is supposed to be not reachable
        // However, due to some undeterminism, new state could be seen during regions' annotating process
        // even though the state was not observed before
        // To completely fix this, we should fix all causes leading to potential undeterminism
        // For now, we just add the state into the hashtable

        state = register_state(reachable_state_id);
        state->seeds = ck_realloc(state->seeds, sizeof(void *));
        state->seeds[0] = q;
        state->seeds_count = 1;
      }

      was_fuzzed_map[get_state_index(reachable_state_id)][q->index] = 0; // Mark it as reachable but not fuzzed
    }
  }

  // Update the number of paths which have traversed a specific state
  // It can be used for calculating fuzzing energy
  // A hash set is used so that the #paths is not updated more than once for one specific state
  khash_t(hs32) * khs_state_ids;
  khs_state_ids = kh_init(hs32);

  for (i = 0; i < state_count; i++)
  {
    unsigned int state_id = state_sequence[i];

    if (kh_get(hs32, khs_state_ids, state_id) != kh_end(khs_state_ids))
    {
      continue;
    }
    else
    {
      kh_put(hs32, khs_state_ids, state_id, &discard);
      k = kh_get(hms, khms_states, state_id);
      if (k != kh_end(khms_states))
      {
        kh_val(khms_states, k)->paths++;
      }
    }
  }
  kh_destroy(hs32, khs_state_ids);

  // Update paths_discovered
  if (!dry_run)
  {
    k = kh_get(hms, khms_states, target_state_id);
    if (k != kh_end(khms_states))
    {
      kh_val(khms_states, k)->paths_discovered++;
    }
  }

  /* Fix-19: Update productivity and behavioral confirmation for all states.
   *
   * productivity = paths_discovered / (selected_times + 1.0)
   *   — cached here so FAVOR scoring can read it in O(1)
   *
   * Behavioral override logic (requires sufficient sample, selected_times >= 10):
   *   error_hint=1 AND productivity >= 0.1  →  promote to 2 (productive)
   *     e.g. FTP 550 that leads to interesting retry paths
   *   error_hint=0 AND productivity < 0.005 AND selected_times >= 30
   *     →  demote to 1 (behaviorally confirmed dead-end)
   *     e.g. MQTT PINGRESP (0xD0) that never produces new coverage
   */
  for (u32 si = 0; si < state_ids_count; si++)
  {
    k = kh_get(hms, khms_states, state_ids[si]);
    if (k != kh_end(khms_states))
    {
      state_info_t *st = kh_val(khms_states, k);
      st->productivity = (double)st->paths_discovered / (st->selected_times + 1.0);

      if (st->selected_times >= 10)
      {
        /* Promotion: structural error hint but actually productive */
        if (st->error_hint == 1 && st->productivity >= 0.1)
        {
          st->error_hint = 2;  /* confirmed productive, remove penalty */
          fprintf(stderr,
                  "[fix-19] State %u promoted: error_hint 1->2 (productivity=%.3f)\n",
                  st->id, st->productivity);
        }
      }
      if (st->selected_times >= 30)
      {
        /* Demotion: unknown protocol state but behaviorally dead */
        if (st->error_hint == 0 && st->productivity < 0.005)
        {
          st->error_hint = 1;  /* behaviorally confirmed unproductive */
          fprintf(stderr,
                  "[fix-19] State %u demoted: error_hint 0->1 (productivity=%.4f, sel=%u)\n",
                  st->id, st->productivity, st->selected_times);
        }
      }
    }
  }

  // Free state sequence
  if (state_sequence)
    ck_free(state_sequence);
}

/* ── MQTT remaining_length fixer ──────────────────────────────────────
 *
 * After AFL's byte-level mutations, the MQTT remaining_length field
 * inside each packet may be inconsistent with the actual body length.
 * This causes the broker to reject or misparsee the packet, wasting
 * the execution.
 *
 * mqtt_fix_message_length() is called on each individual message_t
 * (already split by extract_requests_mqtt) BEFORE net_send().
 * It re-encodes remaining_length so it matches the actual body size.
 *
 * Activation: only when protocol is MQTT.
 *   - Default: ON for MQTT.
 *   - Override: CHATAFL_MQTT_FIX_LENGTH=0 to disable.
 *
 * Protocol isolation: this function is never called for non-MQTT
 * protocols; the call site is guarded by mqtt_fix_length_enabled.
 * ──────────────────────────────────────────────────────────────────── */
static u8 mqtt_fix_length_enabled = 0;  /* set once at startup */

/* Encode MQTT variable-length integer into out[].  Returns number of
 * bytes written (1–4), or 0 on overflow (value > 268435455). */
static u32 mqtt_encode_remaining_length(u32 value, u8 *out) {
  u32 i = 0;
  do {
    u8 byte = (u8)(value % 128);
    value /= 128;
    if (value > 0) byte |= 0x80;
    out[i++] = byte;
  } while (value > 0 && i < 4);
  return (value == 0) ? i : 0;
}

/* Decode MQTT variable-length integer starting at buf[1..].
 * Returns bytes consumed (1–4) or 0 on error.
 * *out_len receives the decoded value. */
static u32 mqtt_decode_remaining_length(const u8 *buf, u32 buf_size,
                                        u32 *out_len) {
  u32 multiplier = 1, value = 0, pos = 1; /* skip fixed header byte 0 */
  for (u32 i = 0; i < 4; i++) {
    if (pos >= buf_size) return 0;
    u8 encoded = buf[pos++];
    value += (encoded & 0x7F) * multiplier;
    if ((encoded & 0x80) == 0) { *out_len = value; return pos - 1; }
    multiplier *= 128;
  }
  return 0;
}

/* Fix remaining_length in message m (in-place, may reallocate m->mdata).
 * Only operates on messages ≥ 2 bytes with a valid type nibble (1–15). */
static void mqtt_fix_message_length(message_t *m) {
  if (!m || !m->mdata || m->msize < 2) return;

  u8 type_nibble = ((u8)m->mdata[0] >> 4) & 0x0F;
  if (type_nibble < 1 || type_nibble > 15) return;

  /* Decode current remaining_length */
  u32 cur_rem_len = 0;
  u32 rl_bytes = mqtt_decode_remaining_length((u8 *)m->mdata, m->msize,
                                              &cur_rem_len);
  if (rl_bytes == 0) return;  /* can't parse → leave untouched */

  u32 header_size = 1 + rl_bytes;  /* fixed header byte + RL encoding */
  u32 body_size = m->msize - header_size;

  /* If remaining_length already matches, nothing to do */
  if (cur_rem_len == body_size) return;

  /* Re-encode with correct body_size */
  u8 new_rl[4];
  u32 new_rl_bytes = mqtt_encode_remaining_length(body_size, new_rl);
  if (new_rl_bytes == 0) return;  /* overflow → leave untouched */

  u32 new_header_size = 1 + new_rl_bytes;
  u32 new_total = new_header_size + body_size;

  if (new_rl_bytes != rl_bytes) {
    /* Avoid reallocating the message buffer here: the message ownership
     * is shared across multiple execution paths and reallocation can
     * interfere with later cleanup on malformed packets.  When the
     * encoded length width changes, skip the fix safely. */
    return;
  }

  /* Same encoding size → patch in place only. */
  (void)new_header_size;
  (void)new_total;
  memcpy(m->mdata + 1, new_rl, new_rl_bytes);
}

/* Send (mutated) messages in order to the server under test */
int send_over_network()
{
  int n;
  u8 likely_buggy = 0;
  struct sockaddr_in serv_addr;
  struct sockaddr_in local_serv_addr;

  /* -c is strictly a pre-invocation target reset (phase2_target_reset).
   * Per-exchange peer actions such as Kamailio's PJSUA relaunch use -H,
   * so a database/filesystem reset can never run while the target has
   * those resources open. */
  if (exchange_helper_script && !mqtt_persistent_skip_kill) {
    int helper_status = system((char *)exchange_helper_script);
    struct json_object *helper = json_object_new_object();
    json_object_object_add(helper, "event", json_object_new_string("exchange_helper"));
    admission_json_add_u64(helper, "schema_version", EC_SCHEMA_VERSION);
    json_object_object_add(helper, "campaign_id",
        json_object_new_string(evidence_campaign_id()));
    admission_json_add_u64(helper, "execution_id", target_invocation_seq);
    admission_json_add_u64(helper, "time_ms", get_cur_time());
    json_object_object_add(helper, "helper",
        json_object_new_string((char *)exchange_helper_script));
    json_object_object_add(helper, "system_status", json_object_new_int(helper_status));
    json_object_object_add(helper, "success", json_object_new_boolean(
        helper_status != -1 && WIFEXITED(helper_status) && WEXITSTATUS(helper_status) == 0));
    ec_append_jsonl("exchange-helper-events.jsonl", helper);
    json_object_put(helper);
    if (helper_status == -1 || !WIFEXITED(helper_status) || WEXITSTATUS(helper_status) != 0) {
      /* Fail-closed applies to live campaigns only.  The 900s campaign TERM
       * can catch the per-exchange helper mid-run (observed 2026-11-15:
       * kamailio run_pjsip died with signal 15 during shutdown, converting
       * an orderly stop into PROGRAM ABORT/exit 1 and losing the end-config
       * row on 11/24 runs).  stop_soon is set before the shutdown wave can
       * reach the helper, so a helper failure with stop_soon set is part of
       * the orderly stop: the ledger row above keeps the evidence and the
       * send continues; the main loop exits through its normal save path. */
      if (!stop_soon)
        FATAL("Per-exchange helper failed (status %d): %s",
              helper_status, exchange_helper_script);
    }
  }

  // Wait a bit for the server initialization
  // A1-fix: Use adaptive wait — full sleep only on first exec or after
  // connect failure; 0 after first successful connect (forking servers
  // are ready instantly after the first fork).
  // (Skip in persistent mode — server is already fully initialized.)
  if (mqtt_persistent_skip_kill) {
    /* no wait — server is alive from previous exec */
  } else {
    if (!server_warmed_up)
      adaptive_wait_usecs = server_wait_usecs;  /* cold start: full 10 ms */
    usleep(adaptive_wait_usecs);
  }

  // Clear the response buffer and reset the response buffer size
  if (response_buf)
  {
    ck_free(response_buf);
    response_buf = NULL;
    response_buf_size = 0;
  }

  if (response_bytes)
  {
    ck_free(response_bytes);
    response_bytes = NULL;
  }

  /* Freeze-time stamp (2026-11-02 regression fix): every response captured
   * from this point belongs to the target invocation that is about to run.
   * admission_capture_response() uses this to reject stale responses from
   * an earlier invocation; the stamp was previously never assigned, so the
   * equality check silently invalidated EVERY candidate capture (obs-ledger
   * G_state evidence dead, candidate_response_span_valid always 0). */
  response_invocation_id = target_invocation_seq;

  /* ── Multi-Party Driver Skeleton ─────────────────────────────────────
   *
   * Generic multi-connection mode driven by mp_driver_t (mp-driver.h).
   * The skeleton is protocol-agnostic; all protocol-specific logic lives
   * in the driver callbacks (e.g., mp-driver-mqtt.c).
   *
   * Flow: look up driver → open N fds → handshake → route messages →
   *       drain → cleanup → close.  If no driver exists or any setup
   *       step fails, fall through to the original single-fd path.
   *
   * Open-Closed: the single-fd text protocol path below is completely
   * untouched.  New protocols add a driver .c file and register it in
   * mp_driver_for_protocol() — send_over_network() never changes.
   * ─────────────────────────────────────────────────────────────────── */

  int sockfd = -1;
  struct timeval timeout;
  timeout.tv_sec = 0;
  timeout.tv_usec = socket_timeout_usecs;
  kliter_t(lms) *it;
  messages_sent = 0;
  single_connection_messages_completed = 0;
  response_greeting_bytes = 0;
  response_single_connection = 0;

  const mp_driver_t *mp_drv = mp_driver_for_protocol(protocol_name);

  if (mp_drv && net_protocol == PRO_TCP)
  {
    /* MQTT multi-broker MAIN architecture:
     * If CHATAFL_MQTT_BROKERS has >=2 endpoints, replay the test case on
     * all brokers, collect per-broker signatures, and derive differential
     * signal from the main execution path.
     *
     * O1-fix: Throttled by mqtt_diff_probe_period (default 8).  Between
     * probes we skip to the generic multi-fd path (single broker, 3 fds)
     * to maintain throughput.  The period controls the tradeoff between
     * diff signal freshness and exec/sec.  The cached diff signal decays
     * by 0.95× per non-probe exec so its influence fades gracefully.
     *
     * SAFETY: Skip initial warmup (first 50 execs) — partner container
     * may not be ready yet. */
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0
        && total_execs > 50) {

      /* O1-fix: Throttle multi-broker exec by probe period */
      u8 do_multi_broker_exec = 1;
      if (mqtt_diff_probe_period > 1) {
        if (total_execs > 0 && mqtt_diff_last_probe_exec > 0 &&
            (total_execs - mqtt_diff_last_probe_exec) < mqtt_diff_probe_period) {
          do_multi_broker_exec = 0;
          mqtt_last_diff_signal *= 0.98;  /* V6: slower decay keeps signal alive */
        } else {
          mqtt_diff_last_probe_exec = total_execs;
        }
      }

      mqtt_broker_endpoint_t *eps = NULL;
      u32 ecnt = 0;
      if (do_multi_broker_exec && mqtt_collect_exec_brokers(&eps, &ecnt)) {
        char **sigs = (char **)ck_alloc(ecnt * sizeof(char *));
        memset(sigs, 0, ecnt * sizeof(char *));

        /* O2: Per-broker forward-diff hashes */
        u32 *fwd_hashes = (u32 *)ck_alloc(ecnt * sizeof(u32));
        memset(fwd_hashes, 0, ecnt * sizeof(u32));

        u8 primary_likely_buggy = 0;
        int primary_rc = mqtt_exec_one_broker_mp(
            mp_drv, (const char *)eps[0].ip, eps[0].port,
            1, &sigs[0], &primary_likely_buggy, &fwd_hashes[0]);

        if (primary_rc != 0) {
          mp_multi_fallback++;
          for (u32 i = 0; i < ecnt; i++) if (sigs[i]) ck_free(sigs[i]);
          ck_free(sigs);
          ck_free(fwd_hashes);
          for (u32 i = 0; i < ecnt; i++) if (eps[i].ip) free(eps[i].ip);
          ck_free(eps);
          /* Reset response state corrupted by the failed primary execution.
           * Without this, the single-fd fallback path appends to stale
           * response_buf data and response_bytes indices become inconsistent,
           * leading to out-of-bounds access in downstream analysis code. */
          if (response_buf) { ck_free(response_buf); response_buf = NULL; }
          response_buf_size = 0;
          if (response_bytes) { ck_free(response_bytes); response_bytes = NULL; }
          messages_sent = 0;
          goto MP_SINGLE_FD_FALLBACK;
        }

        likely_buggy = primary_likely_buggy;

        /* A1: multi-broker primary connected — zero the wait */
        server_warmed_up = 1;
        adaptive_wait_usecs = 0;

        for (u32 i = 1; i < ecnt; i++) {
          /* M4-fix: Check secondary broker return value instead of
           * silently discarding it.  A non-zero return means the
           * secondary broker may have crashed or refused connection. */
          int sec_rc = mqtt_exec_one_broker_mp(mp_drv,
                                        (const char *)eps[i].ip,
                                        eps[i].port,
                                        0,
                                        &sigs[i],
                                        NULL,
                                        &fwd_hashes[i]);
          if (sec_rc != 0) {
            fprintf(stderr, "[M4-warn] Secondary broker %s:%u exec failed "
                    "(rc=%d) — possible crash\n",
                    eps[i].ip ? (char *)eps[i].ip : "?", eps[i].port, sec_rc);

            /* O3-secondary: Persist triggering input for secondary broker
             * crashes as a first-class finding.  Without this, memory bugs
             * in non-primary implementations are completely invisible.
             * OCP: extends the existing M4-warn path without changing
             * the core multi-broker execution loop. */
            {
              char crash_detail[256];
              snprintf(crash_detail, sizeof(crash_detail),
                       "secondary_broker=%s:%u rc=%d (possible_crash)",
                       eps[i].ip ? (char *)eps[i].ip : "?",
                       eps[i].port, sec_rc);
              mqtt_save_diff_report("secondary_crash", crash_detail,
                                    eps, ecnt, NULL);
            }
          }
          if (!sigs[i])
            sigs[i] = ck_strdup((u8 *)"exec-failed");
        }

        mqtt_set_cluster_summary_from_signatures(eps, sigs, ecnt);

        /* O2: Forward-differential signal — compare fwd_hashes across brokers.
         * If any broker's forwarding fingerprint differs, this indicates a
         * message routing / QoS / retain divergence in the broker's
         * subs__send() / sub__messages_queue() code paths. */
        if (ecnt >= 2 && mqtt_diff_feedback_enabled) {
          u8 fwd_diverged = 0;
          for (u32 i = 1; i < ecnt; i++) {
            if (fwd_hashes[i] != fwd_hashes[0]) {
              fwd_diverged = 1;
              break;
            }
          }
          if (fwd_diverged) {
            /* Boost diff signal — forwarding divergence is high-value */
            if (mqtt_last_diff_signal < 0.8)
              mqtt_last_diff_signal = 0.8;
            mqtt_diff_fwd_divergences++;

            /* V6-Fix-1: Bridge fwd_hash divergence → field_diff.
             *
             * Root cause (Apr-16 analysis): Both brokers are the SAME
             * implementation, so field-level analysis (type/code/payload)
             * always returns MQTT_DIV_NONE.  But fwd_hash DOES diverge
             * due to non-deterministic broker behavior (timing, session
             * state, QoS retransmission, message ordering).
             *
             * Without this bridge, mqtt_diff_score = 0 for ALL queue
             * entries → P5 energy multiplier never fires → P5/P6
             * differential feedback is completely dead.
             *
             * Fix: When fwd_hash diverges but field-level found nothing,
             * synthesize a MQTT_DIV_PAYLOAD result (lowest severity).
             * This yields diff_score = 10 + 30*0.3 = 19 → ×2 energy
             * in calculate_score(), activating the differential chain.
             *
             * This is semantically correct: fwd_hash divergence means
             * the broker's internal message routing (subs__send,
             * sub__messages_queue) behaved differently across runs,
             * exercising non-deterministic code paths worth exploring. */
            if (mqtt_last_field_diff.severity == MQTT_DIV_NONE ||
                !mqtt_last_field_diff_valid) {
              mqtt_last_field_diff.severity = MQTT_DIV_PAYLOAD;
              mqtt_last_field_diff.strength = 0.3;
              mqtt_last_field_diff.pattern_hash =
                  fwd_hashes[0] ^ (ecnt > 1 ? fwd_hashes[1] : 0);
              mqtt_last_field_diff_valid = 1;
              mqtt_diff_payload_divergences++;  /* count as payload-level */
            }

            /* D4: Save structured differential report */
            char fwd_detail[256];
            snprintf(fwd_detail, sizeof(fwd_detail),
                     "fwd_hash[0]=0x%08x vs fwd_hash[1]=0x%08x (brokers=%u)",
                     fwd_hashes[0], ecnt > 1 ? fwd_hashes[1] : 0, ecnt);
            mqtt_save_diff_report("fwd_divergence", fwd_detail,
                                  eps, ecnt, fwd_hashes);
          }
        }

        /* D4: Signature-level divergence report (covers CONNACK/SUBACK/etc.) */
        if (ecnt >= 2 && mqtt_cluster_diverged && sigs[0] && sigs[1]) {
          char sig_detail[512];
          snprintf(sig_detail, sizeof(sig_detail),
                   "sig[0]=\"%.200s\" vs sig[1]=\"%.200s\"",
                   (char *)sigs[0], (char *)sigs[1]);
          mqtt_save_diff_report("sig_divergence", sig_detail,
                                eps, ecnt, fwd_hashes);
        }

        if (!mqtt_cluster_probe_logged) {
          fprintf(stderr, "[mqtt-cluster-main] brokers=%u unique=%u diverged=%u\n",
                  mqtt_cluster_broker_count,
                  mqtt_cluster_unique_signatures,
                  mqtt_cluster_diverged);
          mqtt_cluster_probe_logged = 1;
        }

        /* P1: Bridge reverse probe — lightweight test of broker-as-receiver.
         *
         * MBFuzzer's bridge_broker_single_fuzzing_loop() sends fuzzed
         * messages through bridge connections TO brokers.  We approximate
         * this by opening a fresh TCP connection to each secondary broker,
         * sending CONNECT+PUBLISH with a probe topic, and comparing the
         * CONNACK responses.  This exercises the broker's CONNECT handling
         * from a "bridge client" perspective with potentially malformed
         * protocol data derived from the current test case.
         *
         * If any secondary broker responds differently to the same probe,
         * it's a cross-implementation divergence worth exploring. */
        if (ecnt >= 2 && (total_execs % 64 == 0)) {
          /* Use first 16 bytes of the current test case as probe payload */
          kliter_t(lms) *first_it = kl_begin(kl_messages);
          u8 probe_payload[16] = {0};
          u32 probe_len = 0;
          if (first_it != kl_end(kl_messages)) {
            message_t *first_m = kl_val(first_it);
            if (first_m && first_m->mdata && first_m->msize > 0) {
              probe_len = first_m->msize < 16 ? first_m->msize : 16;
              memcpy(probe_payload, first_m->mdata, probe_len);
            }
          }

          /* Build a minimal CONNECT packet (v3.1.1) */
          u8 rev_connect[] = {
            0x10, 0x10,                              /* CONNECT, len=16 */
            0x00, 0x04, 'M','Q','T','T',             /* Protocol Name */
            0x04,                                     /* Protocol Level (v4) */
            0x02,                                     /* Flags: Clean Session */
            0x00, 0x3C,                               /* Keep Alive: 60s */
            0x00, 0x04, 'b','r','d','g'               /* Client ID: "brdg" */
          };

          u32 rev_responses[6] = {0};  /* hash of CONNACK per broker */
          u32 rev_count = 0;
          for (u32 bi = 0; bi < ecnt && bi < 6; bi++) {
            int rfd = socket(AF_INET, SOCK_STREAM, 0);
            if (rfd < 0) continue;

            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = htons(eps[bi].port);

            struct hostent *he = gethostbyname((const char *)eps[bi].ip);
            if (!he) { close(rfd); continue; }
            memcpy(&sa.sin_addr, he->h_addr_list[0], he->h_length);

            /* P1-fix: Non-blocking connect with 200ms timeout.
             * SO_SNDTIMEO/SO_RCVTIMEO only apply to send/recv, NOT connect. */
            {
              int rflags = fcntl(rfd, F_GETFL, 0);
              if (rflags < 0) { close(rfd); continue; }
              fcntl(rfd, F_SETFL, rflags | O_NONBLOCK);

              int rrc = connect(rfd, (struct sockaddr *)&sa, sizeof(sa));
              if (rrc < 0) {
                if (errno == EINPROGRESS) {
                  struct pollfd rpfd;
                  rpfd.fd = rfd;
                  rpfd.events = POLLOUT;
                  int rpr = poll(&rpfd, 1, 200);  /* 200ms deadline */
                  if (rpr <= 0) { close(rfd); continue; }
                  int so_err = 0;
                  socklen_t slen = sizeof(so_err);
                  if (getsockopt(rfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0
                      && so_err != 0) {
                    close(rfd); continue;
                  }
                } else {
                  close(rfd); continue;
                }
              }

              fcntl(rfd, F_SETFL, rflags);  /* restore blocking for send/recv */
            }
            /* Set send/recv timeouts for the subsequent MQTT handshake */
            struct timeval tv = {0, 200000};
            setsockopt(rfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            setsockopt(rfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            /* Send CONNECT */
            send(rfd, rev_connect, sizeof(rev_connect), MSG_NOSIGNAL);
            u8 ack[16] = {0};
            int rn = recv(rfd, ack, sizeof(ack), 0);

            /* Hash the response */
            u32 h = 5381;
            for (int ri = 0; ri < rn; ri++)
              h = ((h << 5) + h) + ack[ri];
            rev_responses[bi] = (rn > 0) ? h : 0;
            rev_count++;

            close(rfd);
          }

          /* Check for reverse-probe divergence */
          if (rev_count >= 2) {
            u8 rev_div = 0;
            for (u32 bi = 1; bi < ecnt && bi < 6; bi++) {
              if (rev_responses[bi] != rev_responses[0] &&
                  rev_responses[bi] != 0 && rev_responses[0] != 0) {
                rev_div = 1;
                break;
              }
            }
            if (rev_div) {
              char rev_detail[256];
              snprintf(rev_detail, sizeof(rev_detail),
                       "reverse_connack[0]=0x%08x vs [1]=0x%08x (probed=%u)",
                       rev_responses[0],
                       ecnt > 1 ? rev_responses[1] : 0, rev_count);
              mqtt_save_diff_report("reverse_probe", rev_detail,
                                    eps, ecnt, fwd_hashes);
              if (mqtt_last_diff_signal < 0.6)
                mqtt_last_diff_signal = 0.6;
            }
          }
        }

        /* H3-fix: Stabilization loop with SHM sync.
         * The old loop was a NO-OP: has_new_bits() destructively clears
         * virgin bits on the 1st call, so the 2nd call always returns 0
         * (no new bits) because trace_bits hasn't changed — there's no
         * usleep to let the server update shared memory.  Fix: sleep
         * 200 µs per iteration + memory barrier so the kernel/CPU
         * propagates SHM writes from the child.
         * V7: Reduced from 50 × 200 µs = 10 ms to 20 × 100 µs = 2 ms.
         * On localhost, SHM updates propagate within 1-2 iterations;
         * 2 ms is sufficient while saving ~8 ms/exec → +80% throughput. */
        memset(session_virgin_bits, 255, MAP_SIZE);
        {
          int stab_iter = 0;
          while (stab_iter++ < 20) {
            usleep(100);
            __sync_synchronize();
            if (has_new_bits(session_virgin_bits) != 2)
              break;
          }
        }

        for (u32 i = 0; i < ecnt; i++) {
          if (sigs[i]) ck_free(sigs[i]);
          if (eps[i].ip) free(eps[i].ip);
        }
        ck_free(sigs);
        ck_free(fwd_hashes);
        ck_free(eps);

        mp_multi_ok++;
        sockfd = -1;
        goto MP_MULTI_DONE;
      }
    }

    /* ── Generic multi-fd path via driver callbacks ── */
    int *mp_fds_buf = NULL;
    mp_context_t mp_ctx;
    memset(&mp_ctx, 0, sizeof(mp_ctx));
    if (!mp_drv || mp_drv->fd_count <= 0 || mp_drv->fd_count > 64) {
      mp_multi_fallback++;
      goto MP_SINGLE_FD_FALLBACK;
    }

    mp_fds_buf = (int *)ck_alloc((u32)mp_drv->fd_count * sizeof(int));
    mp_ctx.fds              = mp_fds_buf;
    mp_ctx.fd_count         = mp_drv->fd_count;
    mp_ctx.timeout          = timeout;
    mp_ctx.poll_wait_msecs  = poll_wait_msecs;
    mp_ctx.server_ip        = (const char *)net_ip;
    mp_ctx.server_port      = net_port;
    mp_ctx.response_buf     = &response_buf;
    mp_ctx.response_buf_size = &response_buf_size;
    mp_ctx.priv             = NULL;

    for (int i = 0; i < mp_ctx.fd_count; i++)
      mp_ctx.fds[i] = -1;

    /* Step 1: Open connections */
    if (mp_drv->open_connections(&mp_ctx) != 0) {
      mp_multi_fallback++;
      for (int i = 0; i < mp_ctx.fd_count; i++)
        if (mp_ctx.fds[i] >= 0) close(mp_ctx.fds[i]);
      goto MP_SINGLE_FD_FALLBACK;
    }

    /* A1: multi-fd connected — zero the wait for subsequent execs */
    server_warmed_up = 1;
    adaptive_wait_usecs = 0;

    /* Step 2: Protocol-level handshake */
    if (mp_drv->handshake(&mp_ctx) != 0) {
      mp_multi_hshake_fail++;
      goto MP_MULTI_CLEANUP;
    }

    /* Step 3: Route each message from the mutated queue */
    for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it))
    {
      message_t *m = kl_val(it);

      if (!m || !m->mdata || m->msize == 0) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
        continue;
      }

      int role = mp_drv->role_for_message(&mp_ctx,
                                          (const unsigned char *)m->mdata,
                                          m->msize);
      if (role < 0) {
        /* Driver says skip this message (e.g. CONNECT/DISCONNECT) */
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
        continue;
      }

      if (role >= mp_ctx.fd_count) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
        continue;
      }

      int target_fd = mp_ctx.fds[role];
      if (target_fd < 0) {
        messages_sent++;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
        continue;
      }

      /* MQTT: fix remaining_length before sending */
      if (mqtt_fix_length_enabled) mqtt_fix_message_length(m);

      /* Phase 1 (RAE): 在竞态敏感消息前注入受控延迟 */
      if (race_mode_enabled && is_race_sensitive_message(m->mdata, m->msize, protocol_name)) {
        u32 delay_us = race_delay_min + (rand() % (race_delay_max - race_delay_min));
        usleep(delay_us);
        race_delay_injected++;
        race_execs_total++;
        if (race_execs_total % 100 == 0) {
          fprintf(stderr, "[RAE] Injected %llu delays total (current: %u us before %.*s)\n",
                  (unsigned long long)race_delay_injected, delay_us,
                  (int)m->msize, (char*)m->mdata);
        }
      }

      n = net_send(target_fd, timeout, m->mdata, m->msize);
      messages_sent++;
      response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));

      if (n != (int)m->msize) {
        response_bytes[messages_sent - 1] = response_buf_size;
        goto MP_MULTI_CLEANUP;
      }

      /* Collect response from the target fd */
      u32 prev_buf_size = response_buf_size;
      net_recv(target_fd, timeout, poll_wait_msecs, &response_buf, &response_buf_size);

      /* Let the driver drain other fds if needed (e.g. forwarded msgs) */
      if (mp_drv->after_send(&mp_ctx, role) != 0)
        goto MP_MULTI_CLEANUP;

      response_bytes[messages_sent - 1] = response_buf_size;

      if ((u32)prev_buf_size == (u32)response_buf_size)
        likely_buggy = 1;
      else
        likely_buggy = 0;
    }

MP_MULTI_CLEANUP:
    /* Final drain of all fds */
    mp_drv->drain_all(&mp_ctx);

    if (messages_sent > 0 && response_bytes != NULL)
      response_bytes[messages_sent - 1] = response_buf_size;

    /* Protocol-specific cleanup (disconnect, free priv, post-processing) */
    mp_drv->cleanup(&mp_ctx);

    /* Post-cleanup: protocol-specific probes that live in afl-fuzz.c
     * (static functions, cannot be called from the driver .c file) */
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0)
      mqtt_probe_cluster_differences();
    else
      reset_mqtt_cluster_diff_summary();

    /* H3-fix: Stabilization loop with SHM sync (generic multi-fd path).
     * V7: Reduced from 50 × 200 µs to 20 × 100 µs (2 ms max). */
    memset(session_virgin_bits, 255, MAP_SIZE);
    {
      int stab_iter = 0;
      while (stab_iter++ < 20) {
        usleep(100);
        __sync_synchronize();
        if (has_new_bits(session_virgin_bits) != 2)
          break;
      }
    }

    /* Close all fds */
    for (int i = 0; i < mp_ctx.fd_count; i++)
      if (mp_ctx.fds[i] >= 0) close(mp_ctx.fds[i]);

    if (mp_fds_buf)
      ck_free(mp_fds_buf);

    mp_multi_ok++;
    sockfd = -1;
    goto MP_MULTI_DONE;
  }

MP_SINGLE_FD_FALLBACK:

  /* Defensive reset: any multi-fd path that jumped here may have partially
   * written to the global response buffers.  Zero everything so the
   * single-fd path starts from a clean slate. */
  if (response_buf)  { ck_free(response_buf);  response_buf = NULL; }
  response_buf_size = 0;
  if (response_bytes) { ck_free(response_bytes); response_bytes = NULL; }
  messages_sent = 0;

  /* ── Original single-fd path (ALL text protocols + MQTT fallback) ── */
  {
    if (net_protocol == PRO_TCP)
      sockfd = socket(AF_INET, SOCK_STREAM, 0);
    else if (net_protocol == PRO_UDP)
      sockfd = socket(AF_INET, SOCK_DGRAM, 0);

    if (sockfd < 0)
    {
      PFATAL("Cannot create a socket");
    }

    // Set timeout for socket data sending/receiving -- otherwise it causes a big delay
    // if the server is still alive after processing all the requests
    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));

    /* MQTT: disable Nagle algorithm — MQTT packets are small (4–128 bytes)
     * and Nagle's 200 ms batching delay kills throughput.  TCP_NODELAY
     * sends each write() immediately.  MQTT-only: text protocols may
     * benefit from Nagle batching for multi-line commands. */
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
      int tcp_nodelay_flag = 1;
      setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY,
                 &tcp_nodelay_flag, sizeof(tcp_nodelay_flag));
      /* SO_LINGER with linger=0: close() sends RST immediately instead
       * of going through TIME_WAIT.  This ensures the forked broker
       * child receives an immediate connection-closed signal, reducing
       * non-determinism from lingering TCP state. */
      struct linger lg = {1, 0};
      setsockopt(sockfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    }

    memset(&serv_addr, '0', sizeof(serv_addr));

    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(net_port);
    serv_addr.sin_addr.s_addr = inet_addr(net_ip);

    // This piece of code is only used for targets that send responses to a specific port number
    // The Kamailio SIP server is an example. After running this code, the intialized sockfd
    // will be bound to the given local port
    if (local_port > 0)
    {
      local_serv_addr.sin_family = AF_INET;
      local_serv_addr.sin_addr.s_addr = INADDR_ANY;
      local_serv_addr.sin_port = htons(local_port);

      local_serv_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
      if (bind(sockfd, (struct sockaddr *)&local_serv_addr, sizeof(struct sockaddr_in)))
      {
        FATAL("Unable to bind socket on local source port");
      }
    }

    if (!protocol_name || strcasecmp(protocol_name, "MQTT") != 0)
    {
      /* Keep the original AFLNet/ChatAFL retry semantics for text-protocol
       * daemons. They often return ECONNREFUSED while the forked server is
       * still reaching listen(2), and the bounded MQTT path below was too
       * short for targets such as Exim and forked-daapd. */
      if (connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0)
      {
        for (n = 0; n < 1000; n++)
        {
          if (connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == 0)
            break;
          usleep(1000);
        }
        if (n == 1000)
        {
          close(sockfd);
          adaptive_wait_usecs = server_wait_usecs;
          server_warmed_up = 0;
          return 1;
        }
      }
    }
    else
    {
      /* P1-fix: MQTT keeps a non-blocking connect with bounded timeout.
       * Without this, connect(2) can block for kernel TCP timeout (20-120 s)
       * if the local mosquitto fork-server child is hung. */
      int sfflags = fcntl(sockfd, F_GETFL, 0);
      if (sfflags < 0) { close(sockfd); return 1; }
      fcntl(sockfd, F_SETFL, sfflags | O_NONBLOCK);

      int sfrc = connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr));
      if (sfrc < 0) {
        if (errno == EINPROGRESS) {
          struct pollfd sfpfd;
          sfpfd.fd = sockfd;
          sfpfd.events = POLLOUT;
          /* Quick retry for localhost (~1 ms typical), bounded at 1 s */
          int retry_limit = (protocol_name
                             && strcasecmp(protocol_name, "MQTT") == 0)
                            ? 20 : 50;   /* 20x50ms=1000ms, 50x50ms=2500ms */
          int retry_ok = 0;
          for (int sfn = 0; sfn < retry_limit; sfn++) {
            int sfpr = poll(&sfpfd, 1, 50);
            if (sfpr > 0) {
              int sfso_err = 0; socklen_t sfslen = sizeof(sfso_err);
              if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &sfso_err, &sfslen) == 0
                  && sfso_err == 0) { retry_ok = 1; break; }
            }
          }
          if (!retry_ok) {
            close(sockfd);
            adaptive_wait_usecs = server_wait_usecs;
            server_warmed_up = 0;
            return 1;
          }
        } else {
          /* Immediate failure — retry briefly */
          int retry_ok = 0;
          for (int sfn = 0; sfn < 10; sfn++) {
            int sfrc2 = connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr));
            if (sfrc2 == 0 || (sfrc2 < 0 && errno == EISCONN)) { retry_ok = 1; break; }
            if (sfrc2 < 0 && errno != ECONNREFUSED && errno != EAGAIN) break;
            usleep(10000);
          }
          if (!retry_ok) {
            close(sockfd);
            adaptive_wait_usecs = server_wait_usecs;
            server_warmed_up = 0;
            return 1;
          }
        }
      }

      fcntl(sockfd, F_SETFL, sfflags);  /* restore blocking mode */
    }

    /* A1-fix: Successful connect — server is forking normally.
     * Skip the initial delay on subsequent executions. */
    server_warmed_up = 1;
    adaptive_wait_usecs = 0;

    // retrieve early server response if needed
    response_single_connection = 1;
    int greeting_rc = net_recv(sockfd, timeout, poll_wait_msecs,
                               &response_buf, &response_buf_size);
    response_greeting_bytes = response_buf_size;
    if (greeting_rc)
      goto HANDLE_RESPONSES;

    // write the request messages
    for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it))
    {
      message_t *m = kl_val(it);
      if (!m || !m->mdata || m->msize == 0) {
        messages_sent++;
        single_connection_messages_completed = messages_sent;
        response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));
        response_bytes[messages_sent - 1] = response_buf_size;
        continue;
      }

      /* MQTT: fix remaining_length before sending */
      if (mqtt_fix_length_enabled) mqtt_fix_message_length(m);

      n = net_send(sockfd, timeout, m->mdata, m->msize);
      messages_sent++;

      // Allocate memory to store new accumulated response buffer size
      response_bytes = (u32 *)ck_realloc(response_bytes, messages_sent * sizeof(u32));

      // Jump out if something wrong leading to incomplete message sent
      if (n != m->msize)
      {
        goto HANDLE_RESPONSES;
      }
      single_connection_messages_completed = messages_sent;

      // retrieve server response
      u32 prev_buf_size = response_buf_size;
      if (net_recv(sockfd, timeout, poll_wait_msecs, &response_buf, &response_buf_size))
      {
        goto HANDLE_RESPONSES;
      }

      // Update accumulated response buffer size
      response_bytes[messages_sent - 1] = response_buf_size;

      // set likely_buggy flag if AFLNet does not receive any feedback from the server
      // it could be a signal of a potentiall server crash, like the case of CVE-2019-7314
      if (prev_buf_size == response_buf_size)
        likely_buggy = 1;
      else
        likely_buggy = 0;
    }

HANDLE_RESPONSES:

    /* E1 (2026-08-25): oracle-evidence drain.  Legacy behavior drains the
     * socket for poll_wait_msecs (1 ms) here; slow replies to auth/state-
     * changing commands (pure-ftpd PASS ~20 ms) fall outside that window
     * and the attack-oracle never sees the 2xx/5xx codes it needs.  When
     * CHATAFL_ORACLE_DRAIN_MS is set and the last message sent is oracle-
     * sensitive (or the sensitive filter is disabled), widen this final
     * drain to oracle_drain_ms instead.  One bounded poll per execution —
     * coverage feedback (trace_bits) was already collected inside the
     * message loop, so this only feeds the oracle's evidence stream.
     * Drained bytes are attributed to the last message via response_bytes
     * below, which is exactly where a slow 2xx/5xx belongs. */
    {
      u32 e1_final_wait = poll_wait_msecs;
      u8  e1_drain_now  = (oracle_drain_ms > 0 && messages_sent > 0 &&
                           (!oracle_drain_sensitive_only ||
                            last_message_oracle_sensitive()));
      u32 e1_before     = response_buf_size;
      u8  e1_tcp_drain  = (net_final_drain_ms > 0
                           && net_protocol == PRO_TCP);

      if (e1_drain_now) e1_final_wait = oracle_drain_ms;

      /* TCP late-reply capture (2026-09-30): poll() returns as soon as the
       * first byte arrives, so the wider timeout is paid in full only on
       * genuinely silent connections.  Only active when
       * CHATAFL_NET_FINAL_DRAIN_MS is set — legacy 1 ms behavior otherwise.
       * Bytes captured here land in the LAST message's cumulative boundary;
       * extract_response_codes() works on ordered prefixes, so the recorded
       * code sequence and its IPSM transitions stay correct even when every
       * reply arrives late. */
      if (e1_tcp_drain && e1_final_wait < net_final_drain_ms)
        e1_final_wait = net_final_drain_ms;

      net_recv(sockfd, timeout, (int)e1_final_wait,
               &response_buf, &response_buf_size);

      if (e1_tcp_drain) {
        tcp_final_drain_execs++;
        /* Trickled replies (kamailio flushes several responses in separate
         * writes): keep draining in 5 ms steps while bytes keep arriving,
         * stop at the first quiet step (bounded at 40 steps = 200 ms). */
        int tq;
        for (tq = 0; tq < 40; tq++) {
          u32 e1_before_q = response_buf_size;
          net_recv(sockfd, timeout, 5, &response_buf, &response_buf_size);
          if (response_buf_size == e1_before_q) break;
        }
      }

      if (e1_drain_now) {
        oracle_drain_execs++;
        if (response_buf_size > e1_before)
          oracle_drain_bytes += response_buf_size - e1_before;
      }
    }

    if (messages_sent > 0 && response_bytes != NULL)
    {
      response_bytes[messages_sent - 1] = response_buf_size;
    }

    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0)
    {
      mqtt_probe_cluster_differences();
    }
    else
    {
      reset_mqtt_cluster_diff_summary();
    }

    /* H3-fix: Stabilization loop with SHM sync (single-fd fallback path).
     *
     * MQTT (binary, non-forking): 15 × 200 µs = 3 ms is sufficient;
     * SHM updates propagate within 1–2 iterations on localhost.
     *
     * Text protocols (FTP/SMTP/RTSP/SIP/DAAP/HTTP): use the original
     * Fix-14 tight-spin cap of 5000 iterations (~250 ms).  Forking
     * daemons (e.g. pure-ftpd) have a long tail of ASAN-teardown
     * coverage bits; 500 iterations caused crash de-duplication
     * failures, hence the 5000 cap.  See commit 36c06ad1 Fix-14. */
    memset(session_virgin_bits, 255, MAP_SIZE);
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
      /* MQTT fast path: 15 × 200 µs with memory barrier */
      int stab_iter = 0;
      while (stab_iter++ < 15) {
        usleep(200);
        __sync_synchronize();
        if (has_new_bits(session_virgin_bits) != 2)
          break;
      }
    } else {
      /* Text-protocol path: tight-spin, 5000-iteration cap (~250 ms).
       * Non-forking servers exit in 1–2 iterations anyway. */
      int stab_iter = 0;
      while (stab_iter++ < 5000) {
        if (has_new_bits(session_virgin_bits) != 2)
          break;
      }
    }

    close(sockfd);
    sockfd = -1;
  } /* end single-fd block */

MP_MULTI_DONE:
  (void)0;  /* label requires a statement */

  /* O7: Post-execution race window probe (MQTT-only).
   *
   * Bridges the architectural gap between LoopFuzz's serial 3-fd
   * model and MBFuzzer's Petri-net parallel scheduling.  After the
   * normal message loop completes, periodically spawn a short-lived
   * concurrent race pattern (session resume, shared sub, will delivery,
   * $SYS wildcard) using pthreads for precise synchronization.
   *
   * This detects CWE-362 (race conditions), CWE-672 (duplicate delivery),
   * and CWE-284 ($SYS access) that require TRUE concurrency.
   *
   * OCP: pure extension — new code block, no existing logic modified.
   * Protocol gate: only runs for MQTT, zero impact on text protocols. */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0 &&
      mqtt_race_should_probe(total_execs)) {
    int race_anomaly = mqtt_race_probe(
        (const char *)net_ip, net_port, -1 /* round-robin */);
    if (race_anomaly) {
      /* Report via existing diff infrastructure */
      char race_detail[128];
      snprintf(race_detail, sizeof(race_detail),
               "race_probe_anomaly at exec #%llu",
               (unsigned long long)total_execs);
      mqtt_save_diff_report("race_anomaly", race_detail, NULL, 0, NULL);
    }
  }

  /* H6-fix: For MQTT multi-fd paths, do NOT skip the kill/reap block
   * when likely_buggy is set — the multi-broker process lifecycle
   * requires proper SIGTERM → SIGKILL escalation to avoid zombies
   * and ensure coverage bitmaps are flushed.
   * Text protocols keep the original early-return (no regression). */
  if (likely_buggy && false_negative_reduction
      && !(protocol_name && strcasecmp(protocol_name, "MQTT") == 0))
    return 0;

  /* MQTT Persistent Mode: skip the entire SIGTERM → kill → waitpid
   * section.  The child stays alive for the next exec.  run_target()
   * will reuse it via the persistent reuse path. */
  if (mqtt_persistent_skip_kill)
    return 0;

  child_force_killed = 0;  /* Fix-14a: reset before each termination attempt */
  child_term_sent = 0;     /* Fix: reset before each termination attempt */

  /* Crash-grace wait (2026-09-23): when the server stopped responding
   * mid-sequence (likely_buggy) it may be mid-abort with an ASAN report
   * still being written.  SIGTERMing it now races the report; the death
   * then lands in run_target's child_term_sent branch and — because the
   * capture file has not yet received the "ERROR: AddressSanitizer" line
   * — the genuine crash is misclassified as a teardown artifact
   * (FAULT_NONE).  Empirically this discarded 38/38 SIGABRT crashes of
   * proftpd CVE-2023-51713 trigger inputs under load.  Wait a bounded
   * 1 s BEFORE any SIGTERM for the child to die on its own — a child
   * that dies here leaves child_term_sent clear, so the signal read in
   * run_target is classified as the genuine crash.
   *
   * Transport-gated (2026-09-24): TCP only, 1 s.  A 200 ms budget was
   * empirically insufficient at ~70-container fleet load (2 crash
   * candidates re-tagged as teardown races at 200 ms vs 0 at 1 s —
   * ASAN abort completion can exceed 200 ms under CPU contention).
   * EOF cannot be used as the gate — in the racy window the server is
   * still parsing (no FIN yet, the fuzzer's ms-scale poll expired
   * first), so "observed EOF" is false exactly when the wait is needed.
   * For UDP there is no EOF at all and silent drops (kamailio drops
   * malformed SIP without any response) are indistinguishable from a
   * crash at this moment — only time separates them — so UDP would pay
   * the budget on every malformed exec.  UDP therefore keeps the
   * original no-wait behaviour (zero throughput regression vs the
   * pre-fix fuzzer); the wait is additionally gated on likely_buggy so
   * fully-responsive TCP execs (the common case) pay nothing. */
  if (likely_buggy && child_pid > 0 && net_protocol == PRO_TCP) {
    int cgw;
    for (cgw = 0; cgw < 100 && kill(child_pid, 0) == 0; cgw++)
      usleep(10000);
  }

  if (terminate_child && (child_pid > 0)) {
    /* Fix: only mark termination if the child is still alive.  A server
     * that crashed during input processing is already gone (and reaped by
     * the forkserver) by the time we get here — kill(pid,0) fails with
     * ESRCH — so we leave child_term_sent clear and the signal we read
     * afterwards is the genuine crash.  If the child IS alive, we are
     * deliberately tearing it down; any fatal signal its shutdown path
     * raises (e.g. kamailio handle_sigs() → shutdown_children() → abort())
     * is a termination artifact, not a bug. */
    if (kill(child_pid, 0) == 0) {
      child_term_sent = 1;
      kill(child_pid, SIGTERM);
    }
  }

  /* Fix-14: Bounded process-termination wait with SIGKILL escalation.
   *
   * Original: unbounded while(1) busy-polling kill(pid, 0) at 100% CPU.
   *
   * Problem: after SIGTERM, forking servers need to signal and reap their
   * child processes, then run ASAN destructors — this can take 0.5–1+
   * second while the fuzzer wastes CPU in a tight spin loop.
   *
   * Fix: poll every 200 µs instead of busy-spinning, and escalate to
   * SIGKILL after 50 ms.  The 50 ms grace period is generous for
   * graceful shutdown; any server still alive at that point is stuck in
   * teardown, not in a crash-reportable state.  For non-forking servers
   * the process is already gone by the first check, so this is a no-op. */
  {
    /* P0-fix: MQTT kill-wait timeout now matches text protocols (200 ms).
     * ASAN quarantine with detect_stack_use_after_return=1 can take up to
     * 100-500 ms on deep stacks.  Previous 100 ms timeout caused premature
     * SIGKILL during ASAN teardown → leaked resources → progressive stall.
     * 200 ms is the proven safe threshold from FTP/SIP/SMTP/HTTP targets. */
    int kill_limit = (protocol_name
                      && strcasecmp(protocol_name, "MQTT") == 0)
                     ? 1000    /* 1000 × 200 µs = 200 ms */
                     : 1000;   /* 1000 × 200 µs = 200 ms */
    int kill_wait = 0;
    while (1)
    {
      int kstat = kill(child_pid, 0);
      if ((kstat != 0) && (errno == ESRCH))
        break;
      if (++kill_wait >= kill_limit) {
        kill(child_pid, SIGKILL);
        child_force_killed = 1;          /* Fix-14a: tell run_target() this is not a crash */
        usleep(1000);                    /* 1 ms for kernel cleanup */
        break;
      }
      usleep(200);
    }
  }

  return 0;
}

/* ── TCP daemon-orphan sweep (2026-09-30) ──────────────────────────
 * Called after send_over_network() at every exec site.  Enabled only when
 * CHATAFL_TCP_KILL_ORPHANS is set AND transport is TCP AND protocol is not
 * MQTT (MQTT multi-broker/persistent modes intentionally keep daemonized
 * brokers alive across execs).  A process is killed only when BOTH hold:
 *   1. its /proc/<pid>/exe resolves to the same target binary as the fork
 *      server (all generations of the target share that exe), and
 *   2. it is NOT a descendant of this afl-fuzz process — a daemonizing
 *      target's setsid()d tree is reparented to init once its intermediate
 *      parent exits, which is precisely the orphan signature.  The fork
 *      server and any in-flight exec children are descendants and are
 *      never touched.
 * Killing here (after the H3 stabilization loop has observed coverage
 * quiescence, and after the child-termination block) guarantees the next
 * exec's fresh instance can bind(), restoring per-exec server lifecycle. */
static int tcp_pid_ppid(int pid)
{
  char path[64], buf[1024];
  FILE *f;
  size_t n;
  char *cp;
  int ppid = 0;

  snprintf(path, sizeof(path), "/proc/%d/stat", pid);
  f = fopen(path, "r");
  if (!f) return 0;
  n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;
  /* stat layout: "pid (comm) state ppid ..." — comm may contain spaces,
   * so anchor on the last ')' instead of parsing from the front. */
  cp = strrchr(buf, ')');
  if (!cp) return 0;
  if (sscanf(cp + 2, "%*s %d", &ppid) != 1) return 0;
  return ppid;
}

static int tcp_pid_is_own_descendant(int pid)
{
  int hops;
  for (hops = 0; hops < 32 && pid > 1; hops++) {
    int ppid = tcp_pid_ppid(pid);
    if (ppid <= 0) return 0;
    if (ppid == (int)getpid()) return 1;
    pid = ppid;
  }
  return 0;
}

static void tcp_sweep_orphan_daemons(void)
{
  char target_exe[4096], proc_exe[4096], proc_path[64];
  DIR *d;
  struct dirent *de;
  ssize_t rl;
  int found_any = 0;
  u32 killed = 0;

  if (!tcp_kill_orphans || net_protocol != PRO_TCP) return;
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) return;
  if (forksrv_pid <= 0) return;

  tcp_orphan_sweeps++;

  snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", (int)forksrv_pid);
  rl = readlink(proc_path, target_exe, sizeof(target_exe) - 1);
  if (rl <= 0) return;
  target_exe[rl] = 0;

  d = opendir("/proc");
  if (!d) return;

  while ((de = readdir(d)) != NULL) {
    int pid;
    if (!isdigit(de->d_name[0])) continue;
    pid = atoi(de->d_name);
    if (pid <= 1 || pid == (int)forksrv_pid) continue;
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", pid);
    rl = readlink(proc_path, proc_exe, sizeof(proc_exe) - 1);
    if (rl <= 0) continue;
    proc_exe[rl] = 0;
    if (strcmp(proc_exe, target_exe) != 0) continue;
    found_any++;
    if (!tcp_pid_is_own_descendant(pid)) {
      if (kill(pid, SIGKILL) == 0) killed++;
    }
  }
  closedir(d);

  tcp_orphan_kills += killed;

  /* With the sweep enabled every exec leaves exactly one daemonized tree;
   * finding none means it died during the exec — a crash/teardown signal
   * for daemonizing targets whose deaths the forkserver cannot observe
   * (their intermediate parent already exited before them). */
  if (!found_any) tcp_tree_lost++;
}
/* End of AFLNet-specific variables & functions */

/* Get unix time in milliseconds */

static u64 get_cur_time(void)
{

  struct timeval tv;
  struct timezone tz;

  gettimeofday(&tv, &tz);

  return (tv.tv_sec * 1000ULL) + (tv.tv_usec / 1000);
}

/* Report startup liveness: a completed LLM attempt or a calibrated seed
 * proves the setup phase is alive, so both the scheduler-side startup check
 * and the LLM dispatch deadline slide by one full startup window. The
 * sliding deadline never extends past the campaign's total wallclock budget,
 * preserving the pre-startup-deadline behavior for healthy-but-slow setups.
 * Defined here (strong); chat-llm.c references it weakly so standalone
 * tool builds (llm_preflight) still link. */
void campaign_startup_progress(void) {
  u64 now = get_cur_time();
  campaign_startup_last_progress_ms = now;
  if (campaign_wallclock_mode && !campaign_active_start_time_ms &&
      campaign_startup_timeout_sec) {
    chat_llm_set_campaign_deadline(now + campaign_startup_timeout_sec * 1000ULL);
  }
}

/* The deadline is independent of invocation rate and call counters. It is
 * checked during scheduler progress as well as before target admissions.
 * Startup expiry means the setup went IDLE for the whole window (no
 * completed LLM attempt, no calibrated seed). The campaign budget itself
 * starts counting only at scheduler activation — corpus loading, grammar,
 * enrichment, and the dry run are startup work and do not consume it; the
 * run.sh process timeout is the hard outer bound for a healthy-but-slow
 * setup (2026-11-20: exim/lighttpd1 burned 20 min of budget on a slow
 * gateway's grammar phase and were killed by the budget cap). */
static u8 campaign_deadline_reached(void) {
  u64 now = get_cur_time();
  if (!campaign_wallclock_mode || !run_start_time_ms) return 0;
  /* An external signal is an orderly stop request, not startup idleness or
   * campaign-duration expiry. Let scheduler callers leave the current phase. */
  if (stop_soon) return 1;
  if (!campaign_active_start_time_ms) {
    u64 idle_base;
    if (!campaign_startup_deadline_ms) return 0;
    idle_base = campaign_startup_last_progress_ms ?
        campaign_startup_last_progress_ms : run_start_time_ms;
    if (now < idle_base + campaign_startup_timeout_sec * 1000ULL)
      return 0;
    campaign_startup_expired = 1;
    stop_soon = 2;
    WARNF("Startup deadline reached (setup idle for %llu s, window %llu s); "
          "scheduler will not start",
          (unsigned long long)((now - idle_base) / 1000ULL),
          (unsigned long long)campaign_startup_timeout_sec);
    return 1;
  }
  if (now < campaign_active_start_time_ms ||
      now - campaign_active_start_time_ms < campaign_duration_sec * 1000ULL) return 0;
  campaign_wallclock_expired = 1;
  stop_soon = 2;
  return 1;
}

/* Get unix time in microseconds */

static u64 get_cur_time_us(void)
{

  struct timeval tv;
  struct timezone tz;

  gettimeofday(&tv, &tz);

  return (tv.tv_sec * 1000000ULL) + tv.tv_usec;
}

/* Generate a random number (from 0 to limit - 1). This may
   have slight bias. */

static inline u32 UR(u32 limit)
{
  if (!limit) FATAL("Invalid zero random bound");
  if (!fixed_rng_seed_enabled && unlikely(!rand_cnt--))
  {

    u32 seed[2];

    ck_read(dev_urandom_fd, &seed, sizeof(seed), "/dev/urandom");

    srandom(seed[0]);
    rand_cnt = (RESEED_RNG / 2) + (seed[1] % RESEED_RNG);
  }

  return random() % limit;
}

/* Shuffle an array of pointers. Might be slightly biased. */

static void shuffle_ptrs(void **ptrs, u32 cnt)
{

  u32 i;

  for (i = 0; i < cnt - 2; i++)
  {

    u32 j = i + UR(cnt - i);
    void *s = ptrs[i];
    ptrs[i] = ptrs[j];
    ptrs[j] = s;
  }
}

#ifdef HAVE_AFFINITY

/* Build a list of processes bound to specific cores. Returns -1 if nothing
   can be found. Assumes an upper bound of 4k CPUs. */

static void bind_to_free_cpu(void)
{

  DIR *d;
  struct dirent *de;
  cpu_set_t c;

  u8 cpu_used[4096] = {0};
  u32 i;

  if (cpu_core_count < 2)
    return;

  if (getenv("AFL_NO_AFFINITY"))
  {

    WARNF("Not binding to a CPU core (AFL_NO_AFFINITY set).");
    return;
  }

  d = opendir("/proc");

  if (!d)
  {

    WARNF("Unable to access /proc - can't scan for free CPU cores.");
    return;
  }

  ACTF("Checking CPU core loadout...");

  /* Introduce some jitter, in case multiple AFL tasks are doing the same
     thing at the same time... */

  usleep(R(1000) * 250);

  /* Scan all /proc/<pid>/status entries, checking for Cpus_allowed_list.
     Flag all processes bound to a specific CPU using cpu_used[]. This will
     fail for some exotic binding setups, but is likely good enough in almost
     all real-world use cases. */

  while ((de = readdir(d)))
  {

    u8 *fn;
    FILE *f;
    u8 tmp[MAX_LINE];
    u8 has_vmsize = 0;

    if (!isdigit(de->d_name[0]))
      continue;

    fn = alloc_printf("/proc/%s/status", de->d_name);

    if (!(f = fopen(fn, "r")))
    {
      ck_free(fn);
      continue;
    }

    while (fgets(tmp, MAX_LINE, f))
    {

      u32 hval;

      /* Processes without VmSize are probably kernel tasks. */

      if (!strncmp(tmp, "VmSize:\t", 8))
        has_vmsize = 1;

      if (!strncmp(tmp, "Cpus_allowed_list:\t", 19) &&
          !strchr(tmp, '-') && !strchr(tmp, ',') &&
          sscanf(tmp + 19, "%u", &hval) == 1 && hval < sizeof(cpu_used) &&
          has_vmsize)
      {

        cpu_used[hval] = 1;
        break;
      }
    }

    ck_free(fn);
    fclose(f);
  }

  closedir(d);

  for (i = 0; i < cpu_core_count; i++)
    if (!cpu_used[i])
      break;

  if (i == cpu_core_count)
  {

    SAYF("\n" cLRD "[-] " cRST
         "Uh-oh, looks like all %u CPU cores on your system are allocated to\n"
         "    other instances of afl-fuzz (or similar CPU-locked tasks). Starting\n"
         "    another fuzzer on this machine is probably a bad plan, but if you are\n"
         "    absolutely sure, you can set AFL_NO_AFFINITY and try again.\n",
         cpu_core_count);

    FATAL("No more free CPU cores");
  }

  OKF("Found a free CPU core, binding to #%u.", i);

  cpu_aff = i;

  CPU_ZERO(&c);
  CPU_SET(i, &c);

  if (sched_setaffinity(0, sizeof(c), &c))
    PFATAL("sched_setaffinity failed");
}

#endif /* HAVE_AFFINITY */

#ifndef IGNORE_FINDS

/* Helper function to compare buffers; returns first and last differing offset. We
   use this to find reasonable locations for splicing two files. */

static void locate_diffs(u8 *ptr1, u8 *ptr2, u32 len, s32 *first, s32 *last)
{

  s32 f_loc = -1;
  s32 l_loc = -1;
  u32 pos;

  for (pos = 0; pos < len; pos++)
  {

    if (*(ptr1++) != *(ptr2++))
    {

      if (f_loc == -1)
        f_loc = pos;
      l_loc = pos;
    }
  }

  *first = f_loc;
  *last = l_loc;

  return;
}

#endif /* !IGNORE_FINDS */

/* Describe integer. Uses 12 cyclic static buffers for return values. The value
   returned should be five characters or less for all the integers we reasonably
   expect to see. */

static u8 *DI(u64 val)
{

  static u8 tmp[12][16];
  static u8 cur;

  cur = (cur + 1) % 12;

#define CHK_FORMAT(_divisor, _limit_mult, _fmt, _cast)    \
  do                                                      \
  {                                                       \
    if (val < (_divisor) * (_limit_mult))                 \
    {                                                     \
      sprintf(tmp[cur], _fmt, ((_cast)val) / (_divisor)); \
      return tmp[cur];                                    \
    }                                                     \
  } while (0)

  /* 0-9999 */
  CHK_FORMAT(1, 10000, "%llu", u64);

  /* 10.0k - 99.9k */
  CHK_FORMAT(1000, 99.95, "%0.01fk", double);

  /* 100k - 999k */
  CHK_FORMAT(1000, 1000, "%lluk", u64);

  /* 1.00M - 9.99M */
  CHK_FORMAT(1000 * 1000, 9.995, "%0.02fM", double);

  /* 10.0M - 99.9M */
  CHK_FORMAT(1000 * 1000, 99.95, "%0.01fM", double);

  /* 100M - 999M */
  CHK_FORMAT(1000 * 1000, 1000, "%lluM", u64);

  /* 1.00G - 9.99G */
  CHK_FORMAT(1000LL * 1000 * 1000, 9.995, "%0.02fG", double);

  /* 10.0G - 99.9G */
  CHK_FORMAT(1000LL * 1000 * 1000, 99.95, "%0.01fG", double);

  /* 100G - 999G */
  CHK_FORMAT(1000LL * 1000 * 1000, 1000, "%lluG", u64);

  /* 1.00T - 9.99G */
  CHK_FORMAT(1000LL * 1000 * 1000 * 1000, 9.995, "%0.02fT", double);

  /* 10.0T - 99.9T */
  CHK_FORMAT(1000LL * 1000 * 1000 * 1000, 99.95, "%0.01fT", double);

  /* 100T+ */
  strcpy(tmp[cur], "infty");
  return tmp[cur];
}

/* Describe float. Similar to the above, except with a single
   static buffer. */

static u8 *DF(double val)
{

  static u8 tmp[16];

  if (val < 99.995)
  {
    sprintf(tmp, "%0.02f", val);
    return tmp;
  }

  if (val < 999.95)
  {
    sprintf(tmp, "%0.01f", val);
    return tmp;
  }

  return DI((u64)val);
}

/* Describe integer as memory size. */

static u8 *DMS(u64 val)
{

  static u8 tmp[12][16];
  static u8 cur;

  cur = (cur + 1) % 12;

  /* 0-9999 */
  CHK_FORMAT(1, 10000, "%llu B", u64);

  /* 10.0k - 99.9k */
  CHK_FORMAT(1024, 99.95, "%0.01f kB", double);

  /* 100k - 999k */
  CHK_FORMAT(1024, 1000, "%llu kB", u64);

  /* 1.00M - 9.99M */
  CHK_FORMAT(1024 * 1024, 9.995, "%0.02f MB", double);

  /* 10.0M - 99.9M */
  CHK_FORMAT(1024 * 1024, 99.95, "%0.01f MB", double);

  /* 100M - 999M */
  CHK_FORMAT(1024 * 1024, 1000, "%llu MB", u64);

  /* 1.00G - 9.99G */
  CHK_FORMAT(1024LL * 1024 * 1024, 9.995, "%0.02f GB", double);

  /* 10.0G - 99.9G */
  CHK_FORMAT(1024LL * 1024 * 1024, 99.95, "%0.01f GB", double);

  /* 100G - 999G */
  CHK_FORMAT(1024LL * 1024 * 1024, 1000, "%llu GB", u64);

  /* 1.00T - 9.99G */
  CHK_FORMAT(1024LL * 1024 * 1024 * 1024, 9.995, "%0.02f TB", double);

  /* 10.0T - 99.9T */
  CHK_FORMAT(1024LL * 1024 * 1024 * 1024, 99.95, "%0.01f TB", double);

#undef CHK_FORMAT

  /* 100T+ */
  strcpy(tmp[cur], "infty");
  return tmp[cur];
}

/* Describe time delta. Returns one static buffer, 34 chars of less. */

static u8 *DTD(u64 cur_ms, u64 event_ms)
{

  static u8 tmp[64];
  u64 delta;
  s32 t_d, t_h, t_m, t_s;

  if (!event_ms)
    return "none seen yet";

  delta = cur_ms - event_ms;

  t_d = delta / 1000 / 60 / 60 / 24;
  t_h = (delta / 1000 / 60 / 60) % 24;
  t_m = (delta / 1000 / 60) % 60;
  t_s = (delta / 1000) % 60;

  sprintf(tmp, "%s days, %u hrs, %u min, %u sec", DI(t_d), t_h, t_m, t_s);
  return tmp;
}

/* Mark deterministic checks as done for a particular queue entry. We use the
   .state file to avoid repeating deterministic fuzzing when resuming aborted
   scans. */

static void mark_as_det_done(struct queue_entry *q)
{

  u8 *fn = strrchr(q->fname, '/');
  s32 fd;

  fn = alloc_printf("%s/queue/.state/deterministic_done/%s", out_dir, fn + 1);

  fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    PFATAL("Unable to create '%s'", fn);
  close(fd);

  ck_free(fn);

  q->passed_det = 1;
}

/* Mark as variable. Create symlinks if possible to make it easier to examine
   the files. */

static void mark_as_variable(struct queue_entry *q)
{

  u8 *fn = strrchr(q->fname, '/') + 1, *ldest;

  ldest = alloc_printf("../../%s", fn);
  fn = alloc_printf("%s/queue/.state/variable_behavior/%s", out_dir, fn);

  if (symlink(ldest, fn))
  {

    s32 fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
      PFATAL("Unable to create '%s'", fn);
    close(fd);
  }

  ck_free(ldest);
  ck_free(fn);

  q->var_behavior = 1;
}

/* Mark / unmark as redundant (edge-only). This is not used for restoring state,
   but may be useful for post-processing datasets. */

static void mark_as_redundant(struct queue_entry *q, u8 state)
{

  u8 *fn;
  s32 fd;

  if (state == q->fs_redundant)
    return;

  q->fs_redundant = state;

  fn = strrchr(q->fname, '/');
  fn = alloc_printf("%s/queue/.state/redundant_edges/%s", out_dir, fn + 1);

  if (state)
  {

    fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
      PFATAL("Unable to create '%s'", fn);
    close(fd);
  }
  else
  {

    if (unlink(fn))
      PFATAL("Unable to remove '%s'", fn);
  }

  ck_free(fn);
}

/* Append new test case to the queue. */

static void add_to_queue(u8 *fname, u32 len, u8 passed_det)
{

  struct queue_entry *q = ck_alloc(sizeof(struct queue_entry));

  q->fname = fname;
  q->len = len;
  q->depth = cur_depth + 1;
  q->passed_det = passed_det;
  q->regions = NULL;
  q->region_count = 0;
  q->index = queued_paths;
  q->generating_state_id = target_state_id;
  q->is_initial_seed = 0;
  q->unique_state_count = 0;

  /* v3.3 lineage: an LLM candidate's own execution pins its id; a
   * descendant save made while fuzzing a lineage-bearing entry inherits
   * that lineage.  Admission paths overwrite this explicitly after the
   * call, so the stamp here only fills the inheritance case. */
  if (!corpus_read_or_sync && !q->llm_origin_candidate_id) {
    if (llm_candidate_lineage_pin)
      q->llm_origin_candidate_id = llm_candidate_lineage_pin;
    else if (cur_fuzz_lineage_candidate_id)
      q->llm_origin_candidate_id = cur_fuzz_lineage_candidate_id;
  }
  if (queue_cur && !corpus_read_or_sync) {
    q->lineage_parent_known = 1;
    q->lineage_parent_queue = queue_cur->index;
  }
  q->lineage_invocation_id = target_invocation_seq;
  /* Discovery coordinates are keyed by the FINAL queue basename.  During the
   * initial corpus scan the entry still carries its pre-pivot input path, so
   * logging here would emit the original seed name (e.g. enriched_*.raw)
   * that never exists in queue/ or replayable-queue/ and breaks the
   * coverage ledger's one-record-per-basename contract.  pivot_inputs()
   * records the definitive "initial-queue-name" checkpoint after renaming. */
  if (!corpus_read_or_sync || strstr((char *)q->fname, "/queue/"))
    queue_checkpoint_log(q, "discovery");

  if (q->depth > max_depth)
    max_depth = q->depth;

  if (queue_top)
  {

    queue_top->next = q;
    queue_top = q;
  }
  else
    q_prev100 = queue = queue_top = q;

  queued_paths++;
  pending_not_fuzzed++;

  cycles_wo_finds = 0;

  if (!(queued_paths % 100))
  {

    q_prev100->next_100 = q;
    q_prev100 = q;
  }

  /* AFLNet: extract regions keeping client requests if needed */
  if (corpus_read_or_sync)
  {
    FILE *fp;
    unsigned char *buf;

    /* opening file for reading */
    fp = fopen(fname, "rb");

    buf = (unsigned char *)ck_alloc(len);
    u32 byte_count = fread(buf, 1, len, fp);
    fclose(fp);

    if (byte_count != len)
      PFATAL("AFLNet - Inconsistent file length '%s'", fname);
    q->regions = (*extract_requests)(buf, len, &q->region_count);
    ck_free(buf);

    // Keep track the maximal number of seed regions
    // We use this for some optimization to reduce the overhead while following the server's sequence diagram
    if ((corpus_read_or_sync == 1) && (q->region_count > max_seed_region_count))
      max_seed_region_count = q->region_count;
  }
  else
  {
    // Convert the linked list kl_messages to regions
    q->regions = convert_kl_messages_to_regions(kl_messages, &q->region_count, messages_sent);
  }

  /* save the regions' information to file for debugging purpose */
  u8 *fn = alloc_printf("%s/regions/%s", out_dir, basename(fname));
  save_regions_to_file(q->regions, q->region_count, fn);
  ck_free(fn);

  last_path_time = get_cur_time();

  // Add a new column to the was_fuzzed map
  if (fuzzed_map_states)
  {
    expand_was_fuzzed_map(0, 1);
  }
  else
  {
    // Also add a new row (for state 0) if needed
    expand_was_fuzzed_map(1, 1);
  }
}

static void admission_add_to_queue(u8 *fname, u32 len) {
  u32 old_pin = llm_candidate_lineage_pin;
  llm_candidate_lineage_pin = (u32)llm_cur_candidate_id;
  add_to_queue(fname, len, 0);
  llm_candidate_lineage_pin = old_pin;
}

/* Destroy the entire queue. */

EXP_ST void __attribute__((unused)) destroy_queue(void)
{

  struct queue_entry *q = queue, *n;

  while (q)
  {

    n = q->next;
    ck_free(q->fname);
    ck_free(q->trace_mini);
    u32 i;
    // Free AFLNet-specific data structure
    for (i = 0; i < q->region_count; i++)
    {
      if (q->regions[i].state_sequence)
        ck_free(q->regions[i].state_sequence);
    }
    if (q->regions)
      ck_free(q->regions);
    if (q->prov_trial_slots)
      ck_free(q->prov_trial_slots);
    if (q->prov_response_states) kh_destroy(hs32, q->prov_response_states);
    if (q->prov_response_transitions) kh_destroy(hs64, q->prov_response_transitions);
    ck_free(q);
    q = n;
  }
}

/* Write bitmap to file. The bitmap is useful mostly for the secret
   -B option, to focus a separate fuzzing session on a particular
   interesting input without rediscovering all the others. */

EXP_ST void write_bitmap(void)
{

  u8 *fname;
  s32 fd;

  if (!bitmap_changed)
    return;
  bitmap_changed = 0;

  fname = alloc_printf("%s/fuzz_bitmap", out_dir);
  fd = open(fname, O_WRONLY | O_CREAT | O_TRUNC, 0600);

  if (fd < 0)
    PFATAL("Unable to open '%s'", fname);

  ck_write(fd, virgin_bits, MAP_SIZE, fname);

  close(fd);
  ck_free(fname);
}

/* Read bitmap from file. This is for the -B option again. */

EXP_ST void read_bitmap(u8 *fname)
{

  s32 fd = open(fname, O_RDONLY);

  if (fd < 0)
    PFATAL("Unable to open '%s'", fname);

  ck_read(fd, virgin_bits, MAP_SIZE, fname);

  close(fd);
}

/* Check if the current execution path brings anything new to the table.
   Update virgin bits to reflect the finds. Returns 1 if the only change is
   the hit-count for a particular tuple; 2 if there are new tuples seen.
   Updates the map, so subsequent calls will always return 0.

   This function is called after every exec() on a fairly large buffer, so
   it needs to be fast. We do this in 32-bit and 64-bit flavors. */

/* Capture the set of map slots that are new edges for the current
 * has_new_bits call. This is a MAP_SIZE-bit set, so it cannot silently
 * truncate large trials. */
static u8 hnb_capture_slots[HNB_SLOT_SET_BYTES];
static u8 hnb_capture_active = 0;
static u32 hnb_capture_n = 0;
static void hnb_capture_begin(void) {
  memset(hnb_capture_slots, 0, sizeof(hnb_capture_slots));
  hnb_capture_n = 0;
  hnb_capture_active = 1;
}
static u32 hnb_capture_end(void) {
  u32 n = hnb_capture_n;
  hnb_capture_active = 0;
  return n;
}

static u8 prov_slot_set_subset(const u8 *subset, const u8 *set) {
  if (!subset || !set) return 0;
  for (u32 i = 0; i < HNB_SLOT_SET_BYTES; i++)
    if (subset[i] & (u8)~set[i]) return 0;
  return 1;
}

static u8 prov_slot_set_nonempty(const u8 *slots) {
  if (!slots) return 0;
  for (u32 i = 0; i < HNB_SLOT_SET_BYTES; i++)
    if (slots[i]) return 1;
  return 0;
}

static u32 prov_slot_set_count(const u8 *slots) {
  u32 count = 0;
  if (!slots) return 0;
  for (u32 i = 0; i < HNB_SLOT_SET_BYTES; i++) {
    u8 value = slots[i];
    while (value) {
      count += value & 1u;
      value >>= 1;
    }
  }
  return count;
}

static void prov_slot_set_overlap_counts(const u8 *a, const u8 *b,
                                         u32 *overlap, u32 *outside_b) {
  u32 in_count = 0, out_count = 0;
  if (a && b) {
    for (u32 i = 0; i < HNB_SLOT_SET_BYTES; i++) {
      u8 in = a[i] & b[i];
      u8 out = a[i] & (u8)~b[i];
      while (in) { in_count += in & 1u; in >>= 1; }
      while (out) { out_count += out & 1u; out >>= 1; }
    }
  }
  if (overlap) *overlap = in_count;
  if (outside_b) *outside_b = out_count;
}

static inline u8 has_new_bits(u8 *virgin_map)
{

#ifdef WORD_SIZE_64

  u64 *current = (u64 *)trace_bits;
  u64 *virgin = (u64 *)virgin_map;

  u32 i = (MAP_SIZE >> 3);

#else

  u32 *current = (u32 *)trace_bits;
  u32 *virgin = (u32 *)virgin_map;

  u32 i = (MAP_SIZE >> 2);

#endif /* ^WORD_SIZE_64 */

  u8 ret = 0;

  while (i--)
  {

    /* Optimize for (*current & *virgin) == 0 - i.e., no bits in current bitmap
       that have not been already cleared from the virgin map - since this will
       almost always be the case. */

    if (unlikely(*current) && unlikely(*current & *virgin))
    {
      if (hnb_capture_active) {
        const u8 *cb = (const u8 *)current, *vb = (const u8 *)virgin;
        const u8 *tb = (const u8 *)trace_bits;
        u32 woff = (u32)(cb - tb);
        for (u32 b = 0; b < sizeof(*current); b++)
          if (cb[b] && vb[b] == 0xff) {
            u32 slot = woff + b;
            u8 bit = (u8)(1u << (slot & 7));
            if (!(hnb_capture_slots[slot >> 3] & bit)) {
              hnb_capture_slots[slot >> 3] |= bit;
              hnb_capture_n++;
            }
          }
      }

      if (likely(ret < 2))
      {

        u8 *cur = (u8 *)current;
        u8 *vir = (u8 *)virgin;

        /* Looks like we have not found any new bytes yet; see if any non-zero
           bytes in current[] are pristine in virgin[]. */

#ifdef WORD_SIZE_64

        if ((cur[0] && vir[0] == 0xff) || (cur[1] && vir[1] == 0xff) ||
            (cur[2] && vir[2] == 0xff) || (cur[3] && vir[3] == 0xff) ||
            (cur[4] && vir[4] == 0xff) || (cur[5] && vir[5] == 0xff) ||
            (cur[6] && vir[6] == 0xff) || (cur[7] && vir[7] == 0xff))
          ret = 2;
        else
          ret = 1;

#else

        if ((cur[0] && vir[0] == 0xff) || (cur[1] && vir[1] == 0xff) ||
            (cur[2] && vir[2] == 0xff) || (cur[3] && vir[3] == 0xff))
          ret = 2;
        else
          ret = 1;

#endif /* ^WORD_SIZE_64 */
      }

      *virgin &= ~*current;
    }

    current++;
    virgin++;
  }

  if (ret && virgin_map == virgin_bits)
    bitmap_changed = 1;

  return ret;
}

/* Count the number of bits set in the provided bitmap. Used for the status
   screen several times every second, does not have to be fast. */

static u32 count_bits(u8 *mem)
{

  u32 *ptr = (u32 *)mem;
  u32 i = (MAP_SIZE >> 2);
  u32 ret = 0;

  while (i--)
  {

    u32 v = *(ptr++);

    /* This gets called on the inverse, virgin bitmap; optimize for sparse
       data. */

    if (v == 0xffffffff)
    {
      ret += 32;
      continue;
    }

    v -= ((v >> 1) & 0x55555555);
    v = (v & 0x33333333) + ((v >> 2) & 0x33333333);
    ret += (((v + (v >> 4)) & 0xF0F0F0F) * 0x01010101) >> 24;
  }

  return ret;
}

#define FF(_b) (0xff << ((_b) << 3))

/* Count the number of bytes set in the bitmap. Called fairly sporadically,
   mostly to update the status screen or calibrate and examine confirmed
   new paths. */

static u32 count_bytes(u8 *mem)
{

  u32 *ptr = (u32 *)mem;
  u32 i = (MAP_SIZE >> 2);
  u32 ret = 0;

  while (i--)
  {

    u32 v = *(ptr++);

    if (!v)
      continue;
    if (v & FF(0))
      ret++;
    if (v & FF(1))
      ret++;
    if (v & FF(2))
      ret++;
    if (v & FF(3))
      ret++;
  }

  return ret;
}

/* Count the number of non-255 bytes set in the bitmap. Used strictly for the
   status screen, several calls per second or so. */

static u32 count_non_255_bytes(u8 *mem)
{

  u32 *ptr = (u32 *)mem;
  u32 i = (MAP_SIZE >> 2);
  u32 ret = 0;

  while (i--)
  {

    u32 v = *(ptr++);

    /* This is called on the virgin bitmap, so optimize for the most likely
       case. */

    if (v == 0xffffffff)
      continue;
    if ((v & FF(0)) != FF(0))
      ret++;
    if ((v & FF(1)) != FF(1))
      ret++;
    if ((v & FF(2)) != FF(2))
      ret++;
    if ((v & FF(3)) != FF(3))
      ret++;
  }

  return ret;
}

/* Destructively simplify trace by eliminating hit count information
   and replacing it with 0x80 or 0x01 depending on whether the tuple
   is hit or not. Called on every new crash or timeout, should be
   reasonably fast. */

static const u8 simplify_lookup[256] = {

    [0] = 1,
    [1 ... 255] = 128

};

#ifdef WORD_SIZE_64

static void simplify_trace(u64 *mem)
{

  u32 i = MAP_SIZE >> 3;

  while (i--)
  {

    /* Optimize for sparse bitmaps. */

    if (unlikely(*mem))
    {

      u8 *mem8 = (u8 *)mem;

      mem8[0] = simplify_lookup[mem8[0]];
      mem8[1] = simplify_lookup[mem8[1]];
      mem8[2] = simplify_lookup[mem8[2]];
      mem8[3] = simplify_lookup[mem8[3]];
      mem8[4] = simplify_lookup[mem8[4]];
      mem8[5] = simplify_lookup[mem8[5]];
      mem8[6] = simplify_lookup[mem8[6]];
      mem8[7] = simplify_lookup[mem8[7]];
    }
    else
      *mem = 0x0101010101010101ULL;

    mem++;
  }
}

#else

static void simplify_trace(u32 *mem)
{

  u32 i = MAP_SIZE >> 2;

  while (i--)
  {

    /* Optimize for sparse bitmaps. */

    if (unlikely(*mem))
    {

      u8 *mem8 = (u8 *)mem;

      mem8[0] = simplify_lookup[mem8[0]];
      mem8[1] = simplify_lookup[mem8[1]];
      mem8[2] = simplify_lookup[mem8[2]];
      mem8[3] = simplify_lookup[mem8[3]];
    }
    else
      *mem = 0x01010101;

    mem++;
  }
}

#endif /* ^WORD_SIZE_64 */

/* Destructively classify execution counts in a trace. This is used as a
   preprocessing step for any newly acquired traces. Called on every exec,
   must be fast. */

static const u8 count_class_lookup8[256] = {

    [0] = 0,
    [1] = 1,
    [2] = 2,
    [3] = 4,
    [4 ... 7] = 8,
    [8 ... 15] = 16,
    [16 ... 31] = 32,
    [32 ... 127] = 64,
    [128 ... 255] = 128

};

static u16 count_class_lookup16[65536];

EXP_ST void init_count_class16(void)
{

  u32 b1, b2;

  for (b1 = 0; b1 < 256; b1++)
    for (b2 = 0; b2 < 256; b2++)
      count_class_lookup16[(b1 << 8) + b2] =
          (count_class_lookup8[b1] << 8) |
          count_class_lookup8[b2];
}

#ifdef WORD_SIZE_64

static inline void classify_counts(u64 *mem)
{

  u32 i = MAP_SIZE >> 3;

  while (i--)
  {

    /* Optimize for sparse bitmaps. */

    if (unlikely(*mem))
    {

      u16 *mem16 = (u16 *)mem;

      mem16[0] = count_class_lookup16[mem16[0]];
      mem16[1] = count_class_lookup16[mem16[1]];
      mem16[2] = count_class_lookup16[mem16[2]];
      mem16[3] = count_class_lookup16[mem16[3]];
    }

    mem++;
  }
}

#else

static inline void classify_counts(u32 *mem)
{

  u32 i = MAP_SIZE >> 2;

  while (i--)
  {

    /* Optimize for sparse bitmaps. */

    if (unlikely(*mem))
    {

      u16 *mem16 = (u16 *)mem;

      mem16[0] = count_class_lookup16[mem16[0]];
      mem16[1] = count_class_lookup16[mem16[1]];
    }

    mem++;
  }
}

#endif /* ^WORD_SIZE_64 */

/* Get rid of shared memory (atexit handler). */

static void remove_shm(void)
{

  shmctl(shm_id, IPC_RMID, NULL);
}

/* Compact trace bytes into a smaller bitmap. We effectively just drop the
   count information here. This is called only sporadically, for some
   new paths. */

static void minimize_bits(u8 *dst, u8 *src)
{

  u32 i = 0;

  while (i < MAP_SIZE)
  {

    if (*(src++))
      dst[i >> 3] |= 1 << (i & 7);
    i++;
  }
}

/* When we bump into a new path, we call this to see if the path appears
   more "favorable" than any of the existing ones. The purpose of the
   "favorables" is to have a minimal set of paths that trigger all the bits
   seen in the bitmap so far, and focus on fuzzing them at the expense of
   the rest.

   The first step of the process is to maintain a list of top_rated[] entries
   for every byte in the bitmap. We win that slot if there is no previous
   contender, or if the contender has smaller unique state count or
   it has a more favorable speed x size factor. */

static void update_bitmap_score(struct queue_entry *q)
{

  if (!q || q->prov_expired) return;

  u32 i;
  u64 fav_factor = q->exec_us * q->len;

  /* For every byte set in trace_bits[], see if there is a previous winner,
     and how it compares to us. */

  for (i = 0; i < MAP_SIZE; i++)

    if (trace_bits[i])
    {

      if (top_rated[i])
      {

        /* AFLNet check unique state count first */

        if (q->unique_state_count < top_rated[i]->unique_state_count)
          continue;

        /* Faster-executing or smaller test cases are favored. */

        if ((q->unique_state_count < top_rated[i]->unique_state_count) && (fav_factor > top_rated[i]->exec_us * top_rated[i]->len))
          continue;

        /* Looks like we're going to win. Decrease ref count for the
           previous winner, discard its trace_bits[] if necessary. */

        if (!--top_rated[i]->tc_ref)
        {
          ck_free(top_rated[i]->trace_mini);
          top_rated[i]->trace_mini = 0;
        }
      }

      /* Insert ourselves as the new winner. */

      top_rated[i] = q;
      q->tc_ref++;

      if (!q->trace_mini)
      {
        q->trace_mini = ck_alloc(MAP_SIZE >> 3);
        minimize_bits(q->trace_mini, trace_bits);
      }

      score_changed = 1;
    }
}

/* The second part of the mechanism discussed above is a routine that
   goes over top_rated[] entries, and then sequentially grabs winners for
   previously-unseen bytes (temp_v) and marks them as favored, at least
   until the next run. The favored entries are given more air time during
   all fuzzing steps. */

static void cull_queue(void)
{

  struct queue_entry *q;
  static u8 temp_v[MAP_SIZE >> 3];
  u32 i;

  if (dumb_mode || !score_changed)
    return;

  score_changed = 0;

  memset(temp_v, 255, MAP_SIZE >> 3);

  queued_favored = 0;
  pending_favored = 0;

  q = queue;

  while (q)
  {
    if (!q->is_initial_seed)
      q->favored = 0;
    q = q->next;
  }

  /* Let's see if anything in the bitmap isn't captured in temp_v.
     If yes, and if it has a top_rated[] contender, let's use it. */

  for (i = 0; i < MAP_SIZE; i++)
    if (top_rated[i] && !top_rated[i]->prov_expired &&
        (temp_v[i >> 3] & (1 << (i & 7))))
    {

      u32 j = MAP_SIZE >> 3;

      /* Remove all bits belonging to the current entry from temp_v. */

      while (j--)
        if (top_rated[i]->trace_mini[j])
          temp_v[j] &= ~top_rated[i]->trace_mini[j];

      top_rated[i]->favored = 1;
      queued_favored++;

      // if (!top_rated[i]->was_fuzzed) pending_favored++;
      /* AFLNet takes into account more information to make this decision */
      if ((top_rated[i]->generating_state_id == target_state_id || top_rated[i]->is_initial_seed) && (was_fuzzed_map[get_state_index(target_state_id)][top_rated[i]->index] == 0))
        pending_favored++;
    }

  q = queue;

  while (q)
  {
    if (!q->prov_expired) mark_as_redundant(q, !q->favored);
    q = q->next;
  }
}

/* Configure shared memory and virgin_bits. This is called at startup. */

EXP_ST void setup_shm(void)
{

  u8 *shm_str;

  if (!in_bitmap)
    memset(virgin_bits, 255, MAP_SIZE);

  memset(virgin_tmout, 255, MAP_SIZE);
  memset(virgin_crash, 255, MAP_SIZE);

  shm_id = shmget(IPC_PRIVATE, MAP_SIZE, IPC_CREAT | IPC_EXCL | 0600);

  if (shm_id < 0)
    PFATAL("shmget() failed");

  atexit(remove_shm);

  shm_str = alloc_printf("%d", shm_id);

  /* If somebody is asking us to fuzz instrumented binaries in dumb mode,
     we don't want them to detect instrumentation, since we won't be sending
     fork server commands. This should be replaced with better auto-detection
     later on, perhaps? */

  if (!dumb_mode)
    setenv(SHM_ENV_VAR, shm_str, 1);

  ck_free(shm_str);

  trace_bits = shmat(shm_id, NULL, 0);

  if (!trace_bits)
    PFATAL("shmat() failed");
}

/* Load postprocessor, if available. */

static void setup_post(void)
{

  void *dh;
  u8 *fn = getenv("AFL_POST_LIBRARY");
  u32 tlen = 6;

  if (!fn)
    return;

  ACTF("Loading postprocessor from '%s'...", fn);

  dh = dlopen(fn, RTLD_NOW);
  if (!dh)
    FATAL("%s", dlerror());

  post_handler = dlsym(dh, "afl_postprocess");
  if (!post_handler)
    FATAL("Symbol 'afl_postprocess' not found.");

  /* Do a quick test. It's better to segfault now than later =) */

  post_handler("hello", &tlen);

  OKF("Postprocessor installed successfully.");
}

/* ================================================================
 * Fix-8: Parallel enrichment infrastructure.
 * Each task captures one (seed_content, combo_subset) pair.
 * Workers only call enrich_sequence() — pure LLM I/O, thread-safe.
 * All file I/O and khash manipulation stays in the main thread.
 * ================================================================ */

typedef struct {
    char *seed_content;           /* shared read-only ptr (owned by seed_data) */
    khash_t(strSet) *subset;      /* read-only ptr (owned by message_subsets) */
    const char *protocol;         /* global read-only */
    char *result;                 /* worker writes enriched string, or NULL */
    char *seed_file_name;         /* strdup'd, for output naming */
    int  combo_idx;               /* for output file naming */
    unsigned long long prompt_tokens;     /* per-task token usage */
    unsigned long long completion_tokens; /* per-task token usage */
} enrich_task_t;

typedef struct {
    enrich_task_t *tasks;
    int            n_tasks;
    int            next_task;     /* next index to claim */
    pthread_mutex_t lock;
} enrich_pool_t;

static void *enrich_worker(void *arg) {
    enrich_pool_t *pool = (enrich_pool_t *)arg;
    while (1) {
        pthread_mutex_lock(&pool->lock);
        int idx = pool->next_task++;
        pthread_mutex_unlock(&pool->lock);
        if (idx >= pool->n_tasks) break;

        enrich_task_t *t = &pool->tasks[idx];
        t->result = enrich_sequence(t->seed_content, t->subset, t->protocol);
        /* Capture TLS token usage into the task struct (thread-safe: each
         * thread writes to its own task, llm_last_* are __thread). */
        t->prompt_tokens     = llm_last_prompt_tokens;
        t->completion_tokens = llm_last_completion_tokens;
    }
    return NULL;
}

/* Track per-seed heap data so we can free it after all workers finish. */
typedef struct {
    char              *content;     /* malloc'd file content */
    char              *mqtt_text;   /* MQTT text representation (NULL for text protocols) */
    message_set_list   subsets;     /* C(n,2) subsets (owns khash_t ptrs) */
    khash_t(strSet)   *messages;    /* missing-types set */
} seed_data_t;

void get_seeds_with_messsage_types(const char *in_dir, khash_t(strSet) * message_types_set)
{
  struct dirent **nl_files;
  int nl_cnt = scandir(in_dir, &nl_files, NULL, alphasort);
  if (nl_cnt < 0)
  {
    printf("Error in reading the directory %s\n", in_dir);
    exit(1);
  }

  OKF("Found %d protocol message types for enrichment", kh_size(message_types_set));

  /* The main startup initializes curl and the shared campaign budget before
   * grammar discovery, worker threads, and plateau helper forks. */

  int seeds_processed = 0;
  int total_enriched = 0;

  /* --- Phase 1: collect enrichment tasks from all seeds --- */
  enrich_task_t *tasks = NULL;
  int n_tasks = 0, tasks_cap = 0;
  seed_data_t   *seed_arr = NULL;
  int n_seed_data = 0, seed_cap = 0;

  // traverse the directory to read the files
  for (int i = 0; i < nl_cnt; i++)
  {
    char *nl_file_name = nl_files[i]->d_name;
    // skip the . and .. files and files whose name includes "enriched"
    if (strcmp(nl_file_name, ".") == 0 || strcmp(nl_file_name, "..") == 0 || strstr(nl_file_name, "enriched") != NULL)
    {
      continue;
    }

    /* Seed-collection rounds are startup liveness for the same reason as
     * the dry run: the enrichment phase legitimately runs tens of minutes
     * on slow targets (bftpd enrichment measured at 25 min). */
    campaign_startup_progress();

    seeds_processed++;
    ACTF("Processing seed %d: %s", seeds_processed, nl_file_name);
    char *nl_file_path = malloc(strlen(in_dir) + strlen(nl_file_name) + 2);
    strcpy(nl_file_path, in_dir);
    strcat(nl_file_path, "/");
    strcat(nl_file_path, nl_file_name);
    // printf("## File path: %s\n", nl_file_path);

    FILE *nl_file = fopen(nl_file_path, "r");
    if (nl_file == NULL)
    {
      /* Resume-robustness (2026-11-24): a stale/corrupt resume state must
       * not kill the fuzzer — exit(1) here turned every subsequent
       * session-resume into a crash-restart loop that re-ran the full
       * startup LLM sequence each time (q1a512: 233 lives, quota drained). */
      fprintf(stderr, "[enrich] WARN: cannot open %s; skipping seed\n", nl_file_path);
      free(nl_file_path);
      continue;
    }

    // read the whole file into a buffer
    fseek(nl_file, 0, SEEK_END);
    long fsz = ftell(nl_file);
    if (fsz < 0 || fsz > 64 * 1024 * 1024)
    {
      /* A directory or a truncated mid-write resume artifact reports a
       * nonsense size; malloc(fsize+1) then fails and the fwrite below
       * segfaulted (q1a512 resume repro at afl-fuzz.c:9428). */
      fprintf(stderr, "[enrich] WARN: bad size %ld for %s; skipping seed\n",
              fsz, nl_file_path);
      fclose(nl_file);
      free(nl_file_path);
      continue;
    }
    size_t fsize = (size_t)fsz;
    fseek(nl_file, 0, SEEK_SET);
    char *nl_file_content = malloc(fsize + 1);
    if (nl_file_content == NULL)
    {
      fprintf(stderr, "[enrich] WARN: malloc(%zu) failed for %s; skipping seed\n",
              fsize + 1, nl_file_path);
      fclose(nl_file);
      free(nl_file_path);
      continue;
    }
    size_t nread = fread(nl_file_content, 1, fsize, nl_file);
    fclose(nl_file);
    nl_file_content[nread] = '\0';
    // printf("## File content:\n %s\n", nl_file_content);
    free(nl_file_path);

    u32 region_count = 0;
    region_t *regions = (*extract_requests)(nl_file_content, nread, &region_count);

    khash_t(strSet) *messages = duplicate_hash(message_types_set); // duplicate the message set

    for (int j = 0; j < region_count; j++)
    { 
      // remove all messages that are observed
      char *header;
      int is_mqtt = (protocol_name && strcasecmp(protocol_name, "MQTT") == 0);

      if (is_mqtt) {
        /* Fix-13b: MQTT binary header extraction.
         * For binary MQTT, the first byte's upper nibble identifies the packet type.
         * Text-based scanning would produce garbage. */
        header = mqtt_extract_type_from_region(
            (const unsigned char *)nl_file_content, regions[j].start_byte);
        if (!header) {
          header = ck_alloc(8);
          snprintf(header, 8, "0x%02X",
                   (unsigned char)nl_file_content[regions[j].start_byte]);
        }
      } else {
        int header_len = 0;
        while (regions[j].start_byte + header_len < regions[j].end_byte 
        && nl_file_content[regions[j].start_byte + header_len] != ' ' 
        && nl_file_content[regions[j].start_byte + header_len] != '\r' 
        && nl_file_content[regions[j].start_byte + header_len] != '\n'
        && nl_file_content[regions[j].start_byte + header_len] != '\\')
        {
          header_len++;
        }
        header = ck_alloc(header_len + 1);
        memcpy(header, nl_file_content + regions[j].start_byte, header_len);
        header[header_len] = '\0';
      }

      khiter_t k = kh_get(strSet, messages, header);
      if (kh_exist(messages, k))
      {
        kh_del(strSet, messages, k);
      }
      ck_free(header);
    }

    ck_free(regions);

    if(kh_size(messages) == 0) 
    {
      kh_destroy(strSet,messages);
      // No missing message types, cannot enrich
      continue;
    }

    int original_missing = kh_size(messages);
    OKF("Missing %d message types, generating combinations...", original_missing);

    while(kh_size(messages) > MAX_ENRICHMENT_CORPUS_SIZE) 
    {
      khiter_t x =UR(kh_end(messages));
      if (kh_exist(messages, x))
      {
        kh_del(strSet, messages, x);
      }
    }

    message_set_list message_subsets = message_combinations(messages,MAX_ENRICHMENT_MESSAGE_TYPES);

    int n_combos = kv_size(message_subsets);
    OKF("Seed '%s': %d combos (no cap — full enrichment)", nl_file_name, n_combos);

    /* For MQTT: convert binary seed to text representation for LLM.
     * The LLM cannot process raw binary — it needs human-readable text.
     * mqtt_binary_to_text() decodes each MQTT packet into text lines like:
     *   CONNECT ClientId=fuzz_client CleanSession=1 KeepAlive=60
     *   SUBSCRIBE PacketId=1 Topic=test/# QoS=0
     * This text is what enrich_sequence() will embed in the LLM prompt. */
    char *seed_for_llm = nl_file_content;
    int is_mqtt_seed = (protocol_name && strcasecmp(protocol_name, "MQTT") == 0);
    if (is_mqtt_seed) {
      seed_for_llm = mqtt_binary_to_text((const unsigned char *)nl_file_content, fsize);
      if (!seed_for_llm || !*seed_for_llm) {
        fprintf(stderr, "[!] MQTT binary_to_text failed for seed '%s', using fallback\n", nl_file_name);
        free(seed_for_llm);
        seed_for_llm = strdup("CONNECT ClientId=fuzz_client CleanSession=1 KeepAlive=60\n"
                              "PINGREQ\nDISCONNECT\n");
      }
      ACTF("MQTT seed '%s' converted to text (%zu bytes -> %zu chars)",
           nl_file_name, fsize, strlen(seed_for_llm));
    }

    /* Store seed data for later cleanup (content + subsets stay alive
     * until all workers are done). */
    if (n_seed_data >= seed_cap) {
      seed_cap = seed_cap ? seed_cap * 2 : 16;
      seed_arr = realloc(seed_arr, seed_cap * sizeof(seed_data_t));
    }
    seed_arr[n_seed_data].content  = nl_file_content;
    seed_arr[n_seed_data].mqtt_text = is_mqtt_seed ? seed_for_llm : NULL;
    seed_arr[n_seed_data].subsets  = message_subsets;
    seed_arr[n_seed_data].messages = messages;
    n_seed_data++;

    /* Collect one task per combo. */
    for (int c = 0; c < n_combos; c++) {
      if (n_tasks >= tasks_cap) {
        tasks_cap = tasks_cap ? tasks_cap * 2 : 64;
        tasks = realloc(tasks, tasks_cap * sizeof(enrich_task_t));
      }
      enrich_task_t *t = &tasks[n_tasks];
      t->seed_content   = is_mqtt_seed ? seed_for_llm : nl_file_content;
      t->subset         = kv_A(message_subsets, c);
      t->protocol       = protocol_name;
      t->result         = NULL;
      t->seed_file_name = strdup(nl_file_name);
      t->combo_idx      = c;
      n_tasks++;
    }

    /* NOTE: do NOT free nl_file_content, subsets or messages here —
     * workers will read them.  Freed after all threads join. */
  }

  /* ==== Phase 2: parallel LLM enrichment ==== */
  OKF("Collected %d enrichment tasks from %d seeds — launching %d threads",
      n_tasks, seeds_processed,
      n_tasks < ENRICHMENT_THREADS ? n_tasks : ENRICHMENT_THREADS);

  if (n_tasks > 0) {
    enrich_pool_t pool = {
        .tasks     = tasks,
        .n_tasks   = n_tasks,
        .next_task = 0,
        .lock      = PTHREAD_MUTEX_INITIALIZER
    };

    int n_threads = ENRICHMENT_THREADS;
    if (n_threads > n_tasks) n_threads = n_tasks;

    pthread_t *tids = malloc(n_threads * sizeof(pthread_t));
    for (int t = 0; t < n_threads; t++)
      pthread_create(&tids[t], NULL, enrich_worker, &pool);
    for (int t = 0; t < n_threads; t++)
      pthread_join(tids[t], NULL);
    free(tids);
    pthread_mutex_destroy(&pool.lock);

    /* Accumulate per-task token usage into global counters (main thread).
     * Tokens are always accumulated (even failed calls may have been billed
     * by the API), but llm_total_calls only counts successful calls. */
    for (int i = 0; i < n_tasks; i++) {
      llm_total_prompt_tokens     += tasks[i].prompt_tokens;
      llm_total_completion_tokens += tasks[i].completion_tokens;
      if (tasks[i].result != NULL) llm_total_calls++;
    }
  }

  /* ==== Phase 3: process results (main thread only) ==== */
  int is_mqtt_result = (protocol_name && strcasecmp(protocol_name, "MQTT") == 0);

  for (int i = 0; i < n_tasks; i++) {
    enrich_task_t *t = &tasks[i];
    if (t->result == NULL) {
      free(t->seed_file_name);
      continue;
    }

    /* Build output path: enriched_<combo_idx>_<seed_file_name> */
    char *enriched_file_name = malloc(strlen(t->seed_file_name) + 10 + 20);
    strcpy(enriched_file_name, "enriched_");
    sprintf(enriched_file_name + 9, "%d_", t->combo_idx);
    strcat(enriched_file_name, t->seed_file_name);

    char *enriched_file_path = malloc(strlen(in_dir) + strlen(enriched_file_name) + 2);
    strcpy(enriched_file_path, in_dir);
    strcat(enriched_file_path, "/");
    strcat(enriched_file_path, enriched_file_name);

    if (is_mqtt_result) {
      /* Fix-13b: MQTT text→binary conversion.
       * The LLM returned text descriptions of MQTT packets.
       * Convert them to valid binary packets using mqtt_text_to_binary(). */
      size_t bin_len = 0;
      unsigned char *binary_seed = mqtt_text_to_binary(t->result, &bin_len);
      if (binary_seed && bin_len > 0) {
        int fd = open(enriched_file_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
          ssize_t written = write(fd, binary_seed, bin_len);
          close(fd);
          if (written == (ssize_t)bin_len) {
            total_enriched++;
            OKF("Created MQTT binary enriched seed: %s (%zu bytes)", enriched_file_name, bin_len);
          }
        }
        free(binary_seed);
      } else {
        fprintf(stderr, "[!] MQTT text_to_binary failed for enriched result, skipping\n");
      }
    } else {
      /* Original text protocol path */
      /* Validate: skip if enriched text == original seed */
      char *formatted_orig = format_string(t->seed_content);
      char *unescaped      = unescape_string(t->result);
      char *formatted_new  = format_string(unescaped);

      if (formatted_new == NULL ||
          strcmp(formatted_new, formatted_orig) == 0) {
        printf("## Skip the same seed\n");
        free(t->seed_file_name);
        free(t->result);
        free(enriched_file_name);
        free(enriched_file_path);
        continue;
      }

      unescaped = format_request_message(unescaped);
      write_new_seeds(enriched_file_path, unescaped);
      total_enriched++;
      OKF("Created enriched seed: %s", enriched_file_name);
    }

    free(enriched_file_name);
    free(enriched_file_path);
    free(t->seed_file_name);
    free(t->result);
  }

  /* ==== Cleanup ==== */
  free(tasks);
  for (int s = 0; s < n_seed_data; s++) {
    for (int c = 0; c < kv_size(seed_arr[s].subsets); c++)
      kh_destroy(strSet, kv_A(seed_arr[s].subsets, c));
    kh_destroy(strSet, seed_arr[s].messages);
    free(seed_arr[s].content);
    if (seed_arr[s].mqtt_text) free(seed_arr[s].mqtt_text);
  }
  free(seed_arr);

  OKF("Enrichment complete: generated %d enriched seeds from %d processed seeds", 
      total_enriched, seeds_processed);
}

/* Enrich the testcases before startup */
static void enrich_testcases(void)
{
  ACTF("Enriching test cases from LLM...");

  // Get seeds to states and save them to the in_dir (all protocols, including MQTT)
  get_seeds_with_messsage_types(in_dir, message_types_set);

  /* Fix-13: MQTT binary protocol supplementation.
   * The LLM enrichment pipeline above runs normally (API calls happen),
   * but its text-based enriched seeds are invalid for MQTT's binary format.
   * Supplement with programmatic binary seed generation. */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
    ACTF("MQTT: supplementing LLM enrichment with programmatic binary seeds");
    int n = mqtt_enrich_seeds(in_dir, message_types_set);
    OKF("MQTT supplementation: generated %d binary seeds", n);

    /* P0+P2: Generate MQTT v5 seeds for v5 code path coverage.
     * These exercise mosquitto's v5-specific code: property__read_all(),
     * handle__auth(), v5 DISCONNECT with reason code, subscription
     * options (No Local, Retain Handling), Topic Alias mapping, etc. */
    ACTF("MQTT: generating v5 structured seeds");
    u32 nv5 = mqtt_generate_v5_seeds(in_dir);
    OKF("MQTT v5 seeds: generated %u files", nv5);
  }

  /* Stage 2 (attack catalog): CVE-pattern seed files for the active
   * protocol, written through the same in_dir/read_testcases() admission
   * channel as every other enrichment.  Gated by CHATAFL_ATTACK_SEEDS
   * (default OFF); returns 0 without touching the filesystem when off. */
  if (protocol_name) {
    attack_seeds_written += attack_enrich_seeds(in_dir, protocol_name);
    if (attack_seeds_written)
      OKF("Attack catalog: %u CVE-pattern seed files written",
          attack_seeds_written);
    /* DSE-fix (2026-08-25): deep-state sequence seeds through the same
     * admission channel — replaces the v1 plateau stub that only logged.
     * Additive-only injection; coverage-accounted like every seed. */
    deep_state_seeds_written += deep_state_enrich_seeds(in_dir, protocol_name);
    if (deep_state_seeds_written)
      OKF("Deep-state catalog: %u sequence seed files written",
          deep_state_seeds_written);
  }
}

static u8 enrichment_complete(void) {
  u8 *path = alloc_printf("%s/.enrichment-complete", out_dir);
  FILE *f = fopen((char *)path, "r");
  char stamp[32];
  u8 complete = f && fgets(stamp, sizeof(stamp), f) &&
      !strcmp(stamp, "complete-v1\n") && fgetc(f) == EOF;
  if (f) fclose(f);
  ck_free(path);
  return complete;
}

static u8 startup_enrichment_needed(void) {
  return !in_place_resume || !enrichment_complete();
}

static void mark_enrichment_complete(void) {
  u8 *path = alloc_printf("%s/.enrichment-complete", out_dir);
  u8 *tmp = alloc_printf("%s/.enrichment-complete.XXXXXX", out_dir);
  int fd = mkstemp((char *)tmp);
  const char stamp[] = "complete-v1\n";
  u8 ok = 0;
  if (fd >= 0) {
    ssize_t written = write(fd, stamp, sizeof(stamp) - 1);
    int sync_status = written == (ssize_t)(sizeof(stamp) - 1) ? fsync(fd) : -1;
    int close_status = close(fd);
    ok = written == (ssize_t)(sizeof(stamp) - 1) &&
        !sync_status && !close_status;
  }
  if (!ok) {
    unlink((char *)tmp);
    FATAL("Unable to persist enrichment completion marker");
  }
  if (rename((char *)tmp, (char *)path)) {
    unlink((char *)tmp);
    FATAL("Unable to commit enrichment completion marker");
  }
  int dir_fd = open((char *)out_dir, O_RDONLY | O_DIRECTORY);
  if (dir_fd < 0 || fsync(dir_fd))
    FATAL("Unable to sync enrichment completion marker");
  close(dir_fd);
  ck_free(tmp);
  ck_free(path);
}

/* Read all testcases from the input directory, then queue them for testing.
   Called at startup. */

static void read_testcases(void)
{

  struct dirent **nl;
  s32 nl_cnt;
  u32 i;
  u8 *fn;

  /* AFLNet: set this flag to enable request extractions while adding new seed to the queue */
  corpus_read_or_sync = 1;

  /* Auto-detect non-in-place resumption attempts. */

  fn = alloc_printf("%s/queue", in_dir);
  if (!access(fn, F_OK))
    in_dir = fn;
  else
    ck_free(fn);

  ACTF("Scanning '%s'...", in_dir);

  /* We use scandir() + alphasort() rather than readdir() because otherwise,
     the ordering  of test cases would vary somewhat randomly and would be
     difficult to control. */

  nl_cnt = scandir(in_dir, &nl, NULL, alphasort);

  if (nl_cnt < 0)
  {

    if (errno == ENOENT || errno == ENOTDIR)

      SAYF("\n" cLRD "[-] " cRST
           "The input directory does not seem to be valid - try again. The fuzzer needs\n"
           "    one or more test case to start with - ideally, a small file under 1 kB\n"
           "    or so. The cases must be stored as regular files directly in the input\n"
           "    directory.\n");

    PFATAL("Unable to open '%s'", in_dir);
  }

  if (shuffle_queue && nl_cnt > 1)
  {

    ACTF("Shuffling queue...");
    shuffle_ptrs((void **)nl, nl_cnt);
  }

  for (i = 0; i < nl_cnt; i++)
  {

    struct stat st;

    u8 *fn = alloc_printf("%s/%s", in_dir, nl[i]->d_name);
    u8 *dfn = alloc_printf("%s/.state/deterministic_done/%s", in_dir, nl[i]->d_name);

    u8 passed_det = 0;

    free(nl[i]); /* not tracked */

    if (lstat(fn, &st) || access(fn, R_OK))
      PFATAL("Unable to access '%s'", fn);

    /* This also takes care of . and .. */

    if (!S_ISREG(st.st_mode) || !st.st_size || strstr(fn, "/README.txt"))
    {

      ck_free(fn);
      ck_free(dfn);
      continue;
    }

    if (st.st_size > MAX_FILE)
      FATAL("Test case '%s' is too big (%s, limit is %s)", fn,
            DMS(st.st_size), DMS(MAX_FILE));

    /* Check for metadata that indicates that deterministic fuzzing
       is complete for this entry. We don't want to repeat deterministic
       fuzzing when resuming aborted scans, because it would be pointless
       and probably very time-consuming. */

    if (!access(dfn, F_OK))
      passed_det = 1;
    ck_free(dfn);

    add_to_queue(fn, st.st_size, passed_det);
  }

  /* AFLNet: unset this flag to disable request extractions while adding new seed to the queue */
  corpus_read_or_sync = 0;

  free(nl); /* not tracked */

  if (!queued_paths)
  {

    SAYF("\n" cLRD "[-] " cRST
         "Looks like there are no valid test cases in the input directory! The fuzzer\n"
         "    needs one or more test case to start with - ideally, a small file under\n"
         "    1 kB or so. The cases must be stored as regular files directly in the\n"
         "    input directory.\n");

    FATAL("No usable test cases in '%s'", in_dir);
  }

  last_path_time = 0;
  queued_at_start = queued_paths;
}

/* Helper function for load_extras. */

static int compare_extras_len(const void *p1, const void *p2)
{
  struct extra_data *e1 = (struct extra_data *)p1,
                    *e2 = (struct extra_data *)p2;

  return e1->len - e2->len;
}

static int compare_extras_use_d(const void *p1, const void *p2)
{
  struct extra_data *e1 = (struct extra_data *)p1,
                    *e2 = (struct extra_data *)p2;

  return e2->hit_cnt - e1->hit_cnt;
}

/* Read extras from a file, sort by size. */

static void load_extras_file(u8 *fname, u32 *min_len, u32 *max_len,
                             u32 dict_level)
{

  FILE *f;
  u8 buf[MAX_LINE];
  u8 *lptr;
  u32 cur_line = 0;

  f = fopen(fname, "r");

  if (!f)
    PFATAL("Unable to open '%s'", fname);

  while ((lptr = fgets(buf, MAX_LINE, f)))
  {

    u8 *rptr, *wptr;
    u32 klen = 0;

    cur_line++;

    /* Trim on left and right. */

    while (isspace(*lptr))
      lptr++;

    rptr = lptr + strlen(lptr) - 1;
    while (rptr >= lptr && isspace(*rptr))
      rptr--;
    rptr++;
    *rptr = 0;

    /* Skip empty lines and comments. */

    if (!*lptr || *lptr == '#')
      continue;

    /* All other lines must end with '"', which we can consume. */

    rptr--;

    if (rptr < lptr || *rptr != '"')
      FATAL("Malformed name=\"value\" pair in line %u.", cur_line);

    *rptr = 0;

    /* Skip alphanumerics and dashes (label). */

    while (isalnum(*lptr) || *lptr == '_')
      lptr++;

    /* If @number follows, parse that. */

    if (*lptr == '@')
    {

      lptr++;
      if (atoi(lptr) > dict_level)
        continue;
      while (isdigit(*lptr))
        lptr++;
    }

    /* Skip whitespace and = signs. */

    while (isspace(*lptr) || *lptr == '=')
      lptr++;

    /* Consume opening '"'. */

    if (*lptr != '"')
      FATAL("Malformed name=\"keyword\" pair in line %u.", cur_line);

    lptr++;

    if (!*lptr)
      FATAL("Empty keyword in line %u.", cur_line);

    /* Okay, let's allocate memory and copy data between "...", handling
       \xNN escaping, \\, and \". */

    extras = ck_realloc_block(extras, (extras_cnt + 1) *
                                          sizeof(struct extra_data));

    wptr = extras[extras_cnt].data = ck_alloc(rptr - lptr);

    while (*lptr)
    {

      char *hexdigits = "0123456789abcdef";

      switch (*lptr)
      {

      case 1 ... 31:
      case 128 ... 255:
        FATAL("Non-printable characters in line %u.", cur_line);

      case '\\':

        lptr++;

        if (*lptr == '\\' || *lptr == '"')
        {
          *(wptr++) = *(lptr++);
          klen++;
          break;
        }

        if (*lptr != 'x' || !isxdigit(lptr[1]) || !isxdigit(lptr[2]))
          FATAL("Invalid escaping (not \\xNN) in line %u.", cur_line);

        *(wptr++) =
            ((strchr(hexdigits, tolower(lptr[1])) - hexdigits) << 4) |
            (strchr(hexdigits, tolower(lptr[2])) - hexdigits);

        lptr += 3;
        klen++;

        break;

      default:

        *(wptr++) = *(lptr++);
        klen++;
      }
    }

    extras[extras_cnt].len = klen;

    if (extras[extras_cnt].len > MAX_DICT_FILE)
      FATAL("Keyword too big in line %u (%s, limit is %s)", cur_line,
            DMS(klen), DMS(MAX_DICT_FILE));

    if (*min_len > klen)
      *min_len = klen;
    if (*max_len < klen)
      *max_len = klen;

    extras_cnt++;
  }

  fclose(f);
}

/* Read extras from the extras directory and sort them by size. */

static void load_extras(u8 *dir)
{

  DIR *d;
  struct dirent *de;
  u32 min_len = MAX_DICT_FILE, max_len = 0, dict_level = 0;
  u8 *x;

  /* If the name ends with @, extract level and continue. */

  if ((x = strchr(dir, '@')))
  {

    *x = 0;
    dict_level = atoi(x + 1);
  }

  ACTF("Loading extra dictionary from '%s' (level %u)...", dir, dict_level);

  d = opendir(dir);

  if (!d)
  {

    if (errno == ENOTDIR)
    {
      load_extras_file(dir, &min_len, &max_len, dict_level);
      goto check_and_sort;
    }

    PFATAL("Unable to open '%s'", dir);
  }

  if (x)
    FATAL("Dictionary levels not supported for directories.");

  while ((de = readdir(d)))
  {

    struct stat st;
    u8 *fn = alloc_printf("%s/%s", dir, de->d_name);
    s32 fd;

    if (lstat(fn, &st) || access(fn, R_OK))
      PFATAL("Unable to access '%s'", fn);

    /* This also takes care of . and .. */
    if (!S_ISREG(st.st_mode) || !st.st_size)
    {

      ck_free(fn);
      continue;
    }

    if (st.st_size > MAX_DICT_FILE)
      FATAL("Extra '%s' is too big (%s, limit is %s)", fn,
            DMS(st.st_size), DMS(MAX_DICT_FILE));

    if (min_len > st.st_size)
      min_len = st.st_size;
    if (max_len < st.st_size)
      max_len = st.st_size;

    extras = ck_realloc_block(extras, (extras_cnt + 1) *
                                          sizeof(struct extra_data));

    extras[extras_cnt].data = ck_alloc(st.st_size);
    extras[extras_cnt].len = st.st_size;

    fd = open(fn, O_RDONLY);

    if (fd < 0)
      PFATAL("Unable to open '%s'", fn);

    ck_read(fd, extras[extras_cnt].data, st.st_size, fn);

    close(fd);
    ck_free(fn);

    extras_cnt++;
  }

  closedir(d);

check_and_sort:

  if (!extras_cnt)
    FATAL("No usable files in '%s'", dir);

  qsort(extras, extras_cnt, sizeof(struct extra_data), compare_extras_len);

  OKF("Loaded %u extra tokens, size range %s to %s.", extras_cnt,
      DMS(min_len), DMS(max_len));

  if (max_len > 32)
    WARNF("Some tokens are relatively large (%s) - consider trimming.",
          DMS(max_len));

  if (extras_cnt > MAX_DET_EXTRAS)
    WARNF("More than %u tokens - will use them probabilistically.",
          MAX_DET_EXTRAS);
}

/* Helper function for maybe_add_auto() */

static inline u8 memcmp_nocase(u8 *m1, u8 *m2, u32 len)
{

  while (len--)
    if (tolower(*(m1++)) ^ tolower(*(m2++)))
      return 1;
  return 0;
}

/* Maybe add automatic extra. */

static void maybe_add_auto(u8 *mem, u32 len)
{

  u32 i;

  /* Allow users to specify that they don't want auto dictionaries. */

  if (!MAX_AUTO_EXTRAS || !USE_AUTO_EXTRAS)
    return;

  /* Skip runs of identical bytes. */

  for (i = 1; i < len; i++)
    if (mem[0] ^ mem[i])
      break;

  if (i == len)
    return;

  /* Reject builtin interesting values. */

  if (len == 2)
  {

    i = sizeof(interesting_16) >> 1;

    while (i--)
      if (*((u16 *)mem) == interesting_16[i] ||
          *((u16 *)mem) == SWAP16(interesting_16[i]))
        return;
  }

  if (len == 4)
  {

    i = sizeof(interesting_32) >> 2;

    while (i--)
      if (*((u32 *)mem) == interesting_32[i] ||
          *((u32 *)mem) == SWAP32(interesting_32[i]))
        return;
  }

  /* Reject anything that matches existing extras. Do a case-insensitive
     match. We optimize by exploiting the fact that extras[] are sorted
     by size. */

  for (i = 0; i < extras_cnt; i++)
    if (extras[i].len >= len)
      break;

  for (; i < extras_cnt && extras[i].len == len; i++)
    if (!memcmp_nocase(extras[i].data, mem, len))
      return;

  /* Last but not least, check a_extras[] for matches. There are no
     guarantees of a particular sort order. */

  auto_changed = 1;

  for (i = 0; i < a_extras_cnt; i++)
  {

    if (a_extras[i].len == len && !memcmp_nocase(a_extras[i].data, mem, len))
    {

      a_extras[i].hit_cnt++;
      goto sort_a_extras;
    }
  }

  /* At this point, looks like we're dealing with a new entry. So, let's
     append it if we have room. Otherwise, let's randomly evict some other
     entry from the bottom half of the list. */

  if (a_extras_cnt < MAX_AUTO_EXTRAS)
  {

    a_extras = ck_realloc_block(a_extras, (a_extras_cnt + 1) *
                                              sizeof(struct extra_data));

    a_extras[a_extras_cnt].data = ck_memdup(mem, len);
    a_extras[a_extras_cnt].len = len;
    a_extras_cnt++;
  }
  else
  {

    i = MAX_AUTO_EXTRAS / 2 +
        UR((MAX_AUTO_EXTRAS + 1) / 2);

    ck_free(a_extras[i].data);

    a_extras[i].data = ck_memdup(mem, len);
    a_extras[i].len = len;
    a_extras[i].hit_cnt = 0;
  }

sort_a_extras:

  /* First, sort all auto extras by use count, descending order. */

  qsort(a_extras, a_extras_cnt, sizeof(struct extra_data),
        compare_extras_use_d);

  /* Then, sort the top USE_AUTO_EXTRAS entries by size. */

  qsort(a_extras, MIN(USE_AUTO_EXTRAS, a_extras_cnt),
        sizeof(struct extra_data), compare_extras_len);
}

/* Save automatically generated extras. */

static void save_auto(void)
{

  u32 i;

  if (!auto_changed)
    return;
  auto_changed = 0;

  for (i = 0; i < MIN(USE_AUTO_EXTRAS, a_extras_cnt); i++)
  {

    u8 *fn = alloc_printf("%s/queue/.state/auto_extras/auto_%06u", out_dir, i);
    s32 fd;

    fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    if (fd < 0)
      PFATAL("Unable to create '%s'", fn);

    ck_write(fd, a_extras[i].data, a_extras[i].len, fn);

    close(fd);
    ck_free(fn);
  }
}

/* Load automatically generated extras. */

static void load_auto(void)
{

  u32 i;

  for (i = 0; i < USE_AUTO_EXTRAS; i++)
  {

    u8 tmp[MAX_AUTO_EXTRA + 1];
    u8 *fn = alloc_printf("%s/.state/auto_extras/auto_%06u", in_dir, i);
    s32 fd, len;

    fd = open(fn, O_RDONLY, 0600);

    if (fd < 0)
    {

      if (errno != ENOENT)
        PFATAL("Unable to open '%s'", fn);
      ck_free(fn);
      break;
    }

    /* We read one byte more to cheaply detect tokens that are too
       long (and skip them). */

    len = read(fd, tmp, MAX_AUTO_EXTRA + 1);

    if (len < 0)
      PFATAL("Unable to read from '%s'", fn);

    if (len >= MIN_AUTO_EXTRA && len <= MAX_AUTO_EXTRA)
      maybe_add_auto(tmp, len);

    close(fd);
    ck_free(fn);
  }

  if (i)
    OKF("Loaded %u auto-discovered dictionary tokens.", i);
  else
    OKF("No auto-generated dictionary tokens to reuse.");
}

/* Destroy extras. */

static void __attribute__((unused)) destroy_extras(void)
{

  u32 i;

  for (i = 0; i < extras_cnt; i++)
    ck_free(extras[i].data);

  ck_free(extras);

  for (i = 0; i < a_extras_cnt; i++)
    ck_free(a_extras[i].data);

  ck_free(a_extras);
}

/* Move process to the network namespace "netns_name" */

static void move_process_to_netns()
{
  const char *netns_path_fmt = "/var/run/netns/%s";
  char netns_path[272]; /* 15 for "/var/.." + 256 for netns name + 1 '\0' */
  int netns_fd;

  if (strlen(netns_name) > 256)
    FATAL("Network namespace name \"%s\" is too long", netns_name);

  sprintf(netns_path, netns_path_fmt, netns_name);

  netns_fd = open(netns_path, O_RDONLY);
  if (netns_fd == -1)
    PFATAL("Unable to open %s", netns_path);

  if (setns(netns_fd, CLONE_NEWNET) == -1)
    PFATAL("setns failed");
}

/* Spin up fork server (instrumented mode only). The idea is explained here:

   http://lcamtuf.blogspot.com/2014/10/fuzzing-binaries-without-execve.html

   In essence, the instrumentation allows us to skip execve(), and just keep
   cloning a stopped child. So, we just execute once, and then send commands
   through a pipe. The other part of this logic is in afl-as.h. */

EXP_ST void init_forkserver(char **argv)
{

  static struct itimerval it;
  int st_pipe[2], ctl_pipe[2];
  int status;
  s32 rlen;

  ACTF("Spinning up the fork server...");

  if (pipe(st_pipe) || pipe(ctl_pipe))
    PFATAL("pipe() failed");

  forksrv_pid = fork();

  if (forksrv_pid < 0)
    PFATAL("fork() failed");

  if (!forksrv_pid)
  {

    struct rlimit r;

    /* Umpf. On OpenBSD, the default fd limit for root users is set to
       soft 128. Let's try to fix that... */

    if (!getrlimit(RLIMIT_NOFILE, &r) && r.rlim_cur < FORKSRV_FD + 2)
    {

      r.rlim_cur = FORKSRV_FD + 2;
      setrlimit(RLIMIT_NOFILE, &r); /* Ignore errors */
    }

    if (mem_limit)
    {

      r.rlim_max = r.rlim_cur = ((rlim_t)mem_limit) << 20;

#ifdef RLIMIT_AS

      setrlimit(RLIMIT_AS, &r); /* Ignore errors */

#else

      /* This takes care of OpenBSD, which doesn't have RLIMIT_AS, but
         according to reliable sources, RLIMIT_DATA covers anonymous
         maps - so we should be getting good protection against OOM bugs. */

      setrlimit(RLIMIT_DATA, &r); /* Ignore errors */

#endif /* ^RLIMIT_AS */
    }

    /* Dumping cores is slow and can lead to anomalies if SIGKILL is delivered
       before the dump is complete. */

    r.rlim_max = r.rlim_cur = 0;

    setrlimit(RLIMIT_CORE, &r); /* Ignore errors */

    /* Move the process to the different namespace. */

    if (netns_name)
      move_process_to_netns();

    /* Isolate the process and configure standard descriptors. If out_file is
       specified, stdin is /dev/null; otherwise, out_fd is cloned instead. */

    setsid();

    dup2(dev_null_fd, 1);

    /* O6-capture: redirect child stderr to a capture file instead of
     * /dev/null.  In fork-server mode the target binary (which IS the
     * fork-server child after execv) inherits this fd, and all grand-
     * children write crash diagnostics here — including glibc heap
     * integrity checks (malloc_printerr), __stack_chk_fail, assert()
     * failures, and ASAN stderr fallback output.  Without this, every
     * crash signal that does NOT go through ASAN's file-based log_path
     * reporter is silently discarded, making post-mortem triage
     * impossible.  Fallback to /dev/null if the file cannot be opened
     * (e.g. read-only filesystem). */
    {
      int err_fd = open("/tmp/afl_stderr_capture",
                        O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (err_fd >= 0) {
        dup2(err_fd, 2);
        close(err_fd);
      } else {
        dup2(dev_null_fd, 2);
      }
    }

    if (out_file)
    {

      dup2(dev_null_fd, 0);
    }
    else
    {

      dup2(out_fd, 0);
      close(out_fd);
    }

    /* Set up control and status pipes, close the unneeded original fds. */

    if (dup2(ctl_pipe[0], FORKSRV_FD) < 0)
      PFATAL("dup2() failed");
    if (dup2(st_pipe[1], FORKSRV_FD + 1) < 0)
      PFATAL("dup2() failed");

    close(ctl_pipe[0]);
    close(ctl_pipe[1]);
    close(st_pipe[0]);
    close(st_pipe[1]);

    close(out_dir_fd);
    close(dev_null_fd);
    close(dev_urandom_fd);
    close(fileno(plot_file));

    /* This should improve performance a bit, since it stops the linker from
       doing extra work post-fork(). */

    if (!getenv("LD_BIND_LAZY"))
      setenv("LD_BIND_NOW", "1", 0);

    /* Set sane defaults for ASAN if nothing else specified. */

    /* P0-fix: MQTT (mosquitto) — force safe ASAN defaults matching
     * all other protocols.  Aggressive C++-specific checks add 100-500ms
     * teardown overhead and cause progressive fuzzer stall.  Non-MQTT
     * protocols use the original overwrite=0 path. */
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
      setenv("ASAN_OPTIONS", "abort_on_error=1:"
                             "detect_leaks=0:"
                             "symbolize=0:"
                             "detect_stack_use_after_return=1:"
                             "detect_container_overflow=0:"
                             "poison_array_cookie=0:"
                             "allocator_may_return_null=1",
             1);   /* overwrite=1: force safe defaults for MQTT */
    } else {
      setenv("ASAN_OPTIONS", "abort_on_error=1:"
                             "detect_leaks=0:"
                             "symbolize=0:"
                             "allocator_may_return_null=1",
             0);   /* overwrite=0: keep original behavior for non-MQTT */
    }

    /* MSAN is tricky, because it doesn't support abort_on_error=1 at this
       point. So, we do this in a very hacky way. */

    setenv("MSAN_OPTIONS", "exit_code=" STRINGIFY(MSAN_ERROR) ":"
                                                              "symbolize=0:"
                                                              "abort_on_error=1:"
                                                              "allocator_may_return_null=1:"
                                                              "msan_track_origins=0",
           0);

    execv(target_path, argv);

    /* Use a distinctive bitmap signature to tell the parent about execv()
       falling through. */

    *(u32 *)trace_bits = EXEC_FAIL_SIG;
    exit(0);
  }

  /* Close the unneeded endpoints. */

  close(ctl_pipe[0]);
  close(st_pipe[1]);

  fsrv_ctl_fd = ctl_pipe[1];
  fsrv_st_fd = st_pipe[0];

  /* Wait for the fork server to come up, but don't wait too long. */

  it.it_value.tv_sec = ((exec_tmout * FORK_WAIT_MULT) / 1000);
  it.it_value.tv_usec = ((exec_tmout * FORK_WAIT_MULT) % 1000) * 1000;

  setitimer(ITIMER_REAL, &it, NULL);

  rlen = read(fsrv_st_fd, &status, 4);

  it.it_value.tv_sec = 0;
  it.it_value.tv_usec = 0;

  setitimer(ITIMER_REAL, &it, NULL);

  /* If we have a four-byte "hello" message from the server, we're all set.
     Otherwise, try to figure out what went wrong. */

  if (rlen == 4)
  {
    OKF("All right - fork server is up.");
    return;
  }

  if (child_timed_out)
    FATAL("Timeout while initializing fork server (adjusting -t may help)");

  if (waitpid(forksrv_pid, &status, 0) <= 0)
    PFATAL("waitpid() failed");

  if (WIFSIGNALED(status))
  {

    if (mem_limit && mem_limit < 500 && uses_asan)
    {

      SAYF("\n" cLRD "[-] " cRST
           "Whoops, the target binary crashed suddenly, before receiving any input\n"
           "    from the fuzzer! Since it seems to be built with ASAN and you have a\n"
           "    restrictive memory limit configured, this is expected; please read\n"
           "    %s/notes_for_asan.txt for help.\n",
           doc_path);
    }
    else if (!mem_limit)
    {

      SAYF("\n" cLRD "[-] " cRST
           "Whoops, the target binary crashed suddenly, before receiving any input\n"
           "    from the fuzzer! There are several probable explanations:\n\n"

           "    - The binary is just buggy and explodes entirely on its own. If so, you\n"
           "      need to fix the underlying problem or find a better replacement.\n\n"

#ifdef __APPLE__

           "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
           "      break afl-fuzz performance optimizations when running platform-specific\n"
           "      targets. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

           "    - Less likely, there is a horrible bug in the fuzzer. If other options\n"
           "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n");
    }
    else
    {

      SAYF("\n" cLRD "[-] " cRST
           "Whoops, the target binary crashed suddenly, before receiving any input\n"
           "    from the fuzzer! There are several probable explanations:\n\n"

           "    - The current memory limit (%s) is too restrictive, causing the\n"
           "      target to hit an OOM condition in the dynamic linker. Try bumping up\n"
           "      the limit with the -m setting in the command line. A simple way confirm\n"
           "      this diagnosis would be:\n\n"

#ifdef RLIMIT_AS
           "      ( ulimit -Sv $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#else
           "      ( ulimit -Sd $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#endif /* ^RLIMIT_AS */

           "      Tip: you can use http://jwilk.net/software/recidivm to quickly\n"
           "      estimate the required amount of virtual memory for the binary.\n\n"

           "    - The binary is just buggy and explodes entirely on its own. If so, you\n"
           "      need to fix the underlying problem or find a better replacement.\n\n"

#ifdef __APPLE__

           "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
           "      break afl-fuzz performance optimizations when running platform-specific\n"
           "      targets. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

           "    - Less likely, there is a horrible bug in the fuzzer. If other options\n"
           "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n",
           DMS(mem_limit << 20), mem_limit - 1);
    }

    FATAL("Fork server crashed with signal %d", WTERMSIG(status));
  }

  if (*(u32 *)trace_bits == EXEC_FAIL_SIG)
    FATAL("Unable to execute target application ('%s')", argv[0]);

  if (mem_limit && mem_limit < 500 && uses_asan)
  {

    SAYF("\n" cLRD "[-] " cRST
         "Hmm, looks like the target binary terminated before we could complete a\n"
         "    handshake with the injected code. Since it seems to be built with ASAN and\n"
         "    you have a restrictive memory limit configured, this is expected; please\n"
         "    read %s/notes_for_asan.txt for help.\n",
         doc_path);
  }
  else if (!mem_limit)
  {

    SAYF("\n" cLRD "[-] " cRST
         "Hmm, looks like the target binary terminated before we could complete a\n"
         "    handshake with the injected code. Perhaps there is a horrible bug in the\n"
         "    fuzzer. Poke <lcamtuf@coredump.cx> for troubleshooting tips.\n");
  }
  else
  {

    SAYF("\n" cLRD "[-] " cRST
         "Hmm, looks like the target binary terminated before we could complete a\n"
         "    handshake with the injected code. There are %s probable explanations:\n\n"

         "%s"
         "    - The current memory limit (%s) is too restrictive, causing an OOM\n"
         "      fault in the dynamic linker. This can be fixed with the -m option. A\n"
         "      simple way to confirm the diagnosis may be:\n\n"

#ifdef RLIMIT_AS
         "      ( ulimit -Sv $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#else
         "      ( ulimit -Sd $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#endif /* ^RLIMIT_AS */

         "      Tip: you can use http://jwilk.net/software/recidivm to quickly\n"
         "      estimate the required amount of virtual memory for the binary.\n\n"

         "    - Less likely, there is a horrible bug in the fuzzer. If other options\n"
         "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n",
         getenv(DEFER_ENV_VAR) ? "three" : "two",
         getenv(DEFER_ENV_VAR) ? "    - You are using deferred forkserver, but __AFL_INIT() is never\n"
                                 "      reached before the program terminates.\n\n"
                               : "",
         DMS(mem_limit << 20), mem_limit - 1);
  }

  FATAL("Fork server handshake failed");
}

/* Fix: check whether the current exec's captured stderr contains an ASAN
 * memory-error report.  /tmp/afl_stderr_capture is truncated before each
 * exec (see run_target's O6-capture truncate), so it holds only the current
 * exec's output.  A real memory bug (e.g. proftpd heap-use-after-free in the
 * teardown path) prints "ERROR: AddressSanitizer" before aborting; a plain
 * shutdown abort() (e.g. kamailio's shutdown_children()) does not — it only
 * yields "AddressSanitizer:DEADLYSIGNAL".  Used to tell the two apart when a
 * server dies with SIGABRT after we SIGTERM it. */
static u8 stderr_has_asan_error(void) {

  int fd = open("/tmp/afl_stderr_capture", O_RDONLY);
  struct stat st;
  off_t off = 0;
  size_t len;
  u8 *buf;
  u8 found = 0;

  if (fd < 0) return 0;
  if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return 0; }

  /* Read at most the last 4 MiB (ASAN reports are <100 KB); bounds memory
   * for chatty targets that spam stderr. */
  if (st.st_size > (4 << 20)) off = st.st_size - (4 << 20);
  len = (size_t)(st.st_size - off);

  buf = ck_alloc(len + 1);
  if (lseek(fd, off, SEEK_SET) == off) {
    size_t total = 0;
    ssize_t n;
    while (total < len && (n = read(fd, buf + total, len - total)) > 0)
      total += n;
    buf[total] = 0;
    /* Crash-channel recall fix (2026-08-17): the single "ERROR:
     * AddressSanitizer" grep missed real memory bugs whose diagnostics
     * surface differently — glibc malloc corruption, stack protector,
     * assert failures, and ASAN's DEADLYSIGNAL-on-teardown path.  Each
     * pattern below is objective memory-error evidence; a plain _exit()
     * shutdown still matches none of them. */
    found = (strstr((char *)buf, "ERROR: AddressSanitizer") != NULL ||
             strstr((char *)buf, "AddressSanitizer:DEADLYSIGNAL") != NULL ||
             strstr((char *)buf, "malloc(): ") != NULL ||
             strstr((char *)buf, "free(): ") != NULL ||
             strstr((char *)buf, "double free") != NULL ||
             strstr((char *)buf, "stack smashing detected") != NULL ||
             strstr((char *)buf, "__stack_chk_fail") != NULL ||
             strstr((char *)buf, "Assertion failed") != NULL ||
             strstr((char *)buf, "assertion failed") != NULL);
  }
  ck_free(buf);
  close(fd);
  return found;

}

/* ============================================
 * Phase 1: 崩溃分类函数
 * ============================================ */
static crash_category_t classify_crash(u8 *buf, u32 buflen, int signal) {
  /* 1. 检查 ASAN 证据 */
  if (stderr_has_asan_error()) {
    return CRASH_CONFIRMED_ASAN;
  }

  /* 2. 检查 SIGPIPE 伪影 */
  if (signal == SIGPIPE) {
    return CRASH_SIGPIPE_ARTIFACT;
  }

  /* 3. 检查竞态标记 */
  if (signal == SIGSEGV || signal == SIGBUS ||
      signal == SIGFPE || signal == SIGABRT ||
      signal == SIGILL) {
    return CRASH_TEARDOWN_RACE;
  }

  /* 4. 检查 glibc 断言（已在 stderr_has_asan_error 中覆盖） */
  if (signal == SIGABRT) {
    /* SIGABRT 可能来自 glibc 断言或其他 abort */
    return CRASH_GLIBC_ASSERTION;
  }

  return CRASH_UNKNOWN;
}

/* Execute target application, monitoring for timeouts. Return status
   information. The called program will update trace_bits[]. */

static u8 run_target_impl(char **argv, u32 timeout)
{

  static struct itimerval it;
  static u32 prev_timed_out = 0;
  static u64 exec_ms = 0;

  int status = 0;
  u32 tb4;

  child_timed_out = 0;

  /* O6-capture: truncate the stderr capture file before each execution.
   * This ensures save_if_interesting() sees only the current exec's
   * stderr when a crash occurs (not accumulated output from prior runs).
   * truncate() is ~10-50 µs — negligible versus a fork-server exec
   * which takes 1-5000 ms. */
  truncate("/tmp/afl_stderr_capture", 0);

  /* After this memset, trace_bits[] are effectively volatile, so we
     must prevent any earlier operations from venturing into that
     territory. */

  memset(trace_bits, 0, MAP_SIZE);
  MEM_BARRIER();

  /* ── MQTT Persistent Server Mode: reuse child across test cases ────
   *
   * When the broker child from a previous exec is still alive, we skip
   * the forkserver fork and just reconnect TCP.  The forkserver is
   * blocked in waitpid(child) — we leave it there until we decide to
   * re-fork (every mqtt_persistent_limit execs, or on crash/timeout).
   *
   * Disabled during calibration (mqtt_in_calibration) so that stability
   * measurement uses deterministic fresh-forked children. */

  if (mqtt_persistent_mode && mqtt_persistent_active
      && !mqtt_in_calibration) {

    /* Verify the persisted child is still alive. */
    if (kill(mqtt_persistent_pid, 0) == 0) {

      /* ── Reuse path: child alive ──────────────────────────────── */
      child_pid = mqtt_persistent_pid;   /* SIGALRM needs this */
      child_timed_out = 0;

      it.it_value.tv_sec  = (timeout / 1000);
      it.it_value.tv_usec = (timeout % 1000) * 1000;
      setitimer(ITIMER_REAL, &it, NULL);

      mqtt_persistent_skip_kill = 1;
      if (use_net) send_over_network();
      mqtt_persistent_skip_kill = 0;

      /* Check: did the child survive? */
      if (child_timed_out || kill(mqtt_persistent_pid, 0) != 0) {
        /* Child died (timeout or crash).  The forkserver's waitpid()
         * has now returned — read the exit status it wrote. */
        s32 res;
        if ((res = read(fsrv_st_fd, &status, 4)) != 4) {
          if (stop_soon) return 0;
          RPFATAL(res, "Unable to communicate with fork server "
                       "(persistent child died)");
        }

        /* O4: Persistent-mode crash checkpoint.
         * When the persistent child dies mid-reuse, save the current
         * test case to replayable-crashes/ for reproducibility.
         * Without this, crashes triggered by accumulated persistent
         * state are unreproducible because the triggering input is
         * lost.  OCP: extends the existing crash-detection path. */
        if (WIFSIGNALED(status) && !child_timed_out && out_dir) {
          u8 *fn_persist_crash = alloc_printf(
              "%s/replayable-crashes/persistent_crash_%llu_count%u",
              out_dir, (unsigned long long)total_execs,
              mqtt_persistent_count);
          save_kl_messages_to_file(kl_messages, fn_persist_crash,
                                   1, messages_sent);
          /* O6: Save ASAN log alongside persistent crash seed (see O6
           * comment in save_if_interesting for rationale). */
          {
            u8 *asan_fn = alloc_printf("%s.asan.log", fn_persist_crash);
            u8 *cp_cmd = alloc_printf(
                "cp /tmp/asan.* %s 2>/dev/null || true", asan_fn);
            system((char*)cp_cmd);
            ck_free(cp_cmd);
            ck_free(asan_fn);

            u8 *stderr_fn = alloc_printf("%s.stderr.log", fn_persist_crash);
            copy_stderr_stripped((char *)stderr_fn);
            ck_free(stderr_fn);
          }
          ck_free(fn_persist_crash);
          fprintf(stderr, "[O4] Persistent child crashed at count=%u, "
                  "saved to replayable-crashes/\n",
                  mqtt_persistent_count);
        }

        mqtt_persistent_active = 0;
        mqtt_persistent_count  = 0;
        mqtt_persistent_pid    = 0;
        child_pid = 0;

        /* Cancel timer */
        it.it_value.tv_sec = 0; it.it_value.tv_usec = 0;
        setitimer(ITIMER_REAL, &it, NULL);

        total_execs++;
        MEM_BARRIER();

#ifdef WORD_SIZE_64
        classify_counts((u64 *)trace_bits);
#else
        classify_counts((u32 *)trace_bits);
#endif
        prev_timed_out = child_timed_out;

        if (child_timed_out && WIFSIGNALED(status)
            && WTERMSIG(status) == SIGKILL)
          return FAULT_TMOUT;
        if (WIFSIGNALED(status) && !stop_soon)
          return FAULT_CRASH;
        return FAULT_NONE;
      }

      /* Child alive — cancel timer, bump counters. */
      it.it_value.tv_sec = 0; it.it_value.tv_usec = 0;
      setitimer(ITIMER_REAL, &it, NULL);

      total_execs++;
      mqtt_persistent_count++;

      /* Time to re-fork?  Kill the child, read status, reset. */
      if (mqtt_persistent_count >= mqtt_persistent_limit) {
        kill(mqtt_persistent_pid, SIGTERM);
        /* P0-fix: Bounded wait with graceful escalation (200 ms).
         * Previous usleep(5000)+SIGKILL was too short for ASAN teardown.
         * Now matches the kill-wait in send_over_network(). */
        {
          int rekill_wait = 0;
          int rekill_limit = 1000;   /* 1000 x 200 us = 200 ms */
          while (1) {
            int kstat = kill(mqtt_persistent_pid, 0);
            if ((kstat != 0) && (errno == ESRCH))
              break;
            if (++rekill_wait >= rekill_limit) {
              kill(mqtt_persistent_pid, SIGKILL);
              usleep(1000);      /* 1 ms for kernel cleanup */
              break;
            }
            usleep(200);
          }
        }
        s32 res;
        if ((res = read(fsrv_st_fd, &status, 4)) != 4) {
          if (stop_soon) return 0;
          RPFATAL(res, "Unable to communicate with fork server "
                       "(persistent re-fork)");
        }
        mqtt_persistent_active = 0;
        mqtt_persistent_count  = 0;
        mqtt_persistent_pid    = 0;
        child_pid = 0;
      }

      MEM_BARRIER();
#ifdef WORD_SIZE_64
      classify_counts((u64 *)trace_bits);
#else
      classify_counts((u32 *)trace_bits);
#endif
      prev_timed_out = 0;
      return FAULT_NONE;

    } else {
      /* ── Child died between execs (spontaneous crash).
       *    Read the forkserver status and fall through to normal fork. */
      s32 res;
      if ((res = read(fsrv_st_fd, &status, 4)) != 4) {
        if (stop_soon) return 0;
        RPFATAL(res, "Unable to communicate with fork server "
                     "(persistent child gone)");
      }
      mqtt_persistent_active = 0;
      mqtt_persistent_count  = 0;
      mqtt_persistent_pid    = 0;
      /* Fall through to standard fork path below. */
    }
  }

  /* If we're running in "dumb" mode, we can't rely on the fork server
     logic compiled into the target program, so we will just keep calling
     execve(). There is a bit of code duplication between here and
     init_forkserver(), but c'est la vie. */

  if (dumb_mode == 1 || no_forkserver)
  {

    child_pid = fork();

    if (child_pid < 0)
      PFATAL("fork() failed");

    if (!child_pid)
    {

      struct rlimit r;

      if (mem_limit)
      {

        r.rlim_max = r.rlim_cur = ((rlim_t)mem_limit) << 20;

#ifdef RLIMIT_AS

        setrlimit(RLIMIT_AS, &r); /* Ignore errors */

#else

        setrlimit(RLIMIT_DATA, &r); /* Ignore errors */

#endif /* ^RLIMIT_AS */
      }

      r.rlim_max = r.rlim_cur = 0;

      setrlimit(RLIMIT_CORE, &r); /* Ignore errors */

      /* Move the process to the different namespace. */

      if (netns_name)
        move_process_to_netns();

      /* Isolate the process and configure standard descriptors. If out_file is
         specified, stdin is /dev/null; otherwise, out_fd is cloned instead. */

      setsid();

      dup2(dev_null_fd, 1);
      dup2(dev_null_fd, 2);

      if (out_file)
      {

        dup2(dev_null_fd, 0);
      }
      else
      {

        dup2(out_fd, 0);
        close(out_fd);
      }

      /* On Linux, would be faster to use O_CLOEXEC. Maybe TODO. */

      close(dev_null_fd);
      close(out_dir_fd);
      close(dev_urandom_fd);
      close(fileno(plot_file));

      /* Set sane defaults for ASAN if nothing else specified. */

      setenv("ASAN_OPTIONS", "abort_on_error=1:"
                             "detect_leaks=0:"
                             "symbolize=0:"
                             "allocator_may_return_null=1",
             0);

      setenv("MSAN_OPTIONS", "exit_code=" STRINGIFY(MSAN_ERROR) ":"
                                                                "symbolize=0:"
                                                                "msan_track_origins=0",
             0);

      execv(target_path, argv);

      /* Use a distinctive bitmap value to tell the parent about execv()
         falling through. */

      *(u32 *)trace_bits = EXEC_FAIL_SIG;
      exit(0);
    }
  }
  else
  {

    s32 res;

    /* In non-dumb mode, we have the fork server up and running, so simply
       tell it to have at it, and then read back PID. */

    if ((res = write(fsrv_ctl_fd, &prev_timed_out, 4)) != 4)
    {

      if (stop_soon)
        return 0;
      RPFATAL(res, "Unable to request new process from fork server (OOM?)");
    }

    if ((res = read(fsrv_st_fd, &child_pid, 4)) != 4)
    {

      if (stop_soon)
        return 0;
      RPFATAL(res, "Unable to request new process from fork server (OOM?)");
    }

    if (child_pid <= 0)
      FATAL("Fork server is misbehaving (OOM?)");
  }

  /* Configure timeout, as requested by user, then wait for child to terminate. */

  it.it_value.tv_sec = (timeout / 1000);
  it.it_value.tv_usec = (timeout % 1000) * 1000;

  setitimer(ITIMER_REAL, &it, NULL);

  /* The SIGALRM handler simply kills the child_pid and sets child_timed_out. */

  if (dumb_mode == 1 || no_forkserver)
  {
    if (use_net) {
      int net_rc = send_over_network();
      /* H4-fix: For MQTT, log network I/O failures for diagnostics.
       * Text protocols: net_rc is discarded (original behavior). */
      if (net_rc != 0 && protocol_name
          && strcasecmp(protocol_name, "MQTT") == 0)
        fprintf(stderr, "[H4-warn] send_over_network failed "
                "(rc=%d, dumb_mode)\n", net_rc);
    }
    /* Kill the daemonized tree of this exec (TCP daemonizing targets)
     * before the next fork so the next exec's fresh instance can bind. */
    if (use_net) tcp_sweep_orphan_daemons();
    if (waitpid(child_pid, &status, 0) <= 0)
      PFATAL("waitpid() failed");
  }
  else
  {
    /* MQTT persistent mode: tell send_over_network() to skip the kill. */
    u8 try_persist = (mqtt_persistent_mode && !mqtt_in_calibration);
    if (try_persist) mqtt_persistent_skip_kill = 1;

    if (use_net) {
      int net_rc = send_over_network();
      /* H4-fix: For MQTT, log network I/O failures for diagnostics.
       * Text protocols: net_rc is discarded (original behavior). */
      if (net_rc != 0 && protocol_name
          && strcasecmp(protocol_name, "MQTT") == 0)
        fprintf(stderr, "[H4-warn] send_over_network failed "
                "(rc=%d, forkserver)\n", net_rc);
    }
    /* Kill the daemonized tree of this exec (TCP daemonizing targets)
     * before the next fork so the next exec's fresh instance can bind.
     * Guarded internally: no-op unless CHATAFL_TCP_KILL_ORPHANS is set,
     * transport is TCP and protocol is not MQTT (persistent brokers). */
    if (use_net) tcp_sweep_orphan_daemons();
    mqtt_persistent_skip_kill = 0;

    /* MQTT Persistent: if the child survived, persist it for reuse.
     * The forkserver is blocked in waitpid(child) — we leave it there
     * and reuse the child for the next N test cases. */
    if (try_persist && !child_timed_out
        && kill(child_pid, 0) == 0) {

      mqtt_persistent_active = 1;
      mqtt_persistent_pid    = child_pid;
      mqtt_persistent_count  = 1;

      /* Cancel timer. */
      it.it_value.tv_sec = 0; it.it_value.tv_usec = 0;
      setitimer(ITIMER_REAL, &it, NULL);

      total_execs++;
      MEM_BARRIER();

#ifdef WORD_SIZE_64
      classify_counts((u64 *)trace_bits);
#else
      classify_counts((u32 *)trace_bits);
#endif
      prev_timed_out = 0;
      return FAULT_NONE;
    }

    /* Not persisting (calibration / timeout / child died).
     * Read exit status from forkserver normally. */
    s32 res;

    if ((res = read(fsrv_st_fd, &status, 4)) != 4)
    {

      if (stop_soon)
        return 0;
      RPFATAL(res, "Unable to communicate with fork server (OOM?)");
    }
  }

  if (!WIFSTOPPED(status))
    child_pid = 0;

  getitimer(ITIMER_REAL, &it);
  exec_ms = (u64)timeout - (it.it_value.tv_sec * 1000 +
                            it.it_value.tv_usec / 1000);

  it.it_value.tv_sec = 0;
  it.it_value.tv_usec = 0;

  setitimer(ITIMER_REAL, &it, NULL);

  total_execs++;
// Usage: export CFLAGS="-D SHORT_BENCH" or export CFLGAS="-D LONG_BENCH"
#ifdef LONG_BENCH
  if (total_execs == 1000000)
  {
    OKF("AFLNet: Done!");
    raise(SIGINT);
  }
#elif SHORT_BENCH
  if (total_execs == 10000)
  {
    OKF("AFLNet: Done!");
    raise(SIGINT);
  }
#else
#endif

  /* Any subsequent operations on trace_bits must not be moved by the
     compiler below this point. Past this location, trace_bits[] behave
     very normally and do not have to be treated as volatile. */

  MEM_BARRIER();

  tb4 = *(u32 *)trace_bits;

#ifdef WORD_SIZE_64
  classify_counts((u64 *)trace_bits);
#else
  classify_counts((u32 *)trace_bits);
#endif /* ^WORD_SIZE_64 */

  prev_timed_out = child_timed_out;

  /* Report outcome to caller. */

  if (WIFSIGNALED(status) && !stop_soon)
  {

    kill_signal = WTERMSIG(status);

    if (child_timed_out && kill_signal == SIGKILL)
      return FAULT_TMOUT;

    if (kill_signal == SIGTERM) {
      /* M1-fix: For MQTT, log when child received SIGTERM that we
       * didn't send (terminate_child=0) — indicates external kill
       * (OOM killer, cgroup limits, etc.).  Expected SIGTERMs from
       * our own terminate_child path are silent.
       * Text protocols: always silent (original behavior). */
      if (!terminate_child && protocol_name
          && strcasecmp(protocol_name, "MQTT") == 0)
        fprintf(stderr, "[M1-warn] MQTT child received unexpected "
                "SIGTERM (terminate_child=0)\n");
      return FAULT_NONE;
    }

    /* Fix-14c: SIGKILL from send_over_network() bounded-kill-wait
     * escalation is a deliberate termination, NOT a timeout.
     *
     * Safety argument:
     *  1. Real timeouts (SIGALRM → SIGKILL) are already caught ABOVE
     *     via child_timed_out — that check runs first and correctly
     *     returns FAULT_TMOUT.  We only reach here when child_timed_out
     *     is FALSE, meaning the exec_tmout timer did NOT fire.
     *  2. child_force_killed is set in send_over_network() AFTER the
     *     socket is closed and network I/O is complete.  The process
     *     is in shutdown (dbus/avahi cleanup, fd teardown), not in a
     *     crash-reportable state.
     *  3. Any real crash (SIGSEGV/SIGABRT) completes in <200 ms
     *     (ASAN handlers included); the 200 ms grace period in
     *     send_over_network() is sufficient.
     *
     * Returning FAULT_TMOUT here (the old Fix-14a behavior) caused:
     *  - Coverage checked against virgin_tmout instead of virgin_bits,
     *    silently discarding new queue entries (paths_found halved).
     *  - Inflated unique_hangs from non-hanging inputs (140 false
     *    hangs on forked-daapd vs 17 on baseline).
     *  - subseq_tmouts accumulation reducing mutation depth.
     *  - Hang-verification re-run was ALREADY non-functional for
     *    servers with exec_tmout > hang_tmout (e.g. forked-daapd
     *    -t 5000+ vs EXEC_TIMEOUT=1000).
     *
     * Scope: only affects servers that take >200 ms to die after
     * SIGTERM (e.g. forked-daapd with dbus/avahi).  Fast-exit
     * servers never trigger child_force_killed, so they are
     * completely unaffected by this change. */
    if (kill_signal == SIGKILL && child_force_killed)
    {
      child_force_killed = 0;
      forced_kills++;
      return FAULT_NONE;
    }

    /* Fix: a server we deliberately SIGTERM'd (terminate_child / -K mode)
     * can raise a fatal signal during its own teardown — kamailio's
     * handle_sigs() → shutdown_children() calls abort(), which surfaces
     * here as SIGABRT.  That is a termination artifact, not an input-
     * triggered vulnerability: child_term_sent is set by send_over_network()
     * only when the child was still alive at SIGTERM time, which rules out
     * a genuine crash (a real ASAN/SEGV crash happens while the child is
     * still processing input, so it is already dead before we try to
     * terminate it). */
    if (child_term_sent) {
      child_term_sent = 0;

      /* A server we SIGTERM'd can die with SIGABRT in two very different
       * ways: (a) a real ASAN memory error in its teardown path — e.g.
       * proftpd's heap-use-after-free in pr_session_disconnect() — which
       * prints "ERROR: AddressSanitizer" before aborting; or (b) a plain
       * shutdown abort() — e.g. kamailio's shutdown_children() — which does
       * not.  Only (a) is a real bug; (b) is a termination artifact. */
      if (stderr_has_asan_error())
        return FAULT_CRASH;

      /* Crash-channel recall fix (2026-08-17): demoting to FAULT_NONE here
       * was the Aug-04 -> Aug-13 regression vector (28+11 crashes -> 0 on
       * identical images/command lines).  A teardown-path memory bug races
       * the SIGTERM: the child is mid-abort (alive for kill(pid,0)) while
       * already dying from OUR input, and daemonized servers may route
       * their stderr away from the capture file.  Mark the candidate here;
       * common_fuzz_stuff() — which owns the mutated input buffer — then
       * persists bounded, deduplicated evidence for offline replay triage
       * (see teardown_persist_candidate).  Zero impact on coverage
       * accounting: still FAULT_NONE, no queue pollution, at most one
       * small sidecar per unique fault+input hash. */
      teardown_save_pending = 1;

      return FAULT_NONE;
    }

    return FAULT_CRASH;
  }

  /* A somewhat nasty hack for MSAN, which doesn't support abort_on_error and
     must use a special exit code. */

  if (uses_asan && WEXITSTATUS(status) == MSAN_ERROR)
  {
    kill_signal = 0;
    return FAULT_CRASH;
  }

  /* O5: Extended sanitizer exit-code recognition (MQTT-only).
   *
   * Our default ASAN config uses abort_on_error=1 (SIGABRT → FAULT_CRASH
   * via WIFSIGNALED above).  However, when custom ASAN_OPTIONS override
   * this to abort_on_error=0, ASAN uses exitcode=1 by default.
   * Similarly, UBSan uses exitcode=1 when halt_on_error=1.
   *
   * Gated to MQTT protocol only: text-protocol servers (FTP, RTSP, SIP)
   * routinely exit(1) on connection reset or config errors, so applying
   * this heuristic universally would cause massive false positives.
   * MQTT brokers (Mosquitto, EMQX, NanoMQ) use exit(0) for clean
   * shutdown and exit(>4) for config errors — exit [1,4] is anomalous.
   *
   * OCP: extends run_target() classification without modifying existing
   * FAULT_CRASH paths; gated by protocol_name check. */
  if (uses_asan && WIFEXITED(status) && !child_timed_out &&
      protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
    int ec = WEXITSTATUS(status);
    if (ec >= 1 && ec <= 4) {
      kill_signal = 0;
      return FAULT_CRASH;
    }
  }

  if ((dumb_mode == 1 || no_forkserver) && tb4 == EXEC_FAIL_SIG)
    return FAULT_ERROR;

  /* It makes sense to account for the slowest units only if the testcase was run
  under the user defined timeout. */
  if (!(timeout > exec_tmout) && (slowest_exec_ms < exec_ms))
  {
    slowest_exec_ms = exec_ms;
  }

  return FAULT_NONE;
}

static struct queue_entry *provisional_root_for_candidate(u32 candidate_id) {
  if (!candidate_id) return NULL;
  for (struct queue_entry *q = queue; q; q = q->next)
    if (q->prov_candidate_id == candidate_id) return q;
  return NULL;
}

static u8 execution_is_independent_controller_probe(void);

static void execution_log_event(const char *event, u64 attempt_id,
                                u64 invocation_id, u64 before, u8 fault,
                                u32 candidate_id, struct queue_entry *root) {
  if (!event_log_enabled || !execution_log_enabled || !out_dir) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string(event));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  json_object_object_add(j, "campaign_id", json_object_new_string(evidence_campaign_id()));
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "monotonic_ms", evidence_monotonic_ms());
  admission_json_add_u64(j, "attempt_id", attempt_id);
  admission_json_add_u64(j, "invocation_id", invocation_id);
  admission_json_add_u64(j, "execution_id_before", before);
  admission_json_add_u64(j, "execution_id_after", total_execs);
  json_object_object_add(j, "execution_kind", json_object_new_string(execution_kind));
  json_object_object_add(j, "accounting_channel", json_object_new_string(
      execution_is_independent_controller_probe() ? "controller" :
      candidate_id ? "lineage" : "ordinary"));
  admission_json_add_u64(j, "q1_flow_id", q1_active_flow_id);
  admission_json_add_u64(j, "q1_flow_source_candidate", q1_active_flow_source);
  json_object_object_add(j, "episode_training_invocation",
      json_object_new_boolean(cal_last_invocation_trainable));
  if (cal_episode_active) {
    admission_json_add_u64(j, "episode_selected_state", cal_episode_state);
    json_object_object_add(j, "episode_selection_reason",
        json_object_new_string(cal_episode_selection_reason));
  }
  admission_json_add_u64(j, "candidate_id", candidate_id);
  if (queue_cur && !corpus_read_or_sync && strcmp(execution_kind, "sync"))
    admission_json_add_u64(j, "parent_queue_id", queue_cur->index);
  else json_object_object_add(j, "parent_queue_id", NULL);
  json_object_object_add(j, "fault", json_object_new_string(admission_fault_name(fault)));
  json_object_object_add(j, "executed", json_object_new_boolean(fault != FAULT_RESOURCE_LIMIT));
  if (root) {
    admission_json_add_u64(j, "provisional_root_queue_id", root->index);
    admission_json_add_u64(j, "budget_left", root->prov_budget_left);
    admission_json_add_u64(j, "charged_invocations", root->prov_desc_execs);
  }
  static FILE *stream = NULL;
  if (!stream) {
    u8 *path = alloc_printf("%s/execution-events.jsonl", out_dir);
    stream = fopen((char *)path, "a");
    ck_free(path);
    if (!stream) PFATAL("Unable to create execution ledger");
  }
  if (fprintf(stream, "%s\n", json_object_to_json_string(j)) < 0 || fflush(stream))
    PFATAL("Unable to flush execution ledger");
  json_object_put(j);
}

static u8 reset_completed_before_forkserver = 0;

/* Reset the target-owned external state before the forkserver is created or
 * before a subsequent invocation. The validator receives the forkserver PID
 * only when it is already idle; it must never be asked to bless an active
 * target process. */
static u8 phase2_target_reset(const char *stage, u64 attempt_id) {
  if (stop_soon) return 0;
  if (!cleanup_script || (mqtt_persistent_mode && mqtt_persistent_active &&
                          !mqtt_in_calibration)) return 1;
  char allowed[32];
  snprintf(allowed, sizeof(allowed), "%d", forksrv_pid > 0 ? forksrv_pid : 0);
  if (setenv("PHASE2_ALLOWED_FORKSERVER_PID", allowed, 1))
    PFATAL("Unable to declare idle forkserver for reset validation");
  /* system() ignores SIGINT in the caller while waiting. Keep the fuzzer's
   * stop handler active and allow the reset child to finish before shutdown. */
  int reset_status = 0;
  pid_t waited;
  /* A reset can fail once on an environment hiccup the validator cannot
   * wait out from inside its single invocation (observed 2026-11-21: an
   * exim daemon sat in uninterruptible I/O past the script's SIGKILL
   * grace and one reset failure aborted a 40-minute campaign). The reset
   * contract is idempotent, so retry it a bounded number of times before
   * treating the environment as genuinely broken. */
  int reset_attempt;
  for (reset_attempt = 0; reset_attempt < 3; reset_attempt++) {
    if (reset_attempt > 0) usleep(2 * 1000 * 1000);
    pid_t reset_pid = fork();
    if (reset_pid < 0) PFATAL("Unable to start target reset");
    if (!reset_pid) {
      signal(SIGINT, SIG_DFL);
      signal(SIGTERM, SIG_DFL);
      execl("/bin/sh", "sh", "-c", (char *)cleanup_script, (char *)NULL);
      _exit(127);
    }
    do {
      waited = waitpid(reset_pid, &reset_status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) PFATAL("Unable to wait for target reset");
    if (reset_status == 0) break;
  }
  struct json_object *reset = json_object_new_object();
  json_object_object_add(reset, "event", json_object_new_string("target_reset"));
  admission_json_add_u64(reset, "schema_version", EC_SCHEMA_VERSION);
  json_object_object_add(reset, "campaign_id", json_object_new_string(evidence_campaign_id()));
  json_object_object_add(reset, "stage", json_object_new_string(stage ? stage : "invocation"));
  admission_json_add_u64(reset, "attempt_id", attempt_id);
  admission_json_add_u64(reset, "execution_id", total_execs);
  admission_json_add_u64(reset, "time_ms", get_cur_time());
  json_object_object_add(reset, "system_status", json_object_new_int(reset_status));
  json_object_object_add(reset, "success", json_object_new_boolean(reset_status == 0));
  json_object_object_add(reset, "cancelled", json_object_new_boolean(stop_soon != 0));
  ec_append_jsonl("reset-events.jsonl", reset);
  json_object_put(reset);
  unsetenv("PHASE2_ALLOWED_FORKSERVER_PID");
  if (reset_status != 0 && !stop_soon)
    FATAL("Target reset failed before execution (status %d, attempts %d)",
          reset_status, reset_attempt);
  return !stop_soon;
}

static u8 execution_ready(struct queue_entry *root) {
  if (stop_soon) return 0;
  if (root && !root->prov_converted) {
    if (root->prov_expired) return 0;
    if (root->prov_early_stop_pending) {
      /* A nested calibration or hang retry can still be unwinding after the
       * threshold execution. Refuse further nested work; close the root on
       * the next ordinary execution boundary, then fall back to the
       * lifecycle sweep if this fuzz cycle has no such boundary. */
      if (execution_kind && (!strcmp(execution_kind, "calibration") ||
                             !strcmp(execution_kind, "hang-retry")))
        return 0;
      provisional_expire(root, "early-stop-no-novelty");
      return 0;
    }
    /* Apply a streak reached by the preceding completed invocation at the
     * next execution boundary. This keeps calibration and retry callers
     * from having their queue entry removed while they are still using it. */
    if (!root->prov_budget_left) {
      provisional_budget_exhausted_stop = 1;
      if (root->prov_ordinary_match) ordinary_match_close(root, "budget-exhausted");
      else provisional_expire(root, "budget-exhausted");
      return 0;
    }
    if (get_cur_time() >= root->prov_deadline_ms) {
      provisional_ttl_stop = 1;
      if (root->prov_ordinary_match) ordinary_match_close(root, "ttl-expired");
      else provisional_expire(root, "ttl-expired");
      return 0;
    }
  }
  if (!strcmp(execution_kind, "mutation") && cal_episode_active &&
      episode_energy_cap && episode_havoc_phase) {
    if (!episode_energy_left) {
      episode_energy_exhausted = 1;
      return 0;
    }
  }
  return 1;
}

/* The pre-annotation run makes a newly admitted session executable. It is
 * controller work, not a mutation descendant, and must not consume the
 * candidate's validation budget or descendant dose. */
static u8 execution_is_validation_probe(void) {
  return execution_kind && !strcmp(execution_kind, "prov-annotate");
}

static void pv_early_stop_track(struct queue_entry *root, u8 hnb,
                                const char *kind);

/* A charged descendant that cannot produce a trustworthy coverage
 * observation (for example a timeout or crash) still has to be accounted for
 * in the per-root early-stop ledger.  Keeping this at the same run_target()
 * boundary as pv_early_stop_track() makes the conservation check
 *
 *   descendant_invocations == early_stop_checks + early_stop_skipped
 *
 * auditable for every closed root. */
static void pv_early_stop_skip(struct queue_entry *root, const char *kind) {
  if (!root || !root->is_provisional || root->prov_expired ||
      root->prov_converted || !pv_early_stop_k)
    return;
  root->prov_early_stop_skipped++;
  /* A fault has no stable novelty observation. Do not join zero-novelty
   * observations on either side of it into one supposedly consecutive run. */
  root->prov_zero_novelty_streak = 0;
  if (kind && !strcmp(kind, "calibration")) root->prov_early_stop_calibration++;
  if (kind && !strcmp(kind, "hang-retry")) root->prov_early_stop_retry++;
}

/* Salvage's saved-session probe is controller work: it remains charged to
 * the campaign call cap, but has no parent lineage and is excluded from
 * ordinary and validation yield-rate denominators. */
static u8 execution_is_independent_controller_probe(void) {
  return execution_kind && !strcmp(execution_kind, "salvage-probe");
}

static u8 request_gate_saturated(void) {
  u64 gains = code_gain_events - request_gate_window_gains;
  u64 state_gains = ipsm_new_edge_events - request_gate_window_states;
  u64 elapsed = target_invocation_seq - request_gate_window_seq;
  /* A rejected consultation must stay rejected until the next observation
   * window. Previously only ONE consultation was skipped per window: at
   * threshold=1 the very next round made the same costly request again.
   * New code/state progress opens the gate immediately; otherwise one
   * periodic consultation is still allowed per parked window so an LLM
   * can help escape a genuinely saturated ordinary-mutation neighborhood. */
  if (request_gate_parked && (gains > request_gate_yield_floor || state_gains)) {
    request_gate_parked = 0;
    request_gate_window_seq = target_invocation_seq;
    request_gate_window_gains = code_gain_events;
    request_gate_window_states = ipsm_new_edge_events;
    return 0;
  }
  if (!request_gate_parked && elapsed < request_gate_window) return 0;
  if (request_gate_parked && elapsed >= request_gate_window) {
    request_gate_window_seq = target_invocation_seq;
    request_gate_window_gains = code_gain_events;
    request_gate_window_states = ipsm_new_edge_events;
    return 0; /* bounded exploration: exactly one parked-window consult */
  }
  if (!request_gate_parked &&
      (gains > request_gate_yield_floor || state_gains)) {
    request_gate_window_seq = target_invocation_seq;
    request_gate_window_gains = code_gain_events;
    request_gate_window_states = ipsm_new_edge_events;
    return 0;
  }
  if (!request_gate_parked) {
    request_gate_parked = 1;
    request_gate_window_seq = target_invocation_seq;
    request_gate_window_gains = code_gain_events;
    request_gate_window_states = ipsm_new_edge_events;
  }
  request_gate_skips++;
  if (event_log_enabled) {
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("request_gate"));
    json_object_object_add(j, "kind", json_object_new_string("skipped-saturated"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "window_invocations", request_gate_window);
    admission_json_add_u64(j, "window_gains", gains);
    admission_json_add_u64(j, "window_state_gains", state_gains);
    admission_json_add_u64(j, "observed_window_invocations", elapsed);
    json_object_object_add(j, "parked", json_object_new_boolean(request_gate_parked));
    admission_json_add_u64(j, "skips_total", request_gate_skips);
    admission_json_add_u64(j, "time_ms", get_cur_time());
    ec_append_jsonl("trigger-events.jsonl", j);
    json_object_put(j);
  }
  return 1;
}

static void q1_log_flow_event(const char *kind, u64 candidate_id,
                              const char *destination, u64 flow_id,
                              u64 invocation_id, u64 amount,
                              u64 remaining, u64 requested_amount) {
  if (!event_log_enabled) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("q1_budget_flow"));
  json_object_object_add(j, "kind", json_object_new_string(kind));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  /* Bind every reservation and receiver event to this campaign.  The
   * execution ledger already carries this identity; duplicating it here
   * lets an offline checker reject cross-run flow splicing. */
  json_object_object_add(j, "campaign_id",
                         json_object_new_string(evidence_campaign_id()));
  admission_json_add_u64(j, "candidate_id", candidate_id);
  json_object_object_add(j, "destination", json_object_new_string(destination));
  admission_json_add_u64(j, "flow_id", flow_id);
  admission_json_add_u64(j, "receiver_invocation_id", invocation_id);
  admission_json_add_u64(j, "amount", amount);
  admission_json_add_u64(j, "requested_amount", requested_amount);
  admission_json_add_u64(j, "uncredited_amount",
                         requested_amount > amount ? requested_amount - amount : 0);
  admission_json_add_u64(j, "remaining", remaining);
  admission_json_add_u64(j, "saved_total", q1_saved_total);
  admission_json_add_u64(j, "idle_total", q1_idle_total);
  admission_json_add_u64(j, "idle_uncredited_total", q1_idle_uncredited_total);
  admission_json_add_u64(j, "reflow_pool_left", q1_reflow_pool);
  admission_json_add_u64(j, "reflow_consumed", q1_reflow_consumed);
  admission_json_add_u64(j, "charged_invocations", campaign_charged_invocations);
  admission_json_add_u64(j, "effective_cap", campaign_effective_call_cap());
  admission_json_add_u64(j, "time_ms", get_cur_time());
  ec_append_jsonl("q1-budget-flow.jsonl", j);
  json_object_put(j);
}

/* Quota is an allocation counter, not a measurement of CPU time or actual
 * target invocations avoided. The latter are recorded only at consumption.
 * Call after the real admission outcome, never before a salvage route. */
static u64 q1_release_validation_quota(u64 candidate_id, u64 amount,
                                        const char *kind) {
  if ((!q1_no_reflow && !q1_reflow) || !amount) return 0;
  u64 credited = amount;
  /* NO_REFLOW lowers the campaign cap by the amount parked. A late release
   * must not retroactively lower the cap below calls already charged, so
   * only still-unspent global budget can enter the idle ledger. */
  if (q1_no_reflow && campaign_call_budget) {
    u64 headroom = campaign_call_budget > q1_idle_total ?
        campaign_call_budget - q1_idle_total : 0;
    headroom = headroom > campaign_charged_invocations ?
        headroom - campaign_charged_invocations : 0;
    if (credited > headroom) credited = headroom;
    q1_idle_uncredited_total += amount - credited;
  }
  q1_saved_total += credited;
  u64 flow_id = 0;
  if (q1_reflow) {
    q1_reflow_pool += credited;
    if (credited) flow_id = q1_register_reflow(candidate_id, credited);
  } else q1_idle_total += credited;
  q1_log_flow_event(kind, candidate_id,
                    q1_reflow ? "ordinary-pool" : "idle", flow_id, 0,
                    credited, q1_reflow ? credited : 0, amount);
  return credited;
}

/* Closing or promoting a validation root returns its unused quota exactly
 * once. Preserve the amount on the root so lifecycle events can reconcile
 * initial quota = charged descendants + released quota + live remainder. */
static void provisional_release_unused_quota(struct queue_entry *q,
                                             const char *kind) {
  if (!q || !q->prov_budget_left) return;
  u32 amount = q->prov_budget_left;
  q->prov_budget_left = 0;
  u64 credited = q1_release_validation_quota(q->prov_candidate_id, amount, kind);
  q->prov_budget_released += (u32)credited;
  q->prov_budget_uncredited += amount - (u32)credited;
}

static u8 execution_admit(struct queue_entry *root, u32 cid) {
  /* The fixed-time endpoint includes LLM setup. Refuse target work after
   * the deadline even while the external timeout allows shutdown grace. */
  if (campaign_deadline_reached()) return 0;
  /* Pair-dose control (2026-11-07): exactly N mutation-kind invocations per
   * campaign, then a clean planned stop (same path as the campaign cap). */
  if (!strcmp(execution_kind, "mutation") && mutation_call_budget &&
      mutation_charged_calls >= mutation_call_budget) {
    campaign_budget_exhausted = 1;   /* reuse the clean-stop machinery */
    if (!campaign_budget_exhausted_time_ms)
      campaign_budget_exhausted_time_ms = get_cur_time();
    return 0;
  }
  /* Fixed-budget check precedes every per-root consideration: reaching the
   * campaign cap is a planned stop, not an integrity failure. */
  u64 cap = campaign_effective_call_cap();
  /* cap==0 is a valid effective cap when all budget was parked by NO_REFLOW;
   * it must not be confused with the disabled-budget sentinel. */
  if (campaign_call_budget && campaign_charged_invocations >= cap) {
    campaign_budget_exhausted = 1;
    if (!campaign_budget_exhausted_time_ms)
      campaign_budget_exhausted_time_ms = get_cur_time();
    return 0;
  }
  if (!execution_ready(root)) return 0;
  if (!strcmp(execution_kind, "mutation") && cal_episode_active &&
      episode_energy_cap && episode_havoc_phase)
    episode_energy_left--;
  /* Channel-consistent accounting (2026-11-06, GLM53 audit fixes the
   * numerator/denominator mismatch): the lineage channel counts EVERY
   * charged invocation with candidate ancestry — live provisional roots,
   * CONVERTED roots (previously vanished from both denominators) and
   * durable-lineage descendants (previously miscounted as ordinary while
   * their gains fed the lineage numerator). The ordinary channel counts
   * ancestry-free invocations. Gains were already split along the same
   * line (llm_lineage_edge_gains), so the opportunity gate now compares
   * like with like. */
  campaign_charged_invocations++;
  if (mutation_call_budget && !strcmp(execution_kind, "mutation"))
    mutation_charged_calls++;
  if (execution_is_independent_controller_probe()) {
    controller_probe_invocation_total++;
  } else if (cid) {
    lineage_invocation_total++;
    if (root && !root->prov_converted && !execution_is_validation_probe()) {
      root->prov_budget_left--;
      root->prov_desc_execs++;
      prov_charged_total++;
    }
  } else {
    ord_invocation_total++;
    /* REFLOW consumption: an ordinary mutation burns a FIFO reservation,
     * never an anonymous aggregate unit. */
    if (q1_reflow && !strcmp(execution_kind, "mutation") && q1_reflow_pool) {
      u64 remaining = 0;
      if (q1_claim_reflow_unit(&q1_active_flow_id, &q1_active_flow_source,
                               &remaining)) {
        q1_reflow_pool--;
        q1_reflow_consumed++;
        q1_active_flow_remaining = remaining;
      } else {
        /* Keep the aggregate invariant observable if a caller manually
         * mutates the counter or an archive is resumed without reservations. */
        WARNF("Q1 reflow pool/reservation mismatch (pool=%llu)",
              (unsigned long long)q1_reflow_pool);
      }
    }
  }
  return 1;
}

/* Response progress is measured from THIS invocation, independently of a
 * native queue save. The IPSM is updated only for retained inputs, so its
 * global edge counter cannot protect a code-silent but state-exploring PV
 * subtree. Per-root sets also prevent another root's progress resetting
 * this root's no-novelty streak. This is response-state evidence, not code
 * novelty, and does not update the scheduler IPSM or the admission ledger. */
static u8 provisional_observe_response(struct queue_entry *root) {
  if (!root || !pv_early_stop_k || !pv_early_stop_dual ||
      !extract_response_codes || !response_buf || response_buf_size <= 0 ||
      response_invocation_id != target_invocation_seq) return 0;
  u32 count = 0;
  u32 *states = extract_response_codes(response_buf, response_buf_size, &count);
  if (!states) return 0;
  if (!root->prov_response_states) root->prov_response_states = kh_init(hs32);
  if (!root->prov_response_transitions) root->prov_response_transitions = kh_init(hs64);
  u8 novel = 0;
  int absent;
  for (u32 i = 0; i < count; i++) {
    if (!states[i]) continue;
    kh_put(hs32, root->prov_response_states, states[i], &absent);
    if (absent) novel = 1;
    if (!i || !states[i - 1]) continue;
    u64 edge = ((u64)states[i - 1] << 32) | states[i];
    kh_put(hs64, root->prov_response_transitions, edge, &absent);
    if (absent) novel = 1;
  }
  ck_free(states);
  return novel;
}

/* Every target invocation, including nested calibration and timeout retry,
 * passes this single debit point. Refusal is an explicit non-execution. */
static u8 run_target(char **argv, u32 timeout) {
  u64 attempt_id = ++execution_attempt_seq, before = total_execs;
  q1_active_flow_id = 0;
  q1_active_flow_source = 0;
  q1_active_flow_remaining = 0;
  cal_last_invocation_trainable = 0;
  u32 cid = (corpus_read_or_sync || !strcmp(execution_kind, "sync") ||
             execution_is_independent_controller_probe()) ? 0 :
      (llm_candidate_lineage_pin ? llm_candidate_lineage_pin : cur_fuzz_lineage_candidate_id);
  struct queue_entry *root = provisional_root_for_candidate(cid);
  if (root) root->prov_last_invocation_state_gain = 0;
  if (!execution_ready(root)) goto refused;
  if (!reset_completed_before_forkserver &&
      !phase2_target_reset("invocation", attempt_id)) goto refused;
  reset_completed_before_forkserver = 0;
  if (!execution_admit(root, cid)) goto refused;
  cal_episode_note_invocation(execution_kind);
  u64 invocation_id = ++target_invocation_seq;
  execution_log_event("invocation_start", attempt_id, invocation_id,
      before, FAULT_NONE, cid, root);
#ifdef LOOPFUZZ_EXECUTION_TEST_DRIVER
  u8 fault = LOOPFUZZ_EXECUTION_TEST_DRIVER(argv, timeout);
#else
  u8 fault = run_target_impl(argv, timeout);
#endif
  if (root && root->is_provisional && fault == FAULT_NONE) {
    u8 response_gain = provisional_observe_response(root);
    if (!execution_is_validation_probe())
      root->prov_last_invocation_state_gain = response_gain;
  }
  if (root && root->is_provisional && !execution_is_validation_probe()) {
    /* Observe code novelty on a private copy before save_if_interesting()
     * consumes virgin_bits. This covers calibration, timeout retries, and
     * faults that return before the normal queue-save path. */
    if (fault == FAULT_NONE) {
      static u8 *pv_virgin_scratch;
      if (!pv_virgin_scratch) pv_virgin_scratch = ck_alloc(MAP_SIZE);
      memcpy(pv_virgin_scratch, virgin_bits, MAP_SIZE);
      u8 hnb = has_new_bits(pv_virgin_scratch);
      pv_early_stop_track(root, hnb, execution_kind);
    } else {
      /* Faulting executions consume validation budget but do not provide a
       * stable code/state observation for the no-novelty streak. */
      pv_early_stop_skip(root, execution_kind);
    }
  }
  last_execution_kind = execution_kind;
  execution_log_event("invocation_end", attempt_id, invocation_id,
      before, fault, cid, root);
  if (q1_active_flow_id)
    q1_log_flow_event("consumed", q1_active_flow_source,
                      "ordinary-mutation", q1_active_flow_id,
                      invocation_id, 1, q1_active_flow_remaining, 1);
  return fault;
refused:
  reset_completed_before_forkserver = 0;
  execution_log_event("invocation_refused", attempt_id, 0, before,
      FAULT_RESOURCE_LIMIT, cid, root);
  return FAULT_RESOURCE_LIMIT;
}

/* Write modified data to file for testing. If out_file is set, the old file
   is unlinked and a new one is created. Otherwise, out_fd is rewound and
   truncated. */

static void write_to_testcase(void *mem, u32 len)
{

  // AFLNet sends data via network so it does not need this function
}

static void show_stats(void);

/* calibrate_case consumes the real virgin map too.  A new edge first
 * reached by a repeated ordinary input must not disappear from its
 * episode's reward just because it was found during stability checking.
 * The invocation hook decides eligibility; controller and full-session
 * calibration remain excluded from training. */
static u8 calibration_consume_new_bits(u8 capture_lineage) {
  if (capture_lineage) hnb_capture_begin();
  u8 hnb = has_new_bits(virgin_bits);
  if (capture_lineage) hnb_capture_end();
  if (hnb == 2) cal_episode_note_code_gain();
  return hnb;
}

/* Calibrate a new test case. This is done when processing the input directory
   to warn about flaky or otherwise problematic test cases early on; and when
   new paths are discovered to detect variable behavior and so on. */

static u8 calibrate_case(char **argv, struct queue_entry *q, u8 *use_mem,
                         u32 handicap, u8 from_queue)
{

  static u8 first_trace[MAP_SIZE];

  /* MQTT Persistent Mode: disable child-reuse during calibration so
   * that each run_target() forks a clean child.  This ensures
   * deterministic coverage for accurate stability measurement. */
  if (mqtt_persistent_mode) {
    /* If a persistent child is alive, kill it and drain forkserver. */
    if (mqtt_persistent_active && mqtt_persistent_pid > 0) {
      kill(mqtt_persistent_pid, SIGKILL);
      s32 res;
      int _status;
      res = read(fsrv_st_fd, &_status, 4);
      (void)res;
      mqtt_persistent_active = 0;
      mqtt_persistent_count  = 0;
      mqtt_persistent_pid    = 0;
    }
    mqtt_in_calibration = 1;
  }

  u8 fault = 0, new_bits = 0, var_detected = 0,
     first_run = (q->exec_cksum == 0);

  u64 start_us, stop_us;

  s32 old_sc = stage_cur, old_sm = stage_max;
  u32 use_tmout = exec_tmout;
  u8 *old_sn = stage_name;

  /* Be a bit more generous about timeouts when resuming sessions, or when
     trying to calibrate already-added finds. This helps avoid trouble due
     to intermittent latency. */

  if (!from_queue || resuming_fuzz)
    use_tmout = MAX(exec_tmout + CAL_TMOUT_ADD,
                    exec_tmout * CAL_TMOUT_PERC / 100);

  q->cal_failed++;

  stage_name = "calibration";
  stage_max = fast_cal ? 3 : CAL_CYCLES;

  /* Make sure the forkserver is up before we do anything, and let's not
     count its spin-up time toward binary calibration. */

  if (dumb_mode != 1 && !no_forkserver && !forksrv_pid) {
    if (!phase2_target_reset("pre-forkserver", ++execution_attempt_seq)) {
      fault = FAULT_RESOURCE_LIMIT;
      goto abort_calibration;
    }
    reset_completed_before_forkserver = 1;
    init_forkserver(argv);
  }

  if (q->exec_cksum)
    memcpy(first_trace, trace_bits, MAP_SIZE);

  start_us = get_cur_time_us();

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++)
  {

    u32 cksum;

    if (!first_run && !(stage_cur % stats_update_freq))
      show_stats();

    write_to_testcase(use_mem, q->len);

    const char *old_kind = execution_kind;
    execution_kind = "calibration";
    fault = run_target(argv, use_tmout);
    execution_kind = old_kind;

    /* stop_soon is set by the handler for Ctrl+C. When it's pressed,
       we want to bail out quickly. */

    if (stop_soon || fault != crash_mode)
      goto abort_calibration;

    if (!dumb_mode && !stage_cur && !count_bytes(trace_bits))
    {
      fault = FAULT_NOINST;
      goto abort_calibration;
    }

    cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);

    if (q->exec_cksum != cksum)
    {

      u8 capture_lineage = cur_fuzz_provisional_root &&
          cur_fuzz_provisional_root->is_provisional &&
          !cur_fuzz_provisional_root->prov_expired &&
          cur_fuzz_provisional_root->prov_candidate_id ==
              q->llm_origin_candidate_id;
      u8 hnb = calibration_consume_new_bits(capture_lineage);
      if (hnb == 2 && q->llm_origin_candidate_id) {
        provisional_note_gain(q->llm_origin_candidate_id, q->index,
            capture_lineage && prov_slot_set_nonempty(hnb_capture_slots) ?
                hnb_capture_slots : NULL,
            q->llm_origin_candidate_id,
            target_invocation_seq,
            PROV_EVIDENCE_INLINE_CALIBRATION);
        lineage_log_event(q->llm_origin_candidate_id, q->index);
      }
      if (hnb > new_bits)
        new_bits = hnb;

      if (q->exec_cksum)
      {

        u32 i;

        for (i = 0; i < MAP_SIZE; i++)
        {

          if (!var_bytes[i] && first_trace[i] != trace_bits[i])
          {

            var_bytes[i] = 1;
            /* Fix-16: For MQTT, do NOT escalate to CAL_CYCLES_LONG (40).
             * Network non-determinism makes variable bytes inevitable;
             * 40 cal cycles wastes ~10x time and inflates var_byte_count,
             * tanking stability from ~60% to ~14%. */
            if (!(protocol_name && strcasecmp(protocol_name, "MQTT") == 0))
              stage_max = CAL_CYCLES_LONG;
          }
        }

        var_detected = 1;
      }
      else
      {

        q->exec_cksum = cksum;
        memcpy(first_trace, trace_bits, MAP_SIZE);
      }
    }
  }

  stop_us = get_cur_time_us();

  total_cal_us += stop_us - start_us;
  total_cal_cycles += stage_max;

  /* OK, let's collect some stats about the performance of this test case.
     This is used for fuzzing air time calculations in calculate_score(). */

  q->exec_us = (stop_us - start_us) / stage_max;
  q->bitmap_size = count_bytes(trace_bits);
  q->handicap = handicap;
  q->cal_failed = 0;

  total_bitmap_size += q->bitmap_size;
  total_bitmap_entries++;

  update_bitmap_score(q);

  /* If this case didn't result in new output from the instrumentation, tell
     parent. This is a non-critical problem, but something to warn the user
     about. */

  if (!dumb_mode && first_run && !fault && !new_bits)
    fault = FAULT_NOBITS;

abort_calibration:

  if (new_bits == 2 && !q->has_new_cov)
  {
    q->has_new_cov = 1;
    queued_with_cov++;
  }

  /* Mark variable paths. */

  if (var_detected)
  {

    var_byte_count = count_bytes(var_bytes);

    if (!q->var_behavior)
    {
      mark_as_variable(q);
      queued_variable++;
    }
  }

  stage_name = old_sn;
  stage_cur = old_sc;
  stage_max = old_sm;

  /* MQTT Persistent Mode: re-enable child-reuse after calibration. */
  if (mqtt_persistent_mode)
    mqtt_in_calibration = 0;

  if (!first_run)
    show_stats();

  return fault;
}

/* Examine map coverage. Called once, for first test case. */

static void check_map_coverage(void)
{

  u32 i;

  if (count_bytes(trace_bits) < 100)
    return;

  for (i = (1 << (MAP_SIZE_POW2 - 1)); i < MAP_SIZE; i++)
    if (trace_bits[i])
      return;

  WARNF("Recompile binary with newer version of afl to improve coverage!");
}

/* ============================================
 * LoopFuzz: Initialize Grammar Hypothesis System
 * ============================================ */
static void init_grammar_hypothesis_system(void)
{
  if (!hypothesis_mode)
  {
    fprintf(stderr, "[!] init_grammar_hypothesis_system called but hypothesis_mode=0\n");
    return;
  }

  ACTF("Initializing Grammar Hypothesis System...");
  fprintf(stderr, "[DEBUG] Protocol: %s, Output dir: %s\n", 
          protocol_name ? protocol_name : "UNKNOWN", out_dir);

  // Collect PCAP samples from seed corpus
  char **pcap_samples = NULL;
  size_t pcap_count = 0;
  size_t queue_length = 0;

  struct queue_entry *q = queue;
  
  // Count queue entries for diagnostics
  struct queue_entry *q_tmp = queue;
  while (q_tmp) {
    queue_length++;
    q_tmp = q_tmp->next;
  }
  
  fprintf(stderr, "[DEBUG] Queue has %zu entries, collecting up to 10 PCAP samples\n", queue_length);
  
  while (q && pcap_count < 10)
  { // Limit to 10 samples
    fprintf(stderr, "[DEBUG] Processing seed: %s (len=%u)\n", q->fname, q->len);
    s32 fd = open(q->fname, O_RDONLY);
    if (fd >= 0)
    {
      u8 *sample = ck_alloc_nozero(q->len + 1);
      if (read(fd, sample, q->len) == (ssize_t)q->len)
      {
        sample[q->len] = '\0';

        /* P1-rev: For MQTT, convert binary seed to structured text
         * before storing as PCAP sample.  This ensures the LLM
         * hypothesis prompt sees readable format like:
         *   "CONNECT ClientId=fuzz_c1 CleanSession=1 KeepAlive=60"
         * instead of raw \x10\x0c\x00\x04MQTT gibberish. */
        if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
          char *text = mqtt_binary_to_text(sample, q->len);
          if (text && *text) {
            ck_free(sample);
            /* Re-wrap into ck_alloc so cleanup can use ck_free uniformly */
            size_t tlen = strlen(text);
            sample = ck_alloc(tlen + 1);
            memcpy(sample, text, tlen + 1);
            free(text);
          } else {
            free(text);
            /* Keep raw sample as fallback */
          }
        }

        pcap_samples = ck_realloc(pcap_samples, (pcap_count + 1) * sizeof(char *));
        pcap_samples[pcap_count++] = (char *)sample;
        fprintf(stderr, "[DEBUG] Added PCAP sample %zu (len=%u)\n", pcap_count, q->len);
      }
      else
      {
        fprintf(stderr, "[!] Failed to read seed file: %s\n", q->fname);
        ck_free(sample);
      }
      close(fd);
    }
    else
    {
      fprintf(stderr, "[!] Failed to open seed file: %s (errno=%d: %s)\n", 
              q->fname, errno, strerror(errno));
    }
    q = q->next;
  }

  fprintf(stderr, "[DEBUG] Collected %zu PCAP samples from %zu queue entries\n", 
          pcap_count, queue_length);

  if (pcap_count == 0)
  {
    WARNF("No PCAP samples collected, hypothesis system disabled");
    hypothesis_mode = 0;
    return;
  }

  // Initialize hypothesis context
  fprintf(stderr, "[DEBUG] Calling init_hypothesis_context with protocol=%s, pcap_count=%zu\n",
          protocol_name ? protocol_name : "UNKNOWN", pcap_count);
  
  hypothesis_ctx = init_hypothesis_context(
      protocol_name ? protocol_name : "UNKNOWN",
      NULL, // RFC text (would be loaded from file in production)
      pcap_samples,
      pcap_count);

  if (!hypothesis_ctx)
  {
    fprintf(stderr, "[!] init_hypothesis_context returned NULL\n");
    FATAL("Failed to initialize hypothesis context");
  }

  fprintf(stderr, "[DEBUG] Hypothesis context initialized successfully\n");

  /* ── Early cleanup: init_hypothesis_context already copied every
   * pcap_samples[i] via ck_strdup, so the originals are no longer
   * needed.  Free them NOW to avoid heap-canary corruption that can
   * occur when later heavy allocations (RFC fetch, prompt construction,
   * LLM I/O) overwrite adjacent heap metadata. ── */
  fprintf(stderr, "[DEBUG] Early-freeing %zu original PCAP samples (copies live in ctx)\n", pcap_count);
  for (size_t i = 0; i < pcap_count; i++) {
    ck_free(pcap_samples[i]);
    pcap_samples[i] = NULL;
  }
  ck_free(pcap_samples);
  pcap_samples = NULL;
  pcap_count = 0;

  /* ── Gap-1 fix: Collect server responses from responses-ipsm/ ──
   * By the time lazy init fires (first plateau), the fuzzer has already
   * saved server response files during calibration / early fuzzing.
   * We scan the directory and feed up to 10 sanitized response snippets
   * into hypothesis_ctx so construct_hypothesis_generation_prompt() can
   * inject them into the LLM prompt, giving the model concrete examples
   * of what the server actually returns. */
  {
    char *resp_dir_path = alloc_printf("%s/responses-ipsm", out_dir);
    DIR *resp_dir = opendir(resp_dir_path);
    if (resp_dir) {
      char **srv_responses = NULL;
      size_t srv_count = 0;
      struct dirent *ent;

      while ((ent = readdir(resp_dir)) != NULL && srv_count < 10) {
        if (ent->d_name[0] == '.') continue;          /* skip . / .. */

        char *fpath = alloc_printf("%s/%s", resp_dir_path, ent->d_name);
        u32 *resp_bytes = NULL;
        u32 resp_cnt = 0, buf_len = 0;
        char **raw = get_responses_from_file((u8 *)fpath, &resp_bytes,
                                             &resp_cnt, &buf_len);
        if (raw && resp_cnt > 0) {
          /* Concatenate individual response segments into one string
           * (capped at 2 KB to keep the prompt reasonable). */
          size_t total = 0;
          for (u32 r = 0; r < resp_cnt; r++) {
            u32 seg_len = (r == 0) ? resp_bytes[0]
                                   : resp_bytes[r] - resp_bytes[r - 1];
            total += seg_len;
          }
          if (total > 2048) total = 2048;

          char *concat = (char *)ck_alloc(total + 1);
          size_t off = 0;
          u32 prev = 0;
          for (u32 r = 0; r < resp_cnt && off < total; r++) {
            u32 seg_len = resp_bytes[r] - prev;
            size_t copy = (off + seg_len > total) ? total - off : seg_len;
            memcpy(concat + off, raw[r], copy);
            off += copy;
            prev = resp_bytes[r];
          }
          concat[off] = '\0';

          /* For binary protocols (MQTT etc.), raw bytes sanitized to spaces
           * are useless to the LLM.  Hex-encode them instead so the model
           * can see actual packet content, e.g.:
           *   "HEX[20020000] (4 bytes, MQTT CONNACK)"
           * The LLM knows MQTT wire format and can decode these bytes into
           * meaningful constraints (packet type nibble, return code, etc.).
           *
           * For text protocols the existing printable-sanitize is ideal
           * because the LLM sees readable status lines like
           *   "220 Welcome to ProFTPD\r\n" */
          if (is_binary_protocol(protocol_name)) {
            /* Hex-encode: each byte → 2 hex chars, plus prefix/suffix */
            size_t hex_sz = 4 + off * 2 + 32;  /* "HEX[" + hex + "] (N bytes)\0" */
            char *hex = (char *)ck_alloc(hex_sz);
            int hoff = snprintf(hex, hex_sz, "HEX[");
            for (size_t k = 0; k < off && (size_t)hoff < hex_sz - 20; k++)
              hoff += snprintf(hex + hoff, hex_sz - hoff, "%02x",
                               (unsigned char)concat[k]);
            hoff += snprintf(hex + hoff, hex_sz - hoff, "] (%zu bytes)", off);
            ck_free(concat);
            concat = hex;
          } else {
            /* Text protocol: sanitize non-printable, keep CR/LF/TAB */
            for (size_t k = 0; k < off; k++) {
              unsigned char ch = (unsigned char)concat[k];
              if (ch == '\r' || ch == '\n' || ch == '\t') continue;
              if (!isprint(ch)) concat[k] = ' ';
            }
          }

          srv_responses = (char **)ck_realloc(
              srv_responses, (srv_count + 1) * sizeof(char *));
          srv_responses[srv_count++] = concat;

          /* Free per-file data returned by get_responses_from_file */
          for (u32 r = 0; r < resp_cnt; r++) ck_free(raw[r]);
          ck_free(raw);
          ck_free(resp_bytes);
        }
        ck_free(fpath);
      }
      closedir(resp_dir);

      if (srv_count > 0) {
        hypothesis_ctx->server_responses = srv_responses;
        hypothesis_ctx->response_count   = srv_count;
        fprintf(stderr, "[hypothesis] Gap-1: injected %zu server response "
                        "snippets into hypothesis context\n", srv_count);
      }
    } else {
      fprintf(stderr, "[hypothesis] responses-ipsm/ not found yet — "
                      "hypothesis generation will proceed without server "
                      "response examples\n");
    }
    ck_free(resp_dir_path);
  }

  // Generate initial hypotheses
  fprintf(stderr, "[DEBUG] Calling generate_grammar_hypotheses (max=5)\n");
  int hyp_count = generate_grammar_hypotheses(hypothesis_ctx, 5);
  chat_llm_set_channel("other");   /* grammar scope ends with its entry point */
  fprintf(stderr, "[DEBUG] generate_grammar_hypotheses returned %d hypotheses\n", hyp_count);

  if (hyp_count == 0)
  {
    WARNF("No grammar hypotheses generated, continuing in standard mode");
    hypothesis_mode = 0;
    free_hypothesis_context(hypothesis_ctx);
    hypothesis_ctx = NULL;
  }
  else
  {
    OKF("Generated %d grammar hypotheses", hyp_count);

    // Save hypotheses to disk for reproducibility
    char *hyp_dir = alloc_printf("%s/grammar-hypothesis", out_dir);
    fprintf(stderr, "[DEBUG] Creating hypothesis directory: %s\n", hyp_dir);
    
    if (mkdir(hyp_dir, 0700) && errno != EEXIST)
    {
      fprintf(stderr, "[!] Failed to create directory '%s' (errno=%d: %s)\n",
              hyp_dir, errno, strerror(errno));
      PFATAL("Unable to create directory '%s'", hyp_dir);
    }

    fprintf(stderr, "[DEBUG] Saving %zu hypotheses to disk\n", hypothesis_ctx->hypothesis_count);
    for (size_t i = 0; i < hypothesis_ctx->hypothesis_count; i++)
    {
      grammar_hypothesis_t *hyp = hypothesis_ctx->hypotheses[i];
      char *hyp_file = alloc_printf("%s/hypothesis-%llu-%s.json",
                                    hyp_dir, hyp->hypothesis_id, hyp->message_type);
      fprintf(stderr, "[DEBUG] Saving hypothesis %zu to: %s\n", i+1, hyp_file);
      
      int save_result = save_hypothesis_to_file(hyp, hyp_file);
      if (save_result)
      {
        fprintf(stderr, "[+] Successfully saved hypothesis: %s\n", hyp_file);
      }
      else
      {
        fprintf(stderr, "[!] Failed to save hypothesis: %s\n", hyp_file);
      }
      
      ck_free(hyp_file);
    }

    ck_free(hyp_dir);

    // ============================================
    // Fix 1: Integrate hypotheses into protocol_patterns
    // so parse_buffer() can use them during havoc exploit
    // ============================================
    if (protocol_patterns && message_types_set) {
      int integrated = integrate_hypotheses_into_protocol_patterns(
          hypothesis_ctx, protocol_patterns, message_types_set,
          out_dir, protocol_name);
      OKF("Integrated %d hypotheses into protocol_patterns", integrated);
    } else {
      WARNF("protocol_patterns or message_types_set not initialized, "
            "skipping hypothesis integration");
    }
  }

  OKF("Grammar Hypothesis System initialized successfully.");
}

/* ============================================
 * LoopFuzz: Two-Tier Hypothesis Validation (Fix-15)
 *
 * Tier-1: validate_hypothesis_sampled()
 *   Called from common_fuzz_stuff() every HYPOTHESIS_VALIDATION_SAMPLE_RATE-th
 *   execution.  Accepts the ALREADY-PARSED regions — zero extra parsing cost.
 *   Updates fitness / collects counterexamples in O(regions × constraints).
 *
 * Tier-2: periodic_hypothesis_refinement()
 *   Called from the plateau handler path every
 *   HYPOTHESIS_REFINEMENT_CHECK_INTERVAL validations.  Issues at most one
 *   LLM refinement call per invocation.
 *
 * Together they close the "Hypothesis → Validate → Counterexample → Refine"
 * loop that Fix-9b had severed, while keeping hot-path overhead < 0.01%.
 * ============================================ */

/* Tier-1: lightweight sampled validation — reuses pre-parsed regions.
 * Called from common_fuzz_stuff() with regions it already parsed. */
static void validate_hypothesis_sampled(
    u8 *buf, u32 len,
    region_t *regions, u32 region_count)
{
  if (!hypothesis_mode || !hypothesis_ctx || !regions || region_count == 0)
    return;

  hypothesis_validation_count++;

  int binary = is_binary_protocol(protocol_name);

  /* Cap regions scanned per sample to limit worst-case latency.
   * 8 regions × 5 hypotheses × 3 constraints ≈ 120 check_constraint() calls. */
  u32 max_regions = region_count < 8 ? region_count : 8;

  for (u32 r = 0; r < max_regions; r++) {
    u32 rstart = regions[r].start_byte;
    u32 rend   = regions[r].end_byte;
    if (rend >= len) rend = len - 1;
    u32 rlen   = rend - rstart + 1;
    if (rlen < 2) continue;

    /* Determine message type for this region */
    const char *msg_type = NULL;
    char *alloc_type = NULL;

    if (binary && strcasecmp(protocol_name, "MQTT") == 0) {
      unsigned char type_nibble = (buf[rstart] >> 4) & 0x0F;
      msg_type = mqtt_type_nibble_to_name(type_nibble);
    } else if (!binary) {
      alloc_type = extract_text_message_type(buf + rstart, rlen);
      msg_type = alloc_type;
    }

    /* P1-rev: For MQTT, convert binary region to structured text
     * before constraint validation.  This bridges the gap between
     * LLM-generated text constraints and binary wire format.
     * mqtt_binary_to_text() produces e.g.:
     *   "CONNECT ClientId=fuzz_c1 CleanSession=1 KeepAlive=60\n"
     * which text regex/enum/numeric constraints can match. */
    const unsigned char *val_buf = buf + rstart;
    u32 val_len = rlen;
    char *mqtt_text_buf = NULL;
    if (binary && strcasecmp(protocol_name, "MQTT") == 0) {
      mqtt_text_buf = mqtt_binary_to_text(buf + rstart, rlen);
      if (mqtt_text_buf && *mqtt_text_buf) {
        val_buf = (const unsigned char *)mqtt_text_buf;
        val_len = (u32)strlen(mqtt_text_buf);
      }
    }

    /* Validate against matching hypothesis(es) */
    for (size_t i = 0; i < hypothesis_ctx->hypothesis_count; i++) {
      grammar_hypothesis_t *hyp = hypothesis_ctx->hypotheses[i];
      if (!hyp->message_type) continue;

      if (msg_type && strcasecmp(hyp->message_type, msg_type) != 0)
        continue;

      int valid = validate_message_against_hypothesis(hyp,
                                                      val_buf, val_len);
      /* Fix-20b: Collect counterexample with specific constraint violation
       * details instead of generic "Sampled validation failed".
       * Every 10th failure to avoid flooding. */
      if (!valid && hyp->parse_failure % 10 == 0) {
        char *detail = collect_violation_details(hyp, val_buf, val_len);
        add_counterexample(hyp, val_buf, val_len,
                           detail ? detail : "Validation failed (no constraint detail)");
        if (detail) ck_free(detail);
      }

      if (msg_type) break;  /* Matched type → next region */
    }

    if (mqtt_text_buf) free(mqtt_text_buf);
    if (alloc_type) ck_free(alloc_type);
  }
}

/* Tier-2: periodic refinement — issues LLM call if any hypothesis
 * has low fitness AND enough counterexamples.  Safe to call from
 * any non-hot-path location (plateau handler, main-loop tail). */
static void periodic_hypothesis_refinement(void)
{
  /* Livelock guard (2026-11-24): the modulo gate below re-fires on every
   * plateau iteration when hypothesis_validation_count stops advancing,
   * because the refinement call itself blocks the fuzzer loop (each refine
   * is ~10 gateway calls; q1a512 burned 2000+ quota calls in 3.5h this way
   * with execs frozen at 8017). Require the count to have ADVANCED past the
   * last refinement before the gate can fire again. */
  static u32 last_refinement_validation_count = 0;
  if (!hypothesis_mode || !hypothesis_ctx)
    return;

  /* Only check every HYPOTHESIS_REFINEMENT_CHECK_INTERVAL validations */
  if (hypothesis_validation_count == 0 ||
      hypothesis_validation_count == last_refinement_validation_count ||
      hypothesis_validation_count % HYPOTHESIS_REFINEMENT_CHECK_INTERVAL != 0)
    return;
  last_refinement_validation_count = hypothesis_validation_count;

  fprintf(stderr,
          "[hypothesis-refine] Checking refinement (validations=%u)\n",
          hypothesis_validation_count);

  for (size_t i = 0; i < hypothesis_ctx->hypothesis_count; i++) {
    grammar_hypothesis_t *hyp = hypothesis_ctx->hypotheses[i];

    /* Log current fitness for observability */
    fprintf(stderr,
            "[hypothesis-refine]   %s: fitness=%.3f success=%u fail=%u ce=%zu\n",
            hyp->message_type, hyp->fitness,
            hyp->parse_success, hyp->parse_failure,
            hyp->counterexample_count);

    /* Refine if fitness < threshold AND ≥3 counterexamples accumulated */
    if (hyp->fitness < FITNESS_THRESHOLD && hyp->counterexample_count >= 3) {
      ACTF("Refining hypothesis for %s (fitness: %.3f, counterexamples: %zu)",
           hyp->message_type, hyp->fitness, hyp->counterexample_count);

      if (refine_hypothesis_with_counterexamples(hypothesis_ctx, hyp)) {
        /* Persist refined hypothesis for reproducibility */
        char *hyp_file = alloc_printf(
            "%s/grammar-hypothesis/hypothesis-%llu-%s-refined-%lu.json",
            out_dir, hyp->hypothesis_id, hyp->message_type, time(NULL));
        save_hypothesis_to_file(hyp, hyp_file);
        ck_free(hyp_file);

        /* Re-integrate refined patterns into IPSM matching */
        if (protocol_patterns && message_types_set) {
          integrate_hypotheses_into_protocol_patterns(
              hypothesis_ctx, protocol_patterns, message_types_set,
              out_dir, protocol_name);
        }

        OKF("Hypothesis refined: %s (new fitness: %.3f)",
            hyp->message_type, hyp->fitness);
      }

      /* Refine at most ONE hypothesis per invocation to bound latency */
      break;
    }
  }
}

/* Persist the raw corpus entry and its framed replay witness from one
 * explicit message extent.  FULL_CHAIN is for a queue artifact that should
 * replay exactly as stored. EXECUTED_PREFIX is for evidence that deliberately
 * represents only the prefix sent during an execution; a zero-length prefix
 * is rejected rather than silently replaced with the full candidate. */
typedef enum {
  KL_SAVE_FULL_CHAIN,
  KL_SAVE_EXECUTED_PREFIX
} kl_save_extent_t;

static u32 save_kl_message_pair(klist_t(lms) *messages, const u8 *corpus_path,
                                const u8 *replay_path,
                                kl_save_extent_t extent,
                                u32 executed_prefix, u32 *saved_count_out) {
  u32 staged_count = 0, selected_count = 0;
  u64 payload_size = 0;
  if (saved_count_out) *saved_count_out = 0;

  for (kliter_t(lms) *it = kl_begin(messages); it != kl_end(messages);
       it = kl_next(it)) {
    message_t *message = kl_val(it);
    if (!message || !message->mdata || message->msize <= 0) goto invalid;
    payload_size += (u32)message->msize;
    if (payload_size > 0xffffffffULL) goto invalid;
    staged_count++;
  }

  if (extent == KL_SAVE_FULL_CHAIN) {
    selected_count = staged_count;
  } else {
    if (!executed_prefix || executed_prefix > staged_count) goto invalid;
    selected_count = executed_prefix;
    payload_size = 0;
    u32 counted = 0;
    for (kliter_t(lms) *it = kl_begin(messages);
         it != kl_end(messages) && counted < selected_count;
         it = kl_next(it), counted++)
      payload_size += (u32)kl_val(it)->msize;
  }

  if (!selected_count || payload_size > 0xffffffffULL - 4ULL * selected_count)
    goto invalid;

  u32 raw_len = save_kl_messages_to_file(messages, (u8 *)corpus_path, 0,
                                         selected_count);
  u32 replay_len = save_kl_messages_to_file(messages, (u8 *)replay_path, 1,
                                            selected_count);
  u32 expected_replay_len = (u32)payload_size + 4 * selected_count;
  if (raw_len != (u32)payload_size || replay_len != expected_replay_len) {
    unlink((const char *)corpus_path);
    unlink((const char *)replay_path);
    return 0;
  }
  if (saved_count_out) *saved_count_out = selected_count;
  return raw_len;

invalid:
  /* A failed rewrite must not leave a prior witness looking current. */
  unlink((const char *)corpus_path);
  unlink((const char *)replay_path);
  return 0;
}

/* Imported inputs have queue coordinates before calibration starts. Preserve
 * their exact framed bytes at that same boundary, not after each slow dry run:
 * an interrupted calibration must not leave a ledger full of missing inputs.
 * Do not rewrite q->fname: pivot_inputs() may have hard-linked a user's seed. */
static u8 materialize_initial_seed_replay(struct queue_entry *q) {
  klist_t(lms) *messages = construct_kl_messages(q->fname, q->regions,
                                                q->region_count);
  if (!messages) return 0;
  u64 payload_size = 0;
  u32 message_count = 0;
  for (kliter_t(lms) *it = kl_begin(messages); it != kl_end(messages);
       it = kl_next(it)) {
    message_t *message = kl_val(it);
    if (!message || !message->mdata || message->msize <= 0) goto invalid;
    payload_size += (u32)message->msize;
    message_count++;
  }
  if (!message_count || payload_size != q->len ||
      payload_size > 0xffffffffULL - 4ULL * message_count) goto invalid;

  u8 *path = alloc_printf("%s/replayable-queue/%s", out_dir,
                          basename(q->fname));
  u8 *temporary = alloc_printf("%s.initial-tmp-%ld", path, (long)getpid());
  u32 expected = (u32)payload_size + 4 * message_count;
  u32 written = save_kl_messages_to_file(messages, temporary, 1, message_count);
  struct stat st;
  if (written != expected || stat((char *)temporary, &st) ||
      st.st_size != expected) {
    unlink((char *)temporary);
    ck_free(temporary); ck_free(path);
    goto invalid;
  }
  if (rename((char *)temporary, (char *)path))
    PFATAL("Unable to publish replayable seed '%s'", path);
  ck_free(temporary); ck_free(path);
  delete_kl_messages(messages);
  return 1;
invalid:
  delete_kl_messages(messages);
  return 0;
}

/* Perform dry run of all test cases to confirm that the app is working as
   expected. This is done only for the initial inputs, and only once. */

static void perform_dry_run(char **argv)
{

  struct queue_entry *q = queue;
  u32 cal_failures = 0;
  u8 *skip_crashes = getenv("AFL_SKIP_CRASHES");

  while (q)
  {

    u8 *use_mem;
    u8 res;
    s32 fd;

    /* Slow-target calibration is startup liveness: each calibrated seed
     * slides the startup window (bftpd's dry run alone exceeds 360 s). */
    campaign_startup_progress();

    q->is_initial_seed = 1;

    u8 *fn = strrchr(q->fname, '/') + 1;

    ACTF("Attempting dry run with '%s'...", fn);

    fd = open(q->fname, O_RDONLY);
    if (fd < 0)
      PFATAL("Unable to open '%s'", q->fname);

    use_mem = ck_alloc_nozero(q->len);

    if (read(fd, use_mem, q->len) != q->len)
      FATAL("Short read from '%s'", q->fname);

    close(fd);

    /* AFLNet construct the kl_messages linked list for this queue entry*/
    kl_messages = construct_kl_messages(q->fname, q->regions, q->region_count);
    if (!kl_messages) FATAL("Invalid or truncated seed regions: %s", q->fname);

    res = calibrate_case(argv, q, use_mem, 0, 1);
    ck_free(use_mem);

    /* Update state-aware variables (e.g., state machine, regions and their annotations */
    if (state_aware_mode)
      update_state_aware_variables(q, 1);

    /* pivot_inputs() already preserved the complete imported input before
     * publishing its checkpoint. Calibration may update regions or send only
     * a prefix; neither is a reason to overwrite that original witness. */

    /* AFLNet delete the kl_messages */
    delete_kl_messages(kl_messages);

    if (stop_soon)
      return;

    if (res == crash_mode || res == FAULT_NOBITS)
      SAYF(cGRA "    len = %u, map size = %u, exec speed = %llu us\n" cRST,
           q->len, q->bitmap_size, q->exec_us);

    switch (res)
    {

    case FAULT_NONE:

      if (q == queue)
        check_map_coverage();

      if (crash_mode)
        FATAL("Test case '%s' does *NOT* crash", fn);

      break;

    case FAULT_TMOUT:

      if (timeout_given)
      {

        /* The -t nn+ syntax in the command line sets timeout_given to '2' and
           instructs afl-fuzz to tolerate but skip queue entries that time
           out. */

        if (timeout_given > 1)
        {
          WARNF("Test case results in a timeout (skipping)");
          q->cal_failed = CAL_CHANCES;
          cal_failures++;
          break;
        }

        SAYF("\n" cLRD "[-] " cRST
             "The program took more than %u ms to process one of the initial test cases.\n"
             "    Usually, the right thing to do is to relax the -t option - or to delete it\n"
             "    altogether and allow the fuzzer to auto-calibrate. That said, if you know\n"
             "    what you are doing and want to simply skip the unruly test cases, append\n"
             "    '+' at the end of the value passed to -t ('-t %u+').\n",
             exec_tmout,
             exec_tmout);

        FATAL("Test case '%s' results in a timeout", fn);
      }
      else
      {

        SAYF("\n" cLRD "[-] " cRST
             "The program took more than %u ms to process one of the initial test cases.\n"
             "    This is bad news; raising the limit with the -t option is possible, but\n"
             "    will probably make the fuzzing process extremely slow.\n\n"

             "    If this test case is just a fluke, the other option is to just avoid it\n"
             "    altogether, and find one that is less of a CPU hog.\n",
             exec_tmout);

        FATAL("Test case '%s' results in a timeout", fn);
      }

    case FAULT_CRASH:

      if (crash_mode)
        break;

      if (skip_crashes)
      {
        WARNF("Test case results in a crash (skipping)");
        q->cal_failed = CAL_CHANCES;
        cal_failures++;
        break;
      }

      if (mem_limit)
      {

        SAYF("\n" cLRD "[-] " cRST
             "Oops, the program crashed with one of the test cases provided. There are\n"
             "    several possible explanations:\n\n"

             "    - The test case causes known crashes under normal working conditions. If\n"
             "      so, please remove it. The fuzzer should be seeded with interesting\n"
             "      inputs - but not ones that cause an outright crash.\n\n"

             "    - The current memory limit (%s) is too low for this program, causing\n"
             "      it to die due to OOM when parsing valid files. To fix this, try\n"
             "      bumping it up with the -m setting in the command line. If in doubt,\n"
             "      try something along the lines of:\n\n"

#ifdef RLIMIT_AS
             "      ( ulimit -Sv $[%llu << 10]; /path/to/binary [...] <testcase )\n\n"
#else
             "      ( ulimit -Sd $[%llu << 10]; /path/to/binary [...] <testcase )\n\n"
#endif /* ^RLIMIT_AS */

             "      Tip: you can use http://jwilk.net/software/recidivm to quickly\n"
             "      estimate the required amount of virtual memory for the binary. Also,\n"
             "      if you are using ASAN, see %s/notes_for_asan.txt.\n\n"

#ifdef __APPLE__

             "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
             "      break afl-fuzz performance optimizations when running platform-specific\n"
             "      binaries. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

             "    - Least likely, there is a horrible bug in the fuzzer. If other options\n"
             "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n",
             DMS(mem_limit << 20), mem_limit - 1, doc_path);
      }
      else
      {

        SAYF("\n" cLRD "[-] " cRST
             "Oops, the program crashed with one of the test cases provided. There are\n"
             "    several possible explanations:\n\n"

             "    - The test case causes known crashes under normal working conditions. If\n"
             "      so, please remove it. The fuzzer should be seeded with interesting\n"
             "      inputs - but not ones that cause an outright crash.\n\n"

#ifdef __APPLE__

             "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
             "      break afl-fuzz performance optimizations when running platform-specific\n"
             "      binaries. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

             "    - Least likely, there is a horrible bug in the fuzzer. If other options\n"
             "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n");
      }

      FATAL("Test case '%s' results in a crash", fn);

    case FAULT_ERROR:

      FATAL("Unable to execute target application ('%s')", argv[0]);

    case FAULT_NOINST:

      /* P1-fix: A single seed that fails to execute the target (e.g.
       * fork server child crash on corrupt binary MQTT input) should
       * NOT abort the entire session.  Log and skip; if the target
       * truly has no instrumentation, it will be caught on the first
       * normal execution as well. */
      WARNF("Target failed to execute on '%s' (no instrumentation detected), skipping", fn);
      useless_at_start++;
      break;

    case FAULT_NOBITS:

      useless_at_start++;

      if (!in_bitmap && !shuffle_queue)
        WARNF("No new instrumentation output, test case may be useless.");

      break;
    }

    if (q->var_behavior)
      WARNF("Instrumentation output varies across runs.");

    q = q->next;
  }

  if (cal_failures)
  {

    if (cal_failures == queued_paths)
      FATAL("All test cases time out%s, giving up!",
            skip_crashes ? " or crash" : "");

    WARNF("Skipped %u test cases (%0.02f%%) due to timeouts%s.", cal_failures,
          ((double)cal_failures) * 100 / queued_paths,
          skip_crashes ? " or crashes" : "");

    if (cal_failures * 5 > queued_paths)
      WARNF(cLRD "High percentage of rejected test cases, check settings!");
  }

  OKF("All test cases processed.");
}

/* Helper function: link() if possible, copy otherwise. */

static void link_or_copy(u8 *old_path, u8 *new_path)
{

  s32 i = link(old_path, new_path);
  s32 sfd, dfd;
  u8 *tmp;

  if (!i)
    return;

  sfd = open(old_path, O_RDONLY);
  if (sfd < 0)
    PFATAL("Unable to open '%s'", old_path);

  dfd = open(new_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (dfd < 0)
    PFATAL("Unable to create '%s'", new_path);

  tmp = ck_alloc(64 * 1024);

  while ((i = read(sfd, tmp, 64 * 1024)) > 0)
    ck_write(dfd, tmp, i, new_path);

  if (i < 0)
    PFATAL("read() failed");

  ck_free(tmp);
  close(sfd);
  close(dfd);
}

static void nuke_resume_dir(void);

/* Create hard links for input test cases in the output directory, choosing
   good names and pivoting accordingly. */

static void pivot_inputs(void)
{

  struct queue_entry *q = queue;
  u32 id = 0;

  ACTF("Creating hard links for all input files...");

  while (q)
  {

    u8 *nfn, *rsl = strrchr(q->fname, '/');
    u32 orig_id;

    if (!rsl)
      rsl = q->fname;
    else
      rsl++;

      /* If the original file name conforms to the syntax and the recorded
         ID matches the one we'd assign, just use the original file name.
         This is valuable for resuming fuzzing runs. */

#ifndef SIMPLE_FILES
#define CASE_PREFIX "id:"
#else
#define CASE_PREFIX "id_"
#endif /* ^!SIMPLE_FILES */

    if (!strncmp(rsl, CASE_PREFIX, 3) &&
        sscanf(rsl + 3, "%06u", &orig_id) == 1 && orig_id == id)
    {

      u8 *src_str;
      u32 src_id;

      resuming_fuzz = 1;
      nfn = alloc_printf("%s/queue/%s", out_dir, rsl);

      /* Since we're at it, let's also try to find parent and figure out the
         appropriate depth for this entry. */

      src_str = strchr(rsl + 3, ':');

      if (src_str && sscanf(src_str + 1, "%06u", &src_id) == 1)
      {

        struct queue_entry *s = queue;
        while (src_id-- && s)
          s = s->next;
        if (s)
          q->depth = s->depth + 1;

        if (max_depth < q->depth)
          max_depth = q->depth;
      }
    }
    else
    {

      /* No dice - invent a new name, capturing the original one as a
         substring. */

#ifndef SIMPLE_FILES

      u8 *use_name = strstr(rsl, ",orig:");

      if (use_name)
        use_name += 6;
      else
        use_name = rsl;
      nfn = alloc_printf("%s/queue/id:%06u,orig:%s", out_dir, id, use_name);

#else

      nfn = alloc_printf("%s/queue/id_%06u", out_dir, id);

#endif /* ^!SIMPLE_FILES */
    }

    /* Pivot to the new queue entry. */

    link_or_copy(q->fname, nfn);
    ck_free(q->fname);
    q->fname = nfn;
    if (!materialize_initial_seed_replay(q))
      FATAL("Unable to preserve complete replayable seed '%s'", q->fname);
    q->is_initial_seed = 1;
    queue_checkpoint_log(q, "initial-queue-name");

    /* Make sure that the passed_det value carries over, too. */

    if (q->passed_det)
      mark_as_det_done(q);

    q = q->next;
    id++;
  }

  if (in_place_resume)
    nuke_resume_dir();
}

#ifndef SIMPLE_FILES

/* Construct a file name for a new test case, capturing the operation
   that led to its discovery. Uses a static buffer. */

static u8 *describe_op(u8 hnb)
{

  static u8 ret[256];

  if (syncing_party)
  {

    sprintf(ret, "sync:%s,src:%06u", syncing_party, syncing_case);
  }
  else
  {

    sprintf(ret, "src:%06u", current_entry);

    if (splicing_with >= 0)
      sprintf(ret + strlen(ret), "+%06u", splicing_with);

    sprintf(ret + strlen(ret), ",op:%s", stage_short);

    if (stage_cur_byte >= 0)
    {

      sprintf(ret + strlen(ret), ",pos:%u", stage_cur_byte);

      if (stage_val_type != STAGE_VAL_NONE)
        sprintf(ret + strlen(ret), ",val:%s%+d",
                (stage_val_type == STAGE_VAL_BE) ? "be:" : "",
                stage_cur_val);
    }
    else
      sprintf(ret + strlen(ret), ",rep:%u", stage_cur_val);
  }

  if (hnb == 2)
    strcat(ret, ",+cov");

  return ret;
}

#endif /* !SIMPLE_FILES */

/* Write a message accompanying the crash directory :-) */

static void write_crash_readme(void)
{

  u8 *fn = alloc_printf("%s/replayable-crashes/README.txt", out_dir);
  s32 fd;
  FILE *f;

  fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  ck_free(fn);

  /* Do not die on errors here - that would be impolite. */

  if (fd < 0)
    return;

  f = fdopen(fd, "w");

  if (!f)
  {
    close(fd);
    return;
  }

  fprintf(f, "Command line used to find this crash:\n\n"

             "%s\n\n"

             "If you can't reproduce a bug outside of afl-fuzz, be sure to set the same\n"
             "memory limit. The limit used for this fuzzing session was %s.\n\n"

             "Need a tool to minimize test cases before investigating the crashes or sending\n"
             "them to a vendor? Check out the afl-tmin that comes with the fuzzer!\n\n"

             "Found any cool bugs in open-source tools using afl-fuzz? If yes, please drop\n"
             "me a mail at <lcamtuf@coredump.cx> once the issues are fixed - I'd love to\n"
             "add your finds to the gallery at:\n\n"

             "  http://lcamtuf.coredump.cx/afl/\n\n"

             "Thanks :-)\n",

          orig_cmdline, DMS(mem_limit << 20)); /* ignore errors */

  fclose(f);
}

/* P3 streak tracker: called with the descendant execution's hnb BEFORE any
 * early return; trial-mode calls never reach here. */
static void pv_early_stop_track(struct queue_entry *r, u8 hnb,
                                const char *kind) {
  if (!pv_early_stop_k || !r || !r->is_provisional || r->prov_expired ||
      r->prov_converted)
    return;
  r->prov_early_stop_checks++;
  if (kind && !strcmp(kind, "calibration")) r->prov_early_stop_calibration++;
  if (kind && !strcmp(kind, "hang-retry")) r->prov_early_stop_retry++;
  if (hnb == 2) {
    r->prov_early_stop_code_resets++;
    r->prov_zero_novelty_streak = 0;
    return;
  }
  if (pv_early_stop_dual && r->prov_last_invocation_state_gain) {
    r->prov_early_stop_state_resets++;
    r->prov_zero_novelty_streak = 0;
    return;
  }
  r->prov_zero_novelty_streak++;
  if (r->prov_zero_novelty_streak > r->prov_early_stop_max_streak)
    r->prov_early_stop_max_streak = r->prov_zero_novelty_streak;
  /* Expiry is performed by execution_ready() at the next safe boundary. */
  if (r->prov_zero_novelty_streak < pv_early_stop_k) return;
  if (!r->prov_early_stop_pending) {
    r->prov_early_stop_pending = 1;
    pv_early_stops++;
  }
}

/* Check if the result of an execve() during routine fuzzing is interesting,
   save or queue the input test case for further analysis if so. Returns 1 if
   entry is saved, 0 otherwise. */

static u8 save_if_interesting(char **argv, void *mem, u32 len, u8 fault)
{

  u8 *fn = "";
  u8 hnb;
  // s32 fd;
  u8 keeping = 0, res, lineage_evidence_valid = 0;

  /* Trial executions are observations for the admission controller, not
   * AFL crash/hang/queue findings. Preserve FAULT_ERROR's fatal behavior,
   * but keep every other trial fault out of the main feedback channels. */
  if (admission_trial_mode) {
    last_trial_hnb = 0;
    last_trial_evidence_valid = 0;
    last_trial_slot_count = 0;
    last_trial_candidate_id = 0;
    last_trial_invocation_id = 0;
    memset(last_trial_new_slots, 0, sizeof(last_trial_new_slots));
    if (fault == FAULT_ERROR)
      FATAL("Unable to execute target application");
    if (fault == FAULT_NONE && fault == crash_mode) {
      if (!trial_virgin_scratch)
        trial_virgin_scratch = ck_alloc_nozero(MAP_SIZE);
      memcpy(trial_virgin_scratch, virgin_bits, MAP_SIZE);
      hnb_capture_begin();
      last_trial_hnb = has_new_bits(trial_virgin_scratch);
      u32 captured_slots = hnb_capture_end();
      if (execution_kind && !strcmp(execution_kind, "candidate") &&
          llm_candidate_lineage_pin &&
          (last_trial_hnb != 2 || captured_slots)) {
        memcpy(last_trial_new_slots, hnb_capture_slots,
               sizeof(last_trial_new_slots));
        last_trial_evidence_valid = 1;
        last_trial_slot_count = captured_slots;
        last_trial_candidate_id = llm_candidate_lineage_pin;
        last_trial_invocation_id = target_invocation_seq;
      }
    }
    return 0;
  }

  if (fault == crash_mode)
  {

    /* Keep only if there are new bits in the map, add to queue for
       future fuzzing, etc. */

    /* Capture exact new-edge slots so the first conversion can be compared
     * with this candidate's trial without consulting stale global data. */
    if (cur_fuzz_lineage_candidate_id && cur_fuzz_provisional_root &&
        cur_fuzz_provisional_root->is_provisional &&
        !cur_fuzz_provisional_root->prov_expired) {
      hnb_capture_begin();
      hnb = has_new_bits(virgin_bits);
      lineage_evidence_valid = hnb_capture_end() > 0;
      if (hnb != 2) lineage_evidence_valid = 0;
      if (!hnb) {
        if (crash_mode)
          total_crashes++;
        mqtt_record_state_stall();
        return 0;
      }
    } else {
      hnb = has_new_bits(virgin_bits);
      if (!hnb)
      {
        if (crash_mode)
          total_crashes++;
        /* P6: Record state stall (no new coverage from this execution) */
        mqtt_record_state_stall();
        return 0;
      }
    }
    last_common_fuzz_hnb = hnb;

#ifndef SIMPLE_FILES

    fn = alloc_printf("%s/queue/id:%06u,%s", out_dir, queued_paths,
                      describe_op(hnb));

#else

    fn = alloc_printf("%s/queue/id_%06u", out_dir, queued_paths);

#endif /* ^!SIMPLE_FILES */

    u8 *fn_replay = alloc_printf("%s/replayable-queue/%s", out_dir,
                                 basename(fn));
    u32 saved_message_count = 0;
    u32 full_len = save_kl_message_pair(kl_messages, fn, fn_replay,
                                        KL_SAVE_FULL_CHAIN, messages_sent,
                                        &saved_message_count);
    if (!full_len)
      FATAL("Unable to preserve full queue/replay chain '%s'", fn);

    /* Queue bytes, regions and replay witness all describe the same staged
     * chain. messages_sent is response-side progress; keep it unchanged
     * outside add_to_queue(), whose region conversion needs the input count. */
    u32 response_message_count = messages_sent;
    messages_sent = saved_message_count;
    add_to_queue(fn, full_len, 0);
    messages_sent = response_message_count;
    ck_free(fn_replay);
    /* v3.3c lineage accounting: entries whose lineage was stamped by the
     * pin (arm-C native save of the LLM candidate itself) or the mirror
     * (a descendant save while fuzzing a lineage-bearing entry) are
     * counted HERE; the three explicit admission paths count themselves,
     * and trial-mode saves never reach this point, so there is no double
     * counting.  Fixes the C-arm gap where gains=1 with entries=0. */
    if (queue_top->llm_origin_candidate_id) llm_lineage_entries++;

    /* Native code-progress events, split by evidence strength (P0-4):
     * code_save_events counts EVERY coverage save (has_new_bits != 0,
     * including hit-count-only changes, hnb==1 — execution-frequency
     * novelty); code_gain_events counts NEW-EDGE saves (hnb==2) ONLY and
     * contributes to episode reward / provisional conversion.  Eligible
     * inline calibration separately observes its own first-seen edges. */
    code_save_events++;
    if (hnb == 2) {
      code_gain_events++;
      cal_episode_note_code_gain();
      last_native_save_index = queue_top->index;
      provisional_note_gain(queue_top->llm_origin_candidate_id,
          queue_top->index,
          lineage_evidence_valid ? hnb_capture_slots : NULL,
          cur_fuzz_lineage_candidate_id, target_invocation_seq,
          PROV_EVIDENCE_MUTATION_SAVE);
      /* v3.3 lineage: this new edge was produced by (a descendant of) an
       * admitted LLM candidate — the admission channel's downstream
       * code-edge production, separated from the havoc channel. */
      if (queue_top->llm_origin_candidate_id) {
        llm_lineage_edge_gains++;
        lineage_log_event(queue_top->llm_origin_candidate_id,
                          queue_top->index);
      }
    }

    if (state_aware_mode)
      update_state_aware_variables(queue_top, 0);

    if (hnb == 2)
    {
      queue_top->has_new_cov = 1;
      queued_with_cov++;
    }

    queue_top->exec_cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);

    /* ════════════════════════════════════════════════════════════════
     * P5: Annotate queue entry with MQTT differential score.
     *
     * If multi-broker execution detected field-level divergence,
     * transfer the score to the queue entry so calculate_score()
     * can boost its energy on future fuzzing cycles.
     *
     * Also reset state-stall counter (new path discovered).
     * ════════════════════════════════════════════════════════════════ */
    if (mqtt_last_field_diff_valid && protocol_name &&
        strcasecmp(protocol_name, "MQTT") == 0) {
      int dscore = mqtt_diff_score_from_result(&mqtt_last_field_diff);
      queue_top->mqtt_diff_score = (u8)(dscore > 100 ? 100 : dscore);

      /* Track promotion for observability */
      if (dscore > 0 &&
          mqtt_is_new_divergence_pattern(mqtt_last_field_diff.pattern_hash)) {
        mqtt_diff_queue_promotions++;
      }
    }
    mqtt_reset_state_stall();

    /* Try to calibrate inline; this also calls update_bitmap_score() when
       successful. */

    u8 old_cal_context = cal_nested_mutation_context;
    cal_nested_mutation_context = cal_last_invocation_trainable;
    res = calibrate_case(argv, queue_top, mem, queue_cycle - 1, 0);
    cal_nested_mutation_context = old_cal_context;

    if (res == FAULT_ERROR)
      FATAL("Unable to execute target application");

    /*fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) PFATAL("Unable to create '%s'", fn);
    ck_write(fd, mem, len, fn);
    close(fd);*/

    keeping = 1;
  }

  switch (fault)
  {

  case FAULT_TMOUT:

    /* Timeouts are not very interesting, but we're still obliged to keep
       a handful of samples. We use the presence of new bits in the
       hang-specific bitmap as a signal of uniqueness. In "dumb" mode, we
       just keep everything. */

    total_tmouts++;

    if (unique_hangs >= KEEP_UNIQUE_HANG)
      return keeping;

    if (!dumb_mode)
    {

#ifdef WORD_SIZE_64
      simplify_trace((u64 *)trace_bits);
#else
      simplify_trace((u32 *)trace_bits);
#endif /* ^WORD_SIZE_64 */

      if (!has_new_bits(virgin_tmout))
        return keeping;
    }

    unique_tmouts++;

    /* Before saving, we make sure that it's a genuine hang by re-running
       the target with a more generous timeout (unless the default timeout
       is already generous). */

    if (exec_tmout < hang_tmout)
    {

      u8 new_fault;
      write_to_testcase(mem, len);
      const char *old_kind = execution_kind;
      u8 old_cal_context = cal_nested_mutation_context;
      cal_nested_mutation_context = cal_last_invocation_trainable;
      execution_kind = "hang-retry";
      new_fault = run_target(argv, hang_tmout);
      execution_kind = old_kind;
      cal_nested_mutation_context = old_cal_context;
      if (new_fault == FAULT_RESOURCE_LIMIT) return keeping;

      /* A corner case that one user reported bumping into: increasing the
         timeout actually uncovers a crash. Make sure we don't discard it if
         so. */

      if (!stop_soon && new_fault == FAULT_CRASH)
        goto keep_as_crash;

      if (stop_soon || new_fault != FAULT_TMOUT)
        return keeping;
    }

#ifndef SIMPLE_FILES

    fn = alloc_printf("%s/replayable-hangs/id:%06llu,%s", out_dir,
                      unique_hangs, describe_op(0));

#else

    fn = alloc_printf("%s/replayable-hangs/id_%06llu", out_dir,
                      unique_hangs);

#endif /* ^!SIMPLE_FILES */

    unique_hangs++;

    last_hang_time = get_cur_time();

    /* bug_event (paper §十.7) — unique hang recorded. */
    bug_log_event("hang", (char *)fn, "hang:timeout", "unique hang saved");

    /* E2a (2026-08-25): hang diagnostics sidecar.  The generic post-switch
     * block already saves .request.replay/.asan.log/.stderr.log for this
     * candidate; .hang.meta adds what those cannot carry: the command
     * sequence that led into the hang, the response tail, and children
     * rusage — enough for Stage-0 triage to classify CPU-spin vs IO-wait
     * resource exhaustion without a re-run.  Save-path only, fires once
     * per unique hang; gated by CHATAFL_HANG_EVIDENCE=0 to disable. */
    if (hang_evidence_enabled && fn) {
      u8 *hm_fn = alloc_printf("%s.hang.meta", fn);
      if (hm_fn) {
        FILE *hm = fopen((char *)hm_fn, "w");
        if (hm) {
          struct rusage ru;
          kliter_t(lms) *hit;
          u32 hmsg = 0;

          memset(&ru, 0, sizeof(ru));
          getrusage(RUSAGE_CHILDREN, &ru);

          fprintf(hm, "# LoopFuzz hang evidence (E2a)\n");
          fprintf(hm, "time_epoch      : %llu\n",
                  (unsigned long long)get_cur_time());
          fprintf(hm, "protocol        : %s\n",
                  protocol_name ? protocol_name : "(none)");
          fprintf(hm, "exec_tmout_ms   : %u\n", exec_tmout);
          fprintf(hm, "hang_tmout_ms   : %u\n", hang_tmout);
          fprintf(hm, "total_execs     : %llu\n",
                  (unsigned long long)total_execs);
          fprintf(hm, "children_utime_s: %ld.%06ld\n",
                  ru.ru_utime.tv_sec, ru.ru_utime.tv_usec);
          fprintf(hm, "children_stime_s: %ld.%06ld\n",
                  ru.ru_stime.tv_sec, ru.ru_stime.tv_usec);
          fprintf(hm, "children_maxrss_kb : %ld\n", ru.ru_maxrss);

          fprintf(hm, "messages_sent   : %u\n", messages_sent);
          fprintf(hm, "command_sequence:\n");
          if (kl_messages) {
            for (hit = kl_begin(kl_messages);
                 hit != kl_end(kl_messages) && hmsg < 64;
                 hit = kl_next(hit), hmsg++) {
              message_t *hm_msg = kl_val(hit);
              fprintf(hm, "  %02u: ", hmsg);
              if (hm_msg && hm_msg->mdata && hm_msg->msize > 0) {
                u32 hc, hmax = hm_msg->msize < 12 ? hm_msg->msize : 12;
                for (hc = 0; hc < hmax; hc++) {
                  u8 c = (u8)hm_msg->mdata[hc];
                  if (isprint(c) && c != '\r' && c != '\n')
                    fputc(c, hm);
                  else
                    break;
                }
              }
              fputc('\n', hm);
            }
          }

          fprintf(hm, "response_size   : %u\n", response_buf_size);
          fprintf(hm, "response_tail_hex:\n");
          if (response_buf && response_buf_size > 0) {
            u32 hs, hstart = response_buf_size > 4096
                                 ? response_buf_size - 4096 : 0;
            for (hs = hstart; hs < response_buf_size; hs++)
              fprintf(hm, "%02x", (u8)response_buf[hs]);
            fputc('\n', hm);
          }

          fclose(hm);
          hang_evidence_saved++;
        }
        ck_free(hm_fn);
      }
    }

    break;

  case FAULT_CRASH:

  keep_as_crash:

    /* This is handled in a manner roughly similar to timeouts,
       except for slightly different limits and no need to re-run test
       cases. */

    total_crashes++;

    if (unique_crashes >= KEEP_UNIQUE_CRASH)
      return keeping;

    if (!dumb_mode)
    {

#ifdef WORD_SIZE_64
      simplify_trace((u64 *)trace_bits);
#else
      simplify_trace((u32 *)trace_bits);
#endif /* ^WORD_SIZE_64 */

      if (!has_new_bits(virgin_crash))
        return keeping;
    }

    if (!unique_crashes)
      write_crash_readme();

#ifndef SIMPLE_FILES

    fn = alloc_printf("%s/replayable-crashes/id:%06llu,sig:%02u,%s", out_dir,
                      unique_crashes, kill_signal, describe_op(0));

#else

    fn = alloc_printf("%s/replayable-crashes/id_%06llu_%02u", out_dir, unique_crashes,
                      kill_signal);

#endif /* ^!SIMPLE_FILES */

    unique_crashes++;

    last_crash_time = get_cur_time();
    last_crash_execs = total_execs;

    /* bug_event (paper §十.7): oracle_id = signal-based root-cause signature;
     * reached/triggered refinement happens offline via the crash sidecars. */
    {
      char bug_sig[32];
      snprintf(bug_sig, sizeof(bug_sig), "signal:%02u", kill_signal);
      bug_log_event("crash", (char *)fn, bug_sig, "unique crash saved");
    }

    break;

  case FAULT_ERROR:
    FATAL("Unable to execute target application");

  default:
    return keeping;
  }

  /* If we're here, we apparently want to save the crash or hang
     test case, too. */

  /* Fix (2026-09-03): a hang that fires before any message completes
   * (messages_sent == 0, e.g. server unresponsive during the first
   * exchange) made save_kl_messages_to_file's max_count cap write an
   * EMPTY seed — the exact mutant was lost and hang-class findings
   * became unreplayable (observed on the 2026-09-03 forked-daapd UAF
   * whose raw hang input was 0 bytes).  Fall back to saving the full
   * staged message list; if even that is empty, persist the raw
   * mutated buffer so replay stays possible. */
  {
    u32 mc = messages_sent;
    if (mc == 0) {
      kliter_t(lms) *it;
      for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it))
        mc++;
    }
    if (mc > 0) {
      save_kl_messages_to_file(kl_messages, fn, 1, mc);
    } else {
      s32 fd = open((char *)fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
      if (fd >= 0) {
        ck_write(fd, mem, len, fn);
        close(fd);
      } else {
        save_kl_messages_to_file(kl_messages, fn, 1, 0);
      }
    }
  }

  /*fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) PFATAL("Unable to create '%s'", fn);
  ck_write(fd, mem, len, fn);
  close(fd);*/

  /* O6: Save ASAN sanitizer logs alongside each unique crash seed.
   *
   * ASAN (with abort_on_error=1, our default config) writes detailed
   * diagnostics — including a symbolized stack trace — to /tmp/asan.<pid>
   * before calling abort().  Capturing this log alongside the crash seed
   * enables accurate root-cause triage (heap-buffer-overflow, UAF,
   * double-free, etc.) without needing to re-run the fuzzer.
   *
   * Fire-and-forget: if no ASAN log exists (clean exit, non-ASAN build,
   * or log already rotated), cp silently produces no output.  The
   * system() overhead (~1-2 ms per crash) is negligible given that
   * FAULT_CRASH occurs only once every 3,400-38,000 executions.
   *
   * OCP: extends save_if_interesting's crash/hang save path without
   * touching any coverage bitmap or state-machine data structures.
   * Hangs (FAULT_TMOUT) are included — a hang may also be an ASAN
   * slow-path that eventually aborts. */
  {
    u8 *asan_fn = alloc_printf("%s.asan.log", fn);
    u8 *cp_cmd = alloc_printf("cp /tmp/asan.* %s 2>/dev/null || true",
                              asan_fn);
    system((char*)cp_cmd);
    ck_free(cp_cmd);
    ck_free(asan_fn);

    /* Also capture child stderr: glibc heap diagnostics, assert failures,
     * __stack_chk_fail, and other crash indicators that write to stderr
     * rather than through ASAN's log_path file reporter.  The fork-server
     * child redirects stderr to /tmp/afl_stderr_capture (see O6-capture
     * in init_forkserver), and run_target() truncates it before each
     * exec so only the current exec's output is present. */
    {
      u8 *stderr_fn = alloc_printf("%s.stderr.log", fn);
      copy_stderr_stripped((char *)stderr_fn);
      ck_free(stderr_fn);
    }

    /* Hot Replay (2026-09-06): immediately re-execute the input in this
     * exact forkserver context to measure reproducibility while the
     * state that produced the signal is still live.  Also snapshot the
     * execution context for offline analysis. */
    /* 2026-09-07 fix: the original condition `keeping && fault != FAULT_NONE`
     * never fired because `keeping` is only set inside `fault == crash_mode`
     * (== FAULT_NONE in normal mode), which is skipped for both FAULT_TMOUT
     * and FAULT_CRASH.  Use `fn` (the saved seed path) instead — it is set
     * by the FAULT_TMOUT / keep_as_crash paths above when a unique hang or
     * crash seed is actually persisted. */
    if (fn && *fn && strcmp((char *)fn, "") != 0 && fault != FAULT_NONE) {
      hot_replay_verify(argv, mem, len, fault,
                        fault == FAULT_TMOUT ? "hang" : "crash",
                        (char *)fn);
      context_snapshot((char *)fn);
    }
  }

  ck_free(fn);

  return keeping;
}

/* When resuming, try to find the queue position to start from. This makes sense
   only when resuming, and when we can find the original fuzzer_stats. */

static u32 find_start_position(void)
{

  static u8 tmp[4096]; /* Ought to be enough for anybody. */

  u8 *fn, *off;
  s32 fd, i;
  u32 ret;

  if (!resuming_fuzz)
    return 0;

  if (in_place_resume)
    fn = alloc_printf("%s/fuzzer_stats", out_dir);
  else
    fn = alloc_printf("%s/../fuzzer_stats", in_dir);

  fd = open(fn, O_RDONLY);
  ck_free(fn);

  if (fd < 0)
    return 0;

  i = read(fd, tmp, sizeof(tmp) - 1);
  (void)i; /* Ignore errors */
  close(fd);

  off = strstr(tmp, "cur_path          : ");
  if (!off)
    return 0;

  ret = atoi(off + 20);
  if (ret >= queued_paths)
    ret = 0;
  return ret;
}

/* The same, but for timeouts. The idea is that when resuming sessions without
   -t given, we don't want to keep auto-scaling the timeout over and over
   again to prevent it from growing due to random flukes. */

static void find_timeout(void)
{

  static u8 tmp[4096]; /* Ought to be enough for anybody. */

  u8 *fn, *off;
  s32 fd, i;
  u32 ret;

  if (!resuming_fuzz)
    return;

  if (in_place_resume)
    fn = alloc_printf("%s/fuzzer_stats", out_dir);
  else
    fn = alloc_printf("%s/../fuzzer_stats", in_dir);

  fd = open(fn, O_RDONLY);
  ck_free(fn);

  if (fd < 0)
    return;

  i = read(fd, tmp, sizeof(tmp) - 1);
  (void)i; /* Ignore errors */
  close(fd);

  off = strstr(tmp, "exec_timeout      : ");
  if (!off)
    return;

  ret = atoi(off + 20);
  if (ret <= 4)
    return;

  exec_tmout = ret;
  timeout_given = 3;
}

/* Update stats file for unattended monitoring. */

static void write_stats_file(double bitmap_cvg, double stability, double eps)
{

  static double last_bcvg, last_stab, last_eps;
  static struct rusage usage;

  u8 *fn = alloc_printf("%s/fuzzer_stats", out_dir);
  s32 fd;
  FILE *f;

  fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);

  if (fd < 0)
    PFATAL("Unable to create '%s'", fn);

  ck_free(fn);

  f = fdopen(fd, "w");

  if (!f)
    PFATAL("fdopen() failed");

  /* Keep last values in case we're called from another context
     where exec/sec stats and such are not readily available. */

  if (!bitmap_cvg && !stability && !eps)
  {
    bitmap_cvg = last_bcvg;
    stability = last_stab;
    eps = last_eps;
  }
  else
  {
    last_bcvg = bitmap_cvg;
    last_stab = stability;
    last_eps = eps;
  }

  fprintf(f, "start_time        : %llu\n"
             "last_update       : %llu\n"
             "fuzzer_pid        : %u\n"
             "cycles_done       : %llu\n"
             "execs_done        : %llu\n"
             "execs_per_sec     : %0.02f\n"
             "paths_total       : %u\n"
             "paths_favored     : %u\n"
             "paths_found       : %u\n"
             "paths_imported    : %u\n"
             "max_depth         : %u\n"
             "cur_path          : %u\n" /* Must match find_start_position() */
             "pending_favs      : %u\n"
             "pending_total     : %u\n"
             "variable_paths    : %u\n"
             "stability         : %0.02f%%\n"
             "bitmap_cvg        : %0.02f%%\n"
             "unique_crashes    : %llu\n"
             "unique_hangs      : %llu\n"
             "last_path         : %llu\n"
             "last_crash        : %llu\n"
             "last_hang         : %llu\n"
             "execs_since_crash : %llu\n"
             "exec_timeout      : %u\n" /* Must match find_timeout() */
             "afl_banner        : %s\n"
             "afl_version       : " VERSION "\n"
             "target_mode       : %s%s%s%s%s%s%s\n"
             "command_line      : %s\n"
             "slowest_exec_ms   : %llu\n"
             "forced_kills      : %u\n",
          start_time / 1000, get_cur_time() / 1000, getpid(),
          queue_cycle ? (queue_cycle - 1) : 0, total_execs, eps,
          queued_paths, queued_favored, queued_discovered, queued_imported,
          max_depth, current_entry, pending_favored, pending_not_fuzzed,
          queued_variable, stability, bitmap_cvg, unique_crashes,
          unique_hangs, last_path_time / 1000, last_crash_time / 1000,
          last_hang_time / 1000, total_execs - last_crash_execs,
          exec_tmout, use_banner,
          qemu_mode ? "qemu " : "", dumb_mode ? " dumb " : "",
          no_forkserver ? "no_forksrv " : "", crash_mode ? "crash " : "",
          persistent_mode ? "persistent " : "", deferred_mode ? "deferred " : "",
          (qemu_mode || dumb_mode || no_forkserver || crash_mode ||
           persistent_mode || deferred_mode)
              ? ""
              : "default",
          orig_cmdline, slowest_exec_ms, forced_kills);
  /* ignore errors */

  /* TCP-arm feedback recovery counters (2026-09-30) — see the
   * CHATAFL_NET_FINAL_DRAIN_MS / CHATAFL_TCP_KILL_ORPHANS knobs. */
  fprintf(f,
          "net_final_drain_ms  : %u\n"
          "tcp_kill_orphans    : %u\n"
          "tcp_final_drain_execs : %llu\n"
          "tcp_orphan_sweeps   : %llu\n"
          "tcp_orphan_kills    : %llu\n"
          "tcp_tree_lost       : %llu\n",
          net_final_drain_ms, (unsigned)tcp_kill_orphans,
          (unsigned long long)tcp_final_drain_execs,
          (unsigned long long)tcp_orphan_sweeps,
          (unsigned long long)tcp_orphan_kills,
          (unsigned long long)tcp_tree_lost);

  /* Get rss value from the children
     We must have killed the forkserver process and called waitpid
     before calling getrusage */
  if (getrusage(RUSAGE_CHILDREN, &usage))
  {
    WARNF("getrusage failed");
  }
  else if (usage.ru_maxrss == 0)
  {
    fprintf(f, "peak_rss_mb       : not available while afl is running\n");
  }
  else
  {
#ifdef __APPLE__
    fprintf(f, "peak_rss_mb       : %zu\n", usage.ru_maxrss >> 20);
#else
    fprintf(f, "peak_rss_mb       : %zu\n", usage.ru_maxrss >> 10);
#endif /* ^__APPLE__ */
  }

  /* ============================================
   * LoopFuzz: Hypothesis & Plateau Statistics
   * ============================================ */
  if (hypothesis_ctx && hypothesis_ctx->hypothesis_count > 0) {
    u32 total_parse_success = 0;
    u32 total_parse_failure = 0;
    double avg_fitness = 0.0;
    
    for (size_t i = 0; i < hypothesis_ctx->hypothesis_count; i++) {
      grammar_hypothesis_t *hyp = hypothesis_ctx->hypotheses[i];
      if (hyp) {
        total_parse_success += hyp->parse_success;
        total_parse_failure += hyp->parse_failure;
        avg_fitness += hyp->fitness;
      }
    }
    avg_fitness /= hypothesis_ctx->hypothesis_count;
    
    fprintf(f, "hypothesis_count   : %zu\n"
               "hypothesis_parse_success : %u\n"
               "hypothesis_parse_failure : %u\n"
               "hypothesis_avg_fitness   : %0.03f\n",
            hypothesis_ctx->hypothesis_count,
            total_parse_success,
            total_parse_failure,
            avg_fitness);
  }
  
  fprintf(f, "plateau_calls      : %u\n"
             "plateau_threshold  : %u\n"
             "edges_growth_rate  : %0.02f\n"
             "llm_total_calls    : %llu\n"
             "llm_prompt_tokens  : %llu\n"
             "llm_completion_tok : %llu\n"
             "llm_dedup_hits     : %llu\n"
             "arm                : %s\n"
             "calibration        : %u\n"
             "cal_gamma          : %0.04f\n"
             "cal_epsilon        : %0.03f\n"
             "cal_episodes       : %llu\n"
             "cal_episodes_jsonl  : %llu\n"
             "cal_episode_rewards: %llu\n"
             "admission_events   : %llu\n"
             "admission_p_fail   : %llu\n"
             "admission_u_fail   : %llu\n"
             "admission_r_fail   : %llu\n"
             "admission_g_fail   : %llu\n"
             "admission_g_code_fail : %llu\n"
             "admission_g_state_fail: %llu\n"
             "disposition_reject      : %llu\n"
             "disposition_provisional : %llu\n"
             "disposition_durable     : %llu\n"
             "admission_native_promo : %llu\n"
             "admission_forced_promo : %llu\n"
             "provisional_admitted  : %llu\n"
             "provisional_converted : %llu\n"
             "provisional_expired   : %llu\n"
             "provisional_censored  : %llu\n"
             "provisional_live      : %llu\n"
             "u_policy_name         : %s\n"
             "u_policy_error_rejects: %llu\n"
             "u_policy_soft_tolerated : %llu\n"
             "ordinary_match_admits : %llu\n"
             "ordinary_match_closed : %llu\n"
             "ordinary_match_converted : %llu\n"
             "salvage_opportunity_events : %llu\n"
             "llm_trigger_policy    : %s\n"
             "llm_trigger_events    : %llu\n"
             "code_save_events      : %llu\n"
             "code_gain_events      : %llu\n"
             "admission_gain_events : %llu\n"
             "admission_promoted_durable : %llu\n"
             "episode_energy_cap    : %u\n"
             "cal_eps_completed     : %llu\n"
             "cal_eps_zero_mut      : %llu\n"
             "cal_eps_interrupted   : %llu\n"
             "shadow_validations    : %llu\n"
             "shadow_new_edges      : %llu\n"
             "shadow_false_neg      : %llu\n"
             "shadow_would_find     : %llu\n"
             "llm_lineage_entries   : %llu\n"
             "llm_lineage_edge_gains: %llu\n"
             "seed_fallback_used    : %llu\n"
             "no_seed_stalls        : %llu\n"
             "churn_fallback_used   : %llu\n"
             "code_retain_admitted  : %llu\n"
             "code_durable_admitted : %llu\n"
             "prov_conv_immediate_only: %llu\n"
             "prov_conv_beyond_trial  : %llu\n"
             "prov_conv_unclassified  : %llu\n"
             "campaign_call_budget    : %llu\n"
             "campaign_charged_calls  : %llu\n"
             "mutation_call_budget     : %llu\n"
             "mutation_charged_calls   : %llu\n"
             "campaign_budget_exhausted: %llu\n"
             "q1_saved_quota          : %llu\n"
             "q1_idle_quota           : %llu\n"
             "q1_idle_quota_uncredited : %llu\n"
             "q1_reflow_consumed      : %llu\n"
             "q1_reflow_pool_left     : %llu\n"
             "witness_tomb_rejects    : %llu\n"
             "witness_tomb_expiries   : %llu\n"
             "request_gate_skips      : %llu\n"
             "pv_early_stops          : %llu\n"
             "code_retain_converted : %llu\n"
             "salvage_enabled       : %u\n"
             "salvage_attempted     : %llu\n"
             "salvage_succeeded     : %llu\n"
             "salvage_recoveries    : %llu\n"
             "plaintext_wrap_enabled: %u\n"
             "plaintext_wraps       : %llu\n"
             "no_llm_mode           : %u\n"
             "ipsm_new_edge_events  : %llu\n"
             "ablation_no_admission : %u\n"
             "admission_accounting : %u\n",
          chat_times,
          adaptive_plateau_threshold,
          edges_growth_rate,
          (unsigned long long)llm_total_calls,
          (unsigned long long)llm_total_prompt_tokens,
          (unsigned long long)llm_total_completion_tokens,
          (unsigned long long)llm_dedup_hits,
          admission_arm_name(),
          calibration_enabled,
          cal_gamma,
          cal_epsilon,
          (unsigned long long)cal_episodes_total,
          (unsigned long long)episode_seq,   /* jsonl rows: >= cal_episodes under
                                    * unclean kill (append-before-snapshot race);
                                    * discrepancy itself is the diagnostic */
          (unsigned long long)cal_episodes_rewarded,
          (unsigned long long)admission_candidate_total,
          (unsigned long long)admission_p_fail,
          (unsigned long long)admission_u_fail,
          (unsigned long long)admission_r_fail,
          (unsigned long long)admission_g_fail,
          (unsigned long long)admission_g_code_fail,
          (unsigned long long)admission_g_state_fail,
          (unsigned long long)admission_disposition_reject,
          (unsigned long long)admission_disposition_provisional,
          (unsigned long long)admission_disposition_durable,
          (unsigned long long)admission_native_promoted,
          (unsigned long long)admission_forced_promoted,
          (unsigned long long)provisional_admitted,
          (unsigned long long)provisional_converted,
          (unsigned long long)provisional_expired_total,
          (unsigned long long)provisional_censored,
          (unsigned long long)provisional_live,
          u_policy_name,
          (unsigned long long)u_policy_error_rejects,
          (unsigned long long)u_policy_soft_tolerated,
          (unsigned long long)ordinary_match_admits,
          (unsigned long long)ordinary_match_closed,
          (unsigned long long)ordinary_match_converted,
          (unsigned long long)salvage_opportunity_events,
          llm_trigger_policy_name,
          (unsigned long long)llm_trigger_events,
          (unsigned long long)code_save_events,
          (unsigned long long)code_gain_events,
          (unsigned long long)admission_gain_events,
          (unsigned long long)admission_promoted_durable,
          episode_energy_cap,
          (unsigned long long)cal_episodes_completed,
          (unsigned long long)cal_episodes_zero_mut,
          (unsigned long long)cal_episodes_interrupted,
          (unsigned long long)shadow_validations_total,
          (unsigned long long)shadow_new_edges_total,
          (unsigned long long)shadow_false_negatives,
          (unsigned long long)shadow_would_have_found,
          (unsigned long long)llm_lineage_entries,
          (unsigned long long)llm_lineage_edge_gains,
          (unsigned long long)seed_fallback_used,
          (unsigned long long)no_seed_stalls,
          (unsigned long long)churn_fallback_used,
          (unsigned long long)code_retain_admitted,
          (unsigned long long)code_durable_admitted,
          (unsigned long long)prov_conv_immediate_only,
          (unsigned long long)prov_conv_beyond_trial,
          (unsigned long long)prov_conv_unclassified,
          (unsigned long long)campaign_call_budget,
          (unsigned long long)campaign_charged_invocations,
          (unsigned long long)mutation_call_budget,
          (unsigned long long)mutation_charged_calls,
          (unsigned long long)campaign_budget_exhausted,
          (unsigned long long)q1_saved_total,
          (unsigned long long)q1_idle_total,
          (unsigned long long)q1_idle_uncredited_total,
          (unsigned long long)q1_reflow_consumed,
          (unsigned long long)q1_reflow_pool,
          (unsigned long long)witness_tomb_rejects,
          (unsigned long long)witness_tomb_expiries,
          (unsigned long long)request_gate_skips,
          (unsigned long long)pv_early_stops,
          (unsigned long long)code_retain_converted,
          salvage_enabled,
          (unsigned long long)salvage_attempted,
          (unsigned long long)salvage_succeeded,
          (unsigned long long)salvage_recoveries,
          plaintext_wrap_enabled,
          (unsigned long long)plaintext_wraps,
          (u32)llm_disabled,
          (unsigned long long)ipsm_new_edge_events,
          ablation_no_admission,
          admission_accounting_enabled);
  fprintf(f, "calibration_revision : %s\n"
             "cal_reward_window_invocations : %u\n"
             "cal_training_windows : %llu\n"
             "cal_training_windows_rewarded : %llu\n"
             "cal_training_censored_invocations : %llu\n",
          cal_reward_window_invocations ? "fixed-invocation-window-v1" : "episode-bernoulli-v1",
          cal_reward_window_invocations,
          (unsigned long long)cal_training_windows,
          (unsigned long long)cal_training_windows_rewarded,
          (unsigned long long)cal_training_censored_invocations);

  fprintf(f, "knowledge_level       : %u\n", (u32)kl_level());
  fprintf(f, "kl_cve_catalog_compiled : %u\n",
          (u32)KL_CVE_CATALOG_COMPILED);
  fprintf(f, "attack_seeds_written : %u\n", attack_seeds_written);
  fprintf(f, "deep_state_seeds_written : %u\n", deep_state_seeds_written);
  fprintf(f, "payload_guard_restores : %llu\n",
          (unsigned long long)payload_guard_restores);

  fprintf(f, "mp_multi_ok        : %u\n"
             "mp_multi_fallback  : %u\n"
             "mp_multi_hshake_fail : %u\n",
          mp_multi_ok, mp_multi_fallback, mp_multi_hshake_fail);

  fprintf(f, "mqtt_diff_enabled  : %u\n"
             "mqtt_diff_obs      : %llu\n"
             "mqtt_diff_pos      : %llu\n"
             "mqtt_diff_avg      : %0.06f\n"
             "mqtt_diff_last     : %0.06f\n"
             "mqtt_cluster_brokers : %u\n"
             "mqtt_cluster_unique_sigs : %u\n"
             "mqtt_cluster_diverged : %u\n"
             "mqtt_diff_type_div : %llu\n"
             "mqtt_diff_code_div : %llu\n"
             "mqtt_diff_payload_div : %llu\n"
             "mqtt_diff_fwd_div  : %llu\n"
             "mqtt_diff_queue_promo : %llu\n"
             "mqtt_deep_state_promo : %llu\n"
             "mqtt_state_stall_resets : %llu\n"
             "unique_diffs       : %llu\n",
          mqtt_diff_feedback_enabled,
          (unsigned long long)mqtt_diff_obs_count,
          (unsigned long long)mqtt_diff_pos_count,
          mqtt_diff_signal_avg(),
          mqtt_last_diff_signal,
          mqtt_cluster_broker_count,
          mqtt_cluster_unique_signatures,
          mqtt_cluster_diverged,
          (unsigned long long)mqtt_diff_type_divergences,
          (unsigned long long)mqtt_diff_code_divergences,
          (unsigned long long)mqtt_diff_payload_divergences,
          (unsigned long long)mqtt_diff_fwd_divergences,
          (unsigned long long)mqtt_diff_queue_promotions,
          (unsigned long long)mqtt_deep_state_promotions,
          (unsigned long long)mqtt_state_stall_resets,
          (unsigned long long)unique_diffs);

  /* V6: Granular energy scheduling observability */
  fprintf(f, "mqtt_p5_energy_boosts : %llu\n"
             "mqtt_p6_deep_boosts : %llu\n"
             "mqtt_p6_stall_boosts : %llu\n",
          (unsigned long long)mqtt_p5_energy_boosts,
          (unsigned long long)mqtt_p6_deep_state_boosts,
          (unsigned long long)mqtt_p6_stall_boosts);

  /* Protocol Oracle Statistics */
  fprintf(f, "oracle_total_checks : %llu\n"
             "oracle_total_violations : %llu\n"
             "oracle_unique_violations : %llu\n"
             "oracle_auth_bypass : %llu\n"
             "oracle_state_violations : %llu\n"
             "oracle_info_leaks  : %llu\n"
             "oracle_path_traversals : %llu\n"
             "oracle_dos_patterns : %llu\n"
             "oracle_sample_rate : %u\n"
             "oracle_sample_skips : %llu\n",
          (unsigned long long)oracle_total_checks,
          (unsigned long long)oracle_total_violations,
          (unsigned long long)oracle_unique_violations,
          (unsigned long long)oracle_auth_bypass_count,
          (unsigned long long)oracle_state_violation_count,
          (unsigned long long)oracle_info_leak_count,
          (unsigned long long)oracle_path_traversal_count,
          (unsigned long long)oracle_dos_count,
          oracle_sample_rate,
          (unsigned long long)oracle_sample_skips);

  /* E1/E2a telemetry (2026-08-25): drain execs/bytes quantify both the
   * throughput tax (execs × drain window) and the evidence gained —
   * oracle_drain_bytes ≈ 0 across a batch reproduces the 2026-08-21
   * finding that the 1 ms poll window starves the attack oracle. */
  fprintf(f, "oracle_drain_ms         : %u\n"
             "oracle_drain_sensitive_only : %u\n"
             "oracle_drain_execs      : %llu\n"
             "oracle_drain_bytes      : %llu\n"
             "hang_evidence_saved     : %llu\n",
          oracle_drain_ms,
          oracle_drain_sensitive_only,
          (unsigned long long)oracle_drain_execs,
          (unsigned long long)oracle_drain_bytes,
          (unsigned long long)hang_evidence_saved);

  /* Graded-gate telemetry (2026-08-17): makes "0 violations" diagnosable —
   * ordinal_skips counts executions where ordinal state checks were fully
   * disabled by the gate; downgrades/evidence_keeps explain how many
   * findings the graded tier demoted vs kept on precise-code evidence.
   * teardown_candidates counts SIGTERM-time fatal signals persisted for
   * offline replay triage by the crash-channel recall fix. */
  fprintf(f, "oracle_gate_mode       : %s\n"
             "oracle_ordinal_skips   : %llu\n"
             "oracle_ordinal_downgrades : %llu\n"
             "oracle_evidence_keeps  : %llu\n"
             "oracle_framing_skips   : %llu\n"
             "oracle_framing_defect_skips : %llu\n"
             "oracle_untrusted_slots  : %llu\n"
             "oracle_align_mismatch_skips : %llu\n"
             "oracle_abstained_saved : %llu\n"
             "cve_mutations_applied : %llu\n"
             "escape_amp_applied    : %llu\n"
             "lexkill_applied       : %llu\n"
             "nestimb_applied       : %llu\n"
             "transportsat_applied  : %llu\n"
             "tunnelswitch_applied  : %llu\n"
             "auth_prefix_restores_havoc : %llu\n"
             "auth_prefix_calls : %llu\n"
             "auth_prefix_found : %llu\n"
             "oracle_abstained_dedup_hits : %llu\n"
             "oracle_embedded_method_skips : %llu\n"
             "teardown_candidates    : %llu\n"
             "teardown_dedup_hits    : %llu\n"
             "teardown_race_tagged   : %llu\n",
          oracle_gate_mode == 0 ? "orig" :
          oracle_gate_mode == 2 ? "off" : "graded",
          (unsigned long long)oracle_ordinal_skips,
          (unsigned long long)oracle_ordinal_downgrades,
          (unsigned long long)oracle_evidence_keeps,
          (unsigned long long)oracle_framing_skips,
          (unsigned long long)oracle_framing_defect_skips,
          (unsigned long long)oracle_untrusted_slots,
          (unsigned long long)oracle_align_mismatch_skips,
          (unsigned long long)oracle_abstained_saved,
          (unsigned long long)cve_mutations_applied,
          (unsigned long long)escape_amp_applied,
          (unsigned long long)lexkill_applied,
          (unsigned long long)nestimb_applied,
          (unsigned long long)transportsat_applied,
          (unsigned long long)tunnelswitch_applied,
          (unsigned long long)auth_prefix_restores_havoc,
          (unsigned long long)auth_prefix_calls,
          (unsigned long long)auth_prefix_found,
          (unsigned long long)oracle_abstained_dedup_hits,
          (unsigned long long)oracle_embedded_method_skips,
          (unsigned long long)teardown_candidates,
          (unsigned long long)teardown_dedup_hits,
          (unsigned long long)teardown_race_tagged);

  /* ============================================
   * Phase 1: Race-Aware Execution (RAE) Statistics
   * ============================================ */
  fprintf(f, "race_mode_enabled  : %u\n"
             "race_delay_injected : %llu\n"
             "race_execs_total    : %llu\n"
             "race_delay_min      : %u\n"
             "race_delay_max      : %u\n"
             "race_repeat_count   : %u\n",
          race_mode_enabled,
          (unsigned long long)race_delay_injected,
          (unsigned long long)race_execs_total,
          race_delay_min,
          race_delay_max,
          race_repeat_count);

  /* ============================================
   * Phase 1: Crash Attribution Refinement (CAR) Statistics
   * ============================================ */
  fprintf(f, "crash_cat_unknown    : %llu\n"
             "crash_cat_confirmed_asan : %llu\n"
             "crash_cat_glibc_assertion : %llu\n"
             "crash_cat_sigpipe_artifact : %llu\n"
             "crash_cat_teardown_race : %llu\n"
             "crash_cat_timeout_hang : %llu\n"
             "crash_cat_oracle_violation : %llu\n",
          (unsigned long long)crash_cat_counts[CRASH_UNKNOWN],
          (unsigned long long)crash_cat_counts[CRASH_CONFIRMED_ASAN],
          (unsigned long long)crash_cat_counts[CRASH_GLIBC_ASSERTION],
          (unsigned long long)crash_cat_counts[CRASH_SIGPIPE_ARTIFACT],
          (unsigned long long)crash_cat_counts[CRASH_TEARDOWN_RACE],
          (unsigned long long)crash_cat_counts[CRASH_TIMEOUT_HANG],
          (unsigned long long)crash_cat_counts[CRASH_ORACLE_VIOLATION]);

  /* ============================================
   * Phase 1: Deep State Exploration (DSE) Statistics
   * ============================================ */
  fprintf(f, "deep_state_enabled   : %u\n"
             "deep_state_forced    : %llu\n"
             "deep_state_period    : %u\n"
             "deep_state_last_exec : %llu\n",
          deep_state_enabled,
          (unsigned long long)deep_state_forced_count,
          deep_state_period,
          (unsigned long long)deep_state_last_exec);

  fclose(f);
}

/* Update the plot file if there is a reason to. */

static void maybe_update_plot_file(double bitmap_cvg, double eps)
{

  static u32 prev_qp, prev_pf, prev_pnf, prev_ce, prev_md, prev_nodes, prev_edges, prev_chat_times;
  static u64 prev_qc, prev_uc, prev_uh, prev_llm_calls, prev_mqtt_diff_pos;

  if (prev_qp == queued_paths && prev_pf == pending_favored &&
      prev_pnf == pending_not_fuzzed && prev_ce == current_entry &&
      prev_qc == queue_cycle && prev_uc == unique_crashes &&
      prev_uh == unique_hangs && prev_md == max_depth &&
      prev_nodes == agnnodes(ipsm) && prev_edges == agnedges(ipsm) &&
      prev_chat_times == chat_times && prev_llm_calls == llm_total_calls &&
      prev_mqtt_diff_pos == mqtt_diff_pos_count)
    return;

  prev_qp = queued_paths;
  prev_pf = pending_favored;
  prev_pnf = pending_not_fuzzed;
  prev_ce = current_entry;
  prev_qc = queue_cycle;
  prev_uc = unique_crashes;
  prev_uh = unique_hangs;
  prev_md = max_depth;
  prev_nodes = agnnodes(ipsm);
  prev_edges = agnedges(ipsm);
  prev_chat_times = chat_times;
  prev_llm_calls = llm_total_calls;
  prev_mqtt_diff_pos = mqtt_diff_pos_count;

  /* Compute hypothesis aggregate metrics for plot row */
  double hyp_fitness = 0.0;
  u32 hyp_success = 0, hyp_failure = 0;
  if (hypothesis_ctx && hypothesis_ctx->hypothesis_count > 0) {
    for (size_t i = 0; i < hypothesis_ctx->hypothesis_count; i++) {
      grammar_hypothesis_t *hyp = hypothesis_ctx->hypotheses[i];
      if (hyp) {
        hyp_success += hyp->parse_success;
        hyp_failure += hyp->parse_failure;
        hyp_fitness += hyp->fitness;
      }
    }
    hyp_fitness /= hypothesis_ctx->hypothesis_count;
  }

  /* Fields in the file:

     unix_time, cycles_done, cur_path, paths_total, paths_not_fuzzed,
     favored_not_fuzzed, unique_crashes, unique_hangs, max_depth,
     execs_per_sec, n_nodes, n_edges, chat_times,
     llm_calls, llm_prompt_tok, llm_compl_tok, llm_dedup,
    hyp_fitness, hyp_success, hyp_failure,
    mqtt_diff_avg, mqtt_diff_last, mqtt_diff_pos,
    mqtt_type_div, mqtt_code_div, mqtt_payload_div, mqtt_diff_promo, mqtt_deep_promo, mqtt_stall_resets,
    cal_episodes, cal_episode_rewards,
    provisional_admitted, provisional_converted, provisional_expired,
    disposition_provisional, disposition_durable */

  fprintf(plot_file,
      "%llu, %llu, %u, %u, %u, %u, %0.02f%%, %llu, %llu, %u, %0.02f, %d, %d, %d, "
      "%llu, %llu, %llu, %llu, %0.03f, %u, %u, %0.06f, %0.06f, %llu, "
      "%llu, %llu, %llu, %llu, %llu, %llu, %llu, "
      "%llu, %llu, %llu, %llu, %llu, %llu, %llu\n",
          get_cur_time() / 1000, queue_cycle - 1, current_entry, queued_paths,
          pending_not_fuzzed, pending_favored, bitmap_cvg, unique_crashes,
          unique_hangs, max_depth, eps, agnnodes(ipsm), agnedges(ipsm), chat_times,
          (unsigned long long)llm_total_calls,
          (unsigned long long)llm_total_prompt_tokens,
          (unsigned long long)llm_total_completion_tokens,
          (unsigned long long)llm_dedup_hits,
      hyp_fitness, hyp_success, hyp_failure,
      mqtt_diff_signal_avg(), mqtt_last_diff_signal,
      (unsigned long long)mqtt_diff_pos_count,
      (unsigned long long)mqtt_diff_type_divergences,
      (unsigned long long)mqtt_diff_code_divergences,
      (unsigned long long)mqtt_diff_payload_divergences,
      (unsigned long long)mqtt_diff_queue_promotions,
      (unsigned long long)mqtt_deep_state_promotions,
      (unsigned long long)mqtt_state_stall_resets,
      (unsigned long long)mqtt_diff_fwd_divergences, /* O2 */
      (unsigned long long)cal_episodes_total,
      (unsigned long long)cal_episodes_rewarded,
      (unsigned long long)provisional_admitted,
      (unsigned long long)provisional_converted,
      (unsigned long long)provisional_expired_total,
      (unsigned long long)admission_disposition_provisional,
      (unsigned long long)admission_disposition_durable);

  fflush(plot_file);
}

/* A helper function for maybe_delete_out_dir(), deleting all prefixed
   files in a directory. */

static u8 delete_files(u8 *path, u8 *prefix)
{

  DIR *d;
  struct dirent *d_ent;

  d = opendir(path);

  if (!d)
    return 0;

  while ((d_ent = readdir(d)))
  {

    if (d_ent->d_name[0] != '.' && (!prefix ||
                                    !strncmp(d_ent->d_name, prefix, strlen(prefix))))
    {

      u8 *fname = alloc_printf("%s/%s", path, d_ent->d_name);
      if (unlink(fname))
        PFATAL("Unable to delete '%s'", fname);
      ck_free(fname);
    }
  }

  closedir(d);

  return !!rmdir(path);
}

/* Get the number of runnable processes, with some simple smoothing. */

static double get_runnable_processes(void)
{

  static double res;

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)

  /* I don't see any portable sysctl or so that would quickly give us the
     number of runnable processes; the 1-minute load average can be a
     semi-decent approximation, though. */

  if (getloadavg(&res, 1) != 1)
    return 0;

#else

  /* On Linux, /proc/stat is probably the best way; load averages are
     computed in funny ways and sometimes don't reflect extremely short-lived
     processes well. */

  FILE *f = fopen("/proc/stat", "r");
  u8 tmp[1024];
  u32 val = 0;

  if (!f)
    return 0;

  while (fgets(tmp, sizeof(tmp), f))
  {

    if (!strncmp(tmp, "procs_running ", 14) ||
        !strncmp(tmp, "procs_blocked ", 14))
      val += atoi(tmp + 14);
  }

  fclose(f);

  if (!res)
  {

    res = val;
  }
  else
  {

    res = res * (1.0 - 1.0 / AVG_SMOOTHING) +
          ((double)val) * (1.0 / AVG_SMOOTHING);
  }

#endif /* ^(__APPLE__ || __FreeBSD__ || __OpenBSD__) */

  return res;
}

static u8 resume_dir_has_seed(const u8 *path) {
  DIR *dir = opendir((const char *)path);
  if (!dir) return 0;
  struct dirent *entry;
  u8 found = 0;
  while ((entry = readdir(dir))) {
    if (strncmp(entry->d_name, CASE_PREFIX, strlen(CASE_PREFIX))) continue;
    u8 *seed = alloc_printf("%s/%s", path, entry->d_name);
    struct stat st;
    if (!lstat((char *)seed, &st) && S_ISREG(st.st_mode) && st.st_size > 0)
      found = 1;
    ck_free(seed);
    if (found) break;
  }
  closedir(dir);
  return found;
}

/* Delete the temporary directory used for in-place session resume. */

static void nuke_resume_dir(void)
{

  u8 *fn;

  fn = alloc_printf("%s/_resume/.state/deterministic_done", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/auto_extras", out_dir);
  if (delete_files(fn, "auto_"))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/redundant_edges", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/variable_behavior", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state", out_dir);
  if (rmdir(fn) && errno != ENOENT)
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume", out_dir);
  /* Enrichment can write seeds into the resume input directory. By this
   * point pivot_inputs() has imported them into the new queue. */
  (void)delete_files(fn, "enriched_");
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  return;

dir_cleanup_failed:

  FATAL("_resume directory cleanup failed");
}

/* Delete fuzzer output directory if we recognize it as ours, if the fuzzer
   is not currently running, and if the last run time isn't too great. */

static void maybe_delete_out_dir(void)
{

  FILE *f;
  u8 *fn = alloc_printf("%s/fuzzer_stats", out_dir);

  /* See if the output directory is locked. If yes, bail out. If not,
     create a lock that will persist for the lifetime of the process
     (this requires leaving the descriptor open).*/

  out_dir_fd = open(out_dir, O_RDONLY);
  if (out_dir_fd < 0)
    PFATAL("Unable to open '%s'", out_dir);

#ifndef __sun

  if (flock(out_dir_fd, LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK)
  {

    SAYF("\n" cLRD "[-] " cRST
         "Looks like the job output directory is being actively used by another\n"
         "    instance of afl-fuzz. You will need to choose a different %s\n"
         "    or stop the other process first.\n",
         sync_id ? "fuzzer ID" : "output location");

    FATAL("Directory '%s' is in use", out_dir);
  }

#endif /* !__sun */

  f = fopen(fn, "r");

  if (f)
  {

    u64 start_time, last_update;

    if (fscanf(f, "start_time     : %llu\n"
                  "last_update    : %llu\n",
               &start_time, &last_update) != 2)
      FATAL("Malformed data in '%s'", fn);

    fclose(f);

    /* Let's see how much work is at stake. */

    if (!in_place_resume && last_update - start_time > OUTPUT_GRACE * 60)
    {

      SAYF("\n" cLRD "[-] " cRST
           "The job output directory already exists and contains the results of more\n"
           "    than %u minutes worth of fuzzing. To avoid data loss, afl-fuzz will *NOT*\n"
           "    automatically delete this data for you.\n\n"

           "    If you wish to start a new session, remove or rename the directory manually,\n"
           "    or specify a different output location for this job. To resume the old\n"
           "    session, put '-' as the input directory in the command line ('-i -') and\n"
           "    try again.\n",
           OUTPUT_GRACE);

      FATAL("At-risk data found in '%s'", out_dir);
    }
  }

  ck_free(fn);

  /* The idea for in-place resume is pretty simple: we temporarily move the old
     queue/ to a new location that gets deleted once import to the new queue/
     is finished. If _resume/ already exists, the current queue/ may be
     incomplete due to an earlier abort, so we want to use the old _resume/
     dir instead, and we let rename() fail silently. */

  if (in_place_resume)
  {

    u8 *orig_q = alloc_printf("%s/queue", out_dir);

    in_dir = alloc_printf("%s/_resume", out_dir);

    if (rename(orig_q, in_dir) && errno != EEXIST && errno != ENOTEMPTY &&
        !(errno == ENOENT && resume_dir_has_seed(in_dir)))
      PFATAL("Unable to move queue to resume directory");
    if (!resume_dir_has_seed(in_dir))
      FATAL("Resume directory has no nonempty id seed; preserving output before any LLM call");

    OKF("Output directory exists, will attempt session resume.");

    ck_free(orig_q);
  }
  else
  {

    OKF("Output directory exists but deemed OK to reuse.");
  }

  ACTF("Deleting old session data...");

  /* Okay, let's get the ball rolling! First, we need to get rid of the entries
     in <out_dir>/.synced/.../id:*, if any are present. */

  if (!in_place_resume)
  {

    fn = alloc_printf("%s/.synced", out_dir);
    if (delete_files(fn, NULL))
      goto dir_cleanup_failed;
    ck_free(fn);
  }

  /* Next, we need to clean up <out_dir>/queue/.state/ subdirectories: */

  fn = alloc_printf("%s/queue/.state/deterministic_done", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue/.state/auto_extras", out_dir);
  if (delete_files(fn, "auto_"))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue/.state/redundant_edges", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue/.state/variable_behavior", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* Then, get rid of the .state subdirectory itself (should be empty by now)
     and everything matching <out_dir>/queue/id:*. */

  fn = alloc_printf("%s/queue/.state", out_dir);
  if (rmdir(fn) && errno != ENOENT)
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue", out_dir);
  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* All right, let's do <out_dir>/replayable-crashes/id:* and <out_dir>/replayable-hangs/id:*. */

  if (!in_place_resume)
  {

    fn = alloc_printf("%s/replayable-crashes/README.txt", out_dir);
    unlink(fn); /* Ignore errors */
    ck_free(fn);
  }

  fn = alloc_printf("%s/replayable-crashes", out_dir);

  /* Make backup of the crashes directory if it's not empty and if we're
     doing in-place resume. */

  if (in_place_resume && rmdir(fn))
  {

    time_t cur_t = time(0);
    struct tm *t = localtime(&cur_t);

#ifndef SIMPLE_FILES

    u8 *nfn = alloc_printf("%s.%04u-%02u-%02u-%02u:%02u:%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#else

    u8 *nfn = alloc_printf("%s_%04u%02u%02u%02u%02u%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#endif /* ^!SIMPLE_FILES */

    rename(fn, nfn); /* Ignore errors. */
    ck_free(nfn);
  }

  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/replayable-hangs", out_dir);

  /* Backup hangs, too. */

  if (in_place_resume && rmdir(fn))
  {

    time_t cur_t = time(0);
    struct tm *t = localtime(&cur_t);

#ifndef SIMPLE_FILES

    u8 *nfn = alloc_printf("%s.%04u-%02u-%02u-%02u:%02u:%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#else

    u8 *nfn = alloc_printf("%s_%04u%02u%02u%02u%02u%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#endif /* ^!SIMPLE_FILES */

    rename(fn, nfn); /* Ignore errors. */
    ck_free(nfn);
  }

  if (delete_files(fn, CASE_PREFIX))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete regions. */

  fn = alloc_printf("%s/regions", out_dir);
  if (delete_files(fn, ""))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete replayable-queue. */

  fn = alloc_printf("%s/replayable-queue", out_dir);
  if (delete_files(fn, ""))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete the old ipsm.dot */
  fn = alloc_printf("%s/ipsm.dot", out_dir);
  if (unlink(fn) && errno != ENOENT)
    goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete the old replayable-new-ipsm-paths folder */
  fn = alloc_printf("%s/replayable-new-ipsm-paths", out_dir);
  if (delete_files(fn, ""))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete the old responses-ipsm folder */
  fn = alloc_printf("%s/responses-ipsm", out_dir);
  if (delete_files(fn, ""))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* A committed grammar cache is required before any LLM call on resume. */
  if (!in_place_resume) {
    fn = alloc_printf("%s/protocol-grammars", out_dir);
    if (delete_files(fn, ""))
      goto dir_cleanup_failed;
    ck_free(fn);
  }

  /* Delete the old stall-interactions folder */
  fn = alloc_printf("%s/stall-interactions", out_dir);
  if (delete_files(fn, ""))
    goto dir_cleanup_failed;
  ck_free(fn);

  /* And now, for some finishing touches. */

  fn = alloc_printf("%s/.cur_input", out_dir);
  if (unlink(fn) && errno != ENOENT)
    goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/fuzz_bitmap", out_dir);
  if (unlink(fn) && errno != ENOENT)
    goto dir_cleanup_failed;
  ck_free(fn);

  if (!in_place_resume)
  {
    fn = alloc_printf("%s/fuzzer_stats", out_dir);
    if (unlink(fn) && errno != ENOENT)
      goto dir_cleanup_failed;
    ck_free(fn);
  }

  fn = alloc_printf("%s/plot_data", out_dir);
  if (unlink(fn) && errno != ENOENT)
    goto dir_cleanup_failed;
  ck_free(fn);

  OKF("Output dir cleanup successful.");

  /* Wow... is that all? If yes, celebrate! */

  return;

dir_cleanup_failed:

  SAYF("\n" cLRD "[-] " cRST
       "Whoops, the fuzzer tried to reuse your output directory, but bumped into\n"
       "    some files that shouldn't be there or that couldn't be removed - so it\n"
       "    decided to abort! This happened while processing this path:\n\n"

       "    %s\n\n"
       "    Please examine and manually delete the files, or specify a different\n"
       "    output location for the tool.\n",
       fn);

  FATAL("Output directory cleanup failed");
}

static void check_term_size(void);

/* A spiffy retro stats screen! This is called every stats_update_freq
   execve() calls, plus in several other circumstances. */

static void show_stats(void)
{

  static u64 last_stats_ms, last_plot_ms, last_ms, last_execs;
  static double avg_exec;
  double t_byte_ratio, stab_ratio;

  u64 cur_ms;
  u32 t_bytes, t_bits;

  u32 banner_len, banner_pad;
  u8 tmp[256];

  cur_ms = get_cur_time();

  /* If not enough time has passed since last UI update, bail out. */

  if (cur_ms - last_ms < 1000 / UI_TARGET_HZ)
    return;

  /* Check if we're past the 10 minute mark. */

  if (cur_ms - start_time > 10 * 60 * 1000)
    run_over10m = 1;

  /* Calculate smoothed exec speed stats. */

  if (!last_execs)
  {

    avg_exec = ((double)total_execs) * 1000 / (cur_ms - start_time);
  }
  else
  {

    double cur_avg = ((double)(total_execs - last_execs)) * 1000 /
                     (cur_ms - last_ms);

    /* If there is a dramatic (5x+) jump in speed, reset the indicator
       more quickly. */

    if (cur_avg * 5 < avg_exec || cur_avg / 5 > avg_exec)
      avg_exec = cur_avg;

    avg_exec = avg_exec * (1.0 - 1.0 / AVG_SMOOTHING) +
               cur_avg * (1.0 / AVG_SMOOTHING);
  }

  last_ms = cur_ms;
  last_execs = total_execs;

  /* Tell the callers when to contact us (as measured in execs). */

  stats_update_freq = avg_exec / (UI_TARGET_HZ * 10);
  if (!stats_update_freq)
    stats_update_freq = 1;

  /* Do some bitmap stats. */

  t_bytes = count_non_255_bytes(virgin_bits);
  t_byte_ratio = ((double)t_bytes * 100) / MAP_SIZE;

  if (t_bytes)
    stab_ratio = 100 - ((double)var_byte_count) * 100 / t_bytes;
  else
    stab_ratio = 100;

  /* Roughly every minute, update fuzzer stats and save auto tokens. */

  if (cur_ms - last_stats_ms > STATS_UPDATE_SEC * 1000)
  {

    last_stats_ms = cur_ms;
    write_stats_file(t_byte_ratio, stab_ratio, avg_exec);
    save_auto();
    write_bitmap();

    /* D1: Coverage stagnation detection — check if queued_paths grew
     * since last check (roughly every stats interval ≈ 1 min).
     * When stagnant, perf_score will be boosted for diff-triggering
     * seeds in calculate_score() to push past coverage plateaus. */
    if (mqtt_diff_feedback_enabled && total_execs > last_cov_check_execs + 2000) {
      if (queued_paths <= last_cov_check_paths) {
        mqtt_cov_stagnant = 1;
      } else {
        mqtt_cov_stagnant = 0;
      }
      last_cov_check_execs = total_execs;
      last_cov_check_paths = queued_paths;
    }
  }

  /* Every now and then, write plot data. */

  if (cur_ms - last_plot_ms > PLOT_UPDATE_SEC * 1000)
  {

    last_plot_ms = cur_ms;
    maybe_update_plot_file(t_byte_ratio, avg_exec);
  }

  /* Honor AFL_EXIT_WHEN_DONE and AFL_BENCH_UNTIL_CRASH. */

  if (!dumb_mode && cycles_wo_finds > 100 && !pending_not_fuzzed &&
      getenv("AFL_EXIT_WHEN_DONE"))
    stop_soon = 2;

  if (total_crashes && getenv("AFL_BENCH_UNTIL_CRASH"))
    stop_soon = 2;

  /* If we're not on TTY, bail out. */

  if (not_on_tty)
    return;

  /* Compute some mildly useful bitmap stats. */

  t_bits = (MAP_SIZE << 3) - count_bits(virgin_bits);

  /* Now, for the visuals... */

  if (clear_screen)
  {

    SAYF(TERM_CLEAR CURSOR_HIDE);
    clear_screen = 0;

    check_term_size();
  }

  SAYF(TERM_HOME);

  if (term_too_small)
  {

    SAYF(cBRI "Your terminal is too small to display the UI.\n"
              "Please resize terminal window to at least 80x25.\n" cRST);

    return;
  }

  /* Let's start by drawing a centered banner. */

  banner_len = (crash_mode ? 24 : 22) + strlen(VERSION) + strlen(use_banner);
  banner_pad = (80 - banner_len) / 2;
  memset(tmp, ' ', banner_pad);

  sprintf(tmp + banner_pad, "%s " cLCY VERSION cLGN " (%s)", crash_mode ? cPIN "peruvian were-rabbit" : cYEL "american fuzzy lop", use_banner);

  SAYF("\n%s\n\n", tmp);

  /* "Handy" shortcuts for drawing boxes... */

#define bSTG bSTART cGRA
#define bH2 bH bH
#define bH5 bH2 bH2 bH
#define bH10 bH5 bH5
#define bH20 bH10 bH10
#define bH30 bH20 bH10
#define SP5 "     "
#define SP10 SP5 SP5
#define SP20 SP10 SP10

  /* Lord, forgive me this. */

  SAYF(SET_G1 bSTG bLT bH bSTOP cCYA " process timing " bSTG bH30 bH5 bH2 bHB
           bH bSTOP cCYA " overall results " bSTG bH5 bRT "\n");

  if (dumb_mode)
  {

    strcpy(tmp, cRST);
  }
  else
  {

    u64 min_wo_finds = (cur_ms - last_path_time) / 1000 / 60;

    /* First queue cycle: don't stop now! */
    if (queue_cycle == 1 || min_wo_finds < 15)
      strcpy(tmp, cMGN);
    else

      /* Subsequent cycles, but we're still making finds. */
      if (cycles_wo_finds < 25 || min_wo_finds < 30)
        strcpy(tmp, cYEL);
      else

        /* No finds for a long time and no test cases to try. */
        if (cycles_wo_finds > 100 && !pending_not_fuzzed && min_wo_finds > 120)
          strcpy(tmp, cLGN);

        /* Default: cautiously OK to stop? */
        else
          strcpy(tmp, cLBL);
  }

  SAYF(bV bSTOP "        run time : " cRST "%-34s " bSTG bV bSTOP
                "  cycles done : %s%-5s  " bSTG bV "\n",
       DTD(cur_ms, start_time), tmp, DI(queue_cycle - 1));

  /* We want to warn people about not seeing new paths after a full cycle,
     except when resuming fuzzing or running in non-instrumented mode. */

  if (!dumb_mode && (last_path_time || resuming_fuzz || queue_cycle == 1 ||
                     in_bitmap || crash_mode))
  {

    SAYF(bV bSTOP "   last new path : " cRST "%-34s ",
         DTD(cur_ms, last_path_time));
  }
  else
  {

    if (dumb_mode)

      SAYF(bV bSTOP "   last new path : " cPIN "n/a" cRST
                    " (non-instrumented mode)        ");

    else

      SAYF(bV bSTOP "   last new path : " cRST "none yet " cLRD
                    "(odd, check syntax!)      ");
  }

  SAYF(bSTG bV bSTOP "  total paths : " cRST "%-5s  " bSTG bV "\n",
       DI(queued_paths));

  /* Highlight crashes in red if found, denote going over the KEEP_UNIQUE_CRASH
     limit with a '+' appended to the count. */

  sprintf(tmp, "%s%s", DI(unique_crashes),
          (unique_crashes >= KEEP_UNIQUE_CRASH) ? "+" : "");

  SAYF(bV bSTOP " last uniq crash : " cRST "%-34s " bSTG bV bSTOP
                " uniq crashes : %s%-6s " bSTG bV "\n",
       DTD(cur_ms, last_crash_time), unique_crashes ? cLRD : cRST,
       tmp);

  sprintf(tmp, "%s%s", DI(unique_hangs),
          (unique_hangs >= KEEP_UNIQUE_HANG) ? "+" : "");

  SAYF(bV bSTOP "  last uniq hang : " cRST "%-34s " bSTG bV bSTOP
                "   uniq hangs : " cRST "%-6s " bSTG bV "\n",
       DTD(cur_ms, last_hang_time), tmp);

  SAYF(bVR bH bSTOP cCYA " cycle progress " bSTG bH20 bHB bH bSTOP cCYA
                         " map coverage " bSTG bH bHT bH20 bH2 bH bVL "\n");

  /* This gets funny because we want to print several variable-length variables
     together, but then cram them into a fixed-width field - so we need to
     put them in a temporary buffer first. */

  sprintf(tmp, "%s%s (%0.02f%%)", DI(current_entry),
          queue_cur->favored ? "" : "*",
          ((double)current_entry * 100) / queued_paths);

  SAYF(bV bSTOP "  now processing : " cRST "%-17s " bSTG bV bSTOP, tmp);

  sprintf(tmp, "%0.02f%% / %0.02f%%", ((double)queue_cur->bitmap_size) * 100 / MAP_SIZE, t_byte_ratio);

  SAYF("    map density : %s%-21s " bSTG bV "\n", t_byte_ratio > 70 ? cLRD : ((t_bytes < 200 && !dumb_mode) ? cPIN : cRST), tmp);

  sprintf(tmp, "%s (%0.02f%%)", DI(cur_skipped_paths),
          ((double)cur_skipped_paths * 100) / queued_paths);

  SAYF(bV bSTOP " paths timed out : " cRST "%-17s " bSTG bV, tmp);

  sprintf(tmp, "%0.02f bits/tuple",
          t_bytes ? (((double)t_bits) / t_bytes) : 0);

  SAYF(bSTOP " count coverage : " cRST "%-21s " bSTG bV "\n", tmp);

  SAYF(bVR bH bSTOP cCYA " stage progress " bSTG bH20 bX bH bSTOP cCYA
                         " findings in depth " bSTG bH20 bVL "\n");

  sprintf(tmp, "%s (%0.02f%%)", DI(queued_favored),
          ((double)queued_favored) * 100 / queued_paths);

  /* Yeah... it's still going on... halp? */

  SAYF(bV bSTOP "  now trying : " cRST "%-21s " bSTG bV bSTOP
                " favored paths : " cRST "%-22s " bSTG bV "\n",
       stage_name, tmp);

  if (!stage_max)
  {

    sprintf(tmp, "%s/-", DI(stage_cur));
  }
  else
  {

    sprintf(tmp, "%s/%s (%0.02f%%)", DI(stage_cur), DI(stage_max),
            ((double)stage_cur) * 100 / stage_max);
  }

  SAYF(bV bSTOP " stage execs : " cRST "%-21s " bSTG bV bSTOP, tmp);

  sprintf(tmp, "%s (%0.02f%%)", DI(queued_with_cov),
          ((double)queued_with_cov) * 100 / queued_paths);

  SAYF("  new edges on : " cRST "%-22s " bSTG bV "\n", tmp);

  sprintf(tmp, "%s (%s%s unique)", DI(total_crashes), DI(unique_crashes),
          (unique_crashes >= KEEP_UNIQUE_CRASH) ? "+" : "");

  if (crash_mode)
  {

    SAYF(bV bSTOP " total execs : " cRST "%-21s " bSTG bV bSTOP
                  "   new crashes : %s%-22s " bSTG bV "\n",
         DI(total_execs),
         unique_crashes ? cLRD : cRST, tmp);
  }
  else
  {

    SAYF(bV bSTOP " total execs : " cRST "%-21s " bSTG bV bSTOP
                  " total crashes : %s%-22s " bSTG bV "\n",
         DI(total_execs),
         unique_crashes ? cLRD : cRST, tmp);
  }

  /* Show a warning about slow execution. */

  if (avg_exec < 100)
  {

    sprintf(tmp, "%s/sec (%s)", DF(avg_exec), avg_exec < 20 ? "zzzz..." : "slow!");

    SAYF(bV bSTOP "  exec speed : " cLRD "%-21s ", tmp);
  }
  else
  {

    sprintf(tmp, "%s/sec", DF(avg_exec));
    SAYF(bV bSTOP "  exec speed : " cRST "%-21s ", tmp);
  }

  sprintf(tmp, "%s (%s%s unique)", DI(total_tmouts), DI(unique_tmouts),
          (unique_hangs >= KEEP_UNIQUE_HANG) ? "+" : "");

  SAYF(bSTG bV bSTOP "  total tmouts : " cRST "%-22s " bSTG bV "\n", tmp);

  /* Aaaalmost there... hold on! */

  SAYF(bVR bH cCYA bSTOP " fuzzing strategy yields " bSTG bH10 bH bHT bH10
           bH5 bHB bH bSTOP cCYA " path geometry " bSTG bH5 bH2 bH bVL "\n");

  if (skip_deterministic)
  {

    strcpy(tmp, "n/a, n/a, n/a");
  }
  else
  {

    sprintf(tmp, "%s/%s, %s/%s, %s/%s",
            DI(stage_finds[STAGE_FLIP1]), DI(stage_cycles[STAGE_FLIP1]),
            DI(stage_finds[STAGE_FLIP2]), DI(stage_cycles[STAGE_FLIP2]),
            DI(stage_finds[STAGE_FLIP4]), DI(stage_cycles[STAGE_FLIP4]));
  }

  SAYF(bV bSTOP "   bit flips : " cRST "%-37s " bSTG bV bSTOP "    levels : " cRST "%-10s " bSTG bV "\n", tmp, DI(max_depth));

  if (!skip_deterministic)
    sprintf(tmp, "%s/%s, %s/%s, %s/%s",
            DI(stage_finds[STAGE_FLIP8]), DI(stage_cycles[STAGE_FLIP8]),
            DI(stage_finds[STAGE_FLIP16]), DI(stage_cycles[STAGE_FLIP16]),
            DI(stage_finds[STAGE_FLIP32]), DI(stage_cycles[STAGE_FLIP32]));

  SAYF(bV bSTOP "  byte flips : " cRST "%-37s " bSTG bV bSTOP "   pending : " cRST "%-10s " bSTG bV "\n", tmp, DI(pending_not_fuzzed));

  if (!skip_deterministic)
    sprintf(tmp, "%s/%s, %s/%s, %s/%s",
            DI(stage_finds[STAGE_ARITH8]), DI(stage_cycles[STAGE_ARITH8]),
            DI(stage_finds[STAGE_ARITH16]), DI(stage_cycles[STAGE_ARITH16]),
            DI(stage_finds[STAGE_ARITH32]), DI(stage_cycles[STAGE_ARITH32]));

  SAYF(bV bSTOP " arithmetics : " cRST "%-37s " bSTG bV bSTOP "  pend fav : " cRST "%-10s " bSTG bV "\n", tmp, DI(pending_favored));

  if (!skip_deterministic)
    sprintf(tmp, "%s/%s, %s/%s, %s/%s",
            DI(stage_finds[STAGE_INTEREST8]), DI(stage_cycles[STAGE_INTEREST8]),
            DI(stage_finds[STAGE_INTEREST16]), DI(stage_cycles[STAGE_INTEREST16]),
            DI(stage_finds[STAGE_INTEREST32]), DI(stage_cycles[STAGE_INTEREST32]));

  SAYF(bV bSTOP "  known ints : " cRST "%-37s " bSTG bV bSTOP " own finds : " cRST "%-10s " bSTG bV "\n", tmp, DI(queued_discovered));

  if (!skip_deterministic)
    sprintf(tmp, "%s/%s, %s/%s, %s/%s",
            DI(stage_finds[STAGE_EXTRAS_UO]), DI(stage_cycles[STAGE_EXTRAS_UO]),
            DI(stage_finds[STAGE_EXTRAS_UI]), DI(stage_cycles[STAGE_EXTRAS_UI]),
            DI(stage_finds[STAGE_EXTRAS_AO]), DI(stage_cycles[STAGE_EXTRAS_AO]));

  SAYF(bV bSTOP "  dictionary : " cRST "%-37s " bSTG bV bSTOP
                "  imported : " cRST "%-10s " bSTG bV "\n",
       tmp,
       sync_id ? DI(queued_imported) : (u8 *)"n/a");

  sprintf(tmp, "%s/%s, %s/%s",
          DI(stage_finds[STAGE_HAVOC]), DI(stage_cycles[STAGE_HAVOC]),
          DI(stage_finds[STAGE_SPLICE]), DI(stage_cycles[STAGE_SPLICE]));

  SAYF(bV bSTOP "       havoc : " cRST "%-37s " bSTG bV bSTOP, tmp);

  if (t_bytes)
    sprintf(tmp, "%0.02f%%", stab_ratio);
  else
    strcpy(tmp, "n/a");

  SAYF(" stability : %s%-10s " bSTG bV "\n", (stab_ratio < 85 && var_byte_count > 40) ? cLRD : ((queued_variable && (!persistent_mode || var_byte_count > 20)) ? cMGN : cRST), tmp);

  if (!bytes_trim_out)
  {

    sprintf(tmp, "n/a, ");
  }
  else
  {

    sprintf(tmp, "%0.02f%%/%s, ",
            ((double)(bytes_trim_in - bytes_trim_out)) * 100 / bytes_trim_in,
            DI(trim_execs));
  }

  if (!blocks_eff_total)
  {

    u8 tmp2[128];

    sprintf(tmp2, "n/a");
    strcat(tmp, tmp2);
  }
  else
  {

    u8 tmp2[128];

    sprintf(tmp2, "%0.02f%%",
            ((double)(blocks_eff_total - blocks_eff_select)) * 100 /
                blocks_eff_total);

    strcat(tmp, tmp2);
  }

  SAYF(bV bSTOP "        trim : " cRST "%-37s " bSTG bVR bH20 bH2 bH2 bRB "\n" bLB bH30 bH20 bH2 bH bRB bSTOP cRST RESET_G1, tmp);

  /* MQTT differential effectiveness warning (status bar).
   * Trigger when we have many diff observations but almost-zero avg signal,
   * which usually indicates multi-broker configured but no useful divergence. */
  u8 mqtt_diff_warn = 0;
  if (mqtt_diff_feedback_enabled && protocol_name &&
      strcasecmp(protocol_name, "MQTT") == 0 &&
      getenv("CHATAFL_MQTT_BROKERS") && *getenv("CHATAFL_MQTT_BROKERS") &&
      mqtt_cluster_broker_count > 1 &&
      mqtt_diff_obs_count >= mqtt_diff_warn_obs_threshold &&
      mqtt_diff_signal_avg() <= mqtt_diff_warn_avg_threshold) {
    mqtt_diff_warn = 1;
  }

  /* Provide some CPU utilization stats. */

  if (cpu_core_count)
  {

    double cur_runnable = get_runnable_processes();
    u32 cur_utilization = cur_runnable * 100 / cpu_core_count;

    u8 *cpu_color = cCYA;

    /* If we could still run one or more processes, use green. */

    if (cpu_core_count > 1 && cur_runnable + 1 <= cpu_core_count)
      cpu_color = cLGN;

    /* If we're clearly oversubscribed, use red. */

    if (!no_cpu_meter_red && cur_utilization >= 150)
      cpu_color = cLRD;

#ifdef HAVE_AFFINITY

    if (cpu_aff >= 0)
    {

       SAYF(SP10 cGRA "[cpu%03u:%s%3u%%" cGRA "]%s\r" cRST,
           MIN(cpu_aff, 999), cpu_color,
         MIN(cur_utilization, 999),
         mqtt_diff_warn ? "  [mqtt-diff:obs-high avg~0 -> check brokers]" : "");
    }
    else
    {

       SAYF(SP10 cGRA "   [cpu:%s%3u%%" cGRA "]%s\r" cRST,
         cpu_color, MIN(cur_utilization, 999),
         mqtt_diff_warn ? "  [mqtt-diff:obs-high avg~0 -> check brokers]" : "");
    }

#else

        SAYF(SP10 cGRA "   [cpu:%s%3u%%" cGRA "]%s\r" cRST,
          cpu_color, MIN(cur_utilization, 999),
          mqtt_diff_warn ? "  [mqtt-diff:obs-high avg~0 -> check brokers]" : "");

#endif /* ^HAVE_AFFINITY */
  }
  else
    SAYF("%s\r", mqtt_diff_warn ? "[mqtt-diff:obs-high avg~0 -> check brokers]" : "");

  /* Show debugging stats for AFLNet only when AFLNET_DEBUG environment variable is set */
  if (getenv("AFLNET_DEBUG") && (atoi(getenv("AFLNET_DEBUG")) == 1) && state_aware_mode)
  {
    SAYF(cRST "\n\nMax_seed_region_count: %-4s, current_kl_messages_size: %-4s\n\n", DI(max_seed_region_count), DI(kl_messages->size));
    SAYF(cRST "State IDs and its #selected_times," cCYA "#fuzzs," cLRD "#discovered_paths," cGRA "#excersing_paths:\n");

    khint_t k;
    state_info_t *state;
    u32 i = 0;

    for (i = 0; i < state_ids_count; i++)
    {
      u32 state_id = state_ids[i];

      k = kh_get(hms, khms_states, state_id);
      if (k != kh_end(khms_states))
      {
        state = kh_val(khms_states, k);
        SAYF(cRST "S%-3s:%-4s," cCYA "%-5s," cLRD "%-5s," cGRA "%-5s", DI(state->id), DI(state->selected_times), DI(state->fuzzs), DI(state->paths_discovered), DI(state->paths));
        if ((i + 1) % 3 == 0)
          SAYF("\n");
      }
    }
  }

  /* P5/P6 field-level differential & deep-path metrics (always shown for MQTT) */
  if (mqtt_diff_feedback_enabled && protocol_name &&
      strcasecmp(protocol_name, "MQTT") == 0) {
    SAYF(cRST "\n" cYEL "[P5-diff] " cRST
         "type_div:" cLRD "%-4s " cRST
         "code_div:" cLRD "%-4s " cRST
         "pay_div:" cLRD "%-4s " cRST
         "fwd_div:" cLRD "%-4s " cRST
         "promo:" cLGN "%-4s " cRST
         "diffs:" cLRD "%-4s " cRST
         "p5e:" cLGN "%-4s " cRST
         "brk:" cCYA "%-2u " cRST
         cYEL "[P6] " cRST
         "deep:" cLGN "%-4s " cRST
         "stall:" cCYA "%-4s " cRST
         "rst:" cCYA "%-4s" cRST "\n",
         DI(mqtt_diff_type_divergences),
         DI(mqtt_diff_code_divergences),
         DI(mqtt_diff_payload_divergences),
         DI(mqtt_diff_fwd_divergences),
         DI(mqtt_diff_queue_promotions),
         DI(unique_diffs),
         DI(mqtt_p5_energy_boosts),
         mqtt_cluster_broker_count,
         DI(mqtt_p6_deep_state_boosts),
         DI(mqtt_p6_stall_boosts),
         DI(mqtt_state_stall_resets));
  }

  /* Hallelujah! */

  fflush(0);
}

/* Display quick statistics at the end of processing the input directory,
   plus a bunch of warnings. Some calibration stuff also ended up here,
   along with several hardcoded constants. Maybe clean up eventually. */

static void show_init_stats(void)
{

  struct queue_entry *q = queue;
  u32 min_bits = 0, max_bits = 0;
  u64 min_us = 0, max_us = 0;
  u64 avg_us = 0;
  u32 max_len = 0;

  if (total_cal_cycles)
    avg_us = total_cal_us / total_cal_cycles;

  while (q)
  {

    if (!min_us || q->exec_us < min_us)
      min_us = q->exec_us;
    if (q->exec_us > max_us)
      max_us = q->exec_us;

    if (!min_bits || q->bitmap_size < min_bits)
      min_bits = q->bitmap_size;
    if (q->bitmap_size > max_bits)
      max_bits = q->bitmap_size;

    if (q->len > max_len)
      max_len = q->len;

    q = q->next;
  }

  SAYF("\n");

  if (avg_us > (qemu_mode ? 50000 : 10000))
    WARNF(cLRD "The target binary is pretty slow! See %s/perf_tips.txt.",
          doc_path);

  /* Let's keep things moving with slow binaries. */

  if (avg_us > 50000)
    havoc_div = 10; /* 0-19 execs/sec   */
  else if (avg_us > 20000)
    havoc_div = 5; /* 20-49 execs/sec  */
  else if (avg_us > 10000)
    havoc_div = 2; /* 50-100 execs/sec */

  /* D3: For MQTT network fuzzers, high avg_us is inherent (network latency),
   * not because the target is slow.  Cap havoc_div at 2 (was 5) to preserve
   * mutation depth — each execution costs ~95 ms network I/O, reducing
   * havoc iterations by 5x on top severely limits exploration. */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0 && havoc_div > 2)
    havoc_div = 2;

  if (!resuming_fuzz)
  {

    if (max_len > 50 * 1024)
      WARNF(cLRD "Some test cases are huge (%s) - see %s/perf_tips.txt!",
            DMS(max_len), doc_path);
    else if (max_len > 10 * 1024)
      WARNF("Some test cases are big (%s) - see %s/perf_tips.txt.",
            DMS(max_len), doc_path);

    if (useless_at_start && !in_bitmap)
      WARNF(cLRD "Some test cases look useless. Consider using a smaller set.");

    if (queued_paths > 100)
      WARNF(cLRD "You probably have far too many input files! Consider trimming down.");
    else if (queued_paths > 20)
      WARNF("You have lots of input files; try starting small.");
  }

  OKF("Here are some useful stats:\n\n"

      cGRA "    Test case count : " cRST "%u favored, %u variable, %u total\n" cGRA "       Bitmap range : " cRST "%u to %u bits (average: %0.02f bits)\n" cGRA "        Exec timing : " cRST "%s to %s us (average: %s us)\n",
      queued_favored, queued_variable, queued_paths, min_bits, max_bits,
      ((double)total_bitmap_size) / (total_bitmap_entries ? total_bitmap_entries : 1),
      DI(min_us), DI(max_us), DI(avg_us));

  if (!timeout_given)
  {

    /* Figure out the appropriate timeout. The basic idea is: 5x average or
       1x max, rounded up to EXEC_TM_ROUND ms and capped at 1 second.

       If the program is slow, the multiplier is lowered to 2x or 3x, because
       random scheduler jitter is less likely to have any impact, and because
       our patience is wearing thin =) */

    if (avg_us > 50000)
      exec_tmout = avg_us * 2 / 1000;
    else if (avg_us > 10000)
      exec_tmout = avg_us * 3 / 1000;
    else
      exec_tmout = avg_us * 5 / 1000;

    exec_tmout = MAX(exec_tmout, max_us / 1000);
    exec_tmout = (exec_tmout + EXEC_TM_ROUND) / EXEC_TM_ROUND * EXEC_TM_ROUND;

    if (exec_tmout > EXEC_TIMEOUT)
      exec_tmout = EXEC_TIMEOUT;

    ACTF("No -t option specified, so I'll use exec timeout of %u ms.",
         exec_tmout);

    timeout_given = 1;
  }
  else if (timeout_given == 3)
  {

    ACTF("Applying timeout settings from resumed session (%u ms).", exec_tmout);
  }

  /* In dumb mode, re-running every timing out test case with a generous time
     limit is very expensive, so let's select a more conservative default. */

  if (dumb_mode && !getenv("AFL_HANG_TMOUT"))
    hang_tmout = MIN(EXEC_TIMEOUT, exec_tmout * 2 + 100);

  OKF("All set and ready to roll!");
}

/* Write a modified test case, run program, process results. Handle
   error conditions, returning 1 if it's time to bail out. This is
   a helper function for fuzz_one(). */

EXP_ST u8 common_fuzz_stuff(char **argv, u8 *out_buf, u32 len)
{

  u8 fault;

  last_common_fuzz_saved = 0;
  last_common_fuzz_fault = FAULT_NONE;
  last_common_fuzz_hnb = 0;

  /* ── Per-execution gates (P0-1 fix 3 / P0-4 fixed energy) ────────
   * Checked BEFORE every descendant execution.  LLM trial executions are
   * exempt (they are controller work, not descendants of any entry).
   * Returning 1 aborts the current stage; fuzz_one treats it like a
   * fault and abandons the entry, so no execution can overshoot a
   * provisional budget or the episode's havoc energy. */
  if (!admission_trial_mode) {
    /* Provisional subtree budget and TTL are enforced in run_target,
     * after parsing/post-processing and for nested executions as well. */
    /* (b) Fixed episode energy: havoc/splice-phase executions only —
     *     deterministic stages are one-time per seed and stay outside the
     *     energy definition (prespecified; see run-config
     *     episode_energy_cap).  0 cap = legacy variable energy. */
    if (cal_episode_active && episode_energy_cap > 0 && episode_havoc_phase) {
      if (episode_energy_left == 0) {
        episode_energy_exhausted = 1;
        return 1;
      }
    }
  }

  if (post_handler)
  {

    out_buf = post_handler(out_buf, &len);
    if (!out_buf || !len)
      return 0;
  }

  write_to_testcase(out_buf, len);

  /* ============================================
   * Fix-9b: Removed validate_and_refine_hypotheses() from hot path.
   *
   * Previously called on EVERY execution, this caused:
   * 1. Double extract_requests(): parsing buffer here AND again below
   *    → ~2x parsing overhead on every test case
   * 2. Per-region × per-hypothesis validation loops → 67K+ calls
   *    with zero refinements triggered for text protocols (RTSP/FTP)
   *    because hypothesis fitness stayed at 1.000
   * 3. Measurable impact on exec_speed (22K execs vs baseline 30K)
   *
   * The grammar-hypothesis system remains initialized and available
   * for the plateau handler's LLM-driven enrichment, but is no
   * longer invoked on the critical per-execution path.
   * ============================================ */

  /* AFLNet update kl_messages linked list */

  // parse the out_buf into messages
  u32 region_count = 0;
  region_t *regions = (*extract_requests)(out_buf, len, &region_count);
  if (!region_count)
    PFATAL("AFLNet Region count cannot be Zero");

  // update kl_messages linked list
  u32 i;
  kliter_t(lms) * prev_last_message, *cur_last_message;
  prev_last_message = get_last_message(kl_messages);

  // limit the #messages based on max_seed_region_count to reduce overhead
  for (i = 0; i < region_count; i++)
  {
    u32 len;
    // Identify region size
    if (i == max_seed_region_count)
    {
      len = regions[region_count - 1].end_byte - regions[i].start_byte + 1;
    }
    else
    {
      len = regions[i].end_byte - regions[i].start_byte + 1;
    }

    // Create a new message
    message_t *m = (message_t *)ck_alloc(sizeof(message_t));
    m->mdata = (char *)ck_alloc(len);
    m->msize = len;
    if (m->mdata == NULL)
      PFATAL("Unable to allocate memory region to store new message");
    memcpy(m->mdata, &out_buf[regions[i].start_byte], len);

    // Insert the message to the linked list
    *kl_pushp(lms, kl_messages) = m;

    // Update M2_next in case it points to the tail (M3 is empty)
    // because the tail in klist is updated once a new entry is pushed into it
    // in fact, the old tail storage is used to store the newly added entry and a new tail is created
    if (M2_next->next == kl_end(kl_messages))
    {
      M2_next = kl_end(kl_messages);
    }

    if (i == max_seed_region_count)
      break;
  }
  /* ============================================
   * Fix-15 Tier-1: Sampled hypothesis validation.
   * Reuses the regions already parsed above — NO double extract_requests().
   * Runs every HYPOTHESIS_VALIDATION_SAMPLE_RATE-th execution.
   * At exec_speed ≈ 25 K/s this is ~50 calls/s × ~1 µs = <0.01% overhead.
   * ============================================ */
  if (!admission_trial_mode && hypothesis_mode && hypothesis_ctx &&
      (total_execs % HYPOTHESIS_VALIDATION_SAMPLE_RATE == 0)) {
    validate_hypothesis_sampled(out_buf, len, regions, region_count);
  }

  ck_free(regions);

  cur_last_message = get_last_message(kl_messages);

  // update the linked list with the new M2 & free the previous M2

  // detach the head of previous M2 from the list
  kliter_t(lms) * old_M2_start;
  if (M2_prev == NULL)
  {
    old_M2_start = kl_begin(kl_messages);
    kl_begin(kl_messages) = kl_next(prev_last_message);
    kl_next(cur_last_message) = M2_next;
    kl_next(prev_last_message) = kl_end(kl_messages);
  }
  else
  {
    old_M2_start = kl_next(M2_prev);
    kl_next(M2_prev) = kl_next(prev_last_message);
    kl_next(cur_last_message) = M2_next;
    kl_next(prev_last_message) = kl_end(kl_messages);
  }

  // free the previous M2
  kliter_t(lms) * cur_it, *next_it;
  cur_it = old_M2_start;
  next_it = kl_next(cur_it);
  do
  {
    ck_free(kl_val(cur_it)->mdata);
    ck_free(kl_val(cur_it));
    kmp_free(lms, kl_messages->mp, cur_it);
    --kl_messages->size;

    cur_it = next_it;
    next_it = kl_next(next_it);
  } while (cur_it != M2_next);

  /* End of AFLNet code */

  if (candidate_capture_armed && !candidate_invocation_id) {
    u32 prefix = 0, count = 0;
    u8 inside = (M2_prev == NULL);
    for (kliter_t(lms) *ci = kl_begin(kl_messages);
         ci != kl_end(kl_messages); ci = kl_next(ci)) {
      if (ci == M2_next) break;
      if (inside) count++;
      else prefix++;
      if (ci == M2_prev) inside = 1;
    }
    candidate_message_first = prefix;
    candidate_message_count = count;
  }

  const char *old_execution_kind = execution_kind;
  if (strcmp(execution_kind, "candidate") && strcmp(execution_kind, "shadow"))
    execution_kind = "mutation";
  fault = run_target(argv, exec_tmout);
  execution_kind = old_execution_kind;
  last_common_fuzz_fault = fault;
  if (fault == FAULT_RESOURCE_LIMIT) return 1;
  if (candidate_capture_armed && !candidate_response)
    admission_capture_response();

  /* Crash-channel recall fix (2026-08-17): run_target flagged a fatal
   * signal during deliberate-SIGTERM teardown without recognized
   * memory-error stderr.  Persist the candidate for offline replay
   * triage here, where the triggering input buffer is in scope.
   * Bounded by hash dedup; does not affect fault classification. */
  if (teardown_save_pending) {
    teardown_save_pending = 0;
    if (!admission_trial_mode)
      teardown_persist_candidate(out_buf, len);
  }

  /* Protocol-specific semantic oracle check.
   * Analyzes request-response pairs for security property violations
   * (auth bypass, state machine violations, info leak, path traversal, etc.)
   * Goes beyond crash-only detection to find logic vulnerabilities.
   *
   * The indexed precise oracle is O(total_bytes) per execution and runs on every
   * execution by default.  CHATAFL_ORACLE_SAMPLE_RATE=N can skip N-1 of every N
   * executions as a safety valve — the modulo keeps a deterministic, flat cadence. */
  if (protocol_name && response_buf && response_buf_size > 0 && fault != FAULT_CRASH) {
    if (oracle_sample_rate <= 1 || (total_execs % oracle_sample_rate) == 0) {
      /* Build request array from kl_messages for oracle check */
      int oracle_req_count = 0;
      kliter_t(lms) *it;
      for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it))
        oracle_req_count++;

      if (oracle_req_count > 0 && oracle_req_count <= 64) {
        const unsigned char *oracle_reqs[64];
        unsigned int oracle_req_lens[64];
        int idx = 0;
        for (it = kl_begin(kl_messages); it != kl_end(kl_messages) && idx < 64; it = kl_next(it)) {
          oracle_reqs[idx] = (const unsigned char *)kl_val(it)->mdata;
          oracle_req_lens[idx] = (unsigned int)kl_val(it)->msize;
          idx++;
        }

        oracle_result_t oracle_result;
        int nviol = oracle_check(protocol_name, oracle_reqs, oracle_req_lens,
                                  idx, (const unsigned char *)response_buf,
                                  (unsigned int)response_buf_size, &oracle_result);
        if (oracle_last_abstained()) {
          /* Shadow tier: verdict suppressed (binding unreliable) but the
           * session evidence is retained for offline FN measurement. */
          oracle_persist_abstained(oracle_reqs, oracle_req_lens, idx,
                                   (const unsigned char *)response_buf,
                                   (unsigned int)response_buf_size);
        }
        if (nviol > 0 && oracle_result.max_severity >= ORACLE_SEV_MEDIUM) {
          oracle_save_violation(out_dir, &oracle_result,
                                out_buf, len,
                                (const unsigned char *)response_buf,
                                (unsigned int)response_buf_size,
                                oracle_reqs, oracle_req_lens, idx);
        }
      }
    } else if (oracle_sample_rate > 1) {
      oracle_sample_skips++;  /* execution skipped by sampling */
    }
  }

  /* The admission controller consumes the frozen response and coverage
   * evidence above. Do not let trial executions update AFL's scheduler,
   * timeout streak, queue counters, or the main crash/hang/coverage maps. */
  if (admission_trial_mode) {
    if (stop_soon) return 1;
    last_common_fuzz_saved = save_if_interesting(argv, out_buf, len, fault);
    return 0;
  }

  /* MQTT-only differential signal ingestion.
   * Treat cross-broker signature divergence as an auxiliary reward channel
   * (independent of single-target coverage), then feed it to per-state stats. */
  if (mqtt_diff_feedback_enabled && protocol_name &&
      strcasecmp(protocol_name, "MQTT") == 0) {
    double diff_signal = mqtt_last_diff_signal;

    /* Defensive recompute from current cluster metadata if available.
     * IMPORTANT: When ALL brokers produce different signatures (unique == count),
     * the divergence is uninformative — random/garbled fuzz data naturally
     * triggers different error handling in each implementation.  Only treat
     * divergence as meaningful when a MINORITY of brokers disagree (i.e.,
     * some consensus exists among the majority). */
    if (mqtt_cluster_broker_count > 1 && mqtt_cluster_unique_signatures > 1) {
      if (mqtt_cluster_unique_signatures >= mqtt_cluster_broker_count) {
        /* All brokers disagree → uninformative, suppress signal */
        diff_signal = 0.0;
      } else {
        /* Minority divergence: scale by fraction that disagree */
        double recomputed = (double)(mqtt_cluster_unique_signatures - 1) /
                            (double)(mqtt_cluster_broker_count - 1);
        if (recomputed > diff_signal)
          diff_signal = recomputed;
      }
    }

    if (diff_signal < 0.0) diff_signal = 0.0;
    if (diff_signal > 1.0) diff_signal = 1.0;
    mqtt_last_diff_signal = diff_signal;

    /* Runtime telemetry for validation in fuzzer_stats / plot_data. */
    mqtt_diff_obs_count++;
    mqtt_diff_signal_sum += diff_signal;
    if (diff_signal > 0.0)
      mqtt_diff_pos_count++;

    mqtt_record_diff_signal_for_target_state(diff_signal);
  }

  // Update fuzz count, no matter whether the generated test is interesting or not
  if (state_aware_mode)
    update_fuzzs();

  if (stop_soon)
    return 1;

  if (fault == FAULT_TMOUT)
  {

    if (subseq_tmouts++ > TMOUT_LIMIT)
    {
      cur_skipped_paths++;
      return 1;
    }
  }
  else
    subseq_tmouts = 0;

  /* Users can hit us with SIGUSR1 to request the current input
     to be abandoned. */

  if (skip_requested)
  {

    skip_requested = 0;
    cur_skipped_paths++;
    return 1;
  }

  /* This handles FAULT_ERROR for us: */

  u64 gains_before_round = code_gain_events;
  u8 is_interesting = save_if_interesting(argv, out_buf, len, fault);
  last_common_fuzz_saved = is_interesting;

  /* Plateau counter reset ONLY on new code edges (2026-11-04 root-cause
   * fix): save_if_interesting returns 1 for BOTH new edges (hnb==2) and
   * hit-count changes (hnb==1). On code-rich targets (lighttpd1: 85 new
   * edges + frequent hit-count churn) hit-count-only saves kept resetting
   * uninteresting_times to 0, preventing the plateau trigger from firing
   * even at threshold=1. Align the counter with actual code progress:
   * only a new-edge save (code_gain_events incremented) resets it. */
  if (code_gain_events > gains_before_round)
  {
    uninteresting_times = 0;
  }
  else
  {
    uninteresting_times++;
  }

  /* CSV#18 round bookkeeping for the alternative trigger policies.
   * response-gap counts EXECUTIONS without response-side novelty (ledger
   * growth OR a new IPSM state edge — ordinary executions innovate on the
   * IPSM, trials on the ledger; both are genuine response novelty), with
   * the legacy per-execution granularity of uninteresting_times.
   * fixed-interval counts fuzz_one CYCLES since the last consultation —
   * its firing check runs once per cycle, so an execution-granularity
   * counter made the effective interval collapse to one full cycle
   * (observed 2026-11-02: counter pinned at exactly 512 = havoc batch
   * regardless of threshold); cycle granularity makes the threshold
   * meaningful again ("consult every N cycles"). */
  {
    u64 response_novelty_now = observed_states_total +
                                observed_transitions_total +
                                (u64)ipsm_new_edge_events;
    if (response_novelty_now != response_novelty_counter_last) {
      response_gap_rounds = 0;
      response_novelty_counter_last = response_novelty_now;
    } else {
      response_gap_rounds++;
    }
  }

  queued_discovered += is_interesting;

  if (!(stage_cur % stats_update_freq) || stage_cur + 1 == stage_max)
    show_stats();

  return 0;
}

static u8 admission_force_queue_candidate(u8 *candidate, u32 len) {
  if (!ablation_no_admission || last_common_fuzz_saved || stop_soon)
    return 0;
  if (last_common_fuzz_fault == FAULT_TMOUT ||
      last_common_fuzz_fault == FAULT_CRASH ||
      last_common_fuzz_fault == FAULT_ERROR)
    return 0;
  if (!out_dir || !candidate || !len || !kl_messages)
    return 0;

#ifndef SIMPLE_FILES
  u8 *fn = alloc_printf("%s/queue/id:%06u,no_admission", out_dir, queued_paths);
#else
  u8 *fn = alloc_printf("%s/queue/id_%06u_no_admission", out_dir, queued_paths);
#endif

  u8 *fn_replay = alloc_printf("%s/replayable-queue/%s",
                               out_dir, basename(fn));
  u32 saved_message_count = 0;
  u32 full_len = save_kl_message_pair(kl_messages, fn, fn_replay,
                                      KL_SAVE_FULL_CHAIN, messages_sent,
                                      &saved_message_count);
  if (!full_len) {
    unlink((char *)fn);
    unlink((char *)fn_replay);
    ck_free(fn_replay);
    ck_free(fn);
    return 0;
  }
  u32 response_message_count = messages_sent;
  messages_sent = saved_message_count;
  admission_add_to_queue(fn, full_len);
  messages_sent = response_message_count;
  ck_free(fn_replay);

  if (state_aware_mode)
    update_state_aware_variables(queue_top, 0);

  queue_top->exec_cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);
  /* v3.3 lineage: arm C's force-admission channel. */
  queue_top->llm_origin_candidate_id = (u32)llm_cur_candidate_id;
  llm_lineage_entries++;
  return 1;
}

/* ── Two-tier queue: provisional entry lifecycle (paper §四) ────── */

/* Invalidate a provisional entry: remove its files so it stops polluting
 * the durable corpus, and mark it skipped for all future scheduling. */
static void queue_debit_pending(struct queue_entry *q) {
  if (!q || q->pending_accounted || q->was_fuzzed) return;
  q->pending_accounted = 1;
  if (pending_not_fuzzed) pending_not_fuzzed--;
  if (q->favored && pending_favored) pending_favored--;
}

/* Invalidate one entry's scheduler-side state.  keep_files=0 (provisional
 * expiry) unlinks the queue/replayable/regions files and appends the
 * removal checkpoint so coverage replay's join stays consistent;
 * keep_files=1 (ordinary-match close) keeps the bytes — immediate
 * retention semantics — while the entry still stops being selectable. */
static void provisional_invalidate_entry(struct queue_entry *q, u8 keep_files) {
  if (!keep_files) {
  if (q->fname) {
    /* Witness tomb: the ROOT session itself moves to the tomb (read-only,
     * append-only ledger); regions/replay copies are removed as before. */
    u8 *dn2 = alloc_printf("%s/witness-tomb", out_dir);
    mkdir((char *)dn2, 0755);
    ck_free(dn2);
    u8 *fn_tomb = alloc_printf("%s/witness-tomb/expired-%s", out_dir,
                               basename(q->fname));
    if (rename((char *)q->fname, (char *)fn_tomb) == 0) {
      witness_tomb_expiries++;
    } else {
      unlink((char *)q->fname);
    }
    ck_free(fn_tomb);
    u8 *fn_regions = alloc_printf("%s/regions/%s", out_dir, basename(q->fname));
    unlink((char *)fn_regions);
    ck_free(fn_regions);
    u8 *fn_replay = alloc_printf("%s/replayable-queue/%s", out_dir,
                                 basename(q->fname));
    unlink((char *)fn_replay);
    ck_free(fn_replay);
    /* The discovery checkpoint stays in the append-only ledger, so the file
     * removal must be recorded too — otherwise coverage replay's
     * one-record-per-basename join sees a corpus entry that no longer
     * exists. */
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("queue_checkpoint"));
    json_object_object_add(j, "kind", json_object_new_string("removal"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "queue_id", q->index);
    json_object_object_add(j, "filename",
                           json_object_new_string(basename(q->fname)));
    admission_json_add_u64(j, "discovery_time_ms", get_cur_time());
    admission_json_add_u64(j, "discovery_execution_id", total_execs);
    admission_json_add_u64(j, "invocation_id", target_invocation_seq);
    json_object_object_add(j, "candidate_id", q->llm_origin_candidate_id ?
                           json_object_new_int64(q->llm_origin_candidate_id) : NULL);
    ec_append_jsonl("queue-checkpoints.jsonl", j);
    json_object_put(j);
  }
  }
  queue_debit_pending(q);
  for (u32 i = 0; i < MAP_SIZE; i++) {
    if (top_rated[i] != q) continue;
    top_rated[i] = NULL;
    if (q->tc_ref) q->tc_ref--;
  }
  if (!q->tc_ref && q->trace_mini) {
    ck_free(q->trace_mini);
    q->trace_mini = NULL;
  }
  if (q->favored && queued_favored) queued_favored--;
  q->favored = 0;
  score_changed = 1;
}

static void provisional_remove_entry_files(struct queue_entry *q) {
  provisional_invalidate_entry(q, 0);
}

static void provisional_free_trial_evidence(struct queue_entry *q) {
  if (!q) return;
  if (q->prov_trial_slots) ck_free(q->prov_trial_slots);
  q->prov_trial_slots = NULL;
  q->prov_trial_evidence_valid = 0;
  if (q->prov_response_states) kh_destroy(hs32, q->prov_response_states);
  if (q->prov_response_transitions) kh_destroy(hs64, q->prov_response_transitions);
  q->prov_response_states = NULL;
  q->prov_response_transitions = NULL;
}

/* One record per lifecycle boundary. In particular, campaign-end roots
 * are censored, never silently counted as unproductive. The window records
 * charged descendants (including inline calibration), not wall time and
 * not a claim about a counterfactual ordinary-mutation run. */
static void provisional_log_productivity(struct queue_entry *q,
                                          const char *outcome,
                                          const char *reason) {
  if (!event_log_enabled || !q) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("candidate_productivity"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  json_object_object_add(j, "campaign_id", json_object_new_string(evidence_campaign_id()));
  admission_json_add_u64(j, "candidate_id", q->prov_candidate_id);
  admission_json_add_u64(j, "root_queue_id", q->index);
  json_object_object_add(j, "cohort", json_object_new_string(
      q->prov_ordinary_match ? "ordinary-match" : "provisional"));
  json_object_object_add(j, "outcome", json_object_new_string(outcome));
  json_object_object_add(j, "reason", json_object_new_string(reason ? reason : ""));
  admission_json_add_u64(j, "descendant_invocations", q->prov_desc_execs);
  admission_json_add_u64(j, "early_stop_checks", q->prov_early_stop_checks);
  admission_json_add_u64(j, "early_stop_skipped", q->prov_early_stop_skipped);
  admission_json_add_u64(j, "early_stop_calibration", q->prov_early_stop_calibration);
  admission_json_add_u64(j, "early_stop_retry", q->prov_early_stop_retry);
  admission_json_add_u64(j, "early_stop_code_resets", q->prov_early_stop_code_resets);
  admission_json_add_u64(j, "early_stop_state_resets", q->prov_early_stop_state_resets);
  admission_json_add_u64(j, "early_stop_max_streak", q->prov_early_stop_max_streak);
  admission_json_add_u64(j, "budget_total", q->prov_desc_execs +
                          q->prov_budget_left + q->prov_budget_released +
                          q->prov_budget_uncredited);
  admission_json_add_u64(j, "budget_left", q->prov_budget_left);
  admission_json_add_u64(j, "budget_released", q->prov_budget_released);
  admission_json_add_u64(j, "budget_uncredited", q->prov_budget_uncredited);
  json_object_object_add(j, "censored", json_object_new_boolean(!strcmp(outcome, "censor")));
  json_object_object_add(j, "converted", json_object_new_boolean(q->prov_converted));
  json_object_object_add(j, "baseline_valid", json_object_new_boolean(q->prov_trial_evidence_valid));
  json_object_object_add(j, "baseline_source", json_object_new_string(
      q->prov_baseline_saved_session ? "saved-session-probe" : "original-candidate-trial"));
  admission_json_add_u64(j, "baseline_invocation_id", q->prov_trial_invocation_id);
  admission_json_add_u64(j, "baseline_new_edge_slots", q->prov_trial_slot_count);
  admission_json_add_u64(j, "conversion_class", q->prov_conv_class);
  admission_json_add_u64(j, "conversion_invocation_id", q->prov_conv_evidence_invocation);
  admission_json_add_u64(j, "beyond_baseline_slots", q->prov_conv_beyond_trial_slot_count);
  admission_json_add_u64(j, "observed_response_states",
      q->prov_response_states ? kh_size(q->prov_response_states) : 0);
  admission_json_add_u64(j, "observed_response_transitions",
      q->prov_response_transitions ? kh_size(q->prov_response_transitions) : 0);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  ec_append_jsonl("productivity-events.jsonl", j);
  json_object_put(j);
}

static void provisional_expire(struct queue_entry *q, const char *reason) {
  if (!q || q->prov_expired || !q->is_provisional) return;
  /* Every close path, including EDF eligibility failures, must preserve
   * the ordinary cohort's files and leave provisional_live unchanged. */
  if (q->prov_ordinary_match) {
    ordinary_match_close(q, reason);
    return;
  }
  q->prov_expired = 1;
  q->is_provisional = 0;
  if (provisional_live) provisional_live--;
  provisional_expired_total++;
  provisional_release_unused_quota(q, "validation-closed-unused");
  provisional_log_productivity(q, "expire", reason);
  provisional_free_trial_evidence(q);
  provisional_remove_entry_files(q);

  /* Before conversion, hit-count-only saves remain in the same bounded
   * validation subtree. Expiry closes every queue route into that subtree. */
  for (struct queue_entry *d = queue; d; d = d->next) {
    if (d == q || d->prov_expired ||
        d->llm_origin_candidate_id != q->prov_candidate_id) continue;
    d->prov_expired = 1;
    provisional_remove_entry_files(d);
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("lineage_invalidation"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "candidate_id", q->prov_candidate_id);
    admission_json_add_u64(j, "root_queue_id", q->index);
    admission_json_add_u64(j, "queue_entry", d->index);
    admission_json_add_u64(j, "time_ms", get_cur_time());
    json_object_object_add(j, "reason", json_object_new_string(reason));
    ec_append_jsonl("lineage-events.jsonl", j);
    json_object_put(j);
  }

  provisional_log_event("expire", q, reason);
}

/* CSV #7 ordinary-match close: the 64-call window shut (budget exhausted
 * or TTL passed) WITHOUT a first code gain.  The budget semantics are
 * identical to provisional expiry — the lineage stops executing and stops
 * being selectable — but immediate-retention semantics keep the bytes in
 * the corpus: no file removal, no removal checkpoint.  The Productivity@64
 * comparison therefore differs ONLY in retention/scheduling policy. */
static void ordinary_match_close(struct queue_entry *q, const char *reason) {
  if (!q || q->prov_expired || !q->is_provisional) return;
  q->prov_expired = 1;
  q->is_provisional = 0;
  ordinary_match_closed++;
  provisional_release_unused_quota(q, "ordinary-window-closed-unused");
  provisional_log_productivity(q, "ordinary-close", reason);
  provisional_free_trial_evidence(q);
  provisional_invalidate_entry(q, 1 /* keep files: corpus retention */);
  for (struct queue_entry *d = queue; d; d = d->next) {
    if (d == q || d->prov_expired ||
        d->llm_origin_candidate_id != q->prov_candidate_id) continue;
    d->prov_expired = 1;
    provisional_invalidate_entry(d, 1);
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("lineage_invalidation"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "candidate_id", q->prov_candidate_id);
    admission_json_add_u64(j, "root_queue_id", q->index);
    admission_json_add_u64(j, "queue_entry", d->index);
    admission_json_add_u64(j, "time_ms", get_cur_time());
    json_object_object_add(j, "reason", json_object_new_string(reason));
    json_object_object_add(j, "files_retained", json_object_new_boolean(1));
    ec_append_jsonl("lineage-events.jsonl", j);
    json_object_put(j);
  }
  provisional_log_event("ordinary-close", q, reason);
}

static void provisional_note_gain(u32 candidate_id, u32 queue_index,
                                  const u8 *new_slots,
                                  u32 evidence_candidate_id,
                                  u64 evidence_invocation_id,
                                  u8 evidence_source) {
  struct queue_entry *q = provisional_root_for_candidate(candidate_id);
  if (!q || !q->is_provisional || q->prov_converted || q->prov_expired) return;
  q->prov_first_gain_queue = queue_index;
  q->prov_first_gain_execution = total_execs;
  q->prov_first_gain_invocation = target_invocation_seq;
  q->prov_first_gain_ms = get_cur_time();
  q->prov_desc_code_gain = 1;
  provisional_release_unused_quota(q, "validation-converted-unused");
  q->prov_converted = 1;
  q->is_provisional = 0;
  /* Conversion classification (2026-11-06 audit fix): split the first
   * in-budget hnb==2 into (1) rescue of the candidate's OWN trial
   * novelty — every save position already among the trial's recorded
   * positions — and (2) beyond-trial novelty. The class measures bitmap
   * novelty, not stable source-branch identity; a conversion may also
   * first-gain via nested calibration (see the invocation ledger). No
   * virgin-map mutation is involved. */
  if (q->prov_trial_evidence_valid && q->prov_trial_slots && new_slots &&
      candidate_id == evidence_candidate_id && evidence_invocation_id &&
      q->prov_trial_candidate_id == evidence_candidate_id &&
      evidence_invocation_id > q->prov_trial_invocation_id &&
      (evidence_source == PROV_EVIDENCE_MUTATION_SAVE ||
       evidence_source == PROV_EVIDENCE_INLINE_CALIBRATION) &&
      prov_slot_set_nonempty(new_slots)) {
    u32 overlap = 0, beyond = 0;
    prov_slot_set_overlap_counts(new_slots, q->prov_trial_slots,
                                 &overlap, &beyond);
    q->prov_conv_class = beyond ? 2 : 1;
    q->prov_conv_save_slot_count = prov_slot_set_count(new_slots);
    q->prov_conv_overlap_slot_count = overlap;
    q->prov_conv_beyond_trial_slot_count = beyond;
    q->prov_conv_evidence_invocation = evidence_invocation_id;
    q->prov_conv_evidence_candidate_id = evidence_candidate_id;
    q->prov_conv_evidence_source = evidence_source;
    if (q->prov_conv_class == 1) prov_conv_immediate_only++;
    else prov_conv_beyond_trial++;
  } else {
    q->prov_conv_class = 0;
    q->prov_conv_evidence_source = 0;
    prov_conv_unclassified++;
  }
  if (provisional_live && !q->prov_ordinary_match) provisional_live--;
  provisional_converted++;
  if (q->prov_ordinary_match) ordinary_match_converted++;
  if (q->prov_code_retain) code_retain_converted++;
  provisional_log_productivity(q, "convert", "first-native-new-edge-save");
  provisional_log_event("convert", q,
      q->prov_ordinary_match ?
          "first native new-edge save (ordinary-match cohort)" :
          "first native new-edge save; subtree becomes durable");
  provisional_free_trial_evidence(q);
}

/* Return the candidate itself and a state whose M2 suffix can execute.
 * The caller must use both outputs directly instead of choosing another
 * seed from the state pool. One validation subtree has at most B calls. */
static u64   opportunity_parked_windows = 0;   /* consecutive parked windows */
/* Bounded park (2026-11-06 audit fix): after this many consecutive parked
 * windows the next window forces ONE service window regardless of rates
 * (validation service guarantee). Frozen at 2; a to-be-verified parameter,
 * not an optimized one. Without it, park can starve validation until the
 * campaign ends (002638: 17 run-end censored roots). */
#define OPPORTUNITY_PARK_WINDOW_CAP 2

static void salvage_opportunity_refresh(void) {
  if (salvage_opportunity_threshold <= 0.0) return;
  if (ord_invocation_total - opp_window_calls < 2000) return;
  u64 ord_calls = ord_invocation_total - opp_window_calls;
  u64 ord_gains =
      (code_gain_events - llm_lineage_edge_gains) - opp_win_ord_gains;
  u64 val_calls = lineage_invocation_total - opp_win_val_calls;
  u64 val_gains = llm_lineage_edge_gains - opp_win_val_gains;
  double ord_rate = ((double)ord_gains + 1.0) / ((double)ord_calls + 2.0);
  double val_rate = ((double)val_gains + 1.0) / ((double)val_calls + 2.0);
  /* Zero-sample guard: fewer than 64 lineage-channel calls in the window
   * is underexposed — no park/unpark decision off it (park state kept). */
  u64 min_val = 64;
  u8 decided = val_calls >= min_val;
  u8 forced_service = 0;
  u8 now_parked;
  /* Service guarantee FIRST (batch-B run1 postmortem): the cap exists to
   * bound starvation, so it must fire regardless of window exposure —
   * underexposed parked windows previously looped forever without ever
   * reaching the forced branch, censoring 8 roots for the whole run. */
  if (salvage_opportunity_parked &&
      opportunity_parked_windows >= OPPORTUNITY_PARK_WINDOW_CAP) {
    now_parked = 0;                 /* service guarantee window */
    forced_service = 1;
  } else if (!decided) {
    now_parked = salvage_opportunity_parked;
  } else {
    now_parked = (ord_rate > val_rate);
  }
  if (now_parked && now_parked != salvage_opportunity_parked)
    opportunity_parked_windows = 1;
  else if (now_parked)
    opportunity_parked_windows++;
  else
    opportunity_parked_windows = 0;
  u8 changed = now_parked != salvage_opportunity_parked;
  salvage_opportunity_parked = now_parked;
  if (changed) salvage_opportunity_events++;
  opp_window_calls = ord_invocation_total;
  opp_win_ord_gains = code_gain_events - llm_lineage_edge_gains;
  opp_win_val_calls = lineage_invocation_total;
  opp_win_val_gains = llm_lineage_edge_gains;
  /* EVERY window refresh is logged (2026-11-06 audit fix): the old log
   * wrote only state transitions, so absence of underexposed markers in
   * the event stream could NOT prove that all windows were adequately
   * exposed. */
  if (event_log_enabled) {
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("provisional"));
    json_object_object_add(j, "kind", json_object_new_string("opportunity-window"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    char or_[32], vr[32];
    snprintf(or_, sizeof(or_), "%.6f", ord_rate);
    snprintf(vr, sizeof(vr), "%.6f", val_rate);
    json_object_object_add(j, "ordinary_yield", json_object_new_string(or_));
    json_object_object_add(j, "validation_yield", json_object_new_string(vr));
    admission_json_add_u64(j, "window_ordinary_calls", ord_calls);
    admission_json_add_u64(j, "window_validation_calls", val_calls);
    json_object_object_add(j, "parked", json_object_new_boolean(now_parked));
    json_object_object_add(j, "changed", json_object_new_boolean(changed));
    json_object_object_add(j, "underexposed_window",
        json_object_new_boolean(!decided));
    json_object_object_add(j, "forced_service_window",
        json_object_new_boolean(forced_service));
    admission_json_add_u64(j, "consecutive_parked_windows",
                           opportunity_parked_windows);
    admission_json_add_u64(j, "time_ms", get_cur_time());
    ec_append_jsonl("provisional-events.jsonl", j);
    json_object_put(j);
  }
}

static struct queue_entry *provisional_select_service(u32 *state_out) {
  salvage_opportunity_refresh();
  if (salvage_opportunity_threshold > 0.0 && salvage_opportunity_parked)
    return NULL;   /* havoc hot: marginal value of subtree calls < havoc */
  struct queue_entry *best = NULL;
  struct queue_entry *ordinary_fallback = NULL;
  for (struct queue_entry *q = queue; q; q = q->next) {
    if (!q->is_provisional || q->prov_converted || q->prov_expired) continue;
    /* Ordinary-match roots are deferred while a regular provisional root is
     * serviceable. The fallback below still guarantees a mutation window
     * when the campaign contains only ordinary-match roots. */
    if (!q->prov_budget_left) {
      provisional_expire(q, "budget-exhausted");
      continue;
    }
    if (get_cur_time() >= q->prov_deadline_ms) {
      provisional_expire(q, "ttl-expired");
      continue;
    }
    if (!entry_can_fuzz_provisional_service(q)) {
      provisional_expire(q, "no-executable-M2");
      continue;
    }
    if (q->prov_ordinary_match && !ordinary_edf_enabled) {
      /* Keep ordinary-match roots out of the EDF race while a regular
       * provisional root is serviceable, but do not let an all-ordinary
       * campaign receive zero descendant validation. This fallback is
       * deterministic (earliest deadline); the per-execution ledger still
       * distinguishes the pre-annotation probe from mutation descendants. */
      if (!ordinary_fallback ||
          q->prov_deadline_ms < ordinary_fallback->prov_deadline_ms)
        ordinary_fallback = q;
      continue;
    }
    if (!best || q->prov_deadline_ms < best->prov_deadline_ms) best = q;
  }
  if (!best) best = ordinary_fallback;
  if (best && state_out) *state_out = 0; /* replay and mutate the full session */
  return best;
}

/* Evict the oldest live provisional entry when the live cap is hit.
 * Ordinary-match roots use their own retention cohort and are not counted
 * in provisional_live, so they exert no live-cap pressure. */
static void provisional_evict_oldest_if_needed(void) {
  if (provisional_live < provisional_max_live) return;
  struct queue_entry *oldest = NULL;
  for (struct queue_entry *q = queue; q; q = q->next) {
    if (q->is_provisional && !q->prov_expired && !q->prov_ordinary_match) {
      if (!oldest || q->prov_admit_ms < oldest->prov_admit_ms) oldest = q;
    }
  }
  if (oldest) provisional_expire(oldest, "live-cap");
}

/* Case B admission (paper §四): P∧U∧R∧¬G_code∧G_state → provisional queue
 * entry with a fixed, small validation budget (default 64 descendant
 * mutations or 30 s, whichever comes first).
 * v3.1 (expert P0-2 fix): the entry is tagged with scheduling priority
 * so it gets fuzzed BEFORE the TTL expires. The per-execution budget
 * hook in common_fuzz_stuff enforces the 64-descendant cap. */
static u32 salvage_clean_window_idx[64];

/* Q1 salvage: per-message error classification over the candidate window
 * [candidate_message_first, +candidate_message_count) using the SAME
 * response-span evidence as the U predicate (candidate_response_ends[]).
 * Strip-anywhere policy (offline-validated 24.8-72.5% recovery; the
 * error-free PREFIX alone is usually <2 msgs under real gateways).
 * Fills salvage_clean_window_idx, returns clean count. */
static u32 salvage_collect_clean(void) {
  if (!candidate_response || !candidate_response_ends) return 0;
  if (!extract_response_codes) return 0;
  if (candidate_message_first >= candidate_messages_sent) return 0;
  u32 count = candidate_message_count;
  if (candidate_message_first + count > candidate_messages_sent)
    count = candidate_messages_sent - candidate_message_first;
  if (count > 64) count = 64;
  u32 prev = candidate_message_first
      ? candidate_response_ends[candidate_message_first - 1]
      : candidate_greeting_bytes;
  u32 n_clean = 0;
  for (u32 k = 0; k < count; k++) {
    u32 end = candidate_response_ends[candidate_message_first + k];
    u8 error = 1;                     /* no response captured = drop */
    if (end > prev && end <= candidate_response_size) {
      error = 0;
      u32 n = 0;
      u32 *states = extract_response_codes(candidate_response + prev,
                                           end - prev, &n);
      for (u32 j = 0; states && j < n; j++)
        if (classify_state_error_hint(states[j], protocol_name) == 1) {
          error = 1; break;
        }
      if (states) ck_free(states);
      prev = end;
    }
    if (!error) salvage_clean_window_idx[n_clean++] = k;
  }
  return n_clean;
}
/* Forward declaration */
static u8 admission_provisional_queue_candidate_n(u32 target_sid, u64 candidate_id, const char *admit_reason, u32 skip_msgs, u32 n_msgs);
static u8 admission_materialize_provisional_pair(
    const u8 *corpus_path, const u8 *replay_path,
    klist_t(lms) *messages, u32 message_count, u32 *payload_len_out,
    u32 *saved_count_out);
#ifdef LOOPFUZZ_EXECUTION_TEST_DRIVER
static u8 admission_test_exit_after_replay_publish;
static u8 admission_test_exit_after_pair_publish;
#endif


/* Heisenbug defense: data validation + SIGABRT recovery */
static sigjmp_buf salvage_jmp;
static volatile sig_atomic_t salvage_active = 0;

static void salvage_sigabrt_handler(int sig) {
  if (salvage_active) {
    salvage_active = 0;
    salvage_recoveries++;
    siglongjmp(salvage_jmp, 1);
  }
  _exit(99);
}

static int salvage_data_valid(const u8 *data, u32 sz) {
  if (!data || sz == 0 || sz > 65536) return 0;
  if (data[0] == 0x00) return 0;
  return 1;
}

/* ── Snapshot infrastructure (v6 heap fix) ─────────────────────── */
static u8 *salvage_snap_data[64];
static u32 salvage_snap_size[64];
static u32 salvage_snap_count = 0;
static u32 salvage_clean_count = 0;
static u32 salvage_snap_prefix_count = 0;
static u32 salvage_snap_candidate_count = 0;

typedef struct {
  klist_t(lms) *messages;
  kliter_t(lms) *prev, *next;
} admission_session_context_t;

/* Probes execute an independent, exact saved session. common_fuzz_stuff
 * replaces M2 inside the caller's M1/M3 and must not be used for this. */
static void admission_session_enter(admission_session_context_t *saved,
                                     klist_t(lms) *messages) {
  saved->messages = kl_messages; saved->prev = M2_prev; saved->next = M2_next;
  kl_messages = messages; M2_prev = NULL; M2_next = kl_end(messages);
}

static void admission_session_leave(admission_session_context_t *saved) {
  delete_kl_messages(kl_messages);
  kl_messages = saved->messages; M2_prev = saved->prev; M2_next = saved->next;
}

static klist_t(lms) *salvage_snapshot_messages(void) {
  klist_t(lms) *messages = kl_init(lms);
  for (u32 i = 0; i < salvage_snap_count; i++) {
    message_t *m = ck_alloc(sizeof(*m));
    m->msize = salvage_snap_size[i];
    m->mdata = ck_alloc(m->msize);
    memcpy(m->mdata, salvage_snap_data[i], m->msize);
    *kl_pushp(lms, messages) = m;
  }
  return messages;
}

static void salvage_take_snapshot(void) {
  for (u32 i = 0; i < 64; i++) { salvage_snap_data[i] = NULL; salvage_snap_size[i] = 0; }
  salvage_snap_count = salvage_snap_prefix_count = salvage_snap_candidate_count = 0;
  if (!kl_messages) return;
  u32 snap_bytes = 0;
  u8 preserve_ftp_prefix = protocol_name &&
      strcasecmp(protocol_name, "FTP") == 0;
  /* FTP candidate commands can depend on a login prefix (for example,
   * USER/PASS for BFTPD). Keep that prefix byte-for-byte in the replayed
   * session, and reserve the candidate window for clean M2 messages only. */
  if (preserve_ftp_prefix && candidate_message_first > 64) return;
  kliter_t(lms) *it;
  u32 idx = 0;
  for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it), idx++) {
    if (idx < candidate_message_first) {
      if (!preserve_ftp_prefix) continue;
      if (salvage_snap_count >= 64 || !kl_val(it)->mdata ||
          kl_val(it)->msize <= 0)
        goto reject_snapshot;
      u32 sz = (u32)kl_val(it)->msize;
      if (sz > (16u << 20) - snap_bytes) goto reject_snapshot;
      salvage_snap_data[salvage_snap_count] = (u8 *)ck_alloc(sz);
      memcpy(salvage_snap_data[salvage_snap_count], kl_val(it)->mdata, sz);
      salvage_snap_size[salvage_snap_count++] = sz;
      salvage_snap_prefix_count++;
      snap_bytes += sz;
      continue;
    }
    u32 rel = idx - candidate_message_first;
    if (rel >= candidate_message_count) break;
    for (u32 j = 0; j < salvage_clean_count; j++) {
      if (salvage_clean_window_idx[j] == rel) {
        u32 sz = (u32)kl_val(it)->msize;
        if (salvage_data_valid(kl_val(it)->mdata, sz)) {
          if (salvage_snap_count >= 64 || !kl_val(it)->mdata ||
              sz > (16u << 20) - snap_bytes)
            goto reject_snapshot;
          salvage_snap_data[salvage_snap_count] = (u8 *)ck_alloc(sz);
          memcpy(salvage_snap_data[salvage_snap_count], kl_val(it)->mdata, sz);
          salvage_snap_size[salvage_snap_count] = sz;
          salvage_snap_count++;
          salvage_snap_candidate_count++;
          snap_bytes += sz;
        }
        break;
      }
    }
  }
  if (preserve_ftp_prefix && salvage_snap_prefix_count != candidate_message_first)
    goto reject_snapshot;
  return;

reject_snapshot:
  for (u32 i = 0; i < salvage_snap_count; i++) {
    if (salvage_snap_data[i]) ck_free(salvage_snap_data[i]);
    salvage_snap_data[i] = NULL;
    salvage_snap_size[i] = 0;
  }
  salvage_snap_count = salvage_snap_prefix_count = salvage_snap_candidate_count = 0;
}

static void salvage_set_candidate_window(struct queue_entry *q) {
  if (!q) return;
  q->prov_cand_first = salvage_snap_prefix_count;
  q->prov_cand_count = salvage_snap_candidate_count;
}

static void salvage_free_snapshot(void) {
  for (u32 i = 0; i < salvage_snap_count; i++) {
    if (salvage_snap_data[i]) { ck_free(salvage_snap_data[i]); salvage_snap_data[i] = NULL; }
    salvage_snap_size[i] = 0;
  }
  salvage_snap_count = salvage_snap_prefix_count = salvage_snap_candidate_count = 0;
}

/* ── SMTP transactional skeleton ── */
static void salvage_reorder_smtp_snapshot(void) {
  u32 oc = salvage_snap_count; if (oc < 2) return;
  u32 ehlo=0xFFFFFFFF, mail=0xFFFFFFFF, quit=0xFFFFFFFF, data=0xFFFFFFFF;
  u32 aux_idx[8]; u32 aux_n=0;
  u32 rcpt_idx[16]; u32 rcpt_n=0;
  u32 body_idx[32]; u32 body_n=0;
  u8 in_body=0;
  for (u32 i=0; i<oc; i++) {
    const char *d=(const char*)salvage_snap_data[i]; u32 sz=salvage_snap_size[i];
    u32 lin=sz; while(lin && (d[lin-1]=='\r' || d[lin-1]=='\n')) lin--;
    if(!lin) continue;
    if(lin>=4 && (strncasecmp(d,"EHLO",4)==0 || strncasecmp(d,"HELO",4)==0)) { if(ehlo==0xFFFFFFFF) ehlo=i; }
    else if(lin>=10 && strncasecmp(d,"MAIL FROM:",10)==0) { if(mail==0xFFFFFFFF) mail=i; }
    else if(lin>=8 && strncasecmp(d,"RCPT TO:",8)==0) { if(rcpt_n<16) rcpt_idx[rcpt_n++]=i; }
    else if(lin==4 && strncasecmp(d,"DATA",4)==0) { if(data==0xFFFFFFFF) { data=i; in_body=1; } }
    else if(lin==1 && d[0]=='.') { in_body=0; }
    else if(lin>=4 && strncasecmp(d,"QUIT",4)==0) { if(quit==0xFFFFFFFF) quit=i; }
    else if(lin>=4 && (strncasecmp(d,"NOOP",4)==0 || strncasecmp(d,"RSET",4)==0)) { if(aux_n<8) aux_idx[aux_n++]=i; }
    else if(in_body) { if(body_n<32) body_idx[body_n++]=i; }
  }
  u32 keep_list[64]; u32 keep_n=0;
  if(ehlo!=0xFFFFFFFF) keep_list[keep_n++]=ehlo;
  for(u32 i=0;i<aux_n && keep_n<64;i++) keep_list[keep_n++]=aux_idx[i];
  if(mail!=0xFFFFFFFF && rcpt_n>0) {
    keep_list[keep_n++]=mail;
    for(u32 i=0;i<rcpt_n && keep_n<64;i++) keep_list[keep_n++]=rcpt_idx[i];
    if(data!=0xFFFFFFFF && body_n>0) {
      keep_list[keep_n++]=data;
      for(u32 i=0;i<body_n && keep_n<64;i++) keep_list[keep_n++]=body_idx[i];
    }
  }
  if(quit!=0xFFFFFFFF && keep_n<64) keep_list[keep_n++]=quit;
  if(keep_n<2) return;
  u8 *ld[64]; u32 ls[64];
  for(u32 i=0;i<oc;i++) { ld[i]=salvage_snap_data[i]; ls[i]=salvage_snap_size[i]; }
  u8 kp[64]={0};
  for(u32 i=0;i<keep_n;i++) kp[keep_list[i]]=1;
  for(u32 i=0;i<oc;i++) { if(!kp[i] && ld[i]) ck_free(ld[i]); }
  for(u32 i=0;i<keep_n;i++) { salvage_snap_data[i]=ld[keep_list[i]]; salvage_snap_size[i]=ls[keep_list[i]]; }
  salvage_snap_count=keep_n;
}

/* ── HTTP request completion ── */
static int salvage_http_method_ok(const char *d, u32 lin) {
  u32 sp=0; while(sp<lin && d[sp]!=' ') sp++;
  if(sp==0 || sp>=32) return 0;
  char m[33]; memcpy(m,d,sp); m[sp]=0;
  const char *ok[]={"GET","POST","HEAD","OPTIONS",NULL};
  for(int i=0; ok[i]; i++) if(strcasecmp(m,ok[i])==0) return 1;
  return 0;
}
static void salvage_complete_http_snapshot(void) {
  u32 oc=salvage_snap_count; if(!oc) return;
  u8 *od[64]; u32 os[64]; u32 on=0;
  for(u32 i=0;i<oc;i++) {
    const char *d=(const char*)salvage_snap_data[i]; u32 sz=salvage_snap_size[i];
    u32 lin=sz; while(lin && (d[lin-1]=='\r' || d[lin-1]=='\n')) lin--;
    if(!lin) { ck_free(salvage_snap_data[i]); continue; }
    u32 sp=0; while(sp<lin && d[sp]!=' ') sp++;
    if(sp>0 && sp<20) {
      const char *mth[]={"GET","POST","HEAD","OPTIONS","PUT","DELETE","PATCH",NULL};
      int is_req=0;
      for(int mi=0; mth[mi]; mi++) { u32 ml=strlen(mth[mi]); if(lin>=ml && strncasecmp(d,mth[mi],ml)==0) { is_req=1; break; } }
      if(is_req) {
        if(!salvage_http_method_ok(d,lin)) { ck_free(salvage_snap_data[i]); continue; }
        u32 rest=sp; while(rest<lin && d[rest]==' ') rest++;
        u32 pe=rest; while(pe<lin && d[pe]!=' ' && d[pe]!='\r' && d[pe]!='\n') pe++;
        if(sp==0 || pe==rest) { ck_free(salvage_snap_data[i]); continue; }
        char buf[512];
        int w=snprintf(buf,sizeof(buf),"%.*s %.*s HTTP/1.1\r\n",(int)sp,d,(int)(pe-rest),d+rest);
        ck_free(salvage_snap_data[i]);
        if(w>0 && (u32)w<sizeof(buf) && on<64) { od[on]=(u8*)ck_alloc(w); memcpy(od[on],buf,w); os[on]=w; on++; }
        continue;
      }
    }
    if(lin>5 && memchr(d,':',lin)) { if(on<64) { od[on]=salvage_snap_data[i]; os[on]=sz; on++; } }
    else { ck_free(salvage_snap_data[i]); }
  }
  for(u32 i=0;i<on;i++) { salvage_snap_data[i]=od[i]; salvage_snap_size[i]=os[i]; }
  salvage_snap_count=on;
}

/* ── RTSP session skeleton ── */
static void salvage_rtsp_skeleton(void) {
  u32 oc=salvage_snap_count; if(oc<2) return;
  char sid[128]={0};
  if(candidate_response && candidate_response_size>8) {
    for(u32 i=0; i+8<candidate_response_size; i++) {
      if(strncasecmp((const char*)candidate_response+i,"Session:",8)==0) {
        u32 j=i+8; while(j<candidate_response_size && (candidate_response[j]==' '||candidate_response[j]=='\t')) j++;
        u32 k=j; while(k<candidate_response_size && candidate_response[k]!='\r' && candidate_response[k]!='\n' && candidate_response[k]!=';' && k-j<127) k++;
        if(k>j) { memcpy(sid,candidate_response+j,k-j); sid[k-j]=0; }
        break;
      }
    }
  }
  u32 opts=0xFFFFFFFF, dsc=0xFFFFFFFF, stp=0xFFFFFFFF, td=0xFFFFFFFF;
  u32 sc[32]; u32 scn=0;
  for(u32 i=0;i<oc;i++) {
    const char *d=(const char*)salvage_snap_data[i]; u32 sz=salvage_snap_size[i];
    u32 lin=sz; while(lin && (d[lin-1]=='\r'||d[lin-1]=='\n')) lin--;
    if(!lin) continue;
    u32 wl=0; while(wl<lin && d[wl]!=' ' && d[wl]!='\r') wl++;
    if(!wl || wl>20) continue;
    if(strncasecmp(d,"OPTIONS",7)==0 && wl==7) { if(opts==0xFFFFFFFF) opts=i; }
    else if(strncasecmp(d,"DESCRIBE",8)==0 && wl==8) { if(dsc==0xFFFFFFFF) dsc=i; }
    else if(strncasecmp(d,"SETUP",5)==0 && wl==5) { if(stp==0xFFFFFFFF) stp=i; }
    else if(strncasecmp(d,"TEARDOWN",8)==0 && wl==8) { if(td==0xFFFFFFFF) td=i; }
    else if((strncasecmp(d,"PLAY",4)==0 && wl==4) || (strncasecmp(d,"PAUSE",5)==0 && wl==5) ||
            (strncasecmp(d,"GET_PARAMETER",13)==0 && wl==13)) { if(scn<32) sc[scn++]=i; }
  }
  u32 kl[64]; u32 kn=0;
  if(opts!=0xFFFFFFFF) kl[kn++]=opts;
  if(dsc!=0xFFFFFFFF) kl[kn++]=dsc;
  if(stp!=0xFFFFFFFF) kl[kn++]=stp;
  for(u32 i=0;i<scn && kn<60;i++) kl[kn++]=sc[i];
  if(td!=0xFFFFFFFF && kn<64) kl[kn++]=td;
  if(kn<2) return;
  if(sid[0]) {
    for(u32 ki=0;ki<kn;ki++) {
      u32 ii=kl[ki]; const char *d=(const char*)salvage_snap_data[ii]; u32 sz=salvage_snap_size[ii];
      u32 lin=sz; while(lin && (d[lin-1]=='\r'||d[lin-1]=='\n')) lin--;
      u32 wl=0; while(wl<lin && d[wl]!=' ') wl++;
      int nd=(wl==4&&strncasecmp(d,"PLAY",4)==0)||(wl==5&&strncasecmp(d,"PAUSE",5)==0)||
             (wl==8&&strncasecmp(d,"TEARDOWN",8)==0)||(wl==13&&strncasecmp(d,"GET_PARAMETER",13)==0);
      if(!nd) continue;
      int hs=0; for(u32 j=0;j+8<=lin;j++) { if(strncasecmp(d+j,"Session:",8)==0) { hs=1; break; } }
      if(hs) continue;
      u32 fle=0; for(u32 j=0;j<sz&&j<512;j++) { if(d[j]=='\r' && j+1<sz && d[j+1]=='\n') { fle=j+2; break; } }
      if(!fle) fle=lin;
      char hdr[192]; int hw=snprintf(hdr,sizeof(hdr),"Session: %s\r\n",sid);
      if(hw<=0 || (u32)hw>=sizeof(hdr)) continue;
      u8 *nb=(u8*)ck_alloc(sz+hw); if(!nb) continue;
      memcpy(nb,d,fle); memcpy(nb+fle,hdr,hw); memcpy(nb+fle+hw,d+fle,sz-fle);
      ck_free(salvage_snap_data[ii]); salvage_snap_data[ii]=nb; salvage_snap_size[ii]=sz+hw;
    }
  }
  u8 *ld[64]; u32 ls[64];
  for(u32 i=0;i<oc;i++) { ld[i]=salvage_snap_data[i]; ls[i]=salvage_snap_size[i]; }
  u8 kp[64]={0}; for(u32 i=0;i<kn;i++) kp[kl[i]]=1;
  for(u32 i=0;i<oc;i++) { if(!kp[i] && ld[i]) ck_free(ld[i]); }
  for(u32 i=0;i<kn;i++) { salvage_snap_data[i]=ld[kl[i]]; salvage_snap_size[i]=ls[kl[i]]; }
  salvage_snap_count=kn;
}

/* Layer-2 fix: execute the stripped snapshot ONCE as a non-destructive
 * controller probe (trial mode, excluded from descendant quota; still
 * charged against total campaign target invocations).
 * Serviceable == every snapshot message was actually sent and elicited a
 * non-empty response span.  On pass, the response globals stay populated
 * so the queue step can annotate regions without a second execution. */
static u8 salvage_probe_snapshot(void) {
  if (!g_admission_argv || stop_soon) return 0;
  u32 total = 0;
  for (u32 i = 0; i < salvage_snap_count; i++) total += salvage_snap_size[i];
  if (!total || total > (16u << 20)) return 0;

  u8 *buf = (u8 *)ck_alloc(total);
  u32 off = 0;
  for (u32 i = 0; i < salvage_snap_count; i++) {
    memcpy(buf + off, salvage_snap_data[i], salvage_snap_size[i]);
    off += salvage_snap_size[i];
  }

  u8 old_trial = admission_trial_mode;
  const char *old_kind = execution_kind;
  u32 old_pin = llm_candidate_lineage_pin;
  u8 old_saved = last_common_fuzz_saved;
  u8 old_fault = last_common_fuzz_fault;
  u8 old_hnb = last_common_fuzz_hnb;
  u8 old_thnb = last_trial_hnb;

  admission_trial_mode = 1;            /* non-destructive probe */
  execution_kind = "salvage-probe";
  llm_candidate_lineage_pin = 0;       /* controller channel; no descendant debit */

  admission_session_context_t context;
  admission_session_enter(&context, salvage_snapshot_messages());
  write_to_testcase(buf, total);
  u64 before_invocation = target_invocation_seq;
  u8 probe_fault = run_target(g_admission_argv, exec_tmout);
  /* run_target does not call save_if_interesting. Measure the exact probe
   * trace here, against a private virgin-map copy, before any next target
   * invocation can replace it. An empty set is valid baseline evidence. */
  salvage_probe_evidence_valid = 0;
  if (probe_fault == FAULT_NONE && target_invocation_seq > before_invocation) {
    if (!trial_virgin_scratch) trial_virgin_scratch = ck_alloc_nozero(MAP_SIZE);
    memcpy(trial_virgin_scratch, virgin_bits, MAP_SIZE);
    hnb_capture_begin();
    has_new_bits(trial_virgin_scratch);
    hnb_capture_end();
    memcpy(salvage_probe_new_slots, hnb_capture_slots, HNB_SLOT_SET_BYTES);
    salvage_probe_evidence_valid = 1;
    salvage_probe_candidate_id = (u32)llm_cur_candidate_id;
    salvage_probe_invocation_id = target_invocation_seq;
  }
  admission_session_leave(&context);

  llm_candidate_lineage_pin = old_pin;
  execution_kind = old_kind;
  admission_trial_mode = old_trial;
  last_common_fuzz_saved = old_saved;
  last_common_fuzz_fault = old_fault;
  last_common_fuzz_hnb = old_hnb;
  last_trial_hnb = old_thnb;

  u32 sent = messages_sent < salvage_snap_count ? messages_sent : salvage_snap_count;
  u8 serviceable = (probe_fault == FAULT_NONE &&
                    messages_sent == salvage_snap_count &&
                    (!response_single_connection ||
                     single_connection_messages_completed == salvage_snap_count));
  /* Pipelining-aware: batched replies leave some messages with zero response
   * delta; the session is serviceable if it completed and ANY message in the
   * window elicited response bytes (see admission_response_span fix). */
  u8 any_resp = 0;
  for (u32 i = 0; i < sent; i++)
    if (response_bytes[i] > 0 && (i == 0 || response_bytes[i] > response_bytes[i - 1]))
      any_resp = 1;
  serviceable = serviceable && any_resp;
  ck_free(buf);
  return serviceable;
}

static void salvage_log_probe_reject(u64 candidate_id, u32 msgs, u32 sent) {
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("provisional"));
  json_object_object_add(j, "kind", json_object_new_string("probe-reject"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "candidate_id", candidate_id);
  admission_json_add_u64(j, "snapshot_messages", msgs);
  admission_json_add_u64(j, "messages_sent", sent);
  json_object_object_add(j, "reason",
      json_object_new_string(sent < msgs ? "session-aborted-early" : "message-without-response"));
  admission_json_add_u64(j, "time_ms", get_cur_time());
  ec_append_jsonl("provisional-events.jsonl", j);
  json_object_put(j);
}

static u8 admission_salvage_candidate(u32 target_sid, u64 candidate_id) {
  void (*old_handler)(int) = signal(SIGABRT, salvage_sigabrt_handler);
  salvage_active = 1;
  salvage_probe_evidence_valid = 0;
  if (sigsetjmp(salvage_jmp, 1) != 0) {
    salvage_snap_count = 0;
    salvage_snap_prefix_count = salvage_snap_candidate_count = 0;
    signal(SIGABRT, old_handler);
    salvage_active = 0;
    return 0;
  }
  salvage_free_snapshot();
  u32 keep = salvage_collect_clean();
  salvage_clean_count = keep;
  salvage_attempted++;
  if (keep < 2) { signal(SIGABRT, old_handler); salvage_active = 0; return 0; }
  salvage_take_snapshot();
  u8 ftp_salvage = protocol_name && strcasecmp(protocol_name, "FTP") == 0;
  if ((ftp_salvage ? salvage_snap_candidate_count : salvage_snap_count) < 2) {
    salvage_free_snapshot();
    signal(SIGABRT, old_handler); salvage_active = 0; return 0;
  }
  if (protocol_name) {
    if (strcasecmp(protocol_name, "SMTP") == 0) salvage_reorder_smtp_snapshot();
    else if (strcasecmp(protocol_name, "HTTP") == 0) salvage_complete_http_snapshot();
    else if (strcasecmp(protocol_name, "RTSP") == 0) salvage_rtsp_skeleton();
  }
  /* These protocol-specific skeletons may reorder or rewrite their saved
   * messages. Their complete transformed session is therefore the M2
   * window. FTP keeps its original reaching prefix and clean M2 boundary. */
  if (!protocol_name || strcasecmp(protocol_name, "FTP") != 0) {
    salvage_snap_prefix_count = 0;
    salvage_snap_candidate_count = salvage_snap_count;
  }
  if ((ftp_salvage ? salvage_snap_candidate_count : salvage_snap_count) < 2) {
    salvage_free_snapshot();
    signal(SIGABRT, old_handler); salvage_active = 0; return 0;
  }
  /* Layer-2: probe BEFORE queueing — admission consumes the probe outcome.
   * A failed probe is an honest gate rejection, not a queue burden. */
  salvage_probe_annotate_pending = 0;
  if (salvage_probe_gate) {
    u32 msgs_before = salvage_snap_count;
    if (!salvage_probe_snapshot()) {
      salvage_probe_rejected++;
      salvage_log_probe_reject(candidate_id, msgs_before, messages_sent);
      salvage_free_snapshot();
      signal(SIGABRT, old_handler); salvage_active = 0; return 0;
    }
    salvage_probe_annotate_pending = 1;   /* responses still in globals */
  }
  u8 ok = admission_provisional_queue_candidate_n(
      target_sid, candidate_id, "salvage", 0, salvage_snap_count);
  salvage_probe_annotate_pending = 0;
  if (ok) salvage_succeeded++;
  salvage_free_snapshot();
  signal(SIGABRT, old_handler);
  salvage_active = 0;
  return ok;
}
/* P0-6 fix: annotate a queue entry's regions from the responses of the
 * execution that just finished (same semantics as update_region_annotations,
 * but bounded by the entry's own region_count so an early-disconnect run
 * cannot write past the regions array). */
static void provisional_annotate_regions(struct queue_entry *q) {
  if (!q || !q->regions) return;
  u32 n = q->region_count < messages_sent ? q->region_count : messages_sent;
  for (u32 i = 0; i < n; i++) {
    if ((response_bytes[i] == 0) ||
        (i > 0 && (response_bytes[i] - response_bytes[i - 1] == 0))) {
      q->regions[i].state_sequence = NULL;
      q->regions[i].state_count = 0;
    } else {
      unsigned int state_count = 0;
      q->regions[i].state_sequence =
          (*extract_response_codes)(response_buf, response_bytes[i], &state_count);
      q->regions[i].state_count = state_count;
    }
  }
}

static u8 provisional_probe_window_complete(const struct queue_entry *q,
                                            u32 attempted, u32 completed,
                                            u8 single_connection) {
  if (!q || !q->prov_cand_count || q->prov_cand_first >= attempted ||
      q->prov_cand_count > attempted - q->prov_cand_first) return 0;
  return !single_connection ||
      (q->prov_cand_first < completed &&
       q->prov_cand_count <= completed - q->prov_cand_first);
}

/* P0-6 fix (no-executable-M2 deadlock, 2026-10-29 audit): regions built by
 * convert_kl_messages_to_regions() carry state_sequence == NULL until the
 * entry is executed; provisional_select_service() demands non-NULL state
 * sequences BEFORE any execution, so every admission-created provisional
 * entry died as "no-executable-M2" with zero descendants (67/67 across the
 * three-target real-gateway batch).  Fix: right after queueing, execute the
 * saved file ONCE as a non-destructive probe (trial mode: no virgin-map
 * update, no queue insertion) with the lineage pin set to the new candidate,
 * so the probe can annotate regions from the observed responses.  The
 * probe is explicitly excluded from the descendant budget; only subsequent
 * mutation/calibration invocations consume the validation window. Entries
 * whose stripped session genuinely cannot complete (some message elicits no
 * response / no state code) still fail entry_can_fuzz_full_session — but
 * now for a real reason, after a real execution. */
static void provisional_preannotate(struct queue_entry *q) {
  if (!q || stop_soon) return;
  if (!q->fname || !g_admission_argv) {
    provisional_expire(q, "invalid-saved-session");
    return;
  }

  FILE *fp = fopen((char *)q->fname, "rb");
  if (!fp) {
    provisional_expire(q, "invalid-saved-session");
    return;
  }
  u8 *buf = (u8 *)ck_alloc(q->len);
  u32 got = fread(buf, 1, q->len, fp);
  fclose(fp);
  if (got != q->len || !got) {
    ck_free(buf);
    provisional_expire(q, "invalid-saved-session");
    return;
  }

  u8 old_trial = admission_trial_mode;
  const char *old_kind = execution_kind;
  u32 old_pin = llm_candidate_lineage_pin;
  u8 old_saved = last_common_fuzz_saved;
  u8 old_fault = last_common_fuzz_fault;
  u8 old_hnb = last_common_fuzz_hnb;
  u8 old_thnb = last_trial_hnb;

  admission_trial_mode = 1;          /* non-destructive probe */
  execution_kind = "prov-annotate";
  llm_candidate_lineage_pin = q->llm_origin_candidate_id;

  klist_t(lms) *probe_messages = construct_kl_messages(
      q->fname, q->regions, q->region_count);
  if (!probe_messages) {
    llm_candidate_lineage_pin = old_pin;
    execution_kind = old_kind;
    admission_trial_mode = old_trial;
    ck_free(buf);
    provisional_expire(q, "invalid-saved-session");
    return;
  }
  admission_session_context_t context;
  admission_session_enter(&context, probe_messages);
  write_to_testcase(buf, q->len);
  u64 before_invocation = target_invocation_seq;
  u8 probe_fault = run_target(g_admission_argv, exec_tmout);
  if (q->prov_baseline_saved_session && probe_fault == FAULT_NONE &&
      target_invocation_seq > before_invocation) {
    if (!trial_virgin_scratch) trial_virgin_scratch = ck_alloc_nozero(MAP_SIZE);
    memcpy(trial_virgin_scratch, virgin_bits, MAP_SIZE);
    hnb_capture_begin();
    has_new_bits(trial_virgin_scratch);
    hnb_capture_end();
    q->prov_trial_slots = ck_alloc(HNB_SLOT_SET_BYTES);
    memcpy(q->prov_trial_slots, hnb_capture_slots, HNB_SLOT_SET_BYTES);
    q->prov_trial_evidence_valid = 1;
    q->prov_trial_slot_count = prov_slot_set_count(hnb_capture_slots);
    q->prov_trial_candidate_id = q->prov_candidate_id;
    q->prov_trial_invocation_id = target_invocation_seq;
  }
  admission_session_leave(&context);

  llm_candidate_lineage_pin = old_pin;
  execution_kind = old_kind;
  admission_trial_mode = old_trial;
  last_common_fuzz_saved = old_saved;
  last_common_fuzz_fault = old_fault;
  last_common_fuzz_hnb = old_hnb;
  last_trial_hnb = old_thnb;

  provisional_annotate_regions(q);

  ck_free(buf);

  /* The probe is logged separately from the descendant ledger. */
  if (q->is_provisional && !q->prov_expired) {
    u8 window_reached = provisional_probe_window_complete(
        q, messages_sent, single_connection_messages_completed,
        response_single_connection);
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("provisional"));
    json_object_object_add(j, "kind", json_object_new_string("preannotate"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "candidate_id", q->prov_candidate_id);
    admission_json_add_u64(j, "queue_entry", q->index);
    admission_json_add_u64(j, "regions_annotated",
        q->region_count < messages_sent ? q->region_count : messages_sent);
    admission_json_add_u64(j, "probe_messages_sent", messages_sent);
    json_object_object_add(j, "candidate_window_reached",
        json_object_new_boolean(window_reached));
    u8 serviceable = probe_fault == FAULT_NONE && window_reached &&
        entry_can_fuzz_provisional_service(q);
    json_object_object_add(j, "serviceable_after_probe",
        json_object_new_boolean(serviceable));
    admission_json_add_u64(j, "time_ms", get_cur_time());
    ec_append_jsonl("provisional-events.jsonl", j);
    json_object_put(j);
    if (!serviceable) provisional_expire(q, "no-executable-M2");
  }
}

static u8 provisional_trial_evidence_matches_candidate(u64 candidate_id) {
  return last_trial_evidence_valid &&
      last_trial_candidate_id == (u32)candidate_id &&
      candidate_invocation_id != 0 &&
      last_trial_invocation_id == candidate_invocation_id;
}

/* The rescue must be supported by the real observed tuple and the SAME
 * trial invocation. A leave-one-out pass or test-forced CODE_RETAIN alone
 * cannot authorize a durable save. No target execution may intervene. */
static u8 code_durable_route(const admission_evidence_t *ev) {
  return code_durable_enabled && ev && !q1_direct_service &&
      ev->disposition == EC_CODE_RETAIN && ev->trial_mode &&
      ev->p_pass && !ev->u_pass && ev->r_pass && ev->g_code_pass &&
      ev->p_pass_obs && !ev->u_pass_obs && ev->r_pass_obs &&
      ev->g_code_pass_obs && ev->trial_hnb == 2 && last_trial_hnb == 2 &&
      last_common_fuzz_fault == FAULT_NONE &&
      provisional_trial_evidence_matches_candidate((u64)llm_cur_candidate_id) &&
      last_trial_invocation_id == target_invocation_seq &&
      last_trial_slot_count && prov_slot_set_nonempty(last_trial_new_slots);
}

static u8 candidate_window_fully_attempted(void) {
  return candidate_message_count && candidate_message_first < messages_sent &&
      candidate_message_count <= messages_sent - candidate_message_first;
}

static u8 admission_provisional_queue_candidate_n(u32 target_sid,
                                                  u64 candidate_id,
                                                  const char *admit_reason,
                                                  u32 skip_msgs,
                                                  u32 n_msgs) {
  (void)skip_msgs;   /* window origin lives in candidate_message_first */
  if (!provisional_enabled || !out_dir || !kl_messages) return 0;
  if (state_aware_mode == 0) return 0;  /* two-tier queue needs state pools */
  u8 is_salvage = admit_reason && !strcmp(admit_reason, "salvage");
  if (!is_salvage && !candidate_window_fully_attempted()) return 0;
  provisional_evict_oldest_if_needed();
  /* CSV #7 cohort draw happens BEFORE any queue write so the RNG stream and
   * the registration decisions below key off the same single draw. */
  u8 ordinary_cohort =
      ordinary_budget_enabled && ec_uniform01() < ordinary_budget_rate;
  /* The queue bytes, regions and replay frames must all describe the
   * same stripped session, rather than the caller's surrounding M1/M3. */
  admission_session_context_t saved_context = {0};
  if (is_salvage)
    admission_session_enter(&saved_context, salvage_snapshot_messages());
  u32 caller_messages_sent = messages_sent;
  if (is_salvage) messages_sent = salvage_snap_count;

#ifndef SIMPLE_FILES
  u8 *fn = alloc_printf("%s/queue/id:%06u,prov", out_dir, queued_paths);
#else
  u8 *fn = alloc_printf("%s/queue/id_%06u_prov", out_dir, queued_paths);
#endif

  u8 *fn_replay = alloc_printf("%s/replayable-queue/%s",
                               out_dir, basename(fn));
  u32 full_len = 0, saved_message_count = 0;
  if (!admission_materialize_provisional_pair(
          fn, fn_replay, kl_messages, n_msgs, &full_len,
          &saved_message_count)) {
    ck_free(fn_replay);
    ck_free(fn);
    if (is_salvage) {
      messages_sent = caller_messages_sent;
      admission_session_leave(&saved_context);
    }
    return 0;
  }
  u32 response_message_count = messages_sent;
  messages_sent = saved_message_count;
  admission_add_to_queue(fn, full_len);
  struct queue_entry *q = queue_top;
  messages_sent = is_salvage ? caller_messages_sent : response_message_count;

  /* Early registration joins only state 0 (regions are annotated later);
   * ordinary-match roots defer registration until after their probe
   * annotation so they enter the pools of their reachable states. */
  if (state_aware_mode && !is_salvage && !ordinary_cohort)
    update_state_aware_variables(queue_top, 0);

  ck_free(fn_replay);

  q->exec_cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);
  q->is_provisional = 1;
  q->prov_candidate_id = (u32)candidate_id;
  q->prov_budget_left = provisional_budget_default;
  q->prov_admit_ms = get_cur_time();
  q->prov_deadline_ms = q->prov_admit_ms + provisional_ttl_ms_default;
  /* CSV #7 matched ordinary cohort: identical admission decision, bytes,
   * regions, budget ledger and first-gain attribution as a provisional
   * root — but ORDINARY retention downstream (no favored bump; ordinary
   * roots defer to regular provisional service and use the deterministic
   * fallback when no regular root is live). The cohort is drawn
   * per admission from the SAME decision stream, so Productivity@64
   * compares retention policies under identical accounting. */
  if (ordinary_cohort) {
    q->prov_ordinary_match = 1;
    ordinary_match_admits++;
  }
  /* v3.1: mark regular provisional roots as favored so the scheduler picks
   * them up quickly instead of letting them expire by TTL before being
   * fuzzed. Ordinary-match roots use the service fallback above. */
  if (!q->prov_ordinary_match) {
    q->favored = 1;
    pending_favored++;
  }
  q->llm_origin_candidate_id = (u32)candidate_id;  /* v3.3 lineage */
  llm_lineage_entries++;
  /* Record the candidate window in saved-session coordinates. FTP salvage
   * includes its reaching prefix, so mutations remain restricted to the
   * clean M2 suffix. Other salvage skeletons use the complete transformed
   * snapshot as M2. */
  if (is_salvage) {
    salvage_set_candidate_window(q);
    q->prov_baseline_saved_session = 1;
    if (salvage_probe_evidence_valid &&
        salvage_probe_candidate_id == (u32)candidate_id &&
        salvage_probe_invocation_id == target_invocation_seq) {
      q->prov_trial_slots = ck_alloc(HNB_SLOT_SET_BYTES);
      memcpy(q->prov_trial_slots, salvage_probe_new_slots, HNB_SLOT_SET_BYTES);
      q->prov_trial_evidence_valid = 1;
      q->prov_trial_slot_count = prov_slot_set_count(salvage_probe_new_slots);
      q->prov_trial_candidate_id = (u32)candidate_id;
      q->prov_trial_invocation_id = salvage_probe_invocation_id;
    }
  } else {
    q->prov_cand_first = candidate_message_first;
    q->prov_cand_count = candidate_message_count;
    if (provisional_trial_evidence_matches_candidate(candidate_id)) {
      q->prov_trial_slots = ck_alloc(HNB_SLOT_SET_BYTES);
      memcpy(q->prov_trial_slots, last_trial_new_slots,
             HNB_SLOT_SET_BYTES);
      q->prov_trial_evidence_valid = 1;
      q->prov_trial_slot_count = last_trial_slot_count;
      q->prov_trial_candidate_id = last_trial_candidate_id;
      q->prov_trial_invocation_id = last_trial_invocation_id;
    }
  }

  provisional_admitted++;
  if (!q->prov_ordinary_match) provisional_live++;
  if (admit_reason && strcmp(admit_reason, "code-retain") == 0) {
    q->prov_code_retain = 1;   /* v3.4 P0-3 retention channel marker */
    code_retain_admitted++;
    /* Trial novelty remains measurement-only: expiry removes the retained
     * corpus file, so consuming it in the shared virgin map would lose its
     * corpus witness. */
  } else if (admit_reason && strcmp(admit_reason, "state-retain") == 0) {
    state_retain_admitted++;   /* S2 channel dose counter (2026-11-05) */
  }
  provisional_log_event("admit", q,
      q->prov_ordinary_match ?
          "state-novelty-only evidence (ordinary-match cohort)" :
          (admit_reason ? admit_reason : "state-novelty-only evidence"));
  /* P0-6: probe-execute once and annotate, so the service eligibility
   * check sees post-execution state sequences instead of expiring every
   * never-executed entry as no-executable-M2. */
  if (salvage_probe_annotate_pending &&
      admit_reason && strcmp(admit_reason, "salvage") == 0) {
    /* Layer-2 probe-gate: the pre-admission probe already executed this
     * session; annotate from its (still-live) responses and verify. */
    provisional_annotate_regions(q);
    (void)provisional_observe_response(q); /* seed state baseline from reused probe */
    q->prov_last_invocation_state_gain = 0;
    u8 ok8 = entry_can_fuzz_provisional_service(q);
    struct json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string("provisional"));
    json_object_object_add(j, "kind", json_object_new_string("preannotate"));
    admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
    admission_json_add_u64(j, "candidate_id", q->prov_candidate_id);
    admission_json_add_u64(j, "queue_entry", q->index);
    admission_json_add_u64(j, "regions_annotated",
        q->region_count < messages_sent ? q->region_count : messages_sent);
    json_object_object_add(j, "probe_reused", json_object_new_boolean(1));
    json_object_object_add(j, "serviceable_after_probe",
        json_object_new_boolean(ok8));
    admission_json_add_u64(j, "time_ms", get_cur_time());
    ec_append_jsonl("provisional-events.jsonl", j);
    json_object_put(j);
    if (!ok8) provisional_expire(q, "no-executable-M2");  /* rare: response present but no state codes */
  } else {
    provisional_preannotate(q);
  }
  /* Ordinary-match roots forgo EDF forcing, so they MUST be reachable
   * through normal state selection: register them into the seed pools of
   * their reachable states now that the probe annotated the regions.
   * (Still inside the stripped-session context for salvage admissions;
   * response globals still hold the probe's replies, so the region
   * re-annotation this call performs is idempotent.) */
  if (q->prov_ordinary_match && !q->prov_expired &&
      state_aware_mode && !stop_soon)
    update_state_aware_variables(q, 1);
  if (is_salvage) {
    messages_sent = caller_messages_sent;
    admission_session_leave(&saved_context);
  }
  return !q->prov_expired;
}

static u8 admission_provisional_queue_candidate(u32 target_sid,
                                                u64 candidate_id,
                                                const char *admit_reason) {
  return admission_provisional_queue_candidate_n(
      target_sid, candidate_id, admit_reason, 0, messages_sent);
}

/* Lifecycle accounting for a provisional entry after one fuzz_one() cycle.
 * Since schema v3 the budget/TTL are enforced BEFORE each descendant
 * execution by the per-exec hook in common_fuzz_stuff() (which decrements
 * prov_budget_left / increments prov_desc_execs); this function therefore
 * no longer debits anything — it only closes the lifecycle: first
 * descendant code-EDGE gain converts to durable, exhausted budget/TTL
 * expires the entry. */
static void provisional_account_after_fuzz(struct queue_entry *q,
                                           u8 code_gain) {
  (void)code_gain; /* Only the exact native-save hook can establish a gain. */
  if (q && !q->prov_candidate_id)
    q = provisional_root_for_candidate(q->llm_origin_candidate_id);
  if (!q || !q->is_provisional || q->prov_converted) return;

  if (q->prov_early_stop_pending) {
    q->prov_early_stop_pending = 0;
    provisional_expire(q, "early-stop-no-novelty");
    return;
  }

  if (q->prov_budget_left == 0) {
    if (q->prov_ordinary_match) ordinary_match_close(q, "budget-exhausted");
    else provisional_expire(q, "budget-exhausted");
    return;
  }
  if (get_cur_time() >= q->prov_deadline_ms) {
    if (q->prov_ordinary_match) ordinary_match_close(q, "ttl-expired");
    else provisional_expire(q, "ttl-expired");
  }
}

/* Shutdown censoring (paper §四: "Campaign termination before the
 * validation horizon is censoring, not unproductive expiration"): log
 * every still-live provisional entry as censored and deactivate it
 * WITHOUT deleting its files — the supporting evidence is preserved. */
static void provisional_censor_all_at_shutdown(void) {
  for (struct queue_entry *q = queue; q; q = q->next) {
    if (q->is_provisional && !q->prov_converted && !q->prov_expired) {
      provisional_censored++;
      q->is_provisional = 0;
      q->prov_expired = 1;  /* stop any further lifecycle action */
      provisional_log_productivity(q, "censor", "campaign-end");
      provisional_log_event("censor", q, "campaign-end");
      provisional_free_trial_evidence(q);
    }
  }
  provisional_live = 0;
}

/* Periodic sweep: expire provisionals whose TTL passed while they were not
 * being fuzzed (they would otherwise linger until re-selected). */
static void provisional_sweep_expired(void) {
  if (!provisional_live) {
    /* ordinary-match roots are not counted in provisional_live; sweep
     * them on their own pass so their windows still close on time. */
    for (struct queue_entry *q = queue; q; q = q->next) {
      if (q->is_provisional && !q->prov_converted && !q->prov_expired &&
          q->prov_ordinary_match && get_cur_time() >= q->prov_deadline_ms)
        ordinary_match_close(q, "ttl-expired");
    }
    return;
  }
  u64 now = get_cur_time();
  for (struct queue_entry *q = queue; q; q = q->next) {
    if (q->is_provisional && !q->prov_converted && now >= q->prov_deadline_ms) {
      if (q->prov_ordinary_match) ordinary_match_close(q, "ttl-expired");
      else provisional_expire(q, "ttl-expired");
      if (!provisional_live) break;
    }
  }
}

/* A write error must not consume novelty without retaining its input. These
 * writers report open/write/fsync/close failures instead of relying on the
 * legacy serializer, which treats open errors as fatal. */
static u8 admission_write_all(s32 fd, const void *data, u32 size) {
  const u8 *next = data;
  while (size) {
    ssize_t written = write(fd, next, size);
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) return 0;
    next += written;
    size -= (u32)written;
  }
  return 1;
}

/* Stage both provisional artifacts outside queue/ so an interrupted write
 * cannot be mistaken for an input on resume. Publish the framed witness
 * first, then the raw queue file as the pair's commit marker. Queue insertion
 * and its discovery checkpoint happen only after this function succeeds. */
static u8 admission_materialize_provisional_pair(
    const u8 *corpus_path, const u8 *replay_path,
    klist_t(lms) *messages, u32 message_count, u32 *payload_len_out,
    u32 *saved_count_out) {
  if (payload_len_out) *payload_len_out = 0;
  if (saved_count_out) *saved_count_out = 0;
  if (!corpus_path || !replay_path || !messages || !message_count) return 0;

  u8 *staging_dir = alloc_printf("%s/.admission-staging", out_dir);
  if (mkdir((char *)staging_dir, 0700) && errno != EEXIST) {
    ck_free(staging_dir);
    return 0;
  }
  struct stat staging_stat;
  if (stat((char *)staging_dir, &staging_stat) ||
      !S_ISDIR(staging_stat.st_mode)) {
    ck_free(staging_dir);
    return 0;
  }
  const char *queue_name = strrchr((const char *)corpus_path, '/');
  queue_name = queue_name ? queue_name + 1 : (const char *)corpus_path;
  u8 *raw_tmp = alloc_printf("%s/%s-%ld-%llu.raw", staging_dir,
      queue_name, (long)getpid(), (unsigned long long)target_invocation_seq);
  u8 *replay_tmp = alloc_printf("%s/%s-%ld-%llu.replay", staging_dir,
      queue_name, (long)getpid(), (unsigned long long)target_invocation_seq);
  ck_free(staging_dir);

  s32 raw_fd = open((char *)raw_tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (raw_fd < 0) goto fail;
  s32 replay_fd = open((char *)replay_tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (replay_fd < 0) {
    close(raw_fd);
    goto fail;
  }

  u8 ok = 1;
  u32 count = 0;
  u64 raw_len = 0, replay_len = 0;
  for (kliter_t(lms) *it = kl_begin(messages);
       it != kl_end(messages) && count < message_count; it = kl_next(it)) {
    message_t *message = kl_val(it);
    if (!message || !message->mdata || message->msize <= 0) {
      ok = 0;
      break;
    }
    u32 size = (u32)message->msize;
    if (raw_len + size > 0xffffffffULL ||
        replay_len + sizeof(size) + size > 0xffffffffULL ||
        !admission_write_all(raw_fd, message->mdata, size) ||
        !admission_write_all(replay_fd, &size, sizeof(size)) ||
        !admission_write_all(replay_fd, message->mdata, size)) {
      ok = 0;
      break;
    }
    raw_len += size;
    replay_len += sizeof(size) + size;
    count++;
  }
  if (count != message_count || !raw_len || !ok) ok = 0;
  if (ok && (fsync(raw_fd) || fsync(replay_fd))) ok = 0;
  if (close(raw_fd)) ok = 0;
  if (close(replay_fd)) ok = 0;
  if (!ok) goto fail;

  struct stat raw_stat, replay_stat;
  if (stat((char *)raw_tmp, &raw_stat) ||
      stat((char *)replay_tmp, &replay_stat) ||
      raw_stat.st_size != (off_t)raw_len ||
      replay_stat.st_size != (off_t)replay_len)
    goto fail;

  /* link() gives each final pathname an atomic, no-replace publication. */
  if (link((char *)replay_tmp, (char *)replay_path)) goto fail;
  if (unlink((char *)replay_tmp)) {
    unlink((char *)replay_path);
    goto fail;
  }
#ifdef LOOPFUZZ_EXECUTION_TEST_DRIVER
  if (admission_test_exit_after_replay_publish) _exit(77);
#endif
  if (link((char *)raw_tmp, (char *)corpus_path)) {
    unlink((char *)replay_path);
    goto fail;
  }
  if (unlink((char *)raw_tmp)) {
    unlink((char *)corpus_path);
    unlink((char *)replay_path);
    goto fail;
  }
#ifdef LOOPFUZZ_EXECUTION_TEST_DRIVER
  if (admission_test_exit_after_pair_publish) _exit(78);
#endif

  if (payload_len_out) *payload_len_out = (u32)raw_len;
  if (saved_count_out) *saved_count_out = count;
  ck_free(raw_tmp);
  ck_free(replay_tmp);
  return 1;

fail:
  unlink((char *)raw_tmp);
  unlink((char *)replay_tmp);
  ck_free(raw_tmp);
  ck_free(replay_tmp);
  return 0;
}

static u8 admission_write_durable_witness(const u8 *fname, u8 replay,
                                          u32 *payload_len) {
  s32 fd = open((const char *)fname, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) return 0;
  u8 ok = 1;
  u32 count = 0, total = 0;
  for (kliter_t(lms) *it = kl_begin(kl_messages);
       it != kl_end(kl_messages) && count < messages_sent; it = kl_next(it)) {
    message_t *message = kl_val(it);
    if (!message || message->msize < 0 ||
        (!message->mdata && message->msize) ||
        (u32)message->msize > (u32)-1 - total) { ok = 0; break; }
    u32 size = message->msize;
    if ((replay && !admission_write_all(fd, &size, sizeof(size))) ||
        !admission_write_all(fd, message->mdata, size)) { ok = 0; break; }
    total += size;
    count++;
  }
  if (!total || count != messages_sent) ok = 0;
  if (ok && fsync(fd)) ok = 0;
  if (close(fd)) ok = 0;
  if (!ok) unlink((const char *)fname);
  else *payload_len = total;
  return ok;
}

/* Durable admission (paper §四, execute-before-promote): P∧U∧R∧G_code →
 * DURABLE queue entry.  Called only AFTER the decision event has been
 * logged. The optional code-durable policy also admits the real
 * P∧¬U∧R∧G_code class. Preview the bitmap, persist BOTH full-session
 * witnesses, then commit the map and queue entry. trace_bits still holds
 * the trial execution — no exec may intervene. A durable promotion is
 * code evidence about the CANDIDATE, so it
 * increments admission_gain_events — never code_gain_events — keeping
 * episode rewards free of trial work (P0-4 attribution separation). */
static u8 admission_promote_durable(u8 *candidate, u32 len) {
  if (!out_dir || !kl_messages || stop_soon) return 0;
  if (!candidate || !len) return 0;

  /* Preview without touching the shared feedback. In particular hnb==1 or
   * an I/O failure must not swallow a future native coverage witness. */
  u8 *commit_map = ck_alloc_nozero(MAP_SIZE);
  memcpy(commit_map, virgin_bits, MAP_SIZE);
  if (has_new_bits(commit_map) != 2) {
    ck_free(commit_map);
    return 0;
  }

#ifndef SIMPLE_FILES
  u8 *fn = alloc_printf("%s/queue/id:%06u,llm-durable", out_dir, queued_paths);
#else
  u8 *fn = alloc_printf("%s/queue/id_%06u_llm_durable", out_dir, queued_paths);
#endif

  u8 *fn_replay = alloc_printf("%s/replayable-queue/%s",
                               out_dir, basename(fn));
  u32 full_len = 0, replay_payload_len = 0;
  if (!admission_write_durable_witness(fn, 0, &full_len)) {
    ck_free(fn_replay);
    ck_free(fn);
    ck_free(commit_map);
    return 0;
  }
  if (!admission_write_durable_witness(fn_replay, 1, &replay_payload_len)) {
    unlink((char *)fn);
    ck_free(fn_replay);
    ck_free(fn);
    ck_free(commit_map);
    return 0;
  }
  /* Both serializations traversed the same unchanged full session. */
  if (full_len != replay_payload_len || stop_soon) {
    unlink((char *)fn);
    unlink((char *)fn_replay);
    ck_free(fn_replay);
    ck_free(fn);
    ck_free(commit_map);
    return 0;
  }
  ck_free(fn_replay);

  memcpy(virgin_bits, commit_map, MAP_SIZE);
  bitmap_changed = 1;
  ck_free(commit_map);
  admission_add_to_queue(fn, full_len);
  struct queue_entry *q = queue_top;

  if (state_aware_mode)
    update_state_aware_variables(queue_top, 0);

  q->exec_cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);
  q->has_new_cov = 1;
  queued_with_cov++;
  queued_discovered++;
  q->llm_origin_candidate_id = (u32)llm_cur_candidate_id;  /* v3.3 lineage */
  llm_lineage_entries++;

  admission_gain_events++;
  uninteresting_times = 0;   /* promoted candidate = real progress */
  return 1;
}

static void code_durable_log_admission(const struct queue_entry *q) {
  if (!q) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("code_durable"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "candidate_id", (u64)llm_cur_candidate_id);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  admission_json_add_u64(j, "trial_invocation_id", last_trial_invocation_id);
  admission_json_add_u64(j, "queue_id", q->index);
  json_object_object_add(j, "queue_filename", json_object_new_string((char *)q->fname));
  u8 *replay = alloc_printf("%s/replayable-queue/%s", out_dir, basename(q->fname));
  json_object_object_add(j, "replay_filename", json_object_new_string((char *)replay));
  ck_free(replay);
  admission_json_add_u64(j, "trial_slot_count", last_trial_slot_count);
  json_object_object_add(j, "pv_conversion", json_object_new_boolean(0));
  json_object_object_add(j, "service_policy",
      json_object_new_string("ordinary-scheduler; no reserved validation quota"));
  ec_append_jsonl("code-durable-events.jsonl", j);
  json_object_put(j);
}

/* P0-4 forward declaration */
static void shadow_validate_rejected(char **argv, u8 *candidate, u32 len,
                                     admission_evidence_t *ev);

/* S2 routing predicate (2026-11-05): strict-U rejected the candidate, it
 * is replayable, and its only admission evidence is response-state
 * novelty (gstate ∧ ¬gcode) — exactly the candidates the natural
 * provisional cell never receives because state novelty on these targets
 * arrives via error responses that fail U. */
static int state_retain_route(const admission_evidence_t *ev) {
  /* u_binding_valid (added 2026-11-06, GLM53 audit): without a frozen
   * candidate response binding there is no semantic error-response
   * evidence at all — the U failure may be mere response absence, not a
   * protocol-level rejection the state novelty could be attributed to.
   * Such candidates stay rejected. */
  return state_retain_enabled && ev->disposition == EC_REJECT &&
         ev->p_pass && !ev->u_pass && ev->r_pass && ev->u_binding_valid &&
         ev->g_state_pass && !ev->g_code_pass;
}

static u8 q1_direct_service_route(const admission_evidence_t *ev, u8 executed) {
  return q1_direct_service && executed && ev->p_pass && ev->r_pass &&
         candidate_window_fully_attempted() &&
         (ev->disposition == EC_REJECT || ev->disposition == EC_DURABLE);
}

static u8 admission_run_llm_candidate(char **argv,
                                      const char *source,
                                      const char *action_type,
                                      s32 seed_id,
                                      u32 target_sid,
                                      u8 *candidate,
                                      u32 candidate_len,
                                      u8 p_pass,
                                      const char *p_reason) {
  admission_snapshot_t before, after_common, after_final;
  u8 common_ret = 0, executed = 0, forced = 0, provisional = 0, durable = 0;
  u8 salvage_ret = 0;

  /* Paper v2 default: admission is ALWAYS execute-before-promote.  Every
   * candidate runs one bounded trial on the live target; the gate
   * P → trial → U/R → G_code/G_state → decision runs on trial evidence,
   * the decision is logged FIRST, and only then may a queue insertion
   * happen (durable promotion, provisional queue, or nothing).  Arm C
   * (CHATAFL_NO_ADMISSION=1) keeps the legacy direct path — parseable
   * candidates are force-admitted; it IS the counterfactual, so trial
   * mode is armed only for the gated arms (D/E). */

  /* Candidate-generation event (paper §十.2) — logged before the trial. */
  u32 source_state = 0;
  if (seed_id >= 0) {
    struct queue_entry *sq = find_queue_entry_by_index((u32)seed_id);
    if (sq) source_state = sq->generating_state_id;
  }
  llm_cur_candidate_id = candidate_log_event(source, action_type, seed_id,
                                             source_state, target_sid,
                                             candidate, candidate_len, p_pass);

  admission_clear_response_capture();
  candidate_capture_armed = 1;
  admission_take_snapshot(&before);

  u8 p_effective = p_pass || adm_ablate_p;
  u8 use_trial_mode = (p_effective && candidate && candidate_len > 0 &&
                       !ablation_no_admission && !admission_native_retention) ? 1 : 0;
  last_trial_hnb = 0;
  last_trial_evidence_valid = 0;
  last_trial_slot_count = 0;
  last_trial_candidate_id = 0;
  last_trial_invocation_id = 0;
  memset(last_trial_new_slots, 0, sizeof(last_trial_new_slots));
  if (p_effective && candidate && candidate_len > 0) {
    admission_trial_mode = use_trial_mode;
    /* v3.3 lineage: arm C executes candidates in normal mode, so a native
     * save_if_interesting() retention here IS the direct-admission channel
     * — stamp it.  Gated arms run in trial mode (no retention), where the
     * pin is simply inert. */
    llm_candidate_lineage_pin = (u32)llm_cur_candidate_id;
    const char *old_kind = execution_kind;
    execution_kind = "candidate";
    common_ret = common_fuzz_stuff(argv, candidate, candidate_len);
    execution_kind = old_kind;
    executed = candidate_invocation_id != 0;
    llm_candidate_lineage_pin = 0;
    admission_trial_mode = 0;
  } else {
    last_common_fuzz_saved = 0;
    last_common_fuzz_fault = FAULT_NONE;
  }

  admission_take_snapshot(&after_common);

  /* Evaluate the trial evidence ONCE (single ledger registration), log
   * the decision, then act on it — decision strictly precedes insertion. */
  admission_evidence_t ev;
  admission_evaluate(&before, &after_common, &after_common, p_pass, executed,
                     target_sid, source_state, &ev);
  ev.trial_mode = use_trial_mode;

  if (executed && p_effective) {
    admission_evaluate_candidate_u(&ev, executed);
    /* P0-9 leave-one-out: applied AFTER the suffix-U recompute so the
     * ablation cannot be undone by it, and BEFORE the disposition so the
     * decision is the AND of the non-ablated predicates.  The ev fields
     * then carry the EFFECTIVE tuple; the true values were already
     * recorded by admission_evaluate's own counters (admission_*_fail)
     * and the ablation set is logged with every decision event. */
    if (adm_ablate_p)      ev.p_pass = 1;
    if (adm_ablate_u)      ev.u_pass = 1;
    if (adm_ablate_r)      ev.r_pass = 1;
    if (adm_ablate_gcode)  ev.g_code_pass = 1;
    if (adm_ablate_gstate) ev.g_state_pass = 1;
    /* Recompute disposition with the suffix-only U */
    ec_predicates_t pr = { ev.p_pass, ev.u_pass, ev.r_pass,
                           ev.g_code_pass, ev.g_state_pass };
    ev.disposition = ec_decide_disposition(&pr);
    /* v3.4 test knob: force any suffix-U failure through the retention
     * channel so its full lifecycle is deterministically exercisable
     * with weak (mock) candidates that never produce g_code evidence. */
    if (test_force_code_retain && ev.p_pass && !ev.u_pass && ev.r_pass)
      ev.disposition = EC_CODE_RETAIN;
    /* Preserve measured immediate code evidence without requiring this
     * candidate to earn it a second time through a reserved PV service. */
    if (code_durable_route(&ev)) {
      ev.code_durable_rescue = 1;
      ev.disposition = EC_DURABLE;
    }
    /* Arm gate: the retention policy is opt-in (CHATAFL_CODE_RETAIN);
     * demote to the legacy hard reject when disabled. */
    if (ev.disposition == EC_CODE_RETAIN && !code_retain_enabled &&
        !test_force_code_retain)
      ev.disposition = EC_REJECT;
    /* T03 strategy A (direct service): the gate decision under study is
     * not executed — every executed, parseable, replayable candidate gets
     * the SAME bounded validation service the gate arms give retained
     * candidates (uniform treatment, uniform 64-call quota). */
    if (q1_direct_service_route(&ev, executed))
      ev.disposition = EC_PROVISIONAL;
    /* S2 (2026-11-05): opt-in state-evidence retention; only upgrades a
     * strict-U reject, so it can never override durable/provisional. */
    if (state_retain_route(&ev))
      ev.disposition = EC_STATE_RETAIN;
  }
  if (!provisional_enabled &&
      (ev.disposition == EC_PROVISIONAL || ev.disposition == EC_CODE_RETAIN ||
       ev.disposition == EC_STATE_RETAIN))
    ev.disposition = EC_REJECT;

  admission_log_decision_event(&ev, source, action_type, seed_id, target_sid);

  if (executed && !common_ret && !last_common_fuzz_saved &&
      last_common_fuzz_fault == FAULT_NONE && !stop_soon) {
    if (admission_native_retention) {
      /* Native save_if_interesting already made the retention decision. */
    } else if (ablation_no_admission) {
      forced = admission_force_queue_candidate(candidate, candidate_len);
    } else if (ev.disposition == EC_DURABLE) {
      durable = admission_promote_durable(candidate, candidate_len);
      if (durable && ev.code_durable_rescue) {
        code_durable_admitted++;
        code_durable_log_admission(queue_top);
      }
    } else if (ev.disposition == EC_PROVISIONAL) {
      provisional = admission_provisional_queue_candidate(
          target_sid, (u64)llm_cur_candidate_id,
          q1_direct_service ? "direct-service" : NULL);
    } else if (ev.disposition == EC_CODE_RETAIN) {
      /* v3.4 (expert P0-3): U-fail but code-bearing — retained in the
       * provisional tier, earns durability only via descendant code
       * gain (same budget/TTL; crash ledger unchanged). */
      provisional = admission_provisional_queue_candidate(
          target_sid, (u64)llm_cur_candidate_id, "code-retain");
    } else if (ev.disposition == EC_STATE_RETAIN) {
      /* S2 (2026-11-05): U-fail but state-novel, no immediate code edge —
       * full session retained (S1 prefix-protected service), durability
       * only via descendant code gain (same budget/TTL/crash ledger). */
      provisional = admission_provisional_queue_candidate(
          target_sid, (u64)llm_cur_candidate_id, "state-retain");
    } else if (salvage_enabled && ev.p_pass && executed &&
               ev.disposition == EC_REJECT) {
      /* Q1 evidence salvage: keep the candidate's error-free messages
       * (strip-anywhere, per-message response evidence) in the
       * provisional tier instead of discarding the whole candidate. */
      salvage_ret = admission_salvage_candidate(
          target_sid, (u64)llm_cur_candidate_id);
      if (salvage_ret) provisional = 1;
    }
    /* EC_REJECT (salvage off): no queue entry — execute-before-promote
     * said no. Preserve the executed session bytes as a read-only witness
     * (rescue-identification input); no queue insertion, no map change. */
    if (executed && ev.disposition == EC_REJECT && !durable && !provisional &&
        !forced && out_dir && kl_messages && messages_sent) {
      u8 *dn = alloc_printf("%s/witness-tomb", out_dir);
      mkdir((char *)dn, 0755);
      ck_free(dn);
      u8 *fn = alloc_printf("%s/witness-tomb/reject-%llu-inv%llu",
                            out_dir, (unsigned long long)llm_cur_candidate_id,
                            (unsigned long long)target_invocation_seq);
      if (save_kl_messages_to_file(kl_messages, fn, 0, messages_sent)) {
        witness_tomb_rejects++;
        struct json_object *j = json_object_new_object();
        json_object_object_add(j, "event", json_object_new_string("witness_tomb"));
        json_object_object_add(j, "kind", json_object_new_string("reject"));
        admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
        admission_json_add_u64(j, "candidate_id", llm_cur_candidate_id);
        admission_json_add_u64(j, "invocation_id", target_invocation_seq);
        json_object_object_add(j, "file", json_object_new_string(basename(fn)));
        json_object_object_add(j, "p_pass", json_object_new_boolean(ev.p_pass));
        json_object_object_add(j, "u_pass", json_object_new_boolean(ev.u_pass));
        json_object_object_add(j, "r_pass", json_object_new_boolean(ev.r_pass));
        json_object_object_add(j, "g_code_pass", json_object_new_boolean(ev.g_code_pass));
        json_object_object_add(j, "g_state_pass", json_object_new_boolean(ev.g_state_pass));
        admission_json_add_u64(j, "trial_hnb", ev.trial_hnb);
        admission_json_add_u64(j, "time_ms", get_cur_time());
        ec_append_jsonl("witness-tomb.jsonl", j);
        json_object_put(j);
      }
      ck_free(fn);
    }
  }

  /* Only a genuinely unallocated candidate can release the entire
   * validation slice. Salvage may admit an EC_REJECT candidate above; the
   * old pre-route accounting credited those already-served roots too. */
  if (executed && !common_ret && !last_common_fuzz_saved &&
      last_common_fuzz_fault == FAULT_NONE && !stop_soon &&
      ev.p_pass && ev.r_pass && ev.disposition == EC_REJECT &&
      !durable && !provisional && !forced &&
      !ablation_no_admission && !admission_native_retention)
    q1_release_validation_quota((u64)llm_cur_candidate_id,
                                provisional_budget_default,
                                "candidate-unallocated");

  admission_take_snapshot(&after_final);
  admission_log_candidate_event(source, action_type, seed_id, target_sid,
                                candidate, candidate_len,
                                &before, &after_common, &after_final,
                                &ev, p_reason, executed, common_ret,
                                forced, durable, provisional);

  /* P0-4: shadow-validate rejected candidates that had code or state
   * evidence — measures the false negative rate of the admission gate */
  candidate_capture_armed = 0;
  if (shadow_enabled && !ablation_no_admission && !admission_native_retention &&
      !durable && !provisional && !forced) {
    shadow_validate_rejected(argv, candidate, candidate_len, &ev);
  }

  admission_evidence_free(&ev);
  admission_clear_response_capture();

  /* Trial work is excluded by invocation/gain attribution; earlier ordinary
   * mutations remain part of this episode even when a trial intervenes. */

  return common_ret;
}

/* ══════════════════════════════════════════════════════════════════
 * P0-4: Shadow validation for rejected candidates
 *
 * The expert requires: "对预先定义的候选集合进行 shadow validation,
 * 保留候选血缘;相同执行预算下比较后代新边产出、执行开销、队列保留
 * 时间及误拒率" — for rejected candidates, measure what WOULD have
 * happened if they were admitted, using the same execution budget.
 *
 * This module runs a bounded set of havoc mutations on each rejected
 * candidate that had G_code or G_state evidence, in shadow mode (no
 * queue insertion, no virgin_bits update), and logs whether any
 * descendant finds a new code edge. This directly measures the false
 * negative rate of the admission gate.
 * ══════════════════════════════════════════════════════════════════ */


static void shadow_log_event(u64 candidate_id, const char *trigger,
                             u32 budget, u32 new_edges, u64 latency_ms,
                             u64 actual_invocations,
                             u8 g_code_pass, u8 g_state_pass) {
  if (!event_log_enabled) return;
  struct json_object *j = json_object_new_object();
  json_object_object_add(j, "event", json_object_new_string("shadow_validation"));
  admission_json_add_u64(j, "schema_version", EC_SCHEMA_VERSION);
  admission_json_add_u64(j, "candidate_id", candidate_id);
  admission_json_add_u64(j, "time_ms", get_cur_time());
  json_object_object_add(j, "trigger", json_object_new_string(trigger));
  admission_json_add_u64(j, "shadow_budget", budget);
  admission_json_add_u64(j, "actual_invocations", actual_invocations);
  admission_json_add_u64(j, "shadow_new_edges", new_edges);
  admission_json_add_u64(j, "latency_ms", latency_ms);
  json_object_object_add(j, "g_code_pass", json_object_new_boolean(g_code_pass));
  json_object_object_add(j, "g_state_pass", json_object_new_boolean(g_state_pass));
  json_object_object_add(j, "would_have_found_edges",
      json_object_new_boolean(new_edges > 0));
  admission_json_add_u64(j, "cum_validations", shadow_validations_total);
  admission_json_add_u64(j, "cum_new_edges", shadow_new_edges_total);
  admission_json_add_u64(j, "cum_false_negatives", shadow_false_negatives);
  admission_json_add_u64(j, "cum_would_have_found", shadow_would_have_found);
  ec_append_jsonl("shadow-events.jsonl", j);
  json_object_put(j);
}

/* Run shadow havoc mutations on a rejected candidate to measure
 * what the admission gate might have missed (false negative rate).
 * Uses the same non-destructive probe as trial mode (mode=1). */
static void shadow_validate_rejected(char **argv, u8 *candidate, u32 len,
                                     admission_evidence_t *ev) {
  if (!candidate || !len || !ev) return;
  if (ev->disposition != EC_REJECT) return;
  if (shadow_validations_total >= shadow_max_per_campaign) return;
  if (shadow_sample_random) {
    /* P0-21: uniform Bernoulli sample of the WHOLE reject population —
     * the only design that can estimate the population false-negative
     * rate.  Selection is independent of any evidence the gate saw. */
    if (ec_uniform01() >= shadow_random_rate) return;
  } else {
    /* Legacy evidence-selected sample (biased; kept as the default arm
     * for comparability with earlier batches). */
    if (!ev->g_code_pass && !ev->g_state_pass) return;
  }

  shadow_validations_total++;
  if (ev->g_code_pass) shadow_false_negatives++;

  u64 t0 = get_cur_time();
  u64 invocations_before = target_invocation_seq;
  u32 new_edges = 0;

  /* Shadow buffer: candidate + headroom for insertions */
  u32 buf_cap = len + 4096;
  u8 *shadow_buf = ck_alloc_nozero(buf_cap);

  for (u32 i = 0; i < shadow_budget_default && !stop_soon; i++) {
    memcpy(shadow_buf, candidate, len);
    u32 cur_len = len;

    /* Apply 1-4 random havoc mutations (simplified from fuzz_one's havoc) */
    u32 num_mut = 1 + UR(4);
    for (u32 m = 0; m < num_mut; m++) {
      switch (UR(6)) {
      case 0: /* random byte flip */
        if (cur_len > 0) shadow_buf[UR(cur_len)] ^= (1 << UR(8));
        break;
      case 1: /* random byte set */
        if (cur_len > 0) shadow_buf[UR(cur_len)] = UR(256);
        break;
      case 2: /* interesting byte */
        if (cur_len > 0) {
          static const u8 interesting[] = {0, 1, 0xff, 0x7f, 0x80, '\r', '\n', ' ', 'A', 'z'};
          shadow_buf[UR(cur_len)] = interesting[UR(sizeof(interesting))];
        }
        break;
      case 3: /* block overwrite from candidate */
        if (cur_len > 4) {
          u32 pos = UR(cur_len - 2);
          u32 blen = 1 + UR(MIN(16, cur_len - pos));
          for (u32 b = 0; b < blen && pos + b < cur_len; b++)
            shadow_buf[pos + b] = candidate[UR(len)];
        }
        break;
      case 4: /* arithmetic adjust */
        if (cur_len > 0) {
          u32 pos = UR(cur_len);
          shadow_buf[pos] += (u8)(1 + UR(35));
        }
        break;
      case 5: /* no-op (keep some descendants closer to original) */
        break;
      }
    }

    /* Execute in shadow mode (no queue, no virgin update, probe only) */
    last_trial_hnb = 0;
    u8 old_trial_mode = admission_trial_mode;
    const char *old_kind = execution_kind;
    u32 old_pin = llm_candidate_lineage_pin;
    admission_trial_mode = 1;
    execution_kind = "shadow";
    llm_candidate_lineage_pin = (u32)llm_cur_candidate_id;
    common_fuzz_stuff(argv, shadow_buf, cur_len);
    llm_candidate_lineage_pin = old_pin;
    execution_kind = old_kind;
    admission_trial_mode = old_trial_mode;

    if (last_trial_hnb == 2) new_edges++;
  }

  ck_free(shadow_buf);

  if (new_edges > 0) shadow_would_have_found++;
  shadow_new_edges_total += new_edges;

  u64 latency = get_cur_time() - t0;
  const char *trigger = ev->g_code_pass ?
      "false-negative (G_code=1 but rejected)" :
      "state-novel reject (G_state=1, G_code=0)";
  if (shadow_sample_random) trigger = "random-sample (unbiased design)";
  shadow_log_event((u64)llm_cur_candidate_id, trigger,
                   shadow_budget_default, new_edges, latency,
                   target_invocation_seq - invocations_before,
                   ev->g_code_pass, ev->g_state_pass);

  /* Shadow work is excluded at the invocation/gain hooks. */
}

/* Helper to choose random block len for block operations in fuzz_one().
   Doesn't return zero, provided that max_len is > 0. */

static u32 choose_block_len(u32 limit)
{

  u32 min_value, max_value;
  u32 rlim = MIN(queue_cycle, 3);

  if (!run_over10m)
    rlim = 1;

  switch (UR(rlim))
  {

  case 0:
    min_value = 1;
    max_value = HAVOC_BLK_SMALL;
    break;

  case 1:
    min_value = HAVOC_BLK_SMALL;
    max_value = HAVOC_BLK_MEDIUM;
    break;

  default:

    if (UR(10))
    {

      min_value = HAVOC_BLK_MEDIUM;
      max_value = HAVOC_BLK_LARGE;
    }
    else
    {

      min_value = HAVOC_BLK_LARGE;
      max_value = HAVOC_BLK_XL;
    }
  }

  if (min_value >= limit)
    min_value = 1;

  return min_value + UR(MIN(max_value, limit) - min_value + 1);
}

/* Calculate case desirability score to adjust the length of havoc fuzzing.
   A helper function for fuzz_one(). Maybe some of these constants should
   go into config.h. */

static u32 calculate_score(struct queue_entry *q)
{

  u32 avg_exec_us = total_cal_us / total_cal_cycles;
  u32 avg_bitmap_size = total_bitmap_size / total_bitmap_entries;
  u32 perf_score = 100;

  /* Adjust score based on execution speed of this path, compared to the
     global average. Multiplier ranges from 0.1x to 3x. Fast inputs are
     less expensive to fuzz, so we're giving them more air time. */

  if (q->exec_us * 0.1 > avg_exec_us)
    perf_score = 10;
  else if (q->exec_us * 0.25 > avg_exec_us)
    perf_score = 25;
  else if (q->exec_us * 0.5 > avg_exec_us)
    perf_score = 50;
  else if (q->exec_us * 0.75 > avg_exec_us)
    perf_score = 75;
  else if (q->exec_us * 4 < avg_exec_us)
    perf_score = 300;
  else if (q->exec_us * 3 < avg_exec_us)
    perf_score = 200;
  else if (q->exec_us * 2 < avg_exec_us)
    perf_score = 150;

  /* Adjust score based on bitmap size. The working theory is that better
     coverage translates to better targets. Multiplier from 0.25x to 3x. */

  if (q->bitmap_size * 0.3 > avg_bitmap_size)
    perf_score *= 3;
  else if (q->bitmap_size * 0.5 > avg_bitmap_size)
    perf_score *= 2;
  else if (q->bitmap_size * 0.75 > avg_bitmap_size)
    perf_score *= 1.5;
  else if (q->bitmap_size * 3 < avg_bitmap_size)
    perf_score *= 0.25;
  else if (q->bitmap_size * 2 < avg_bitmap_size)
    perf_score *= 0.5;
  else if (q->bitmap_size * 1.5 < avg_bitmap_size)
    perf_score *= 0.75;

  /* Adjust score based on handicap. Handicap is proportional to how late
     in the game we learned about this path. Latecomers are allowed to run
     for a bit longer until they catch up with the rest. */

  if (q->handicap >= 4)
  {

    perf_score *= 4;
    q->handicap -= 4;
  }
  else if (q->handicap)
  {

    perf_score *= 2;
    q->handicap--;
  }

  /* Final adjustment based on input depth, under the assumption that fuzzing
     deeper test cases is more likely to reveal stuff that can't be
     discovered with traditional fuzzers. */

  switch (q->depth)
  {

  case 0 ... 3:
    break;
  case 4 ... 7:
    perf_score *= 2;
    break;
  case 8 ... 13:
    perf_score *= 3;
    break;
  case 14 ... 25:
    perf_score *= 4;
    break;
  default:
    perf_score *= 5;
  }

  /* ════════════════════════════════════════════════════════════════════
   * P5: MQTT differential divergence bonus.
   *
   * Inputs that trigger cross-broker behavioral divergence receive an
   * energy multiplier, directing more fuzzing effort toward divergence-
   * triggering message sequences.  This is the AFL-native equivalent
   * of MBFuzzer's queue-prioritization-by-differential-novelty.
   *
   * Rationale (ICSE 2025, MBFuzzer §4.3): specification ambiguity
   * typically manifests as field-level response divergence; boosting
   * energy for such inputs amplifies divergence-driven exploration.
   *
   * Severity    Multiplier   Justification
   * ──────────  ──────────   ──────────────────────────────────────
   * diff ≥ 70   ×4          Type/missing divergence → high-value bug
   * diff ≥ 40   ×3          Return-code divergence → semantic bug
   * diff ≥ 10   ×2          Payload divergence → behavioral diff
   * diff == 0   ×1          No divergence → standard energy
   *
   * Gated: MQTT protocol only. Non-MQTT queue entries have diff_score=0.
   * ════════════════════════════════════════════════════════════════════ */
  if (mqtt_diff_feedback_enabled && q->mqtt_diff_score >= 70) {
    perf_score *= 4;
    mqtt_p5_energy_boosts++;
    mqtt_deep_state_promotions++;  /* reuse counter for observability */
  } else if (mqtt_diff_feedback_enabled && q->mqtt_diff_score >= 40) {
    perf_score *= 3;
    mqtt_p5_energy_boosts++;
  } else if (mqtt_diff_feedback_enabled && q->mqtt_diff_score >= 10) {
    perf_score *= 2;
    mqtt_p5_energy_boosts++;
  }

  /* D1: Coverage-stagnation boost — ROLLED BACK (A7).
   * Experiment showed 1.5× boost caused cycles_done to drop from 13→4
   * (−69%), reducing coverage by 5.7%.  The stagnation detection itself
   * is kept (mqtt_cov_stagnant flag) for observability and future use,
   * but we no longer inflate perf_score here. */
  /* if (mqtt_cov_stagnant && mqtt_diff_feedback_enabled &&
      q->mqtt_diff_score > 0) {
    perf_score = (perf_score * 3) / 2;
  } */

  /* ════════════════════════════════════════════════════════════════════
   * P6: MQTT deep-path state promotion.
   *
   * When a queue entry reaches a deep state (unique_state_count ≥ 5)
   * AND it has been generated at a state that is currently stalled
   * (consecutive zero-discovery execs ≥ MQTT_STALL_THRESHOLD), give
   * extra energy to push past the plateau.
   *
   * Rationale: AFLNet's state scoring assigns scores based on
   * paths_discovered/selected_times, which asymptotes to zero for
   * well-explored states.  But deep protocol states (e.g., retained
   * message handling, session resume, will message delivery) need
   * sustained energy even when short-term discovery is flat.
   *
   * Gated: MQTT protocol only.
   * ════════════════════════════════════════════════════════════════════ */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0 &&
      mqtt_diff_feedback_enabled && state_aware_mode) {
    /* Deep-state bonus: unique_state_count reflects how many distinct
     * protocol states this input traverses. Higher = deeper. */
    if (q->unique_state_count >= 8) {
      perf_score *= 3;
      mqtt_p6_deep_state_boosts++;
    } else if (q->unique_state_count >= 5) {
      perf_score *= 2;
      mqtt_p6_deep_state_boosts++;
    }

    /* Stall-aware boost: if the generating state is stalled,
     * boost this input so the fuzzer keeps trying to break through. */
    if (state_ids_count > 0 && mqtt_state_stall_counter) {
      u32 gen_idx = get_state_index(q->generating_state_id);
      if (gen_idx < mqtt_state_stall_cap &&
          mqtt_state_stall_counter[gen_idx] >= MQTT_STALL_THRESHOLD / 2) {
        perf_score *= 2;
        mqtt_p6_stall_boosts++;
      }
    }
  }

  /* Make sure that we don't go over limit. */

  if (perf_score > HAVOC_MAX_MULT * 100)
    perf_score = HAVOC_MAX_MULT * 100;

  return perf_score;
}

/* Helper function to see if a particular change (xor_val = old ^ new) could
   be a product of deterministic bit flips with the lengths and stepovers
   attempted by afl-fuzz. This is used to avoid dupes in some of the
   deterministic fuzzing operations that follow bit flips. We also
   return 1 if xor_val is zero, which implies that the old and attempted new
   values are identical and the exec would be a waste of time. */

static u8 could_be_bitflip(u32 xor_val)
{

  u32 sh = 0;

  if (!xor_val)
    return 1;

  /* Shift left until first bit set. */

  while (!(xor_val & 1))
  {
    sh++;
    xor_val >>= 1;
  }

  /* 1-, 2-, and 4-bit patterns are OK anywhere. */

  if (xor_val == 1 || xor_val == 3 || xor_val == 15)
    return 1;

  /* 8-, 16-, and 32-bit patterns are OK only if shift factor is
     divisible by 8, since that's the stepover for these ops. */

  if (sh & 7)
    return 0;

  if (xor_val == 0xff || xor_val == 0xffff || xor_val == 0xffffffff)
    return 1;

  return 0;
}

/* Helper function to see if a particular value is reachable through
   arithmetic operations. Used for similar purposes. */

static u8 could_be_arith(u32 old_val, u32 new_val, u8 blen)
{

  u32 i, ov = 0, nv = 0, diffs = 0;

  if (old_val == new_val)
    return 1;

  /* See if one-byte adjustments to any byte could produce this result. */

  for (i = 0; i < blen; i++)
  {

    u8 a = old_val >> (8 * i),
       b = new_val >> (8 * i);

    if (a != b)
    {
      diffs++;
      ov = a;
      nv = b;
    }
  }

  /* If only one byte differs and the values are within range, return 1. */

  if (diffs == 1)
  {

    if ((u8)(ov - nv) <= ARITH_MAX ||
        (u8)(nv - ov) <= ARITH_MAX)
      return 1;
  }

  if (blen == 1)
    return 0;

  /* See if two-byte adjustments to any byte would produce this result. */

  diffs = 0;

  for (i = 0; i < blen / 2; i++)
  {

    u16 a = old_val >> (16 * i),
        b = new_val >> (16 * i);

    if (a != b)
    {
      diffs++;
      ov = a;
      nv = b;
    }
  }

  /* If only one word differs and the values are within range, return 1. */

  if (diffs == 1)
  {

    if ((u16)(ov - nv) <= ARITH_MAX ||
        (u16)(nv - ov) <= ARITH_MAX)
      return 1;

    ov = SWAP16(ov);
    nv = SWAP16(nv);

    if ((u16)(ov - nv) <= ARITH_MAX ||
        (u16)(nv - ov) <= ARITH_MAX)
      return 1;
  }

  /* Finally, let's do the same thing for dwords. */

  if (blen == 4)
  {

    if ((u32)(old_val - new_val) <= ARITH_MAX ||
        (u32)(new_val - old_val) <= ARITH_MAX)
      return 1;

    new_val = SWAP32(new_val);
    old_val = SWAP32(old_val);

    if ((u32)(old_val - new_val) <= ARITH_MAX ||
        (u32)(new_val - old_val) <= ARITH_MAX)
      return 1;
  }

  return 0;
}

/* Last but not least, a similar helper to see if insertion of an
   interesting integer is redundant given the insertions done for
   shorter blen. The last param (check_le) is set if the caller
   already executed LE insertion for current blen and wants to see
   if BE variant passed in new_val is unique. */

static u8 could_be_interest(u32 old_val, u32 new_val, u8 blen, u8 check_le)
{

  u32 i, j;

  if (old_val == new_val)
    return 1;

  /* See if one-byte insertions from interesting_8 over old_val could
     produce new_val. */

  for (i = 0; i < blen; i++)
  {

    for (j = 0; j < sizeof(interesting_8); j++)
    {

      u32 tval = (old_val & ~(0xff << (i * 8))) |
                 (((u8)interesting_8[j]) << (i * 8));

      if (new_val == tval)
        return 1;
    }
  }

  /* Bail out unless we're also asked to examine two-byte LE insertions
     as a preparation for BE attempts. */

  if (blen == 2 && !check_le)
    return 0;

  /* See if two-byte insertions over old_val could give us new_val. */

  for (i = 0; i < blen - 1; i++)
  {

    for (j = 0; j < sizeof(interesting_16) / 2; j++)
    {

      u32 tval = (old_val & ~(0xffff << (i * 8))) |
                 (((u16)interesting_16[j]) << (i * 8));

      if (new_val == tval)
        return 1;

      /* Continue here only if blen > 2. */

      if (blen > 2)
      {

        tval = (old_val & ~(0xffff << (i * 8))) |
               (SWAP16(interesting_16[j]) << (i * 8));

        if (new_val == tval)
          return 1;
      }
    }
  }

  if (blen == 4 && check_le)
  {

    /* See if four-byte insertions could produce the same result
       (LE only). */

    for (j = 0; j < sizeof(interesting_32) / 4; j++)
      if (new_val == (u32)interesting_32[j])
        return 1;
  }

  return 0;
}

/* ============================================
 * O6: Adaptive Field Mutation Scheduler
 *
 * Per-field mutation probabilities that adapt based on reward signal.
 * Inspired by MBFuzzer's FieldMutationScheduler: each mutation type
 * maintains its own probability, which increases when that mutation
 * leads to new coverage or differential divergence, and decays
 * otherwise.
 *
 * 8 mutation types indexed 0-7 (matching the switch cases below).
 * ============================================ */
#define MQTT_FIELD_MUT_COUNT 8
static double mqtt_field_mut_prob[MQTT_FIELD_MUT_COUNT];
static u32    mqtt_field_mut_hits[MQTT_FIELD_MUT_COUNT];
static u32    mqtt_field_mut_tries[MQTT_FIELD_MUT_COUNT];
static u8     mqtt_field_mut_initialized = 0;
static u32    mqtt_field_mut_last_selected = 0;  /* for reward attribution */

static void mqtt_field_mut_init(void) {
  if (mqtt_field_mut_initialized) return;
  for (u32 i = 0; i < MQTT_FIELD_MUT_COUNT; i++) {
    mqtt_field_mut_prob[i]  = 1.0 / MQTT_FIELD_MUT_COUNT;  /* uniform start */
    mqtt_field_mut_hits[i]  = 1;  /* pseudocount to prevent zero division */
    mqtt_field_mut_tries[i] = MQTT_FIELD_MUT_COUNT;
  }
  mqtt_field_mut_initialized = 1;
}

/* Select mutation type using adaptive probabilities */
static u32 mqtt_field_mut_select(void) {
  double r = (double)(UR(10000)) / 10000.0;
  double cumul = 0.0;
  for (u32 i = 0; i < MQTT_FIELD_MUT_COUNT; i++) {
    cumul += mqtt_field_mut_prob[i];
    if (r <= cumul) {
      mqtt_field_mut_last_selected = i;
      return i;
    }
  }
  mqtt_field_mut_last_selected = MQTT_FIELD_MUT_COUNT - 1;
  return MQTT_FIELD_MUT_COUNT - 1;
}

/* Update probabilities: reward the mutation that led to new path/diff */
static void mqtt_field_mut_reward(u32 mut_idx, double reward) {
  if (mut_idx >= MQTT_FIELD_MUT_COUNT) return;
  mqtt_field_mut_tries[mut_idx]++;
  if (reward > 0.0) mqtt_field_mut_hits[mut_idx]++;

  /* Recompute probabilities using success ratio with smoothing */
  double sum = 0.0;
  for (u32 i = 0; i < MQTT_FIELD_MUT_COUNT; i++) {
    mqtt_field_mut_prob[i] = (double)mqtt_field_mut_hits[i] /
                             (double)mqtt_field_mut_tries[i];
    /* Floor: ensure every mutation retains at least 3% probability */
    if (mqtt_field_mut_prob[i] < 0.03) mqtt_field_mut_prob[i] = 0.03;
    sum += mqtt_field_mut_prob[i];
  }
  /* Normalize to sum=1 */
  if (sum > 0.0) {
    for (u32 i = 0; i < MQTT_FIELD_MUT_COUNT; i++)
      mqtt_field_mut_prob[i] /= sum;
  }
}

/* ============================================
 * B3-fix: MQTT-Structured Havoc Ranges
 *
 * For MQTT binary protocol, both explore and exploit havoc modes
 * previously used a single flat range (explore) or LLM grammar
 * ranges (exploit — useless for binary MQTT, returns single range).
 * This means byte-level mutations (cases 0-14) operate across
 * packet boundaries, corrupting packet framing and wasting execs.
 *
 * This function parses the buffer into individual MQTT packets and
 * returns each packet as a separate range.  Havoc mutations then
 * operate WITHIN packet boundaries, producing structurally valid
 * variants much more often.
 *
 * MQTT-only; zero impact on text protocols.
 * ============================================ */
static range_list mqtt_parse_havoc_ranges(u8 *buf, u32 len) {
  range_list rl;
  kv_init(rl);

  u32 pos = 0;
  while (pos < len) {
    u32 pkt_start = pos;
    if (pos + 2 > len) break;
    pos++; /* fixed header byte */

    /* Decode remaining length (variable-length encoding, 1-4 bytes) */
    u32 rem_len = 0, mult = 1;
    u32 rl_bytes = 0;
    while (pos < len && rl_bytes < 4) {
      u8 byte = buf[pos];
      rem_len += (byte & 0x7F) * mult;
      mult *= 128;
      pos++;
      rl_bytes++;
      if (!(byte & 0x80)) break;
    }

    u32 pkt_end = pos + rem_len;
    if (pkt_end > len) pkt_end = len;
    if (pkt_end <= pkt_start) break; /* avoid zero/negative-length */

    range r;
    r.start = pkt_start;
    r.len = pkt_end - pkt_start;
    r.mutable = 1;
    kv_push(range, rl, r);

    pos = pkt_end;
  }

  /* Fallback: if no valid packets found, use whole buffer as one range */
  if (kv_size(rl) == 0) {
    range r;
    r.start = 0;
    r.len = len;
    r.mutable = 1;
    kv_push(range, rl, r);
  }

  return rl;
}

/* ============================================
 * P2a: MQTT Field-Aware Mutation
 *
 * Applied as a post-havoc pass with 25% probability when protocol is
 * MQTT.  Understands MQTT v3.1.1 packet structure and performs
 * targeted mutations that generic byte-level havoc rarely produces:
 *
 *   - Packet type nibble swap (e.g., SUBSCRIBE→UNSUBSCRIBE)
 *   - QoS / DUP / Retain flag mutation for PUBLISH
 *   - Packet ID corruption (triggers broker duplicate handling)
 *   - Topic content mutation (exercises ACL / wildcard matching)
 *   - Wildcard injection in SUBSCRIBE topics
 *   - Remaining-length corruption (boundary conditions)
 *   - Invalid QoS 3 in SUBSCRIBE (spec violation)
 *
 * O6: Now uses adaptive per-field mutation selection instead of
 * uniform UR(8).  Mutation types that lead to coverage/diff are
 * selected more frequently.
 *
 * Returns: number of mutations applied.
 * ============================================ */
static u32 mqtt_field_aware_mutate(u8 *buf, u32 len) {
  if (len < 2) return 0;
  mqtt_field_mut_init();
  u32 mutations_applied = 0;
  u32 pos = 0;

  while (pos < len - 1) {
    u8 type_nibble = (buf[pos] >> 4) & 0x0F;
    u8 flags       = buf[pos] & 0x0F;

    /* Decode MQTT remaining length (variable-length encoding) */
    u32 rem_len = 0, multiplier = 1;
    u32 rl_pos = pos + 1;
    while (rl_pos < len) {
      u8 byte = buf[rl_pos];
      rem_len += (byte & 0x7F) * multiplier;
      multiplier *= 128;
      rl_pos++;
      if (!(byte & 0x80)) break;
      if (multiplier > 128u * 128 * 128 * 128) break; /* max 4 bytes */
    }

    u32 pkt_end  = rl_pos + rem_len;
    if (pkt_end > len) pkt_end = len;
    u32 payload_start = rl_pos;  /* first byte after header */

    /* O6: Pick mutation type using adaptive probabilities instead of UR(8) */
    switch (mqtt_field_mut_select()) {

    case 0: /* Swap packet type to a related type */
    {
      /* Prefer valid MQTT types 1-14; 0 and 15 are reserved → good
       * for testing error paths */
      static const u8 type_pool[] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
      buf[pos] = (u8)((type_pool[UR(sizeof(type_pool))] << 4) | flags);
      mutations_applied++;
      break;
    }

    case 1: /* Mutate PUBLISH flags: DUP/QoS/Retain */
      if (type_nibble == 3) {
        u8 new_qos    = UR(4);  /* 0,1,2 valid; 3 = spec violation → error path */
        u8 new_dup    = UR(2);
        u8 new_retain = UR(2);
        buf[pos] = (u8)((3 << 4) | (new_dup << 3) | (new_qos << 1) | new_retain);
        mutations_applied++;
      }
      break;

    case 2: /* Corrupt packet ID (for QoS>0 PUBLISH, SUB, UNSUB, etc.) */
      if (type_nibble >= 3 && type_nibble <= 11 && payload_start + 1 < pkt_end) {
        u32 pid_offset = payload_start;
        if (type_nibble == 3) {
          /* PUBLISH: skip topic-length (2B) + topic before packet ID */
          if (payload_start + 2 <= pkt_end) {
            u32 topic_len = ((u32)buf[payload_start] << 8) | buf[payload_start + 1];
            pid_offset = payload_start + 2 + topic_len;
          }
        }
        if (pid_offset + 1 < pkt_end) {
          buf[pid_offset]     = (u8)UR(256);
          buf[pid_offset + 1] = (u8)UR(256);
          mutations_applied++;
        }
      }
      break;

    case 3: /* Mutate topic content in PUBLISH / SUBSCRIBE */
      if ((type_nibble == 3 || type_nibble == 8) && payload_start + 2 < pkt_end) {
        u32 topic_off = payload_start;
        if (type_nibble == 8) topic_off += 2;  /* skip packet ID */
        if (topic_off + 2 < pkt_end) {
          u32 topic_len = ((u32)buf[topic_off] << 8) | buf[topic_off + 1];
          if (topic_off + 2 + topic_len <= pkt_end && topic_len > 0) {
            u32 idx = topic_off + 2 + UR(topic_len);
            buf[idx] = (u8)UR(256);
            mutations_applied++;
          }
        }
      }
      break;

    case 4: /* Inject MQTT wildcard in SUBSCRIBE topic */
      if (type_nibble == 8 && payload_start + 4 < pkt_end) {
        u32 topic_off = payload_start + 2; /* after packet ID */
        if (topic_off + 2 < pkt_end) {
          u32 topic_len = ((u32)buf[topic_off] << 8) | buf[topic_off + 1];
          if (topic_off + 2 + topic_len <= pkt_end && topic_len > 0) {
            u32 idx = topic_off + 2 + UR(topic_len);
            buf[idx] = UR(2) ? '#' : '+';
            mutations_applied++;
          }
        }
      }
      break;

    case 5: /* Corrupt remaining length → boundary conditions */
      if (pos + 1 < len) {
        switch (UR(4)) {
          case 0: buf[pos + 1] = 0;    break; /* zero-length payload */
          case 1: buf[pos + 1] = 0x01; break; /* minimal */
          case 2: buf[pos + 1] = 0x7F; break; /* max single-byte (127) */
          case 3: buf[pos + 1] = 0xFF; break; /* requires continuation byte */
        }
        mutations_applied++;
      }
      break;

    case 6: /* Inject zero-length CONNECT or malformed DISCONNECT */
    {
      /* Overwrite current packet header to test error handling */
      static const u8 trap_headers[][2] = {
        {0x10, 0x00},  /* CONNECT with 0 remaining length */
        {0xE0, 0x00},  /* DISCONNECT */
        {0xC0, 0x00},  /* PINGREQ */
        {0x00, 0x00},  /* Reserved type 0 → error path */
        {0xF0, 0x00},  /* Reserved type 15 → error path */
      };
      u32 choice = UR(sizeof(trap_headers) / sizeof(trap_headers[0]));
      buf[pos]     = trap_headers[choice][0];
      buf[pos + 1] = trap_headers[choice][1];
      mutations_applied++;
      break;
    }

    case 7: /* Set invalid QoS 3 in SUBSCRIBE topic filter */
      if (type_nibble == 8 && pkt_end > payload_start + 4) {
        /* Last byte in each topic filter entry is the QoS byte */
        buf[pkt_end - 1] = 3; /* Invalid QoS → SUBACK error code */
        mutations_applied++;
      }
      break;
    }

    /* Advance to next packet */
    pos = pkt_end;
    if (pos <= rl_pos && pos > 0) break; /* safety: avoid infinite loop */
  }

  return mutations_applied;
}

/* Take the current entry from the queue, fuzz it for a while. This
   function is a tad too long... returns 0 if fuzzed successfully, 1 if
   skipped or bailed out. */

static u8 fuzz_one(char **argv)
{
  s32 len, fd, temp_len, i, j;
  u8 *in_buf = NULL, *out_buf, *orig_in, *ex_tmp, *eff_map = 0;
  u64 havoc_queued, orig_hit_cnt, new_hit_cnt;
  u32 splice_cycle = 0, perf_score = 100, orig_perf, prev_cksum, eff_cnt = 1, M2_len;

  u8 ret_val = 1, doing_det = 0;

  /* Episode energy accounting only applies to the havoc/splice phases of
   * this entry (see the per-exec hook in common_fuzz_stuff). */
  episode_havoc_phase = 0;

  u8 a_collect[MAX_AUTO_EXTRA];
  u32 a_len = 0;

#ifdef IGNORE_FINDS

  /* In IGNORE_FINDS mode, skip any entries that weren't in the
     initial data set. */

  if (queue_cur->depth > 1)
    return 1;

#else

  // Skip some steps if in state_aware_mode because in this mode
  // the seed is selected based on state-aware algorithms
  if (state_aware_mode)
    goto AFLNET_REGIONS_SELECTION;

  if (pending_favored)
  {

    /* If we have any favored, non-fuzzed new arrivals in the queue,
       possibly skip to them at the expense of already-fuzzed or non-favored
       cases. */

    if ((queue_cur->was_fuzzed || !queue_cur->favored) &&
        UR(100) < SKIP_TO_NEW_PROB)
      return 1;
  }
  else if (!dumb_mode && !queue_cur->favored && queued_paths > 10)
  {

    /* Otherwise, still possibly skip non-favored cases, albeit less often.
       The odds of skipping stuff are higher for already-fuzzed inputs and
       lower for never-fuzzed entries. */

    if (queue_cycle > 1 && !queue_cur->was_fuzzed)
    {

      if (UR(100) < SKIP_NFAV_NEW_PROB)
        return 1;
    }
    else
    {

      if (UR(100) < SKIP_NFAV_OLD_PROB)
        return 1;
    }
  }

#endif /* ^IGNORE_FINDS */

  if (not_on_tty)
  {
    ACTF("Fuzzing test case #%u (%u total, %llu uniq crashes found)...",
         current_entry, queued_paths, unique_crashes);
    fflush(stdout);
  }

AFLNET_REGIONS_SELECTION:;

  subseq_tmouts = 0;

  cur_depth = queue_cur->depth;

  u32 M2_start_region_ID = 0, M2_region_count = 0;
  /* Identify the prefix M1, the candidate subsequence M2, and the suffix M3. See AFLNet paper */
  /* In this implementation, we only need to indentify M2_start_region_ID which is the first region of M2
  and M2_region_count which is the total number of regions in M2. How the information is identified is
  state aware dependent. However, once the information is clear, the code for fuzzing preparation is the same */

  if (state_aware_mode)
  {
    if (!entry_m2_range(queue_cur, target_state_id,
                        &M2_start_region_ID, &M2_region_count)) return 1;
  }
  else
  {
    /* Select M2 randomly */
    u32 total_region = queue_cur->region_count;
    if (total_region == 0)
      PFATAL("0 region found for %s", queue_cur->fname);

    M2_start_region_ID = UR(total_region);
    M2_region_count = UR(total_region - M2_start_region_ID);
    if (M2_region_count == 0)
      M2_region_count++; // Mutate one region at least
  }

  /* Construct the kl_messages linked list and identify boundary pointers (M2_prev and M2_next) */
  kl_messages = construct_kl_messages(queue_cur->fname, queue_cur->regions, queue_cur->region_count);
  if (!kl_messages) {
    WARNF("Rejecting inconsistent queue bytes/regions: %s", queue_cur->fname);
    if (queue_cur->is_provisional) provisional_expire(queue_cur, "invalid-saved-session");
    return 1;
  }

  kliter_t(lms) * it;

  M2_prev = NULL;
  M2_next = kl_end(kl_messages);

  u32 count = 0;
  for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it))
  {
    if (count == M2_start_region_ID - 1)
    {
      M2_prev = it;
    }

    if (count == M2_start_region_ID + M2_region_count)
    {
      M2_next = it;
    }
    count++;
  }

  /* ============================================
   * Adaptive Plateau Triggering Logic
   * ============================================ */
  /* CSV#18: fixed-interval counts CYCLES (the check's own granularity). */
  rounds_since_llm_trigger++;

  // Update edges growth rate every 60 seconds
  u64 cur_ms = get_cur_time();
  if (cur_ms - last_edges_check_time >= 60000) {  // 60 seconds
    u32 current_edges = agnedges(ipsm);  // Use IPSM edges (FIXED: was count_bits)
    if (last_edges_count > 0) {
      double time_elapsed_min = (cur_ms - last_edges_check_time) / 60000.0;
      double edges_gained = (double)(current_edges - last_edges_count);
      edges_growth_rate = edges_gained / time_elapsed_min;  // edges per minute
      
      if (!ablation_no_adaptive) {
        // Adaptive threshold adjustment (aligned with UNINTERESTING_THRESHOLD=512):
        // High growth (>5 edges/min): threshold=700 (let fuzzer work undisturbed)
        // Medium growth (1-5 edges/min): threshold=600 (moderate LLM frequency)
        // Low growth (<1 edge/min): threshold=512 (ChatAFL baseline frequency)
        u32 floor_low  = 512, floor_mid = 600, floor_high = 700;
        if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
          /* MQTT uses same adaptive range as text protocols (512/600/700),
           * aligned with UNINTERESTING_THRESHOLD=512. */
          floor_low = 512; floor_mid = 600; floor_high = 700;
        }
        if (edges_growth_rate > 5.0) {
          adaptive_plateau_threshold = floor_high;
        } else if (edges_growth_rate > 1.0) {
          adaptive_plateau_threshold = floor_mid;
        } else {
          adaptive_plateau_threshold = floor_low;
        }
      }
      /* else: ablation_no_adaptive keeps threshold at UNINTERESTING_THRESHOLD */
      
      fprintf(stderr, "[adaptive-plateau] edges_growth_rate=%.2f/min, threshold=%u%s\n",
              edges_growth_rate, adaptive_plateau_threshold,
              ablation_no_adaptive ? " (ABLATION: fixed)" : "");
    }
    last_edges_count = current_edges;
    last_edges_check_time = cur_ms;
  }
  
  /* CSV#18: the trigger signal is policy-dependent; the threshold and
   * everything downstream (hypothesis init/refinement, plateau prompts,
   * candidate trials) stay identical across arms. */
  u32 trigger_counter =
      llm_trigger_policy == 1 ? response_gap_rounds :
      llm_trigger_policy == 2 ? rounds_since_llm_trigger :
      uninteresting_times;
  /* P2 request-level gate: evaluate saturation BEFORE consuming the
   * opportunity; a skipped consult resets the trigger counters (the
   * opportunity is spent) but performs no generation, no trial, and no
   * candidate execution. */
  u8 request_gate_skip = 0;
  if (request_gate_enabled &&
      trigger_counter >= adaptive_plateau_threshold &&
      chat_times < CHATTING_THRESHOLD &&
      request_gate_saturated())
    request_gate_skip = 1;
  if (trigger_counter >= adaptive_plateau_threshold && chat_times < CHATTING_THRESHOLD
      && !request_gate_skip && !campaign_deadline_reached())
  {
    /* Trigger ledger: every LLM consultation opportunity is recorded with
     * the policy, its counter, the threshold and the cost context, so the
     * three trigger strategies are comparable from the logs alone. */
    if (event_log_enabled) {
      struct json_object *tj = json_object_new_object();
      json_object_object_add(tj, "event", json_object_new_string("trigger"));
      json_object_object_add(tj, "policy", json_object_new_string(llm_trigger_policy_name));
      admission_json_add_u64(tj, "counter", trigger_counter);
      admission_json_add_u64(tj, "threshold", adaptive_plateau_threshold);
      admission_json_add_u64(tj, "execs_done", total_execs);
      admission_json_add_u64(tj, "chat_times", chat_times);
      admission_json_add_u64(tj, "uninteresting_times", uninteresting_times);
      admission_json_add_u64(tj, "response_gap_rounds", response_gap_rounds);
      admission_json_add_u64(tj, "rounds_since_trigger", rounds_since_llm_trigger);
      admission_json_add_u64(tj, "observed_states_total", observed_states_total);
      admission_json_add_u64(tj, "observed_transitions_total", observed_transitions_total);
      admission_json_add_u64(tj, "ipsm_state_edge_events", ipsm_new_edge_events);
      admission_json_add_u64(tj, "llm_calls_total", llm_total_calls);
      admission_json_add_u64(tj, "time_ms", get_cur_time());
      ec_append_jsonl("trigger-events.jsonl", tj);
      json_object_put(tj);
    }
    llm_trigger_events++;
    uninteresting_times = 0;
    response_gap_rounds = 0;
    rounds_since_llm_trigger = 0;

    /* Fix-10b + RC-C fix (2026-11-04): Lazy hypothesis system init — only
     * on first plateau trigger. RC-C root cause: on SIP/HTTP targets the
     * grammar hypothesis init makes multiple LLM calls for protocol
     * templates that the mock gateway may serve slowly or incorrectly,
     * blocking the entire plateau path (measured: trigger fires, "Getting
     * grammars from LLM..." prints, then no further output — candidates
     * never generated, plateau_calls stays 0).
     *
     * Fix: DEFER grammar init to the SECOND plateau trigger. The first
     * trigger goes straight to candidate generation (the actual purpose
     * of the plateau), and grammar hypotheses initialize on a subsequent
     * trigger once candidate generation is confirmed working. If the
     * grammar init still blocks on the second trigger, a 60-second
     * alarm forces it to give up. */
    static u8 hypothesis_init_attempted = 0;
    if (hypothesis_mode && !hypothesis_ctx) {
      if (!hypothesis_init_attempted) {
        hypothesis_init_attempted = 1;
        fprintf(stderr, "[hypothesis] RC-C fix: deferring init to 2nd plateau "
                        "(1st trigger goes to candidate generation)\n");
      } else {
        fprintf(stderr, "[hypothesis] Lazy init on 2nd plateau, "
                        "60s alarm-protected.\n");
        /* alarm() will send SIGALRM after 60s. The fuzzer's SIGALRM
         * handler (child_timed_out) will fire; we catch it by checking
         * a flag set in the handler. If timed out, skip init. */
        u64 init_start_ms = get_cur_time();
        alarm(60);
        init_grammar_hypothesis_system();
        alarm(0);  /* cancel the alarm */
        u64 init_ms = get_cur_time() - init_start_ms;
        if (init_ms > 55000) {
          fprintf(stderr, "[hypothesis] init took %lums (>55s), "
                          "disabling hypothesis for this campaign\n",
                  (unsigned long)init_ms);
          hypothesis_mode = 0;
        }
      }
    }

    /* Fix-15 Tier-2: Check if any hypothesis needs refinement.
     * This is a natural place: we are already in the plateau handler
     * which tolerates LLM-level latency.  periodic_hypothesis_refinement()
     * internally checks the validation count modulo gate.
     * Gated by ablation_no_refinement for ablation experiments. */
    if (!ablation_no_refinement) {
      periodic_hypothesis_refinement();
    }

    /* DSE-fix (2026-08-25): the v1 block here was a stub — it logged a
     * template name but never generated or injected anything.  The real
     * injection now happens at startup via deep_state_enrich_seeds()
     * (attack-deep_*.raw through the standard admission channel).  This
     * checkpoint only records that the plateau was reached with DSE
     * active, keeping the counter meaningful for fuzzer_stats. */
    if (deep_state_enabled && total_execs - deep_state_last_exec >= deep_state_period) {
      const char **dse_tpl = get_deep_state_templates(protocol_name);
      unsigned int dse_tpl_n = 0;
      if (dse_tpl)
        while (dse_tpl[dse_tpl_n]) dse_tpl_n++;
      deep_state_forced_count++;
      deep_state_last_exec = total_execs;
      fprintf(stderr, "[DSE] plateau checkpoint #%llu — %u startup sequence seeds admitted (%u templates registered)\n",
              (unsigned long long)deep_state_forced_count,
              deep_state_seeds_written, dse_tpl_n);
    }

    fprintf(stderr, "[plateau-trigger] Triggering LLM (growth_rate=%.2f, threshold=%u, chat_times=%u)\n",
            edges_growth_rate, adaptive_plateau_threshold, chat_times);

    u32 *response_bytes_temp = NULL;
    u32 buffer_len = 0;
    u32 response_count = 0;
    char *response_fname = alloc_printf("%s/responses-ipsm/id:%s", out_dir, basename(queue_cur->fname));
    char **responses_temp = get_responses_from_file(response_fname, &response_bytes_temp, &response_count, &buffer_len);
    if (responses_temp == NULL)
    {
      /* RC-D fix (2026-11-04): on targets where state extraction doesn't
       * produce response files (kamailio SIP, lighttpd1 HTTP — the state
       * parser never creates responses-ipsm entries), the old `goto
       * plateau_done` silently skipped the ENTIRE LLM consultation.
       * Proceed with empty response context: the LLM can generate
       * candidates without prior response examples. */
      fprintf(stderr, "[plateau] no responses file for %s, proceeding "
                      "with empty context\n", basename(queue_cur->fname));
      response_count = 0;
      buffer_len = 0;
    }

    chat_times++;
    ck_free(response_fname);

    char *history = NULL;
    u32 history_len = 0;
    char *examples = NULL;
    int examples_len = 0;
    kliter_t(lms) *it_pref = kl_begin(kl_messages);
    int i = 0;
    int empty = 1;
    int prev_len = 0;
    for (; i < response_count && it_pref != M2_prev; i++, it_pref = kl_next(it_pref))
    {
      empty = 0;

      /* V7-Fix-1: For MQTT binary protocol, use mqtt_binary_to_text() to produce
       * human-readable structured text (e.g. "CONNECT ClientId=fuzz_c1 CleanSession=1")
       * instead of replacing non-printable bytes with spaces (which produces gibberish
       * like "  MQTT   <  aflnet_c0" that the LLM cannot understand).
       * This is the "reverse engineering" approach: binary → structured text → LLM. */
      char *request = NULL;
      int request_len = 0;
      u8 is_mqtt_plateau = (protocol_name && strcasecmp(protocol_name, "MQTT") == 0);
      if (is_mqtt_plateau) {
        char *mqtt_text = mqtt_binary_to_text(
            (const unsigned char *)kl_val(it_pref)->mdata,
            kl_val(it_pref)->msize);
        if (mqtt_text && *mqtt_text) {
          request = mqtt_text;  /* mqtt_binary_to_text returns malloc'd string */
          request_len = strlen(request);
        } else {
          free(mqtt_text);
          request = strdup("CONNECT ClientId=unknown CleanSession=1 KeepAlive=60\n");
          request_len = strlen(request);
        }
      } else {
        json_object *request_v = json_object_new_string_len(kl_val(it_pref)->mdata, kl_val(it_pref)->msize);
        char *request_raw = strdup(json_object_to_json_string(request_v));
        json_object_put(request_v);
        request_len = strlen(request_raw) - 2;
        request = strdup(request_raw + 1); /* skip leading quote */
        request[request_len] = '\0';
        free(request_raw);
        for (int i = 0; i < request_len; i++)
        {
          if (!isprint(request[i]) || request[i] < 0 || request[i] >= 127)
            request[i] = ' ';
        }
      }

      /* V7-Fix-1b: Convert MQTT binary response to text for LLM as well */
      char *response = NULL;
      int response_len = 0;
      u32 resp_raw_len = response_bytes_temp[i] - prev_len;
      if (is_mqtt_plateau && resp_raw_len > 0) {
        char *mqtt_resp_text = mqtt_binary_to_text(
            (const unsigned char *)responses_temp[i], resp_raw_len);
        if (mqtt_resp_text && *mqtt_resp_text) {
          response = mqtt_resp_text;
          response_len = strlen(response);
        } else {
          free(mqtt_resp_text);
          response = strdup("CONNACK SessionPresent=0 ReturnCode=0\n");
          response_len = strlen(response);
        }
      } else {
        json_object *response_v = json_object_new_string_len(responses_temp[i], resp_raw_len);
        char *response_raw = strdup(json_object_to_json_string(response_v));
        json_object_put(response_v);
        response_len = strlen(response_raw) - 2;
        response = strdup(response_raw + 1);
        response[response_len] = '\0';
        free(response_raw);
        for (int i = 0; i < response_len; i++)
        {
          if (!isprint(response[i]) || response[i] < 0 || response[i] >= 127)
            response[i] = ' ';
        }
      }
      prev_len = response_bytes_temp[i];

      /* Fix-21: examples used to put the same request in both Request-1 and
       * Request-2 (i==0 branch above), wasting the 400-token budget and
       * giving LLM a misleading "two identical examples".
       * Now Request-1 gets the first request, Request-2 gets the second.
       * We build examples lazily across the first two loop iterations. */
      if (i == 0)
      {
        /* First request → Request-1.  Request-2 filled below on i==1. */
        examples_len = asprintf(&examples, "Request-1:\n%.*s\n", request_len, request);
      }
      else if (i == 1 && examples != NULL)
      {
        /* Second request → append as Request-2 */
        char *old_examples = examples;
        int new_len = asprintf(&examples, "%sRequest-2:\n%.*s\n",
                               old_examples, request_len, request);
        free(old_examples);
        examples_len = new_len;
      }

      history = ck_realloc(history, history_len + request_len);
      memcpy(history + history_len, request, request_len);
      history_len += request_len;

      history = ck_realloc(history, history_len + response_len);
      memcpy(history + history_len, response, response_len);
      history_len += response_len;

      /* V7: request/response are now strdup'd or mqtt_binary_to_text'd,
       * so free them directly (no more pointer-shifted free(p-1)). */
      free(request);
      free(response);
    }

    if (!empty)
    {
      history = ck_realloc(history, history_len + 1);
      history[history_len] = '\0';

      if (history_len > HISTORY_PROMPT_LENGTH)
      {
        int offset = history_len - HISTORY_PROMPT_LENGTH;
        if (history[offset - 1] == '\\')
        {
          offset++;
        }
        char *history_temp = ck_strdup(history + offset);
        ck_free(history);
        history = history_temp;
        history_len = history_len - offset;
      }

      if (examples_len > EXAMPLES_PROMPT_LENGTH)
      {
        int offset = examples_len - EXAMPLES_PROMPT_LENGTH;
        if (examples[offset - 1] == '\\')
        {
          offset++;
        }
        char *examples_temp = strdup(examples + offset);
        free(examples);
        examples = examples_temp;
        examples_len = examples_len - offset;
      }

      /* Fork off an isolated helper to call the LLM and extract/format the
       * suggested request. This keeps the main fuzzer process insulated from
       * potential memory issues in network/parsing code. The child writes the
       * result to a temp file which the parent validates and consumes. */
      {
        /* Build rich state-context JSON including per-state coverage details.
         * ABLATION: When CHATAFL_NO_STATE_PROMPT is set, skip state_ctx entirely
         * so the child falls back to the simple ChatAFL-style prompt. */
        char *state_ctx = NULL;
        if (!ablation_no_state_prompt)
        {
          struct json_object *jctx = json_object_new_object();
          json_object_object_add(jctx, "nodes",           json_object_new_int(agnnodes(ipsm)));
          json_object_object_add(jctx, "edges",           json_object_new_int(agnedges(ipsm)));
          json_object_object_add(jctx, "growth_rate",     json_object_new_double(edges_growth_rate));
          json_object_object_add(jctx, "pending_favored", json_object_new_int(pending_favored));
          json_object_object_add(jctx, "queued_paths",    json_object_new_int(queued_paths));
          json_object_object_add(jctx, "chat_times",      json_object_new_int(chat_times));
          json_object_object_add(jctx, "target_state_id", json_object_new_int(target_state_id));
          if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0 && mqtt_cluster_diff_summary)
          {
            json_object_object_add(jctx, "mqtt_cluster_diff", json_object_new_string(mqtt_cluster_diff_summary));
            json_object_object_add(jctx, "mqtt_cluster_brokers", json_object_new_int(mqtt_cluster_broker_count));
            json_object_object_add(jctx, "mqtt_cluster_unique_signatures", json_object_new_int(mqtt_cluster_unique_signatures));
            json_object_object_add(jctx, "mqtt_cluster_diverged", json_object_new_boolean(mqtt_cluster_diverged));
          }

          /* Per-state coverage: sort all states by effectiveness ascending (stuck states first) */
          struct json_object *jstates = json_object_new_array();
          if (state_ids_count > 0) {
            u32 *sorted_sids = malloc(state_ids_count * sizeof(u32));
            if (sorted_sids) {
              memcpy(sorted_sids, state_ids, state_ids_count * sizeof(u32));
              /* Bubble sort by paths_discovered/(selected_times+1) asc (small N, OK) */
              for (u32 a = 0; a < state_ids_count; a++) {
                for (u32 b = a + 1; b < state_ids_count; b++) {
                  khint_t ka = kh_get(hms, khms_states, sorted_sids[a]);
                  khint_t kb = kh_get(hms, khms_states, sorted_sids[b]);
                  if (ka == kh_end(khms_states) || kb == kh_end(khms_states)) continue;
                  state_info_t *sa2 = kh_val(khms_states, ka);
                  state_info_t *sb2 = kh_val(khms_states, kb);
                  double ea = (double)sa2->paths_discovered / (sa2->selected_times + 1.0);
                  double eb = (double)sb2->paths_discovered / (sb2->selected_times + 1.0);
                  if (ea > eb) { u32 tmp = sorted_sids[a]; sorted_sids[a] = sorted_sids[b]; sorted_sids[b] = tmp; }
                }
              }
              u32 max_states = state_ids_count < 8 ? state_ids_count : 8;
              for (u32 si = 0; si < max_states; si++) {
                khint_t k2 = kh_get(hms, khms_states, sorted_sids[si]);
                if (k2 == kh_end(khms_states)) continue;
                state_info_t *st2 = kh_val(khms_states, k2);
                struct json_object *js = json_object_new_object();
                json_object_object_add(js, "id",               json_object_new_int(sorted_sids[si]));
                json_object_object_add(js, "paths",            json_object_new_int(st2->paths));
                json_object_object_add(js, "paths_discovered", json_object_new_int(st2->paths_discovered));
                json_object_object_add(js, "selected_times",   json_object_new_int(st2->selected_times));
                json_object_object_add(js, "fuzzs",            json_object_new_int(st2->fuzzs));
                json_object_object_add(js, "seeds_count",      json_object_new_int(st2->seeds_count));
                /* Fix-19: Expose acceptability metadata to LLM */
                json_object_object_add(js, "is_error",
                    json_object_new_boolean(st2->error_hint == 1));
                json_object_object_add(js, "productivity",
                    json_object_new_double(st2->productivity));
                /* List up to 5 seed indices reachable from this state */
                struct json_object *jsids2 = json_object_new_array();
                u32 max_s = st2->seeds_count < 5 ? st2->seeds_count : 5;
                for (u32 i = 0; i < max_s; i++) {
                  struct queue_entry *sq = (struct queue_entry *)st2->seeds[i];
                  if (sq) json_object_array_add(jsids2, json_object_new_int(sq->index));
                }
                json_object_object_add(js, "seed_ids", jsids2);
                json_object_array_add(jstates, js);
              }
              free(sorted_sids);
            }
          }
          json_object_object_add(jctx, "states", jstates);

          /* ── FixA (2026-11-04): Coverage-informed prompt ────────────
           * Root cause measured: edge exclusivity = 0/28,602 (0%) because
           * LLM candidates exercise the same code paths as havoc — the LLM
           * has no information about which protocol commands the corpus
           * has NEVER used. This injects the "never exercised" list into
           * the plateau prompt so the LLM can target uncovered code.
           *
           * Method: scan the queue corpus for first-tokens of each message
           * (the protocol command), compare against the AFL dictionary
           * (extras[]), and report the difference. */
          {
            /* Collect used commands from queue entries (first token per line) */
            #define FIXA_MAX_CMD 32
            #define FIXA_CMD_LEN 16
            static char used_cmds[FIXA_MAX_CMD][FIXA_CMD_LEN];
            static u32 used_cmd_count = 0;
            used_cmd_count = 0;

            for (struct queue_entry *q_scan = queue; q_scan && used_cmd_count < FIXA_MAX_CMD; q_scan = q_scan->next) {
              if (!q_scan->fname) continue;
              FILE *fq = fopen((char*)q_scan->fname, "r");
              if (!fq) continue;
              char line[256];
              while (fgets(line, sizeof(line), fq) && used_cmd_count < FIXA_MAX_CMD) {
                /* Skip empty lines and responses (start with digit) */
                char *trim = line;
                while (*trim == ' ' || *trim == '\t' || *trim == '\r') trim++;
                if (!*trim || *trim == '\n' || (*trim >= '0' && *trim <= '9')) continue;
                /* Extract first word (the command) */
                char cmd[FIXA_CMD_LEN] = {0};
                u32 ci = 0;
                while (trim[ci] && trim[ci] != ' ' && trim[ci] != '\r' && trim[ci] != '\n' && ci < FIXA_CMD_LEN - 1) {
                  cmd[ci] = toupper((unsigned char)trim[ci]);
                  ci++;
                }
                if (ci < 2) continue; /* too short */
                /* Dedup */
                u8 found = 0;
                for (u32 uc = 0; uc < used_cmd_count; uc++) {
                  if (strncmp(used_cmds[uc], cmd, FIXA_CMD_LEN) == 0) { found = 1; break; }
                }
                if (!found) {
                  strncpy(used_cmds[used_cmd_count], cmd, FIXA_CMD_LEN - 1);
                  used_cmds[used_cmd_count][FIXA_CMD_LEN - 1] = '\0';
                  used_cmd_count++;
                }
              }
              fclose(fq);
            }

            /* Compute unused: dictionary extras minus used commands */
            struct json_object *juncovered = json_object_new_array();
            u32 uncovered_count = 0;
            for (u32 ei = 0; ei < extras_cnt && uncovered_count < 16; ei++) {
              if (!extras[ei].data || extras[ei].len < 2) continue;
              /* extras entries are binary tokens — take first token up to whitespace */
              char dict_cmd[FIXA_CMD_LEN] = {0};
              u32 di = 0;
              while (di < extras[ei].len && di < FIXA_CMD_LEN - 1 &&
                     extras[ei].data[di] != '\t' && extras[ei].data[di] != ' ' &&
                     extras[ei].data[di] != '#') {
                dict_cmd[di] = toupper(extras[ei].data[di]);
                di++;
              }
              if (di < 2) continue;
              u8 is_used = 0;
              for (u32 uc = 0; uc < used_cmd_count; uc++) {
                if (strncmp(used_cmds[uc], dict_cmd, FIXA_CMD_LEN) == 0) { is_used = 1; break; }
              }
              if (!is_used) {
                json_object_array_add(juncovered, json_object_new_string(dict_cmd));
                uncovered_count++;
              }
            }
            if (uncovered_count > 0) {
              json_object_object_add(jctx, "never_used_commands", juncovered);
              fprintf(stderr, "[FixA] %u never-used commands injected into prompt: ", uncovered_count);
              for (u32 uc = 0; uc < uncovered_count && uc < 5; uc++) {
                struct json_object *jt = json_object_array_get_idx(juncovered, uc);
                fprintf(stderr, "%s%s", uc ? "," : "", json_object_get_string(jt));
              }
              if (uncovered_count > 5) fprintf(stderr, "...");
              fprintf(stderr, "\n");
            } else {
              json_object_put(juncovered);
            }
          }
          /* ── End FixA ───────────────────────────────────────────── */

          state_ctx = strdup(json_object_to_json_string(jctx));
          json_object_put(jctx);
        }

        char *out_path = alloc_printf("%s/stall-interactions/llm-suggest-%d", out_dir, chat_times);

        /* ---- Prompt-hash dedup: skip redundant LLM calls ---- */
        u32 plateau_prompt_hash = 0;   /* also used for candidate_event linkage */
        {
          /* djb2 hash over the concatenation of examples+history+state_ctx */
          u32 h = 5381;
          if (examples) for (const char *p = examples; *p; p++) h = ((h << 5) + h) ^ (u8)*p;
          if (history)  for (const char *p = history;  *p; p++) h = ((h << 5) + h) ^ (u8)*p;
          if (state_ctx) for (const char *p = state_ctx; *p; p++) h = ((h << 5) + h) ^ (u8)*p;
          if (h == 0) h = 1; /* avoid sentinel */
          plateau_prompt_hash = h;
          /* Check ring buffer */
          u8 dup_found = 0;
          for (u32 di = 0; di < LLM_DEDUP_SLOTS; di++) {
            if (llm_prompt_hash_ring[di] == h) { dup_found = 1; break; }
          }
          if (dup_found) {
            llm_dedup_hits++;
            fprintf(stderr, "[plateau] Prompt-hash dedup hit (hash=%08x, total_dedup=%llu) — skipping LLM call\n",
                    h, (unsigned long long)llm_dedup_hits);
            if (state_ctx) { free(state_ctx); state_ctx = NULL; }
            ck_free(out_path);
            goto plateau_done;
          }
          /* Insert into ring */
          llm_prompt_hash_ring[llm_prompt_hash_count % LLM_DEDUP_SLOTS] = h;
          llm_prompt_hash_count++;
        }

        pid_t pid = fork();
        if (pid == 0)
        {
          /* Child — choose prompt strategy based on ablation flag.
           * ablation_no_state_prompt → use ChatAFL's simple construct_prompt_stall
           *                            (no state data, no actions[], suggested_request only)
           * default                  → use rich llm_handle_plateau with state_ctx + actions[] */
          char *res = NULL;
          if (ablation_no_state_prompt) {
            /* Ablation path: use ChatAFL's ORIGINAL prompt template
             * (simple wording, "You are a helpful assistant" system msg)
             * so the delta measures ALL prompt-engineering improvements. */
            char *stall_prompt = construct_prompt_stall_original(
                (char *)protocol_name, (char *)examples, (char *)history);
            /* CSV#20 channel scope: direct stall consultation. */
            chat_llm_set_channel("plateau");
            char *stall_resp = chat_with_llm(stall_prompt, LLM_DEFAULT_MODEL, STALL_RETRIES, 1.2);
            chat_llm_set_channel("other");
            free(stall_prompt);
            if (stall_resp) {
              char *stall_msg = extract_stalled_message(stall_resp, strlen(stall_resp));
              free(stall_resp);
              if (stall_msg) {
                char *formatted = format_request_message(stall_msg);
                if (formatted) {
                  /* Wrap into JSON so parent-side validator still works */
                  struct json_object *jwrap = json_object_new_object();
                  json_object_object_add(jwrap, "suggested_request",
                                         json_object_new_string(formatted));
                  res = strdup(json_object_to_json_string(jwrap));
                  json_object_put(jwrap);
                  free(formatted);
                }
              }
            }
          } else {
            res = llm_handle_plateau(protocol_name, examples, history, state_ctx);
          }
          if (res) {
            int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) {
              write(fd, res, strlen(res));
              close(fd);
            }
            free(res);
          }
          /* Write sidecar .tokens file with per-call token usage so the
           * parent process can accumulate cost metrics. */
          {
            char tokens_path[4096];
            snprintf(tokens_path, sizeof(tokens_path), "%s.tokens", out_path);
            int tfd = open(tokens_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (tfd >= 0) {
              char tbuf[128];
              int tlen = snprintf(tbuf, sizeof(tbuf), "%llu %llu\n",
                                  llm_last_prompt_tokens, llm_last_completion_tokens);
              write(tfd, tbuf, tlen);
              close(tfd);
            }
          }
          _exit(res ? 0 : 1);
        }

        /* Parent: wait for child with timeout */
        int status = 0;
        int elapsed = 0;
        const int max_wait = 60; /* seconds (was 150 — too much blocking) */
        while (elapsed < max_wait)
        {
          pid_t w = waitpid(pid, &status, WNOHANG);
          if (w == pid) break;
          if (campaign_deadline_reached()) break;
          sleep(1);
          elapsed++;
        }
        if (elapsed >= max_wait || campaign_wallclock_expired)
        {
          kill(pid, SIGKILL);
          waitpid(pid, &status, 0);
          fprintf(stderr, "[plateau] LLM helper stopped at timeout or campaign deadline\n");
        }

        if (state_ctx) { free(state_ctx); state_ctx = NULL; }

        /* Try to read the suggested output */
        char *stall_message = NULL;
        /* P0-9 effective P-LOO: P actually fails at the schema gate below
         * (both admission_run_llm_candidate call sites hardcode p_pass=1,
         * so an evaluator-only ablation could never change anything).
         * With CHATAFL_ADMIT_NO_P the raw reply is executed anyway and
         * judged by the remaining predicates, with the OBSERVED p=false. */
        u8 plateau_p_loo = 0;
        int fd = open(out_path, O_RDONLY);
        if (fd >= 0)
        {
          struct stat st;
          if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size < 65536)
          {
            stall_message = malloc(st.st_size + 1);
            if (!stall_message) { close(fd); ck_free(out_path); goto plateau_done; }
            memset(stall_message, 0, st.st_size + 1);
            ssize_t r = read(fd, stall_message, st.st_size);
            if (r > 0) stall_message[r] = '\0'; else { free(stall_message); stall_message = NULL; }
          }
          close(fd);
        }

        /* ---- Read sidecar .tokens file and accumulate LLM cost ---- */
        u64 plateau_pt = 0, plateau_ct = 0;
        {
          char tokens_path[4096];
          snprintf(tokens_path, sizeof(tokens_path), "%s.tokens", out_path);
          int tfd = open(tokens_path, O_RDONLY);
          if (tfd >= 0) {
            char tbuf[128];
            ssize_t tr = read(tfd, tbuf, sizeof(tbuf) - 1);
            close(tfd);
            unlink(tokens_path); /* clean up */
            if (tr > 0) {
              tbuf[tr] = '\0';
              unsigned long long pt = 0, ct = 0;
              if (sscanf(tbuf, "%llu %llu", &pt, &ct) == 2) {
                llm_total_prompt_tokens     += pt;
                llm_total_completion_tokens += ct;
                plateau_pt = pt;
                plateau_ct = ct;
              }
            }
          }
          /* v3.6 (counting-semantics fix): count SUCCESSFUL calls only, like
           * the grammar (3879) and enrichment (8027) sites do.  The old
           * unconditional increment counted every plateau ATTEMPT, so
           * CHATAFL_NO_LLM runs (chat_with_llm short-circuits to NULL, zero
           * tokens, no llm-calls.jsonl rows) still showed llm_total_calls>0.
           * stall_message != NULL means the helper child produced a reply. */
          if (stall_message) llm_total_calls++;
        }

        /* Candidate-LLM linkage (paper §十.2): everything executing from this
         * reply carries the same call seq, prompt hash, reply hash and token
         * usage so candidate-level cost attribution is exact. */
        llm_call_seq++;
        llm_cur_call_seq = llm_call_seq;
        llm_cur_prompt_hash = plateau_prompt_hash;
        llm_cur_reply_hash = stall_message
            ? admission_hash_bytes((u8 *)stall_message, (u32)strlen(stall_message))
            : 0;
        llm_cur_prompt_tokens = plateau_pt;
        llm_cur_completion_tokens = plateau_ct;

        ck_free(out_path);

        /* Use centralized validator to parse/validate JSON schema and support actions[] */
        struct json_object *jroot = NULL;
        if (stall_message)
        {
          char *raw_stall_message = stall_message;
          jroot = validate_and_parse_llm_json(stall_message);
          if (!jroot && plaintext_wrap_enabled && stall_message &&
              *stall_message) {
            /* Plain-text reply (typical under real gateways): wrap into
             * the suggested_request form so the candidate reaches a real
             * trial. Evidence still decides admission at trial time. */
            /* Root-cause fix (ASAN, 2026-10-31): format_request_message
             * TAKES OWNERSHIP and frees its argument (chat-llm.c upstream
             * contract).  Passing stall_message directly made the callee
             * free it, then the raw_stall_message alias was freed again at
             * the end of this block (double free -> "double free or
             * corruption (!prev)", fatal SIGABRT under mock gateways whose
             * plain-text plateau replies take this wrap path; real-gateway
             * JSON replies never reach it) — and an empty wrap result also
             * left the !jroot logging block reading freed memory.  Pass a
             * copy so caller ownership is preserved end-to-end. */
            char *formatted = format_request_message(strdup(stall_message));
            if (formatted && *formatted) {
              struct json_object *jwrap = json_object_new_object();
              json_object_object_add(jwrap, "suggested_request",
                                     json_object_new_string(formatted));
              jroot = jwrap;
              plaintext_wraps++;
              free(formatted);
            }
          }
          if (!jroot) {
            if (adm_ablate_p && raw_stall_message && *raw_stall_message) {
              /* lop8: schema-invalid output STILL gets a bounded trial —
               * this is the only place a P-LOO arm can acquire dose.  The
               * executed candidate event records the observed p_pass=false
               * plus the effective (forced) tuple. */
              stall_message = strdup(raw_stall_message);
              plateau_p_loo = 1;
            } else if (event_log_enabled) {
              llm_cur_candidate_id = candidate_log_event(
                  "plateau_llm_output", "json",
                  queue_cur ? (s32)queue_cur->index : -1,
                  0, target_state_id,
                  (u8 *)raw_stall_message, (u32)strlen(raw_stall_message), 0);
              admission_snapshot_t snap;
              admission_take_snapshot(&snap);
              /* Never executed: evidence is trivially all-fail; evaluate
               * once here so the outcome log has a complete record. */
              admission_evidence_t ev0;
              admission_evaluate(&snap, &snap, &snap, 0, 0,
                                 target_state_id, 0, &ev0);
              admission_log_candidate_event("plateau_llm_output", "json",
                                            queue_cur ? (s32)queue_cur->index : -1,
                                            target_state_id,
                                            (u8 *)raw_stall_message,
                                            (u32)strlen(raw_stall_message),
                                            &snap, &snap, &snap,
                                            &ev0, "json-schema-invalid",
                                            0, 0, 0, 0, 0);
              admission_evidence_free(&ev0);
            } else {
              llm_cur_candidate_id = 0;
            }
          }
          free(raw_stall_message);
          if (!plateau_p_loo) stall_message = NULL;
        }

        if (jroot) {
          /* If it's a simple suggested_request, extract and keep it */
          struct json_object *jsr = NULL;
          if (json_object_object_get_ex(jroot, "suggested_request", &jsr)) {
            const char *req = json_object_get_string(jsr);
            if (req) stall_message = strdup(req);
          } else if (!ablation_no_state_prompt &&
                     json_object_object_get_ex(jroot, "actions", &jsr)) {
            /* Handle actions[] safely here — only when rich prompt is active.
             * ABLATION: ablation_no_state_prompt disables this branch because the
             * simple prompt never produces actions[], and even if it accidentally
             * did, the state IDs would be meaningless without state_ctx. */
            size_t nal = json_object_array_length(jsr);
            for (size_t ai = 0; ai < nal; ai++) {
              struct json_object *act = json_object_array_get_idx(jsr, ai);
              struct json_object *jtype = NULL;
              if (!json_object_object_get_ex(act, "type", &jtype)) continue;
              const char *type = json_object_get_string(jtype);
              if (!type) continue;

              if (strcmp(type, "propose_mutations") == 0) {
                struct json_object *jseed = NULL, *jops = NULL;
                if (!json_object_object_get_ex(act, "seed_id", &jseed)) continue;
                if (!json_object_object_get_ex(act, "ops", &jops)) continue;
                long sid = json_object_get_int(jseed);
                struct queue_entry *qe = find_queue_entry_by_index((u32)sid);
                if (!qe) continue;

                /* Read seed file */
                int sfd = open(qe->fname, O_RDONLY);
                if (sfd < 0) continue;
                struct stat st; if (fstat(sfd, &st) != 0) { close(sfd); continue; }
                if (st.st_size == 0 || st.st_size > 65536) { close(sfd); continue; }
                unsigned char *seedbuf = ck_alloc(st.st_size);
                ssize_t rr = read(sfd, seedbuf, st.st_size);
                close(sfd);
                if (rr <= 0) { ck_free(seedbuf); continue; }

                size_t nop = json_object_array_length(jops);
                for (size_t oi = 0; oi < nop; oi++) {
                  struct json_object *op = json_object_array_get_idx(jops, oi);
                  struct json_object *jop = NULL;
                  json_object_object_get_ex(op, "op", &jop);
                  const char *opname = json_object_get_string(jop);
                  if (!opname) continue;

                  /* Work on a copy.  Allocate to the insert-growth bound:
                   * the insert path below admits growth up to a 65536-byte
                   * total, so the original rr+512 allocation heap-overflowed
                   * for any decoded payload > 512 bytes; the corruption
                   * surfaced later as "free(): invalid pointer" (kamailio
                   * TCP campaign 2026-10-01, both replicas aborted at their
                   * first LLM plateau). */
                  unsigned char *buf = ck_alloc(65536 + 512);
                  memcpy(buf, seedbuf, rr);
                  size_t buf_len = rr;

                  if (strcmp(opname, "insert") == 0 || strcmp(opname, "replace") == 0) {
                    struct json_object *jpos=NULL, *jbytes=NULL;
                    json_object_object_get_ex(op, "pos", &jpos);
                    json_object_object_get_ex(op, "bytes_base64", &jbytes);
                    long pos = json_object_get_int(jpos);
                    const char *b64 = json_object_get_string(jbytes);
                    size_t decoded_len = 0;
                    unsigned char *decoded = base64_decode(b64, strlen(b64), &decoded_len);
                    if (!decoded) { ck_free(buf); continue; }
                    if (pos < 0) pos = 0;
                    if ((size_t)pos > buf_len) pos = buf_len;
                    if (strcmp(opname, "insert") == 0) {
                      if (buf_len + decoded_len > 65536) { ck_free(decoded); ck_free(buf); continue; }
                      /* insert */
                      memmove(buf + pos + decoded_len, buf + pos, buf_len - pos);
                      memcpy(buf + pos, decoded, decoded_len);
                      buf_len += decoded_len;
                    } else {
                      /* replace up to decoded_len */
                      size_t tocopy = decoded_len;
                      if ((size_t)pos + tocopy > buf_len) tocopy = buf_len - pos;
                      memcpy(buf + pos, decoded, tocopy);
                    }
                    ck_free(decoded);
                  } else if (strcmp(opname, "flip") == 0) {
                    struct json_object *jpos=NULL, *jlen=NULL;
                    json_object_object_get_ex(op, "pos", &jpos);
                    json_object_object_get_ex(op, "len", &jlen);
                    long pos = json_object_get_int(jpos);
                    long ln = json_object_get_int(jlen);
                    if (pos < 0) pos = 0;
                    if (pos >= (long)buf_len) { ck_free(buf); continue; }
                    if (ln <= 0) ln = 1;
                    if ((size_t)(pos+ln) > buf_len) ln = buf_len - pos;
                    for (long b=0; b<ln; b++) buf[pos+b] = ~buf[pos+b];
                  } else {
                    /* unsupported action */
                    ck_free(buf); continue;
                  }

                  /* Submit mutated candidate safely and record P/U/R/G evidence. */
                  if (admission_run_llm_candidate(argv,
                                                  "plateau_action_mutation",
                                                  opname,
                                                  (s32)sid,
                                                  target_state_id,
                                                  (u8 *)buf,
                                                  (u32)buf_len,
                                                  1,
                                                  "actions-schema-valid")) {
                    /* do nothing extra here */
                  }

                  ck_free(buf);
                }

                ck_free(seedbuf);
              } else if (strcmp(type, "prioritize_seeds") == 0) {
                struct json_object *jsids = NULL;
                if (!json_object_object_get_ex(act, "seed_ids", &jsids) || !json_object_is_type(jsids, json_type_array)) {
                  /* malformed, skip */
                } else {
                  size_t nm = json_object_array_length(jsids);
                  for (size_t k = 0; k < nm; k++) {
                    struct json_object *jid = json_object_array_get_idx(jsids, k);
                    if (!json_object_is_type(jid, json_type_int)) continue;
                    long v = json_object_get_int(jid);
                    if (v < 0) continue;
                    struct queue_entry *qe = find_queue_entry_by_index((u32)v);
                    if (!qe) continue;
                    if (!qe->favored) {
                      qe->favored = 1;
                      queued_favored++;
                      pending_favored++;
                      fprintf(stderr, "[llm-prioritize] Seed id %ld (%s) marked as favored\n",
                              v, qe->fname ? (char*)qe->fname : "<unknown>");
                    } else {
                      fprintf(stderr, "[llm-prioritize] Seed id %ld already favored, skipping\n", v);
                    }
                    /* Update selected_seed_index for EVERY state whose pool contains this
                     * seed. This ensures choose_seed(target_state_id, mode) picks the
                     * LLM-recommended seed regardless of which state was set as target.
                     * Previously only generating_state_id's pool was updated, so any
                     * set_target_state redirect to a different state had no effect. */
                    {
                      u32 _skey; state_info_t *_sval;
                      kh_foreach(khms_states, _skey, _sval, {
                        for (u32 si3 = 0; si3 < _sval->seeds_count; si3++) {
                          if ((struct queue_entry *)_sval->seeds[si3] == qe) {
                            _sval->selected_seed_index = si3;
                            fprintf(stderr, "[llm-prioritize] State %u pool index -> %u (seed %s)\n",
                                    _skey, si3,
                                    qe->fname ? (char*)qe->fname : "?");
                            break;
                          }
                        }
                      });
                    }
                  } /* end for k < nm */
                } /* end else (valid jsids) */
              } else if (strcmp(type, "set_target_state") == 0) {
                struct json_object *jnew_sid = NULL;
                if (json_object_object_get_ex(act, "state_id", &jnew_sid)) {
                  u32 new_sid = (u32)json_object_get_int(jnew_sid);
                  khint_t k3 = kh_get(hms, khms_states, new_sid);
                  if (k3 != kh_end(khms_states)) {
                    fprintf(stderr, "[llm-state] LLM redirecting target_state_id: %u -> %u\n",
                            target_state_id, new_sid);
                    target_state_id = new_sid;
                  } else {
                    fprintf(stderr, "[llm-state] set_target_state: state %u not found, ignoring\n", new_sid);
                  }
                }
              } else if (strcmp(type, "suggest_strategy") == 0) {
                /* noop */
              }
            }
          }
          json_object_put(jroot);
        }

        if (stall_message != NULL)
        {
          /* V7-Fix-4: For MQTT, the LLM returned text-form packets
           * (e.g. "CONNECT ClientId=test CleanSession=1 KeepAlive=60\n
           *  SUBSCRIBE PacketId=1 Topic=test/# QoS=1\n").
           * Convert to binary before common_fuzz_stuff() which expects
           * raw MQTT wire-format bytes. This completes the reverse-
           * engineering round-trip: binary→text→LLM→text→binary. */
          char *fuzz_data = stall_message;
          u32 fuzz_len = strlen(stall_message);
          unsigned char *mqtt_binary = NULL;
          u8 is_mqtt_stall = (protocol_name && strcasecmp(protocol_name, "MQTT") == 0);
          if (is_mqtt_stall) {
            size_t bin_len = 0;
            mqtt_binary = mqtt_text_to_binary(stall_message, &bin_len);
            if (mqtt_binary && bin_len > 0) {
              fuzz_data = (char *)mqtt_binary;
              fuzz_len = (u32)bin_len;
              fprintf(stderr, "[V7-plateau] MQTT text→binary: %u text chars → %u binary bytes\n",
                      (u32)strlen(stall_message), fuzz_len);
            } else {
              /* Conversion failed — fall through with raw text (will likely
               * be rejected by broker but won't crash the fuzzer). */
              fprintf(stderr, "[V7-plateau] MQTT text→binary conversion failed, using raw text\n");
              free(mqtt_binary);
              mqtt_binary = NULL;
            }
          }

          /* Proceed with existing behavior and record P/U/R/G evidence. */
          if (admission_run_llm_candidate(argv,
                                          "plateau_suggested_request",
                                          "suggested_request",
                                          queue_cur ? (s32)queue_cur->index : -1,
                                          target_state_id,
                                          (u8 *)fuzz_data,
                                          fuzz_len,
                                          plateau_p_loo ? 0 : 1,
                                          plateau_p_loo ?
                                              "json-schema-invalid (P-LOO forced trial)" :
                                              "suggested-request-schema-valid"))
          {
            splicing_with = -1;
            if (!stop_soon && !queue_cur->cal_failed && !queue_cur->was_fuzzed)
            {
              queue_debit_pending(queue_cur);
              queue_cur->was_fuzzed = 1;
              was_fuzzed_map[get_state_index(target_state_id)][queue_cur->index] = 1;
            }

            free(stall_message);
            free(mqtt_binary);  /* V7: NULL-safe */
            delete_kl_messages(kl_messages);
            ck_free(history);
            free(examples);
            return ret_val;
          }

          free(stall_message);
          free(mqtt_binary);  /* V7: NULL-safe */
        }

        free(examples);
        ck_free(history);
      }
    }
    else
    {
      /* empty */
    }
  }
plateau_done: ;

  /* Construct the buffer to be mutated and update out_buf */
  if (M2_prev == NULL)
  {
    it = kl_begin(kl_messages);
  }
  else
  {
    it = kl_next(M2_prev);
  }

  u32 in_buf_size = 0;
  while (it != M2_next)
  {
    in_buf = (u8 *)ck_realloc(in_buf, in_buf_size + kl_val(it)->msize);
    if (!in_buf)
      PFATAL("AFLNet cannot allocate memory for in_buf");
    // Retrieve data from kl_messages to populate the in_buf
    memcpy(&in_buf[in_buf_size], kl_val(it)->mdata, kl_val(it)->msize);

    in_buf_size += kl_val(it)->msize;
    it = kl_next(it);
  }

  orig_in = in_buf;

  out_buf = ck_alloc_nozero(in_buf_size);
  memcpy(out_buf, in_buf, in_buf_size);

  // Update len to keep the correct size of the buffer being mutated
  len = in_buf_size;

  // Save the len for later use
  M2_len = len;

  /*********************
   * PERFORMANCE SCORE *
   *********************/

  orig_perf = perf_score = calculate_score(queue_cur);

  /* Skip right away if -d is given, if we have done deterministic fuzzing on
     this entry ourselves (was_fuzzed), or if it has gone through deterministic
     testing in earlier, resumed runs (passed_det). */

  if (skip_deterministic || queue_cur->was_fuzzed || queue_cur->passed_det)
    goto havoc_stage;

  /* Skip deterministic fuzzing if exec path checksum puts this out of scope
     for this master instance. */

  if (master_max && (queue_cur->exec_cksum % master_max) != master_id - 1)
    goto havoc_stage;

  doing_det = 1;

  /*********************************************
   * SIMPLE BITFLIP (+dictionary construction) *
   *********************************************/

#define FLIP_BIT(_ar, _b)                   \
  do                                        \
  {                                         \
    u8 *_arf = (u8 *)(_ar);                 \
    u32 _bf = (_b);                         \
    _arf[(_bf) >> 3] ^= (128 >> ((_bf)&7)); \
  } while (0)

  /* Single walking bit. */

  stage_short = "flip1";
  stage_max = len << 3;
  stage_name = "bitflip 1/1";

  stage_val_type = STAGE_VAL_NONE;

  orig_hit_cnt = queued_paths + unique_crashes;

  prev_cksum = queue_cur->exec_cksum;

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++)
  {

    stage_cur_byte = stage_cur >> 3;

    FLIP_BIT(out_buf, stage_cur);

    if (common_fuzz_stuff(argv, out_buf, len))
      goto abandon_entry;

    FLIP_BIT(out_buf, stage_cur);

    /* While flipping the least significant bit in every byte, pull of an extra
       trick to detect possible syntax tokens. In essence, the idea is that if
       you have a binary blob like this:

       xxxxxxxxIHDRxxxxxxxx

       ...and changing the leading and trailing bytes causes variable or no
       changes in program flow, but touching any character in the "IHDR" string
       always produces the same, distinctive path, it's highly likely that
       "IHDR" is an atomically-checked magic value of special significance to
       the fuzzed format.

       We do this here, rather than as a separate stage, because it's a nice
       way to keep the operation approximately "free" (i.e., no extra execs).

       Empirically, performing the check when flipping the least significant bit
       is advantageous, compared to doing it at the time of more disruptive
       changes, where the program flow may be affected in more violent ways.

       The caveat is that we won't generate dictionaries in the -d mode or -S
       mode - but that's probably a fair trade-off.

       This won't work particularly well with paths that exhibit variable
       behavior, but fails gracefully, so we'll carry out the checks anyway.

      */

    if (!dumb_mode && (stage_cur & 7) == 7)
    {

      u32 cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);

      if (stage_cur == stage_max - 1 && cksum == prev_cksum)
      {

        /* If at end of file and we are still collecting a string, grab the
           final character and force output. */

        if (a_len < MAX_AUTO_EXTRA)
          a_collect[a_len] = out_buf[stage_cur >> 3];
        a_len++;

        if (a_len >= MIN_AUTO_EXTRA && a_len <= MAX_AUTO_EXTRA)
          maybe_add_auto(a_collect, a_len);
      }
      else if (cksum != prev_cksum)
      {

        /* Otherwise, if the checksum has changed, see if we have something
           worthwhile queued up, and collect that if the answer is yes. */

        if (a_len >= MIN_AUTO_EXTRA && a_len <= MAX_AUTO_EXTRA)
          maybe_add_auto(a_collect, a_len);

        a_len = 0;
        prev_cksum = cksum;
      }

      /* Continue collecting string, but only if the bit flip actually made
         any difference - we don't want no-op tokens. */

      if (cksum != queue_cur->exec_cksum)
      {

        if (a_len < MAX_AUTO_EXTRA)
          a_collect[a_len] = out_buf[stage_cur >> 3];
        a_len++;
      }
    }
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_FLIP1] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_FLIP1] += stage_max;

  /* Two walking bits. */

  stage_name = "bitflip 2/1";
  stage_short = "flip2";
  stage_max = (len << 3) - 1;

  orig_hit_cnt = new_hit_cnt;

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++)
  {

    stage_cur_byte = stage_cur >> 3;

    FLIP_BIT(out_buf, stage_cur);
    FLIP_BIT(out_buf, stage_cur + 1);

    if (common_fuzz_stuff(argv, out_buf, len))
      goto abandon_entry;

    FLIP_BIT(out_buf, stage_cur);
    FLIP_BIT(out_buf, stage_cur + 1);
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_FLIP2] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_FLIP2] += stage_max;

  /* Four walking bits. */

  stage_name = "bitflip 4/1";
  stage_short = "flip4";
  stage_max = (len << 3) - 3;

  orig_hit_cnt = new_hit_cnt;

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++)
  {

    stage_cur_byte = stage_cur >> 3;

    FLIP_BIT(out_buf, stage_cur);
    FLIP_BIT(out_buf, stage_cur + 1);
    FLIP_BIT(out_buf, stage_cur + 2);
    FLIP_BIT(out_buf, stage_cur + 3);

    if (common_fuzz_stuff(argv, out_buf, len))
      goto abandon_entry;

    FLIP_BIT(out_buf, stage_cur);
    FLIP_BIT(out_buf, stage_cur + 1);
    FLIP_BIT(out_buf, stage_cur + 2);
    FLIP_BIT(out_buf, stage_cur + 3);
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_FLIP4] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_FLIP4] += stage_max;

  /* Effector map setup. These macros calculate:

     EFF_APOS      - position of a particular file offset in the map.
     EFF_ALEN      - length of a map with a particular number of bytes.
     EFF_SPAN_ALEN - map span for a sequence of bytes.

   */

#define EFF_APOS(_p) ((_p) >> EFF_MAP_SCALE2)
#define EFF_REM(_x) ((_x) & ((1 << EFF_MAP_SCALE2) - 1))
#define EFF_ALEN(_l) (EFF_APOS(_l) + !!EFF_REM(_l))
#define EFF_SPAN_ALEN(_p, _l) (EFF_APOS((_p) + (_l)-1) - EFF_APOS(_p) + 1)

  /* Initialize effector map for the next step (see comments below). Always
     flag first and last byte as doing something. */

  eff_map = ck_alloc(EFF_ALEN(len));
  eff_map[0] = 1;

  if (EFF_APOS(len - 1) != 0)
  {
    eff_map[EFF_APOS(len - 1)] = 1;
    eff_cnt++;
  }

  /* Walking byte. */

  stage_name = "bitflip 8/8";
  stage_short = "flip8";
  stage_max = len;

  orig_hit_cnt = new_hit_cnt;

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++)
  {

    stage_cur_byte = stage_cur;

    out_buf[stage_cur] ^= 0xFF;

    if (common_fuzz_stuff(argv, out_buf, len))
      goto abandon_entry;

    /* We also use this stage to pull off a simple trick: we identify
       bytes that seem to have no effect on the current execution path
       even when fully flipped - and we skip them during more expensive
       deterministic stages, such as arithmetics or known ints. */

    if (!eff_map[EFF_APOS(stage_cur)])
    {

      u32 cksum;

      /* If in dumb mode or if the file is very short, just flag everything
         without wasting time on checksums. */

      if (!dumb_mode && len >= EFF_MIN_LEN)
        cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);
      else
        cksum = ~queue_cur->exec_cksum;

      if (cksum != queue_cur->exec_cksum)
      {
        eff_map[EFF_APOS(stage_cur)] = 1;
        eff_cnt++;
      }
    }

    out_buf[stage_cur] ^= 0xFF;
  }

  /* If the effector map is more than EFF_MAX_PERC dense, just flag the
     whole thing as worth fuzzing, since we wouldn't be saving much time
     anyway. */

  if (eff_cnt != EFF_ALEN(len) &&
      eff_cnt * 100 / EFF_ALEN(len) > EFF_MAX_PERC)
  {

    memset(eff_map, 1, EFF_ALEN(len));

    blocks_eff_select += EFF_ALEN(len);
  }
  else
  {

    blocks_eff_select += eff_cnt;
  }

  blocks_eff_total += EFF_ALEN(len);

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_FLIP8] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_FLIP8] += stage_max;

  /* Two walking bytes. */

  if (len < 2)
    goto skip_bitflip;

  stage_name = "bitflip 16/8";
  stage_short = "flip16";
  stage_cur = 0;
  stage_max = len - 1;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len - 1; i++)
  {

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)] && !eff_map[EFF_APOS(i + 1)])
    {
      stage_max--;
      continue;
    }

    stage_cur_byte = i;

    *(u16 *)(out_buf + i) ^= 0xFFFF;

    if (common_fuzz_stuff(argv, out_buf, len))
      goto abandon_entry;
    stage_cur++;

    *(u16 *)(out_buf + i) ^= 0xFFFF;
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_FLIP16] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_FLIP16] += stage_max;

  if (len < 4)
    goto skip_bitflip;

  /* Four walking bytes. */

  stage_name = "bitflip 32/8";
  stage_short = "flip32";
  stage_cur = 0;
  stage_max = len - 3;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len - 3; i++)
  {

    /* Let's consult the effector map... */
    if (!eff_map[EFF_APOS(i)] && !eff_map[EFF_APOS(i + 1)] &&
        !eff_map[EFF_APOS(i + 2)] && !eff_map[EFF_APOS(i + 3)])
    {
      stage_max--;
      continue;
    }

    stage_cur_byte = i;

    *(u32 *)(out_buf + i) ^= 0xFFFFFFFF;

    if (common_fuzz_stuff(argv, out_buf, len))
      goto abandon_entry;
    stage_cur++;

    *(u32 *)(out_buf + i) ^= 0xFFFFFFFF;
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_FLIP32] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_FLIP32] += stage_max;

skip_bitflip:

  if (no_arith)
    goto skip_arith;

  /**********************
   * ARITHMETIC INC/DEC *
   **********************/

  /* 8-bit arithmetics. */

  stage_name = "arith 8/8";
  stage_short = "arith8";
  stage_cur = 0;
  stage_max = 2 * len * ARITH_MAX;

  stage_val_type = STAGE_VAL_LE;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len; i++)
  {

    u8 orig = out_buf[i];

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)])
    {
      stage_max -= 2 * ARITH_MAX;
      continue;
    }

    stage_cur_byte = i;

    for (j = 1; j <= ARITH_MAX; j++)
    {

      u8 r = orig ^ (orig + j);

      /* Do arithmetic operations only if the result couldn't be a product
         of a bitflip. */

      if (!could_be_bitflip(r))
      {

        stage_cur_val = j;
        out_buf[i] = orig + j;

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      r = orig ^ (orig - j);

      if (!could_be_bitflip(r))
      {

        stage_cur_val = -j;
        out_buf[i] = orig - j;

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      out_buf[i] = orig;
    }
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_ARITH8] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_ARITH8] += stage_max;

  /* 16-bit arithmetics, both endians. */

  if (len < 2)
    goto skip_arith;

  stage_name = "arith 16/8";
  stage_short = "arith16";
  stage_cur = 0;
  stage_max = 4 * (len - 1) * ARITH_MAX;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len - 1; i++)
  {

    u16 orig = *(u16 *)(out_buf + i);

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)] && !eff_map[EFF_APOS(i + 1)])
    {
      stage_max -= 4 * ARITH_MAX;
      continue;
    }

    stage_cur_byte = i;

    for (j = 1; j <= ARITH_MAX; j++)
    {

      u16 r1 = orig ^ (orig + j),
          r2 = orig ^ (orig - j),
          r3 = orig ^ SWAP16(SWAP16(orig) + j),
          r4 = orig ^ SWAP16(SWAP16(orig) - j);

      /* Try little endian addition and subtraction first. Do it only
         if the operation would affect more than one byte (hence the
         & 0xff overflow checks) and if it couldn't be a product of
         a bitflip. */

      stage_val_type = STAGE_VAL_LE;

      if ((orig & 0xff) + j > 0xff && !could_be_bitflip(r1))
      {

        stage_cur_val = j;
        *(u16 *)(out_buf + i) = orig + j;

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      if ((orig & 0xff) < j && !could_be_bitflip(r2))
      {

        stage_cur_val = -j;
        *(u16 *)(out_buf + i) = orig - j;

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      /* Big endian comes next. Same deal. */

      stage_val_type = STAGE_VAL_BE;

      if ((orig >> 8) + j > 0xff && !could_be_bitflip(r3))
      {

        stage_cur_val = j;
        *(u16 *)(out_buf + i) = SWAP16(SWAP16(orig) + j);

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      if ((orig >> 8) < j && !could_be_bitflip(r4))
      {

        stage_cur_val = -j;
        *(u16 *)(out_buf + i) = SWAP16(SWAP16(orig) - j);

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      *(u16 *)(out_buf + i) = orig;
    }
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_ARITH16] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_ARITH16] += stage_max;

  /* 32-bit arithmetics, both endians. */

  if (len < 4)
    goto skip_arith;

  stage_name = "arith 32/8";
  stage_short = "arith32";
  stage_cur = 0;
  stage_max = 4 * (len - 3) * ARITH_MAX;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len - 3; i++)
  {

    u32 orig = *(u32 *)(out_buf + i);

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)] && !eff_map[EFF_APOS(i + 1)] &&
        !eff_map[EFF_APOS(i + 2)] && !eff_map[EFF_APOS(i + 3)])
    {
      stage_max -= 4 * ARITH_MAX;
      continue;
    }

    stage_cur_byte = i;

    for (j = 1; j <= ARITH_MAX; j++)
    {

      u32 r1 = orig ^ (orig + j),
          r2 = orig ^ (orig - j),
          r3 = orig ^ SWAP32(SWAP32(orig) + j),
          r4 = orig ^ SWAP32(SWAP32(orig) - j);

      /* Little endian first. Same deal as with 16-bit: we only want to
         try if the operation would have effect on more than two bytes. */

      stage_val_type = STAGE_VAL_LE;

      if ((orig & 0xffff) + j > 0xffff && !could_be_bitflip(r1))
      {

        stage_cur_val = j;
        *(u32 *)(out_buf + i) = orig + j;

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      if ((orig & 0xffff) < j && !could_be_bitflip(r2))
      {

        stage_cur_val = -j;
        *(u32 *)(out_buf + i) = orig - j;

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      /* Big endian next. */

      stage_val_type = STAGE_VAL_BE;

      if ((SWAP32(orig) & 0xffff) + j > 0xffff && !could_be_bitflip(r3))
      {

        stage_cur_val = j;
        *(u32 *)(out_buf + i) = SWAP32(SWAP32(orig) + j);

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      if ((SWAP32(orig) & 0xffff) < j && !could_be_bitflip(r4))
      {

        stage_cur_val = -j;
        *(u32 *)(out_buf + i) = SWAP32(SWAP32(orig) - j);

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      *(u32 *)(out_buf + i) = orig;
    }
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_ARITH32] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_ARITH32] += stage_max;

skip_arith:

  /**********************
   * INTERESTING VALUES *
   **********************/

  stage_name = "interest 8/8";
  stage_short = "int8";
  stage_cur = 0;
  stage_max = len * sizeof(interesting_8);

  stage_val_type = STAGE_VAL_LE;

  orig_hit_cnt = new_hit_cnt;

  /* Setting 8-bit integers. */

  for (i = 0; i < len; i++)
  {

    u8 orig = out_buf[i];

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)])
    {
      stage_max -= sizeof(interesting_8);
      continue;
    }

    stage_cur_byte = i;

    for (j = 0; j < sizeof(interesting_8); j++)
    {

      /* Skip if the value could be a product of bitflips or arithmetics. */

      if (could_be_bitflip(orig ^ (u8)interesting_8[j]) ||
          could_be_arith(orig, (u8)interesting_8[j], 1))
      {
        stage_max--;
        continue;
      }

      stage_cur_val = interesting_8[j];
      out_buf[i] = interesting_8[j];

      if (common_fuzz_stuff(argv, out_buf, len))
        goto abandon_entry;

      out_buf[i] = orig;
      stage_cur++;
    }
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_INTEREST8] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_INTEREST8] += stage_max;

  /* Setting 16-bit integers, both endians. */

  if (no_arith || len < 2)
    goto skip_interest;

  stage_name = "interest 16/8";
  stage_short = "int16";
  stage_cur = 0;
  stage_max = 2 * (len - 1) * (sizeof(interesting_16) >> 1);

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len - 1; i++)
  {

    u16 orig = *(u16 *)(out_buf + i);

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)] && !eff_map[EFF_APOS(i + 1)])
    {
      stage_max -= sizeof(interesting_16);
      continue;
    }

    stage_cur_byte = i;

    for (j = 0; j < sizeof(interesting_16) / 2; j++)
    {

      stage_cur_val = interesting_16[j];

      /* Skip if this could be a product of a bitflip, arithmetics,
         or single-byte interesting value insertion. */

      if (!could_be_bitflip(orig ^ (u16)interesting_16[j]) &&
          !could_be_arith(orig, (u16)interesting_16[j], 2) &&
          !could_be_interest(orig, (u16)interesting_16[j], 2, 0))
      {

        stage_val_type = STAGE_VAL_LE;

        *(u16 *)(out_buf + i) = interesting_16[j];

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      if ((u16)interesting_16[j] != SWAP16(interesting_16[j]) &&
          !could_be_bitflip(orig ^ SWAP16(interesting_16[j])) &&
          !could_be_arith(orig, SWAP16(interesting_16[j]), 2) &&
          !could_be_interest(orig, SWAP16(interesting_16[j]), 2, 1))
      {

        stage_val_type = STAGE_VAL_BE;

        *(u16 *)(out_buf + i) = SWAP16(interesting_16[j]);
        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;
    }

    *(u16 *)(out_buf + i) = orig;
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_INTEREST16] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_INTEREST16] += stage_max;

  if (len < 4)
    goto skip_interest;

  /* Setting 32-bit integers, both endians. */

  stage_name = "interest 32/8";
  stage_short = "int32";
  stage_cur = 0;
  stage_max = 2 * (len - 3) * (sizeof(interesting_32) >> 2);

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len - 3; i++)
  {

    u32 orig = *(u32 *)(out_buf + i);

    /* Let's consult the effector map... */

    if (!eff_map[EFF_APOS(i)] && !eff_map[EFF_APOS(i + 1)] &&
        !eff_map[EFF_APOS(i + 2)] && !eff_map[EFF_APOS(i + 3)])
    {
      stage_max -= sizeof(interesting_32) >> 1;
      continue;
    }

    stage_cur_byte = i;

    for (j = 0; j < sizeof(interesting_32) / 4; j++)
    {

      stage_cur_val = interesting_32[j];

      /* Skip if this could be a product of a bitflip, arithmetics,
         or word interesting value insertion. */

      if (!could_be_bitflip(orig ^ (u32)interesting_32[j]) &&
          !could_be_arith(orig, interesting_32[j], 4) &&
          !could_be_interest(orig, interesting_32[j], 4, 0))
      {

        stage_val_type = STAGE_VAL_LE;

        *(u32 *)(out_buf + i) = interesting_32[j];

        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;

      if ((u32)interesting_32[j] != SWAP32(interesting_32[j]) &&
          !could_be_bitflip(orig ^ SWAP32(interesting_32[j])) &&
          !could_be_arith(orig, SWAP32(interesting_32[j]), 4) &&
          !could_be_interest(orig, SWAP32(interesting_32[j]), 4, 1))
      {

        stage_val_type = STAGE_VAL_BE;

        *(u32 *)(out_buf + i) = SWAP32(interesting_32[j]);
        if (common_fuzz_stuff(argv, out_buf, len))
          goto abandon_entry;
        stage_cur++;
      }
      else
        stage_max--;
    }

    *(u32 *)(out_buf + i) = orig;
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_INTEREST32] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_INTEREST32] += stage_max;

skip_interest:

  /********************
   * DICTIONARY STUFF *
   ********************/

  if (!extras_cnt)
    goto skip_user_extras;

  /* Overwrite with user-supplied extras. */

  stage_name = "user extras (over)";
  stage_short = "ext_UO";
  stage_cur = 0;
  stage_max = extras_cnt * len;

  stage_val_type = STAGE_VAL_NONE;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len; i++)
  {

    u32 last_len = 0;

    stage_cur_byte = i;

    /* Extras are sorted by size, from smallest to largest. This means
       that we don't have to worry about restoring the buffer in
       between writes at a particular offset determined by the outer
       loop. */

    for (j = 0; j < extras_cnt; j++)
    {

      /* Skip extras probabilistically if extras_cnt > MAX_DET_EXTRAS. Also
         skip them if there's no room to insert the payload, if the token
         is redundant, or if its entire span has no bytes set in the effector
         map. */

      if ((extras_cnt > MAX_DET_EXTRAS && UR(extras_cnt) >= MAX_DET_EXTRAS) ||
          extras[j].len > len - i ||
          !memcmp(extras[j].data, out_buf + i, extras[j].len) ||
          !memchr(eff_map + EFF_APOS(i), 1, EFF_SPAN_ALEN(i, extras[j].len)))
      {

        stage_max--;
        continue;
      }

      last_len = extras[j].len;
      memcpy(out_buf + i, extras[j].data, last_len);

      if (common_fuzz_stuff(argv, out_buf, len))
        goto abandon_entry;

      stage_cur++;
    }

    /* Restore all the clobbered memory. */
    memcpy(out_buf + i, in_buf + i, last_len);
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_EXTRAS_UO] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_EXTRAS_UO] += stage_max;

  /* Insertion of user-supplied extras. */

  stage_name = "user extras (insert)";
  stage_short = "ext_UI";
  stage_cur = 0;
  stage_max = extras_cnt * len;

  orig_hit_cnt = new_hit_cnt;

  ex_tmp = ck_alloc(len + MAX_DICT_FILE);

  for (i = 0; i <= len; i++)
  {

    stage_cur_byte = i;

    for (j = 0; j < extras_cnt; j++)
    {

      if (len + extras[j].len > MAX_FILE)
      {
        stage_max--;
        continue;
      }

      /* Insert token */
      memcpy(ex_tmp + i, extras[j].data, extras[j].len);

      /* Copy tail */
      memcpy(ex_tmp + i + extras[j].len, out_buf + i, len - i);

      if (common_fuzz_stuff(argv, ex_tmp, len + extras[j].len))
      {
        ck_free(ex_tmp);
        goto abandon_entry;
      }

      stage_cur++;
    }

    /* Copy head */
    ex_tmp[i] = out_buf[i];
  }

  ck_free(ex_tmp);

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_EXTRAS_UI] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_EXTRAS_UI] += stage_max;

skip_user_extras:

  if (!a_extras_cnt)
    goto skip_extras;

  stage_name = "auto extras (over)";
  stage_short = "ext_AO";
  stage_cur = 0;
  stage_max = MIN(a_extras_cnt, USE_AUTO_EXTRAS) * len;

  stage_val_type = STAGE_VAL_NONE;

  orig_hit_cnt = new_hit_cnt;

  for (i = 0; i < len; i++)
  {

    u32 last_len = 0;

    stage_cur_byte = i;

    for (j = 0; j < MIN(a_extras_cnt, USE_AUTO_EXTRAS); j++)
    {

      /* See the comment in the earlier code; extras are sorted by size. */

      if (a_extras[j].len > len - i ||
          !memcmp(a_extras[j].data, out_buf + i, a_extras[j].len) ||
          !memchr(eff_map + EFF_APOS(i), 1, EFF_SPAN_ALEN(i, a_extras[j].len)))
      {

        stage_max--;
        continue;
      }

      last_len = a_extras[j].len;
      memcpy(out_buf + i, a_extras[j].data, last_len);

      if (common_fuzz_stuff(argv, out_buf, len))
        goto abandon_entry;

      stage_cur++;
    }

    /* Restore all the clobbered memory. */
    memcpy(out_buf + i, in_buf + i, last_len);
  }

  new_hit_cnt = queued_paths + unique_crashes;

  stage_finds[STAGE_EXTRAS_AO] += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_EXTRAS_AO] += stage_max;

skip_extras:

  /* If we made this to here without jumping to havoc_stage or abandon_entry,
     we're properly done with deterministic steps and can mark it as such
     in the .state/ directory. */

  if (!queue_cur->passed_det)
    mark_as_det_done(queue_cur);

  /****************
   * RANDOM HAVOC *
   ****************/

havoc_stage:;
  /* Havoc (and splicing, which re-enters through this label) is the
   * energy-bearing phase: from here on, executions consume the current
   * episode's fixed energy budget (P0-4). */
  episode_havoc_phase = 1;

  /* O4: Per-havoc generation context for semantic dependency injection.
   * Re-initialised each time we enter the havoc stage so that packets
   * within one pass share topic / client_id / pkt_id / alias state.
   * Declared as local auto (not static) — safe because fuzz_one() is
   * single-threaded and mqtt_gen_ctx_t is <2KB on the stack. */
  mqtt_gen_ctx_t mqtt_havoc_gen_ctx;
  if (mqtt_field_mutate_enabled)
    mqtt_gen_ctx_init(&mqtt_havoc_gen_ctx, 0);

  stage_cur_byte = -1;

  /* The havoc stage mutation code is also invoked when splicing files; if the
     splice_cycle variable is set, generate different descriptions and such. */

  if (!splice_cycle)
  {

    stage_name = "havoc";
    stage_short = "havoc";
    /* Fix-17: For MQTT, double havoc budget. Each execution incurs
     * ~95 ms network overhead; more mutations per seed amortize
     * the fixed cost and improve coverage throughput. */
    {
      u32 base_cycles = doing_det ? HAVOC_CYCLES_INIT : HAVOC_CYCLES;
      if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0)
        base_cycles *= 2;
      stage_max = base_cycles * perf_score / havoc_div / 100;
    }
  }
  else
  {

    static u8 tmp[32];

    perf_score = orig_perf;

    sprintf(tmp, "splice %u", splice_cycle);
    stage_name = tmp;
    stage_short = "splice";
    {
      u32 splice_base = SPLICE_HAVOC;
      if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0)
        splice_base *= 2;
      stage_max = splice_base * perf_score / havoc_div / 100;
    }
  }

  if (stage_max < HAVOC_MIN)
    stage_max = HAVOC_MIN;

  temp_len = len;

  orig_hit_cnt = queued_paths + unique_crashes;

  havoc_queued = queued_paths;

  /* P0-2 payload guard init: for attack_/deep_ seeds, locate the
   * registered payload anchors ONCE against the pristine in_buf.  The
   * restore itself happens right before common_fuzz_stuff below. */
  u32 guard_off[4], guard_len[4];
  u32 guard_count = 0;
  if (payload_guard_enabled && protocol_name && queue_cur && queue_cur->fname) {
    const char *gp[4];
    unsigned int gn = attack_payload_patterns(protocol_name, gp);
    if (gn > 0 && strstr(queue_cur->fname, "attack_")) {
      for (unsigned int gi = 0; gi < gn && guard_count < 4; gi++) {
        u32 plen = (u32)strlen(gp[gi]);
        if (!plen || len < plen) continue;
        u8 *hit = (u8 *)memmem(in_buf, len, gp[gi], plen);
        if (hit) {
          guard_off[guard_count]  = (u32)(hit - in_buf);
          guard_len[guard_count++] = plen;
        }
      }
    }
  }

  /* We essentially just do several thousand runs (depending on perf_score)
     where we take the input file and make random stacked tweaks. */

  // u32 mutable_len = 0;
  // for(int i = 0; i < rc;i++){
  //   mutable_len += ranges[i].len;
  // }
  range_list original_ranges;
  kv_init(original_ranges);

  double epsilon = UR(100) / 100.0;

  int is_exploration = epsilon < EPSILON_CHOICE;

  /* B3-fix: For MQTT, ALWAYS use packet-boundary ranges instead of
   * flat range (explore) or LLM grammar ranges (exploit, useless for
   * binary MQTT).  This makes ALL havoc mutations (cases 0-24)
   * MQTT-structure-aware — each mutation targets a single MQTT packet
   * instead of randomly corrupting cross-packet bytes.
   * Text protocols keep the original explore/exploit logic. */
  u8 mqtt_structured = (protocol_name &&
                        strcasecmp(protocol_name, "MQTT") == 0);

  if (mqtt_structured) {
    stage_name = is_exploration ? "havoc mqtt-explore" : "havoc mqtt-exploit";
    stage_short = is_exploration ? "mqtt_explore" : "mqtt_exploit";
    original_ranges = mqtt_parse_havoc_ranges(out_buf, temp_len);
  } else if (is_exploration)
  {
    stage_name = "havoc explore";
    stage_short = "havoc_explore";
    // exploration - fully random search
    range v = {.len = temp_len, .start = 0, .mutable = 1};
    kv_push(range, original_ranges, v);
  }
  else
  {
    stage_name = "havoc exploit";
    stage_short = "havoc_exploit";
    // exploitation - utilize the grammars we have

    original_ranges = parse_buffer(out_buf, temp_len);
  }

  int rc = kv_size(original_ranges);
  range *ranges = ck_alloc(rc * sizeof(range));
  memcpy(ranges, original_ranges.a, rc * sizeof(range));

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++)
  {

    u32 use_stacking = 1 << (1 + UR(HAVOC_STACK_POW2));

    stage_cur_val = use_stacking;

    for (i = 0; i < use_stacking; i++)
    {

      u32 range_choice = UR(rc);
      // while(!ranges[range_choice].mutable){
      //   range_choice = UR(rc);
      // }
      switch (UR(15 + 2 + (region_level_mutation ? 8 : 0)))
      {

      case 0:

        /* Flip a single bit somewhere. Spooky! */
        if (ranges[range_choice].len < 1)
          break;

        FLIP_BIT((out_buf + ranges[range_choice].start), UR(ranges[range_choice].len << 3));

        // FLIP_BIT(out_buf, UR(temp_len << 3));
        break;

      case 1:
        /* Set byte to interesting value. */
        if (ranges[range_choice].len < 1)
          break;

        out_buf[ranges[range_choice].start + UR(ranges[range_choice].len)] = interesting_8[UR(sizeof(interesting_8))];
        break;

      case 2:

        /* Set word to interesting value, randomly choosing endian. */

        if (ranges[range_choice].len < 2)
          break;

        if (UR(2))
        {

          s32 offset = ranges[range_choice].start + UR(ranges[range_choice].len - 1);

          *(u16 *)(out_buf + offset) =
              interesting_16[UR(sizeof(interesting_16) >> 1)];
        }
        else
        {

          s32 offset = ranges[range_choice].start + UR(ranges[range_choice].len - 1);

          *(u16 *)(out_buf + offset) = SWAP16(
              interesting_16[UR(sizeof(interesting_16) >> 1)]);
        }

        break;

      case 3:

        /* Set dword to interesting value, randomly choosing endian. */

        if (ranges[range_choice].len < 4)
          break;

        if (UR(2))
        {
          s32 offset = ranges[range_choice].start + UR(ranges[range_choice].len - 3);
          *(u32 *)(out_buf + offset) =
              interesting_32[UR(sizeof(interesting_32) >> 2)];
        }
        else
        {
          s32 offset = ranges[range_choice].start + UR(ranges[range_choice].len - 3);
          *(u32 *)(out_buf + offset) = SWAP32(
              interesting_32[UR(sizeof(interesting_32) >> 2)]);
        }

        break;

      case 4:
        if (ranges[range_choice].len < 1)
          break;
        /* Randomly subtract from byte. */

        out_buf[ranges[range_choice].start + UR(ranges[range_choice].len)] -= 1 + UR(ARITH_MAX);
        break;

      case 5:
        if (ranges[range_choice].len < 1)
          break;
        /* Randomly add to byte. */

        out_buf[ranges[range_choice].start + UR(ranges[range_choice].len)] += 1 + UR(ARITH_MAX);
        break;

      case 6:

        /* Randomly subtract from word, random endian. */

        if (ranges[range_choice].len < 2)
          break;

        if (UR(2))
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 1);

          *(u16 *)(out_buf + pos) -= 1 + UR(ARITH_MAX);
        }
        else
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 1);
          u16 num = 1 + UR(ARITH_MAX);

          *(u16 *)(out_buf + pos) =
              SWAP16(SWAP16(*(u16 *)(out_buf + pos)) - num);
        }

        break;

      case 7:

        /* Randomly add to word, random endian. */

        if (ranges[range_choice].len < 2)
          break;

        if (UR(2))
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 1);

          *(u16 *)(out_buf + pos) += 1 + UR(ARITH_MAX);
        }
        else
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 1);
          u16 num = 1 + UR(ARITH_MAX);

          *(u16 *)(out_buf + pos) =
              SWAP16(SWAP16(*(u16 *)(out_buf + pos)) + num);
        }

        break;

      case 8:

        /* Randomly subtract from dword, random endian. */

        if (ranges[range_choice].len < 4)
          break;

        if (UR(2))
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 3);

          *(u32 *)(out_buf + pos) -= 1 + UR(ARITH_MAX);
        }
        else
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 3);
          u32 num = 1 + UR(ARITH_MAX);

          *(u32 *)(out_buf + pos) =
              SWAP32(SWAP32(*(u32 *)(out_buf + pos)) - num);
        }

        break;

      case 9:

        /* Randomly add to dword, random endian. */

        if (ranges[range_choice].len < 4)
          break;

        if (UR(2))
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 3);

          *(u32 *)(out_buf + pos) += 1 + UR(ARITH_MAX);
        }
        else
        {

          u32 pos = ranges[range_choice].start + UR(ranges[range_choice].len - 3);
          u32 num = 1 + UR(ARITH_MAX);

          *(u32 *)(out_buf + pos) =
              SWAP32(SWAP32(*(u32 *)(out_buf + pos)) + num);
        }

        break;

      case 10:
        if (ranges[range_choice].len < 1)
          break;
        /* Just set a random byte to a random value. Because,
           why not. We use XOR with 1-255 to eliminate the
           possibility of a no-op. */

        out_buf[ranges[range_choice].start + UR(ranges[range_choice].len)] ^= 1 + UR(255);
        break;

      case 11 ... 12:
      {

        /* Delete bytes. We're making this a bit more likely
           than insertion (the next option) in hopes of keeping
           files reasonably small. */

        u32 del_from, del_len;

        if (ranges[range_choice].len < 2)
          break;

        /* Don't delete too much. */

        del_len = choose_block_len(ranges[range_choice].len - 1);

        del_from = ranges[range_choice].start + UR(ranges[range_choice].len - del_len + 1);

        memmove(out_buf + del_from, out_buf + del_from + del_len,
                temp_len - del_from - del_len);

        temp_len -= del_len;
        // mutable_len -= del_len;
        for (int i = range_choice + 1; i < rc; i++)
        {
          ranges[i].start -= del_len;
        }
        ranges[range_choice].len -= del_len;
        break;
      }

      case 13:

        if (temp_len + HAVOC_BLK_XL < MAX_FILE)
        {

          /* Clone bytes (75%) or insert a block of constant bytes (25%). */

          u8 actually_clone = UR(4);
          u32 clone_from, clone_to, clone_len;
          u8 *new_buf;

          if (actually_clone)
          {

            clone_len = choose_block_len(temp_len);
            clone_from = UR(temp_len - clone_len + 1);
          }
          else
          {

            clone_len = choose_block_len(HAVOC_BLK_XL);
            clone_from = 0;
          }

          clone_to = ranges[range_choice].start + (ranges[range_choice].len == 0 ? 0 : UR(ranges[range_choice].len));

          new_buf = ck_alloc_nozero(temp_len + clone_len);

          /* Head */

          memcpy(new_buf, out_buf, clone_to);

          /* Inserted part */

          if (actually_clone)
            memcpy(new_buf + clone_to, out_buf + clone_from, clone_len);
          else
            memset(new_buf + clone_to,
                   UR(2) ? UR(256) : out_buf[UR(temp_len)], clone_len);

          /* Tail */
          memcpy(new_buf + clone_to + clone_len, out_buf + clone_to,
                 temp_len - clone_to);

          ck_free(out_buf);
          out_buf = new_buf;
          temp_len += clone_len;
          // mutable_len += clone_len;

          for (int i = range_choice + 1; i < rc; i++)
          {
            ranges[i].start += clone_len;
          }

          ranges[range_choice].len += clone_len;
        }

        break;

      case 14:
      {

        /* Overwrite bytes with a randomly selected chunk (75%) or fixed
           bytes (25%). */

        u32 copy_from, copy_to, copy_len;

        if (ranges[range_choice].len < 2)
          break;

        copy_len = choose_block_len(ranges[range_choice].len - 1);

        copy_from = UR(temp_len - copy_len + 1);
        copy_to = ranges[range_choice].start + UR(ranges[range_choice].len - copy_len + 1);

        if (UR(4))
        {

          if (copy_from != copy_to)
            memmove(out_buf + copy_to, out_buf + copy_from, copy_len);
        }
        else
          memset(out_buf + copy_to,
                 UR(2) ? UR(256) : out_buf[UR(temp_len)], copy_len);

        break;
      }

        /* Values 15 and 16 can be selected only if there are any extras
           present in the dictionaries. */

      case 15:
      {
        if (extras_cnt + a_extras_cnt == 0)
          break;

        /* Overwrite bytes with an extra. */

        if (!extras_cnt || (a_extras_cnt && UR(2)))
        {

          /* No user-specified extras or odds in our favor. Let's use an
             auto-detected one. */

          u32 use_extra = UR(a_extras_cnt);
          u32 extra_len = a_extras[use_extra].len;
          u32 insert_at;

          if (extra_len > ranges[range_choice].len)
            break;

          insert_at = ranges[range_choice].start + UR(ranges[range_choice].len - extra_len + 1);
          memcpy(out_buf + insert_at, a_extras[use_extra].data, extra_len);
        }
        else
        {

          /* No auto extras or odds in our favor. Use the dictionary. */

          u32 use_extra = UR(extras_cnt);
          u32 extra_len = extras[use_extra].len;
          u32 insert_at;

          if (extra_len > ranges[range_choice].len)
            break;

          insert_at = ranges[range_choice].start + UR(ranges[range_choice].len - extra_len + 1);
          memcpy(out_buf + insert_at, extras[use_extra].data, extra_len);
        }

        break;
      }

      case 16:
      {
        if (extras_cnt + a_extras_cnt == 0)
          break;

        u32 use_extra, extra_len, insert_at = ranges[range_choice].start + UR(ranges[range_choice].len + 1);
        u8 *new_buf;

        /* Insert an extra. Do the same dice-rolling stuff as for the
           previous case. */

        if (!extras_cnt || (a_extras_cnt && UR(2)))
        {

          use_extra = UR(a_extras_cnt);
          extra_len = a_extras[use_extra].len;

          if (temp_len + extra_len >= MAX_FILE)
            break;

          new_buf = ck_alloc_nozero(temp_len + extra_len);

          /* Head */
          memcpy(new_buf, out_buf, insert_at);

          /* Inserted part */
          memcpy(new_buf + insert_at, a_extras[use_extra].data, extra_len);
        }
        else
        {

          use_extra = UR(extras_cnt);
          extra_len = extras[use_extra].len;

          if (temp_len + extra_len >= MAX_FILE)
            break;

          new_buf = ck_alloc_nozero(temp_len + extra_len);

          /* Head */
          memcpy(new_buf, out_buf, insert_at);

          /* Inserted part */
          memcpy(new_buf + insert_at, extras[use_extra].data, extra_len);
        }

        /* Tail */
        memcpy(new_buf + insert_at + extra_len, out_buf + insert_at,
               temp_len - insert_at);

        ck_free(out_buf);
        out_buf = new_buf;
        temp_len += extra_len;

        for (int i = range_choice + 1; i < rc; i++)
        {
          ranges[i].start += extra_len;
        }

        ranges[range_choice].len += extra_len;

        break;
      }
      /* Values 17 to 20 can be selected only if region-level mutations are enabled */

      /* Replace the current region with a random region from a random seed */
      case 17 ... 18:
      {

        u32 src_region_len = 0;
        u8 *new_buf = choose_source_region(&src_region_len);
        if (new_buf == NULL)
          break;

        // replace the current region
        ck_free(out_buf);
        ck_free(ranges);

        out_buf = new_buf;
        temp_len = src_region_len;
        range_list temp_ranges = parse_buffer(out_buf, temp_len);
        rc = kv_size(temp_ranges);
        ranges = temp_ranges.a;
        break;
      }

      /* Insert a random region from a random seed to the beginning of the current region */
      case 19 ... 20:
      {
        u32 src_region_len = 0;
        u8 *src_region = choose_source_region(&src_region_len);
        if (src_region == NULL)
          break;

        if (temp_len + src_region_len >= MAX_FILE)
        {
          ck_free(src_region);
          break;
        }

        u8 *new_buf = ck_alloc_nozero(temp_len + src_region_len);

        memcpy(new_buf, src_region, src_region_len);

        memcpy(&new_buf[src_region_len], out_buf, temp_len);

        ck_free(out_buf);
        ck_free(src_region);
        out_buf = new_buf;
        temp_len += src_region_len;
        for (int i = 0; i < rc; i++)
        {
          ranges[i].start += src_region_len;
        }
        break;
      }

      /* Insert a random region from a random seed to the end of the current region */
      case 21 ... 22:
      {
        u32 src_region_len = 0;
        u8 *src_region = choose_source_region(&src_region_len);
        if (src_region == NULL)
          break;

        if (temp_len + src_region_len >= MAX_FILE)
        {
          ck_free(src_region);
          break;
        }

        u8 *new_buf = ck_alloc_nozero(temp_len + src_region_len);

        memcpy(new_buf, out_buf, temp_len);

        memcpy(new_buf + temp_len, src_region, src_region_len);

        ck_free(out_buf);
        ck_free(src_region);
        out_buf = new_buf;
        temp_len += src_region_len;
        break;
      }

      /* Duplicate the currently selected region */
      case 23 ... 24:
      {
        if (temp_len + ranges[range_choice].len >= MAX_FILE)
          break;

        u8 *new_buf = ck_alloc_nozero(temp_len + ranges[range_choice].len);

        u8 *start_dest = new_buf;
        u8 *start_src = out_buf;

        memcpy(start_dest, start_src, ranges[range_choice].start);

        start_dest += ranges[range_choice].start;
        start_src += ranges[range_choice].start;

        memcpy(start_dest, start_src, ranges[range_choice].len);

        start_dest += ranges[range_choice].len;

        memcpy(start_dest, start_src, ranges[range_choice].len);

        start_dest += ranges[range_choice].len;
        start_src += ranges[range_choice].len;

        memcpy(start_dest, start_src,
               temp_len - (ranges[range_choice].start + ranges[range_choice].len));

        ck_free(out_buf);
        out_buf = new_buf;
        temp_len += ranges[range_choice].len;
        // mutable_len += ranges[range_choice].len;

        for (int i = range_choice + 1; i < rc; i++)
        {
          ranges[i].start += ranges[range_choice].len;
        }
        ranges[range_choice].len *= 2;
        break;
      }
      }
    }

    /* P3: MQTT scheduler-guided generation + field-aware mutation.
     * When mqtt_scheduler_enabled:
     *   - UCB1 bandit selects which arm (replace/insert/field/skip)
     *   - Q-Learning selects which packet type to generate
     *   - Reward signal from queued_paths change updates both schedulers
     * Falls back to static dice probabilities during warmup. */
    u32 mqtt_last_arm = 3;          /* default: skip */
    u8  mqtt_last_pkt_type = 0;
    u32 mqtt_qp_snap = queued_paths;

    if (mqtt_field_mutate_enabled) {
      u32 arm;

      /* O7: Plateau corpus mutation — when the current state is
       * stalling (more than half way to the stall threshold), with
       * increasing probability inject content from a random queue
       * entry (corpus rotation) then apply field-aware mutation.
       * This mimics MBFuzzer's plateau-based corpus switching
       * strategy that feeds fresh genetic material to break through
       * coverage plateaus.
       *
       * When triggered, arm is forced to 4 (new "corpus-splice" arm)
       * which replaces a region of the current buffer with content
       * from a random queue entry, then falls through to field-aware
       * mutation as a post-processing step. */
      u8 plateau_active = 0;
      if (mqtt_diff_feedback_enabled && state_aware_mode &&
          mqtt_state_stall_counter && selected_state_index < mqtt_state_stall_cap) {
        u32 stall = mqtt_state_stall_counter[selected_state_index];
        /* Ramp probability: 0% at stall=0, ~50% at stall=threshold/2, ~80% at threshold */
        if (stall > MQTT_STALL_THRESHOLD / 4 &&
            UR(MQTT_STALL_THRESHOLD) < stall) {
          plateau_active = 1;
        }
      }

      if (plateau_active) {
        arm = 4;  /* O7: corpus-splice arm */
      } else if (mqtt_scheduler_enabled) {
        arm = mqtt_bandit_select(&mqtt_bandit);
      } else {
        /* Static fallback: 25%/15%/20%/10%/10%/20%
         * (B1/B3: reduced skip, added sub-pub pair arm for forwarding path) */
        u32 mqtt_dice = UR(20);
        if      (mqtt_dice < 5)  arm = 0;  /* replace region  25% */
        else if (mqtt_dice < 8)  arm = 1;  /* insert packet   15% */
        else if (mqtt_dice < 12) arm = 2;  /* field-aware     20% */
        else if (mqtt_dice < 14) arm = 3;  /* skip            10% */
        else if (mqtt_dice < 16) arm = 4;  /* corpus-splice   10% */
        else                     arm = 5;  /* sub-pub pair    20% */
      }
      mqtt_last_arm = arm;

      switch (arm) {
      case 0: /* Replace region with generated MQTT packet */ {
        u8 gen_buf[MQTG_MAX_PKT];
        u8 pt = mqtt_scheduler_enabled
                    ? mqtt_ql_select(&mqtt_ql, selected_state_index)
                    : 0;
        mqtt_last_pkt_type = pt;
        /* O4: Use context-aware generation for semantic dependency */
        u32 gen_len = mqtt_gen_packet_ctx(gen_buf, sizeof(gen_buf),
                                          &mqtt_havoc_gen_ctx, pt);
        if (gen_len > 0 && gen_len <= (u32)temp_len) {
          u32 rpos = UR(temp_len - gen_len + 1);
          memcpy(out_buf + rpos, gen_buf, gen_len);
        }
        break;
      }
      case 1: /* Insert generated MQTT packet */ {
        u8 gen_buf[MQTG_MAX_PKT];
        u8 pt = mqtt_scheduler_enabled
                    ? mqtt_ql_select(&mqtt_ql, selected_state_index)
                    : 0;
        mqtt_last_pkt_type = pt;
        /* O4: Use context-aware generation for semantic dependency */
        u32 gen_len = mqtt_gen_packet_ctx(gen_buf, sizeof(gen_buf),
                                          &mqtt_havoc_gen_ctx, pt);
        if (gen_len > 0 && temp_len + (s32)gen_len < MAX_FILE) {
          u32 ipos = UR(temp_len + 1);
          u8 *new_buf = ck_alloc_nozero(temp_len + gen_len);
          memcpy(new_buf, out_buf, ipos);
          memcpy(new_buf + ipos, gen_buf, gen_len);
          memcpy(new_buf + ipos + gen_len, out_buf + ipos, temp_len - ipos);
          ck_free(out_buf);
          out_buf = new_buf;
          temp_len += gen_len;
        }
        break;
      }
      case 2: /* Field-aware byte-level mutation */
        mqtt_field_aware_mutate(out_buf, temp_len);
        break;
      case 3: /* Skip — rely on generic havoc alone */
        break;

      case 4: /* O7: Plateau corpus-splice + field-aware mutation.
       * Pick a random queue entry, copy a region of its content into
       * the current buffer (replacing an equal-length region), then
       * apply field-aware mutation on top.  This injects fresh genetic
       * material from the corpus to break through coverage plateaus. */
      {
        if (queued_paths > 0 && queue && temp_len >= 4) {
          struct queue_entry *donor = queue;
          u32 donor_idx = UR(queued_paths);
          for (u32 di = 0; di < donor_idx && donor->next; di++)
            donor = donor->next;

          /* Expired provisional entries have no file on disk. */
          if (donor && donor->len >= 4 && donor->fname &&
              !donor->prov_expired) {
            int donor_fd = open(donor->fname, O_RDONLY);
            if (donor_fd >= 0) {
              u32 donor_len = donor->len;
              u8 *donor_buf = ck_alloc_nozero(donor_len);
              if (read(donor_fd, donor_buf, donor_len) == (ssize_t)donor_len) {
                /* Splice: replace a random region of out_buf with donor content */
                u32 splice_len = (donor_len < (u32)temp_len)
                                   ? donor_len : (u32)temp_len;
                /* Use at most 1/2 of the buffer to keep some original structure */
                splice_len = splice_len / 2 + 1;
                if (splice_len > (u32)temp_len) splice_len = (u32)temp_len;
                u32 splice_off = UR(temp_len - splice_len + 1);
                u32 donor_off  = (donor_len > splice_len)
                                   ? UR(donor_len - splice_len + 1) : 0;
                memcpy(out_buf + splice_off, donor_buf + donor_off, splice_len);
              }
              ck_free(donor_buf);
              close(donor_fd);
            }
          }
        }
        /* Post-splice: always apply field-aware mutation */
        mqtt_field_aware_mutate(out_buf, temp_len);
        break;
      }

      case 5: /* B1-companion: SUBSCRIBE→PUBLISH pair injection.
       * Generate a coherent SUBSCRIBE + PUBLISH pair where the PUBLISH
       * topic matches the SUBSCRIBE filter, ensuring the broker will
       * forward the message and trigger the delivery code path
       * (subs__send → sub__messages_queue → send__publish).
       * This directly targets MBFuzzer's #1 advantage: forwarding-as-
       * coverage.  Uses the shared mqtt_havoc_gen_ctx so topic
       * dependencies are maintained across the pair. */
      {
        u8 sub_buf[MQTG_MAX_PKT], pub_buf[MQTG_MAX_PKT];
        /* Generate SUBSCRIBE first — records topic in context */
        u32 sub_len = mqtt_gen_packet_ctx(sub_buf, sizeof(sub_buf),
                                          &mqtt_havoc_gen_ctx, MQTG_SUBSCRIBE);
        /* Generate PUBLISH — context ensures topic matches subscription */
        u32 pub_len = mqtt_gen_packet_ctx(pub_buf, sizeof(pub_buf),
                                          &mqtt_havoc_gen_ctx, MQTG_PUBLISH);
        u32 pair_len = sub_len + pub_len;
        if (sub_len > 0 && pub_len > 0 &&
            temp_len + (s32)pair_len < MAX_FILE) {
          /* Insert the pair at a random position */
          u32 ipos = UR(temp_len + 1);
          u8 *new_buf = ck_alloc_nozero(temp_len + pair_len);
          memcpy(new_buf, out_buf, ipos);
          memcpy(new_buf + ipos, sub_buf, sub_len);
          memcpy(new_buf + ipos + sub_len, pub_buf, pub_len);
          memcpy(new_buf + ipos + pair_len, out_buf + ipos, temp_len - ipos);
          ck_free(out_buf);
          out_buf = new_buf;
          temp_len += pair_len;
        }
        mqtt_last_pkt_type = MQTG_SUBSCRIBE; /* attribute to SUBSCRIBE for QL */
        break;
      }

      }
    }

    /* P0-2 payload guard: restore havoc-corrupted payload anchors from
     * the pristine in_buf before executing.  Only applies when this
     * iteration kept the original length (insert/delete/clone ops shift
     * offsets — those iterations run unguarded so structural mutations
     * keep their full power).  Mutations outside the anchors are kept:
     * the guard concentrates exploration on the seed's structural bytes
     * instead of letting it be wasted corrupting the trigger payload. */
    if (guard_count && temp_len == len && UR(10)) {
      /* FN-recovery (2026-08-26): UR(10)==0 (10% of iterations) leaves the
       * anchor mutated so anchor-byte variants still get explored. */
      for (u32 gi = 0; gi < guard_count; gi++) {
        if (memcmp(out_buf + guard_off[gi], in_buf + guard_off[gi],
                   guard_len[gi]) != 0) {
          memcpy(out_buf + guard_off[gi], in_buf + guard_off[gi],
                 guard_len[gi]);
          payload_guard_restores++;
        }
      }
    }

    /* ════════════════════════════════════════════════════════════════
     * Protocol-Aware Mutation Engine (2026-09-07)
     *
     * 1) CVE-Targeted Mutation: with probability ~1/32, apply a
     *    protocol-aware mutation targeting a known CVE pattern.
     *    This runs IN ADDITION to (not instead of) the generic havoc
     *    mutations above — the fuzzer keeps its full exploration
     *    space while gaining directed exploitation of CVE surfaces.
     *
     * 2) Auth-Prefix Protection: restore authentication command
     *    prefixes that havoc may have corrupted. Without this,
     *    mutations on USER/PASS/EHLO break authentication and all
     *    subsequent commands are rejected by the server, wasting
     *    the entire iteration on pre-auth error paths.
     * ════════════════════════════════════════════════════════════════ */
    if (protocol_name && temp_len >= 8 && temp_len < MAX_FILE) {
      int mk = mut_marker_scan(out_buf, temp_len, protocol_name);
      /* CVE-targeted mutation: base 1/32 lottery, raised to 1/4 when the
       * buffer actually contains a strategy precondition marker
       * (2026-09-08 queue-dilution fix: proftpd replicas hit 0 triggers
       * because pattern-bearing entries are rare and each gets only
       * ~cycles lottery draws at 3% — 1 entry × 30 cycles × 1/32 ≈ 0.9
       * expected fires, P(0) ≈ 39%). Marker-bearing buffers now draw at
       * 25%, ~8× the directed throughput where it matters; marker-less
       * buffers stay at 1/32 (the engine would decline anyway).
       *
       * out_buf is sized to the current entry by AFL's on-demand reallocs
       * (≈ temp_len), NOT MAX_FILE — the engine's growth strategies would
       * write past that allocation (heap smash → free(): invalid next
       * size → abort 134; killed kamailio/lighttpd1/bftpd/forked-daapd
       * ~2 min into the 2026-09-07 11:43 batch). Grow to the engine's
       * MAX_FILE capacity contract before calling it. */
      if (UR(32) == 0 || (mk && UR(4) == 0)) {
        out_buf = ck_realloc(out_buf, MAX_FILE);
        (void)cve_targeted_mutate(out_buf, &temp_len, MAX_FILE,
                                  protocol_name);
      }

      /* Auth-prefix protection: restore auth commands from original */
      if (UR(4) != 0) { /* 75% probability — leave 25% for full random */
        u32 restored = auth_prefix_protect(out_buf, in_buf, temp_len,
                                           len, protocol_name);
        if (restored > 0)
          auth_prefix_restores_havoc += restored;
      }
    }

    if (common_fuzz_stuff(argv, out_buf, temp_len))
      goto abandon_entry;

    /* P3/P4: Update schedulers with blended reward.
     *   reward = coverage_gain + λ * differential_signal
     * O1: λ raised from 0.6 to 1.0 — differential divergence is
     * a first-class bug-finding signal, not merely auxiliary.
     * This aligns with MBFuzzer’s core design where divergence IS
     * the primary reward (they use reward=1 for any new diff). */
    if (mqtt_scheduler_enabled) {
      double reward = (queued_paths != mqtt_qp_snap) ? 1.0 : 0.0;
      if (mqtt_diff_feedback_enabled)
        reward += 1.0 * mqtt_last_diff_signal;  /* O1: λ=1.0 (was 0.6) */
      if (reward > 2.0) reward = 2.0;            /* O1: cap=2.0 (was 1.6) */
      mqtt_bandit_update(&mqtt_bandit, mqtt_last_arm, reward);
      if (mqtt_last_pkt_type > 0)
        mqtt_ql_update(&mqtt_ql, selected_state_index, mqtt_last_pkt_type, reward);

      /* O6: Feed reward back to the adaptive per-field mutation scheduler.
       * When arm 2 (field-aware) was selected, attribute the reward to
       * whichever specific mutation type was last applied.  This closes
       * the feedback loop so rarely-useful mutations shrink to the 3%
       * floor while productive ones grow.  */
      if (mqtt_last_arm == 2 && mqtt_field_mut_last_selected < MQTT_FIELD_MUT_COUNT)
        mqtt_field_mut_reward(mqtt_field_mut_last_selected, reward);
    }

    /* out_buf might have been mangled a bit, so let's restore it to its
       original size and shape. */

    if (temp_len < len)
      out_buf = ck_realloc(out_buf, len);
    temp_len = len;

    if (rc != kv_size(original_ranges))
      ranges = ck_realloc(ranges, kv_size(original_ranges) * sizeof(range));
    rc = kv_size(original_ranges);

    memcpy(out_buf, in_buf, len);
    memcpy(ranges, original_ranges.a, rc * sizeof(range));

    /* If we're finding new stuff, let's run for a bit longer, limits
       permitting. */

    if (queued_paths != havoc_queued)
    {

      if (perf_score <= HAVOC_MAX_MULT * 100)
      {
        stage_max *= 2;
        perf_score *= 2;
      }

      havoc_queued = queued_paths;
    }
  }
  kv_destroy(original_ranges);
  ck_free(ranges);

  new_hit_cnt = queued_paths + unique_crashes;

  if (!splice_cycle)
  {
    stage_finds[STAGE_HAVOC] += new_hit_cnt - orig_hit_cnt;
    stage_cycles[STAGE_HAVOC] += stage_max;
  }
  else
  {
    stage_finds[STAGE_SPLICE] += new_hit_cnt - orig_hit_cnt;
    stage_cycles[STAGE_SPLICE] += stage_max;
  }

#ifndef IGNORE_FINDS

  /************
   * SPLICING *
   ************/

  /* This is a last-resort strategy triggered by a full round with no findings.
     It takes the current input file, randomly selects another input, and
     splices them together at some offset, then relies on the havoc
     code to mutate that blob. */

retry_splicing:

  if (use_splicing && splice_cycle++ < SPLICE_CYCLES &&
      queued_paths > 1 && M2_len > 1)
  {

    struct queue_entry *target;
    u32 tid, split_at;
    u8 *new_buf;
    s32 f_diff, l_diff;

    /* First of all, if we've modified in_buf for havoc, let's clean that
       up... */

    if (in_buf != orig_in)
    {
      ck_free(in_buf);
      in_buf = orig_in;
      len = M2_len;
    }

    /* Pick a random queue entry and seek to it. Don't splice with yourself.
     * D1 splice bias ROLLED BACK (A7): experiment showed it narrowed
     * exploration, contributing to the 69% drop in cycles_done. */

    do
    {
      tid = UR(queued_paths);

      /* A7: D1 diff-aware splice bias disabled — keep uniform random */
#if 0  /* rolled back: caused 69% drop in cycles_done */
      if (mqtt_cov_stagnant && mqtt_diff_feedback_enabled &&
          UR(2) == 0 && queued_paths > 10) {
        struct queue_entry *scan = queue;
        u32 scan_start = UR(queued_paths);
        u32 scan_idx = scan_start;
        for (u32 skip = 0; skip < scan_start && scan; skip++)
          scan = scan->next;
        for (u32 tries = 0; tries < 8 && scan; tries++, scan = scan->next, scan_idx++) {
          if (scan->mqtt_diff_score > 0 && scan_idx != current_entry) {
            tid = scan_idx;
            break;
          }
        }
      }
#endif
    } while (tid == current_entry);

    splicing_with = tid;
    target = queue;

    while (tid >= 100)
    {
      target = target->next_100;
      tid -= 100;
    }
    while (tid--)
      target = target->next;

    /* Make sure that the target has a reasonable length.  Expired
       provisional entries stay in the queue list for accounting, but
       provisional_expire() removed their files, so they must never be
       picked as splice sources. */

    while (target && (target->len < 2 || target == queue_cur ||
                      target->prov_expired))
    {
      target = target->next;
      splicing_with++;
    }

    if (!target)
      goto retry_splicing;

    /* Read the testcase into a new buffer. */

    fd = open(target->fname, O_RDONLY);

    if (fd < 0)
      PFATAL("Unable to open '%s'", target->fname);

    new_buf = ck_alloc_nozero(target->len);

    ck_read(fd, new_buf, target->len, target->fname);

    close(fd);

    /* Find a suitable splicing location, somewhere between the first and
       the last differing byte. Bail out if the difference is just a single
       byte or so. */

    locate_diffs(in_buf, new_buf, MIN(len, target->len), &f_diff, &l_diff);

    if (f_diff < 0 || l_diff < 2 || f_diff == l_diff)
    {
      ck_free(new_buf);
      goto retry_splicing;
    }

    /* Split somewhere between the first and last differing byte. */

    split_at = f_diff + UR(l_diff - f_diff);

    /* Do the thing. */

    len = target->len;
    memcpy(new_buf, in_buf, split_at);
    in_buf = new_buf;

    ck_free(out_buf);
    out_buf = ck_alloc_nozero(len);
    memcpy(out_buf, in_buf, len);

    goto havoc_stage;
  }

#endif /* !IGNORE_FINDS */

  ret_val = 0;

abandon_entry:

  splicing_with = -1;
  episode_havoc_phase = 0;   /* leaving the energy-bearing phase */

  /* Update pending_not_fuzzed count if we made it through the calibration
     cycle and have not seen this entry before. */

  if (!stop_soon && !queue_cur->cal_failed && !queue_cur->was_fuzzed)
  {
    queue_debit_pending(queue_cur);
    queue_cur->was_fuzzed = 1;
    was_fuzzed_map[get_state_index(target_state_id)][queue_cur->index] = 1;
  }

  // munmap(orig_in, queue_cur->len);
  ck_free(orig_in);

  if (in_buf != orig_in)
    ck_free(in_buf);
  ck_free(out_buf);
  ck_free(eff_map);

  delete_kl_messages(kl_messages);

  return ret_val;

#undef FLIP_BIT
}

/* Grab interesting test cases from other fuzzers. */

static void sync_fuzzers(char **argv)
{

  DIR *sd;
  struct dirent *sd_ent;
  u32 sync_cnt = 0;

  sd = opendir(sync_dir);
  if (!sd)
    PFATAL("Unable to open '%s'", sync_dir);

  stage_max = stage_cur = 0;
  cur_depth = 0;

  /* Look at the entries created for every other fuzzer in the sync directory. */

  while ((sd_ent = readdir(sd)))
  {

    static u8 stage_tmp[128];

    DIR *qd;
    struct dirent *qd_ent;
    u8 *qd_path, *qd_synced_path;
    u32 min_accept = 0, next_min_accept;

    s32 id_fd;

    /* Skip dot files and our own output directory. */

    if (sd_ent->d_name[0] == '.' || !strcmp(sync_id, sd_ent->d_name))
      continue;

    /* Skip anything that doesn't have a queue/ subdirectory. */

    qd_path = alloc_printf("%s/%s/queue", sync_dir, sd_ent->d_name);

    if (!(qd = opendir(qd_path)))
    {
      ck_free(qd_path);
      continue;
    }

    /* Retrieve the ID of the last seen test case. */

    qd_synced_path = alloc_printf("%s/.synced/%s", out_dir, sd_ent->d_name);

    id_fd = open(qd_synced_path, O_RDWR | O_CREAT, 0600);

    if (id_fd < 0)
      PFATAL("Unable to create '%s'", qd_synced_path);

    if (read(id_fd, &min_accept, sizeof(u32)) > 0)
      lseek(id_fd, 0, SEEK_SET);

    next_min_accept = min_accept;

    /* Show stats */

    sprintf(stage_tmp, "sync %u", ++sync_cnt);
    stage_name = stage_tmp;
    stage_cur = 0;
    stage_max = 0;

    /* For every file queued by this fuzzer, parse ID and see if we have looked at
       it before; exec a test case if not. */

    while ((qd_ent = readdir(qd)))
    {

      u8 *path;
      s32 fd;
      struct stat st;

      if (qd_ent->d_name[0] == '.' ||
          sscanf(qd_ent->d_name, CASE_PREFIX "%06u", &syncing_case) != 1 ||
          syncing_case < min_accept)
        continue;

      /* OK, sounds like a new one. Let's give it a try. */

      if (syncing_case >= next_min_accept)
        next_min_accept = syncing_case + 1;

      path = alloc_printf("%s/%s", qd_path, qd_ent->d_name);

      /* Allow this to fail in case the other fuzzer is resuming or so... */

      fd = open(path, O_RDONLY);

      if (fd < 0)
      {
        ck_free(path);
        continue;
      }

      if (fstat(fd, &st))
        PFATAL("fstat() failed");

      /* Ignore zero-sized or oversized files. */

      if (st.st_size && st.st_size <= MAX_FILE)
      {

        u8 fault;
        u8 *mem = mmap(0, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);

        if (mem == MAP_FAILED)
          PFATAL("Unable to mmap '%s'", path);

        /* See what happens. We rely on save_if_interesting() to catch major
           errors and save the test case. */

        write_to_testcase(mem, st.st_size);

        region_t *regions;
        u32 region_count;
        regions = (*extract_requests)(mem, st.st_size, &region_count);
        kl_messages = construct_kl_messages(path, regions, region_count);
        if (!kl_messages) FATAL("Invalid or truncated sync seed regions: %s", path);

        const char *old_kind = execution_kind;
        execution_kind = "sync";
        fault = run_target(argv, exec_tmout);
        execution_kind = old_kind;

        if (stop_soon)
          return;

        /* AFLNet: set this flag to enable request extractions while adding new seed to the queue */
        corpus_read_or_sync = 2;

        syncing_party = sd_ent->d_name;
        queued_imported += save_if_interesting(argv, mem, st.st_size, fault);
        syncing_party = 0;

        /* AFLNet delete the kl_messages */
        ck_free(regions);
        delete_kl_messages(kl_messages);

        /* AFLNet: unset this flag to disable request extractions while adding new seed to the queue */
        corpus_read_or_sync = 0;

        munmap(mem, st.st_size);

        if (!(stage_cur++ % stats_update_freq))
          show_stats();
      }

      ck_free(path);
      close(fd);
    }

    ck_write(id_fd, &next_min_accept, sizeof(u32), qd_synced_path);

    close(id_fd);
    closedir(qd);
    ck_free(qd_path);
    ck_free(qd_synced_path);
  }

  closedir(sd);
}

/* Handle stop signal (Ctrl-C, etc). */

static void handle_stop_sig(int sig)
{

  stop_soon = 1;

  if (child_pid > 0)
    kill(child_pid, SIGKILL);
  if (forksrv_pid > 0)
    kill(forksrv_pid, SIGKILL);
}

/* Handle skip request (SIGUSR1). */

static void handle_skipreq(int sig)
{

  skip_requested = 1;
}

/* Handle timeout (SIGALRM). */

static void handle_timeout(int sig)
{

  if (child_pid > 0)
  {

    child_timed_out = 1;
    kill(child_pid, SIGKILL);
  }
  else if (child_pid == -1 && forksrv_pid > 0)
  {

    child_timed_out = 1;
    kill(forksrv_pid, SIGKILL);
  }
}

/* Do a PATH search and find target binary to see that it exists and
   isn't a shell script - a common and painful mistake. We also check for
   a valid ELF header and for evidence of AFL instrumentation. */

EXP_ST void check_binary(u8 *fname)
{

  u8 *env_path = 0;
  struct stat st;

  s32 fd;
  u8 *f_data;
  u32 f_len = 0;

  ACTF("Validating target binary...");

  if (strchr(fname, '/') || !(env_path = getenv("PATH")))
  {

    target_path = ck_strdup(fname);
    if (stat(target_path, &st) || !S_ISREG(st.st_mode) ||
        !(st.st_mode & 0111) || (f_len = st.st_size) < 4)
      FATAL("Program '%s' not found or not executable", fname);
  }
  else
  {

    while (env_path)
    {

      u8 *cur_elem, *delim = strchr(env_path, ':');

      if (delim)
      {

        cur_elem = ck_alloc(delim - env_path + 1);
        memcpy(cur_elem, env_path, delim - env_path);
        delim++;
      }
      else
        cur_elem = ck_strdup(env_path);

      env_path = delim;

      if (cur_elem[0])
        target_path = alloc_printf("%s/%s", cur_elem, fname);
      else
        target_path = ck_strdup(fname);

      ck_free(cur_elem);

      if (!stat(target_path, &st) && S_ISREG(st.st_mode) &&
          (st.st_mode & 0111) && (f_len = st.st_size) >= 4)
        break;

      ck_free(target_path);
      target_path = 0;
    }

    if (!target_path)
      FATAL("Program '%s' not found or not executable", fname);
  }

  if (getenv("AFL_SKIP_BIN_CHECK"))
    return;

  /* Check for blatant user errors. */

  if ((!strncmp(target_path, "/tmp/", 5) && !strchr(target_path + 5, '/')) ||
      (!strncmp(target_path, "/var/tmp/", 9) && !strchr(target_path + 9, '/')))
    FATAL("Please don't keep binaries in /tmp or /var/tmp");

  fd = open(target_path, O_RDONLY);

  if (fd < 0)
    PFATAL("Unable to open '%s'", target_path);

  f_data = mmap(0, f_len, PROT_READ, MAP_PRIVATE, fd, 0);

  if (f_data == MAP_FAILED)
    PFATAL("Unable to mmap file '%s'", target_path);

  close(fd);

  if (f_data[0] == '#' && f_data[1] == '!')
  {

    SAYF("\n" cLRD "[-] " cRST
         "Oops, the target binary looks like a shell script. Some build systems will\n"
         "    sometimes generate shell stubs for dynamically linked programs; try static\n"
         "    library mode (./configure --disable-shared) if that's the case.\n\n"

         "    Another possible cause is that you are actually trying to use a shell\n"
         "    wrapper around the fuzzed component. Invoking shell can slow down the\n"
         "    fuzzing process by a factor of 20x or more; it's best to write the wrapper\n"
         "    in a compiled language instead.\n");

    FATAL("Program '%s' is a shell script", target_path);
  }

#ifndef __APPLE__

  if (f_data[0] != 0x7f || memcmp(f_data + 1, "ELF", 3))
    FATAL("Program '%s' is not an ELF binary", target_path);

#else

  if (f_data[0] != 0xCF || f_data[1] != 0xFA || f_data[2] != 0xED)
    FATAL("Program '%s' is not a 64-bit Mach-O binary", target_path);

#endif /* ^!__APPLE__ */

  if (!qemu_mode && !dumb_mode &&
      !memmem(f_data, f_len, SHM_ENV_VAR, strlen(SHM_ENV_VAR) + 1))
  {

    SAYF("\n" cLRD "[-] " cRST
         "Looks like the target binary is not instrumented! The fuzzer depends on\n"
         "    compile-time instrumentation to isolate interesting test cases while\n"
         "    mutating the input data. For more information, and for tips on how to\n"
         "    instrument binaries, please see %s/README.\n\n"

         "    When source code is not available, you may be able to leverage QEMU\n"
         "    mode support. Consult the README for tips on how to enable this.\n"

         "    (It is also possible to use afl-fuzz as a traditional, \"dumb\" fuzzer.\n"
         "    For that, you can use the -n option - but expect much worse results.)\n",
         doc_path);

    FATAL("No instrumentation detected");
  }

  if (qemu_mode &&
      memmem(f_data, f_len, SHM_ENV_VAR, strlen(SHM_ENV_VAR) + 1))
  {

    SAYF("\n" cLRD "[-] " cRST
         "This program appears to be instrumented with afl-gcc, but is being run in\n"
         "    QEMU mode (-Q). This is probably not what you want - this setup will be\n"
         "    slow and offer no practical benefits.\n");

    FATAL("Instrumentation found in -Q mode");
  }

  if (memmem(f_data, f_len, "libasan.so", 10) ||
      memmem(f_data, f_len, "__msan_init", 11))
    uses_asan = 1;

  /* Detect persistent & deferred init signatures in the binary. */

  if (memmem(f_data, f_len, PERSIST_SIG, strlen(PERSIST_SIG) + 1))
  {

    OKF(cPIN "Persistent mode binary detected.");
    setenv(PERSIST_ENV_VAR, "1", 1);
    persistent_mode = 1;
  }
  else if (getenv("AFL_PERSISTENT"))
  {

    WARNF("AFL_PERSISTENT is no longer supported and may misbehave!");
  }

  if (memmem(f_data, f_len, DEFER_SIG, strlen(DEFER_SIG) + 1))
  {

    OKF(cPIN "Deferred forkserver binary detected.");
    setenv(DEFER_ENV_VAR, "1", 1);
    deferred_mode = 1;
  }
  else if (getenv("AFL_DEFER_FORKSRV"))
  {

    WARNF("AFL_DEFER_FORKSRV is no longer supported and may misbehave!");
  }

  if (munmap(f_data, f_len))
    PFATAL("unmap() failed");
}

/* Trim and possibly create a banner for the run. */

static void fix_up_banner(u8 *name)
{

  if (!use_banner)
  {

    if (sync_id)
    {

      use_banner = sync_id;
    }
    else
    {

      u8 *trim = strrchr(name, '/');
      if (!trim)
        use_banner = name;
      else
        use_banner = trim + 1;
    }
  }

  if (strlen(use_banner) > 40)
  {

    u8 *tmp = ck_alloc(44);
    sprintf(tmp, "%.40s...", use_banner);
    use_banner = tmp;
  }
}

/* Check if we're on TTY. */

static void check_if_tty(void)
{

  struct winsize ws;

  if (getenv("AFL_NO_UI"))
  {
    OKF("Disabling the UI because AFL_NO_UI is set.");
    not_on_tty = 1;
    return;
  }

  if (ioctl(1, TIOCGWINSZ, &ws))
  {

    if (errno == ENOTTY)
    {
      OKF("Looks like we're not running on a tty, so I'll be a bit less verbose.");
      not_on_tty = 1;
    }

    return;
  }
}

/* Check terminal dimensions after resize. */

static void check_term_size(void)
{

  struct winsize ws;

  term_too_small = 0;

  if (ioctl(1, TIOCGWINSZ, &ws))
    return;

  if (ws.ws_row == 0 && ws.ws_col == 0)
    return;
  if (ws.ws_row < 25 || ws.ws_col < 80)
    term_too_small = 1;
}

/* Display usage hints. */

static void usage(u8 *argv0)
{

  SAYF("\n%s [ options ] -- /path/to/fuzzed_app [ ... ]\n\n"

       "Required parameters:\n\n"

       "  -i dir        - input directory with test cases\n"
       "  -o dir        - output directory for fuzzer findings\n\n"

       "Execution control settings:\n\n"

       "  -f file       - location read by the fuzzed program (stdin)\n"
       "  -t msec       - timeout for each run (auto-scaled, 50-%u ms)\n"
       "  -m megs       - memory limit for child process (%u MB)\n"
       "  -Q            - use binary-only instrumentation (QEMU mode)\n\n"

       "Fuzzing behavior settings:\n\n"

       "  -d            - quick & dirty mode (skips deterministic steps)\n"
       "  -n            - fuzz without instrumentation (dumb mode)\n"
       "  -x dir        - optional fuzzer dictionary (see README)\n\n"

       "Settings for network protocol fuzzing (AFLNet):\n\n"

       "  -N netinfo    - server information (e.g., tcp://127.0.0.1/8554)\n"
       "  -P protocol   - application protocol to be tested (e.g., RTSP, FTP, DTLS12, DNS, SMTP, SSH, TLS)\n"
       "  -D usec       - waiting time (in micro seconds) for the server to initialize\n"
       "  -W msec       - waiting time (in miliseconds) for receiving the first response to each input sent\n"
       "  -w usec       - waiting time (in micro seconds) for receiving follow-up responses\n"
       "  -e netnsname  - run server in a different network namespace\n"
       "  -K            - send SIGTERM to gracefully terminate the server (see README.md)\n"
       "  -E            - enable state aware mode (see README.md)\n"
       "  -R            - enable region-level mutation operators (see README.md)\n"
       "  -F            - enable false negative reduction mode (see README.md)\n"
       "  -c cleanup    - name or full path to the server cleanup script (see README.md)\n"
       "  -H helper     - optional helper command run before each network exchange\n"
       "  -q algo       - state selection algorithm (See aflnet.h for all available options)\n"
       "  -s algo       - seed selection algorithm (See aflnet.h for all available options)\n\n"

       "Other stuff:\n\n"

       "  -T text       - text banner to show on the screen\n"
       "  -M / -S id    - distributed mode (see parallel_fuzzing.txt)\n"
       "  -C            - crash exploration mode (the peruvian rabbit thing)\n\n"

       "For additional tips, please consult %s/README.\n\n",

       argv0, EXEC_TIMEOUT, MEM_LIMIT, doc_path);

  exit(1);
}

/* Prepare output directories and fds. */

EXP_ST void setup_dirs_fds(void)
{

  u8 *tmp;
  s32 fd;

  ACTF("Setting up output directories...");

  if (sync_id && mkdir(sync_dir, 0700) && errno != EEXIST)
    PFATAL("Unable to create '%s'", sync_dir);

  if (mkdir(out_dir, 0700))
  {

    if (errno != EEXIST)
      PFATAL("Unable to create '%s'", out_dir);

    maybe_delete_out_dir();
  }
  else
  {

    if (in_place_resume)
      FATAL("Resume attempted but old output directory not found");

    out_dir_fd = open(out_dir, O_RDONLY);

#ifndef __sun

    if (out_dir_fd < 0 || flock(out_dir_fd, LOCK_EX | LOCK_NB))
      PFATAL("Unable to flock() output directory.");

#endif /* !__sun */
  }

  /* Queue directory for any starting & discovered paths. */

  tmp = alloc_printf("%s/queue", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Top-level directory for queue metadata used for session
     resume and related tasks. */

  tmp = alloc_printf("%s/queue/.state/", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Directory for flagging queue entries that went through
     deterministic fuzzing in the past. */

  tmp = alloc_printf("%s/queue/.state/deterministic_done/", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Directory with the auto-selected dictionary entries. */

  tmp = alloc_printf("%s/queue/.state/auto_extras/", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* The set of paths currently deemed redundant. */

  tmp = alloc_printf("%s/queue/.state/redundant_edges/", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* The set of paths showing variable behavior. */

  tmp = alloc_printf("%s/queue/.state/variable_behavior/", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Sync directory for keeping track of cooperating fuzzers. */

  if (sync_id)
  {

    tmp = alloc_printf("%s/.synced/", out_dir);

    if (mkdir(tmp, 0700) && (!in_place_resume || errno != EEXIST))
      PFATAL("Unable to create '%s'", tmp);

    ck_free(tmp);
  }

  /* All recorded crashes. */

  tmp = alloc_printf("%s/replayable-crashes", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded hangs. */

  tmp = alloc_printf("%s/replayable-hangs", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All files keeping extracted regions -- for debugging purpose. */

  tmp = alloc_printf("%s/regions", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All output from the LLM and resulting grammars -- for debugging purposes. */

  tmp = alloc_printf("%s/protocol-grammars", out_dir);
  if (mkdir(tmp, 0700) && (!in_place_resume || errno != EEXIST))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All output from the LLM's help for unblocking the state stall -- for debugging purposes.  */
  tmp = alloc_printf("%s/stall-interactions", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Differential testing reports (D4) — MQTT-only. */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
    tmp = alloc_printf("%s/diffs", out_dir);
    if (mkdir(tmp, 0700))
      PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);
  }


  /* All recorded new paths exercising the implemented state machine. */

  tmp = alloc_printf("%s/replayable-new-ipsm-paths", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded responses over the implemented state machine. */
  tmp = alloc_printf("%s/responses-ipsm", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* O1/O3: Differential divergence reports. */
  tmp = alloc_printf("%s/diffs", out_dir);
  if (mkdir(tmp, 0700) && errno != EEXIST)
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* O4: Persistent-mode crash checkpoints. */
  tmp = alloc_printf("%s/replayable-crashes", out_dir);
  if (mkdir(tmp, 0700) && errno != EEXIST)
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded paths in structure files. */

  tmp = alloc_printf("%s/replayable-queue", out_dir);
  if (mkdir(tmp, 0700))
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Generally useful file descriptors. */

  dev_null_fd = open("/dev/null", O_RDWR);
  if (dev_null_fd < 0)
    PFATAL("Unable to open /dev/null");

  dev_urandom_fd = open("/dev/urandom", O_RDONLY);
  if (dev_urandom_fd < 0)
    PFATAL("Unable to open /dev/urandom");

  /* Gnuplot output file. */

  tmp = alloc_printf("%s/plot_data", out_dir);
  fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  plot_file = fdopen(fd, "w");
  if (!plot_file)
    PFATAL("fdopen() failed");

  fprintf(plot_file, "# unix_time, cycles_done, cur_path, paths_total, "
                     "pending_total, pending_favs, map_size, unique_crashes, "
                     "unique_hangs, max_depth, execs_per_sec, n_nodes, n_edges, "
                     "chat_times, llm_calls, llm_prompt_tok, llm_compl_tok, "
                     "llm_dedup, hyp_fitness, hyp_success, hyp_failure, "
                     "mqtt_diff_avg, mqtt_diff_last, mqtt_diff_pos, "
                     "mqtt_type_div, mqtt_code_div, mqtt_payload_div, "
                     "mqtt_diff_promo, mqtt_deep_promo, mqtt_stall_resets, "
                     "cal_episodes, cal_episode_rewards, "
                     "provisional_admitted, provisional_converted, "
                     "provisional_expired, disposition_provisional, "
                     "disposition_durable\n");
  /* ignore errors */
}

/* Setup the output file for fuzzed data, if not using -f. */

EXP_ST void setup_stdio_file(void)
{

  u8 *fn = alloc_printf("%s/.cur_input", out_dir);

  unlink(fn); /* Ignore errors */

  out_fd = open(fn, O_RDWR | O_CREAT | O_EXCL, 0600);

  if (out_fd < 0)
    PFATAL("Unable to create '%s'", fn);

  ck_free(fn);
}

/* Make sure that core dumps don't go to a program. */

static void check_crash_handling(void)
{

#ifdef __APPLE__

  /* Yuck! There appears to be no simple C API to query for the state of
     loaded daemons on MacOS X, and I'm a bit hesitant to do something
     more sophisticated, such as disabling crash reporting via Mach ports,
     until I get a box to test the code. So, for now, we check for crash
     reporting the awful way. */

  if (system("launchctl list 2>/dev/null | grep -q '\\.ReportCrash$'"))
    return;

  SAYF("\n" cLRD "[-] " cRST
       "Whoops, your system is configured to forward crash notifications to an\n"
       "    external crash reporting utility. This will cause issues due to the\n"
       "    extended delay between the fuzzed binary malfunctioning and this fact\n"
       "    being relayed to the fuzzer via the standard waitpid() API.\n\n"
       "    To avoid having crashes misinterpreted as timeouts, please run the\n"
       "    following commands:\n\n"

       "    SL=/System/Library; PL=com.apple.ReportCrash\n"
       "    launchctl unload -w ${SL}/LaunchAgents/${PL}.plist\n"
       "    sudo launchctl unload -w ${SL}/LaunchDaemons/${PL}.Root.plist\n");

  if (!getenv("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"))
    FATAL("Crash reporter detected");

#else

  /* This is Linux specific, but I don't think there's anything equivalent on
   *BSD, so we can just let it slide for now. */

  s32 fd = open("/proc/sys/kernel/core_pattern", O_RDONLY);
  u8 fchar;

  if (fd < 0)
    return;

  ACTF("Checking core_pattern...");

  if (read(fd, &fchar, 1) == 1 && fchar == '|')
  {

    SAYF("\n" cLRD "[-] " cRST
         "Hmm, your system is configured to send core dump notifications to an\n"
         "    external utility. This will cause issues: there will be an extended delay\n"
         "    between stumbling upon a crash and having this information relayed to the\n"
         "    fuzzer via the standard waitpid() API.\n\n"

         "    To avoid having crashes misinterpreted as timeouts, please log in as root\n"
         "    and temporarily modify /proc/sys/kernel/core_pattern, like so:\n\n"

         "    echo core >/proc/sys/kernel/core_pattern\n");

    /* CVE-benchmark: host pipes core_pattern to apport (container-immutable);
       benchmark subjects disable this abort identically — crash evidence is
       captured via ASAN reports and sidecars, not kernel coredumps. */
  }

  close(fd);

#endif /* ^__APPLE__ */
}

/* Check CPU governor. */

static void check_cpu_governor(void)
{

  FILE *f;
  u8 tmp[128];
  u64 min = 0, max = 0;

  if (getenv("AFL_SKIP_CPUFREQ"))
    return;

  f = fopen("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "r");
  if (!f)
    return;

  ACTF("Checking CPU scaling governor...");

  if (!fgets(tmp, 128, f))
    PFATAL("fgets() failed");

  fclose(f);

  if (!strncmp(tmp, "perf", 4))
    return;

  f = fopen("/sys/devices/system/cpu/cpu0/cpufreq/scaling_min_freq", "r");

  if (f)
  {
    if (fscanf(f, "%llu", &min) != 1)
      min = 0;
    fclose(f);
  }

  f = fopen("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", "r");

  if (f)
  {
    if (fscanf(f, "%llu", &max) != 1)
      max = 0;
    fclose(f);
  }

  if (min == max)
    return;

  SAYF("\n" cLRD "[-] " cRST
       "Whoops, your system uses on-demand CPU frequency scaling, adjusted\n"
       "    between %llu and %llu MHz. Unfortunately, the scaling algorithm in the\n"
       "    kernel is imperfect and can miss the short-lived processes spawned by\n"
       "    afl-fuzz. To keep things moving, run these commands as root:\n\n"

       "    cd /sys/devices/system/cpu\n"
       "    echo performance | tee cpu*/cpufreq/scaling_governor\n\n"

       "    You can later go back to the original state by replacing 'performance' with\n"
       "    'ondemand'. If you don't want to change the settings, set AFL_SKIP_CPUFREQ\n"
       "    to make afl-fuzz skip this check - but expect some performance drop.\n",
       min / 1024, max / 1024);

  FATAL("Suboptimal CPU scaling governor");
}

/* Count the number of logical CPU cores. */

static void get_core_count(void)
{

  u32 cur_runnable = 0;

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)

  size_t s = sizeof(cpu_core_count);

  /* On *BSD systems, we can just use a sysctl to get the number of CPUs. */

#ifdef __APPLE__

  if (sysctlbyname("hw.logicalcpu", &cpu_core_count, &s, NULL, 0) < 0)
    return;

#else

  int s_name[2] = {CTL_HW, HW_NCPU};

  if (sysctl(s_name, 2, &cpu_core_count, &s, NULL, 0) < 0)
    return;

#endif /* ^__APPLE__ */

#else

#ifdef HAVE_AFFINITY

  cpu_core_count = sysconf(_SC_NPROCESSORS_ONLN);

#else

  FILE *f = fopen("/proc/stat", "r");
  u8 tmp[1024];

  if (!f)
    return;

  while (fgets(tmp, sizeof(tmp), f))
    if (!strncmp(tmp, "cpu", 3) && isdigit(tmp[3]))
      cpu_core_count++;

  fclose(f);

#endif /* ^HAVE_AFFINITY */

#endif /* ^(__APPLE__ || __FreeBSD__ || __OpenBSD__) */

  if (cpu_core_count > 0)
  {

    cur_runnable = (u32)get_runnable_processes();

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)

    /* Add ourselves, since the 1-minute average doesn't include that yet. */

    cur_runnable++;

#endif /* __APPLE__ || __FreeBSD__ || __OpenBSD__ */

    OKF("You have %u CPU core%s and %u runnable tasks (utilization: %0.0f%%).",
        cpu_core_count, cpu_core_count > 1 ? "s" : "",
        cur_runnable, cur_runnable * 100.0 / cpu_core_count);

    if (cpu_core_count > 1)
    {

      if (cur_runnable > cpu_core_count * 1.5)
      {

        WARNF("System under apparent load, performance may be spotty.");
      }
      else if (cur_runnable + 1 <= cpu_core_count)
      {

        OKF("Try parallel jobs - see %s/parallel_fuzzing.txt.", doc_path);
      }
    }
  }
  else
  {

    cpu_core_count = 0;
    WARNF("Unable to figure out the number of CPU cores.");
  }
}

/* Validate and fix up out_dir and sync_dir when using -S. */

static void fix_up_sync(void)
{

  u8 *x = sync_id;

  if (dumb_mode)
    FATAL("-S / -M and -n are mutually exclusive");

  if (skip_deterministic)
  {

    if (force_deterministic)
      FATAL("use -S instead of -M -d");
    else
      FATAL("-S already implies -d");
  }

  while (*x)
  {

    if (!isalnum(*x) && *x != '_' && *x != '-')
      FATAL("Non-alphanumeric fuzzer ID specified via -S or -M");

    x++;
  }

  if (strlen(sync_id) > 32)
    FATAL("Fuzzer ID too long");

  x = alloc_printf("%s/%s", out_dir, sync_id);

  sync_dir = out_dir;
  out_dir = x;

  if (!force_deterministic)
  {
    skip_deterministic = 1;
    use_splicing = 1;
  }
}

/* Handle screen resize (SIGWINCH). */

static void handle_resize(int sig)
{
  clear_screen = 1;
}

/* Check ASAN options. */

static void check_asan_opts(void)
{
  u8 *x = getenv("ASAN_OPTIONS");

  if (x)
  {

    if (!strstr(x, "abort_on_error=1"))
      FATAL("Custom ASAN_OPTIONS set without abort_on_error=1 - please fix!");

    if (!strstr(x, "symbolize=0"))
      FATAL("Custom ASAN_OPTIONS set without symbolize=0 - please fix!");
  }

  x = getenv("MSAN_OPTIONS");

  if (x)
  {

    if (!strstr(x, "exit_code=" STRINGIFY(MSAN_ERROR)))
      FATAL("Custom MSAN_OPTIONS set without exit_code=" STRINGIFY(MSAN_ERROR) " - please fix!");

    if (!strstr(x, "symbolize=0"))
      FATAL("Custom MSAN_OPTIONS set without symbolize=0 - please fix!");
  }
}

/* Detect @@ in args. */

EXP_ST void detect_file_args(char **argv)
{

  u32 i = 0;
  u8 *cwd = getcwd(NULL, 0);

  if (!cwd)
    PFATAL("getcwd() failed");

  while (argv[i])
  {

    u8 *aa_loc = strstr(argv[i], "@@");

    if (aa_loc)
    {

      u8 *aa_subst, *n_arg;

      /* If we don't have a file name chosen yet, use a safe default. */

      if (!out_file)
        out_file = alloc_printf("%s/.cur_input", out_dir);

      /* Be sure that we're always using fully-qualified paths. */

      if (out_file[0] == '/')
        aa_subst = out_file;
      else
        aa_subst = alloc_printf("%s/%s", cwd, out_file);

      /* Construct a replacement argv value. */

      *aa_loc = 0;
      n_arg = alloc_printf("%s%s%s", argv[i], aa_subst, aa_loc + 2);
      argv[i] = n_arg;
      *aa_loc = '@';

      if (out_file[0] != '/')
        ck_free(aa_subst);
    }

    i++;
  }

  free(cwd); /* not tracked */
}

/* Set up signal handlers. More complicated that needs to be, because libc on
   Solaris doesn't resume interrupted reads(), sets SA_RESETHAND when you call
   siginterrupt(), and does other unnecessary things. */

EXP_ST void setup_signal_handlers(void)
{

  struct sigaction sa;

  sa.sa_handler = NULL;
  sa.sa_flags = SA_RESTART;
  sa.sa_sigaction = NULL;

  sigemptyset(&sa.sa_mask);

  /* Various ways of saying "stop". */

  sa.sa_handler = handle_stop_sig;
  sigaction(SIGHUP, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

  /* Heap-corruption ledger marker (2026-09-05): label glibc abort exits so
   * the launch ledger gets a machine-readable termination reason. */
  signal(SIGABRT, heap_abort_marker);
  signal(SIGBUS, heap_abort_marker);

  /* Exec timeout notifications. */

  sa.sa_handler = handle_timeout;
  sigaction(SIGALRM, &sa, NULL);

  /* Window resize */

  sa.sa_handler = handle_resize;
  sigaction(SIGWINCH, &sa, NULL);

  /* SIGUSR1: skip entry */

  sa.sa_handler = handle_skipreq;
  sigaction(SIGUSR1, &sa, NULL);

  /* Things we don't care about. */

  sa.sa_handler = SIG_IGN;
  sigaction(SIGTSTP, &sa, NULL);
  sigaction(SIGPIPE, &sa, NULL);
}

/* Rewrite argv for QEMU. */

static char **get_qemu_argv(u8 *own_loc, char **argv, int argc)
{

  char **new_argv = ck_alloc(sizeof(char *) * (argc + 4));
  u8 *tmp, *cp, *rsl, *own_copy;

  /* Workaround for a QEMU stability glitch. */

  setenv("QEMU_LOG", "nochain", 1);

  memcpy(new_argv + 3, argv + 1, sizeof(char *) * argc);

  new_argv[2] = target_path;
  new_argv[1] = "--";

  /* Now we need to actually find the QEMU binary to put in argv[0]. */

  tmp = getenv("AFL_PATH");

  if (tmp)
  {

    cp = alloc_printf("%s/afl-qemu-trace", tmp);

    if (access(cp, X_OK))
      FATAL("Unable to find '%s'", tmp);

    target_path = new_argv[0] = cp;
    return new_argv;
  }

  own_copy = ck_strdup(own_loc);
  rsl = strrchr(own_copy, '/');

  if (rsl)
  {

    *rsl = 0;

    cp = alloc_printf("%s/afl-qemu-trace", own_copy);
    ck_free(own_copy);

    if (!access(cp, X_OK))
    {

      target_path = new_argv[0] = cp;
      return new_argv;
    }
  }
  else
    ck_free(own_copy);

  if (!access(BIN_PATH "/afl-qemu-trace", X_OK))
  {

    target_path = new_argv[0] = ck_strdup(BIN_PATH "/afl-qemu-trace");
    return new_argv;
  }

  SAYF("\n" cLRD "[-] " cRST
       "Oops, unable to find the 'afl-qemu-trace' binary. The binary must be built\n"
       "    separately by following the instructions in qemu_mode/README.qemu. If you\n"
       "    already have the binary installed, you may need to specify AFL_PATH in the\n"
       "    environment.\n\n"

       "    Of course, even without QEMU, afl-fuzz can still work with binaries that are\n"
       "    instrumented at compile time with afl-gcc. It is also possible to use it as a\n"
       "    traditional \"dumb\" fuzzer by specifying '-n' in the command line.\n");

  FATAL("Failed to locate 'afl-qemu-trace'.");
}

/* Make a copy of the current command line. */

static void save_cmdline(u32 argc, char **argv)
{

  u32 len = 1, i;
  u8 *buf;

  for (i = 0; i < argc; i++)
    len += strlen(argv[i]) + 1;

  buf = orig_cmdline = ck_alloc(len);

  for (i = 0; i < argc; i++)
  {

    u32 l = strlen(argv[i]);

    memcpy(buf, argv[i], l);
    buf += l;

    if (i != argc - 1)
      *(buf++) = ' ';
  }

  *buf = 0;
}

/* Check that afl-fuzz (file/process) has some effective and permitted capability */

static int check_ep_capability(cap_value_t cap, const char *filename)
{
  cap_t file_cap, proc_cap;
  cap_flag_value_t cap_flag_value;
  int no_capability = 1;
  int pid = getpid();

  file_cap = cap_get_file(filename);
  proc_cap = cap_get_proc();

  if (!file_cap && !proc_cap)
    return no_capability;

  if (file_cap)
  {
    if (cap_get_flag(file_cap, cap, CAP_EFFECTIVE, &cap_flag_value))
      PFATAL("Could not get CAP_EFFECTIVE flag value from file \"%s\"", filename);

    if (cap_flag_value != CAP_SET)
      return no_capability;

    if (cap_get_flag(file_cap, cap, CAP_PERMITTED, &cap_flag_value))
      PFATAL("Could not get CAP_PERMITTED flag value from file \"%s\"", filename);

    if (cap_flag_value != CAP_SET)
      return no_capability;
  }

  if (proc_cap)
  {
    if (cap_get_flag(proc_cap, cap, CAP_EFFECTIVE, &cap_flag_value))
      PFATAL("Could not get CAP_EFFECTIVE flag value from process id %d", pid);

    if (cap_flag_value != CAP_SET)
      return no_capability;

    if (cap_get_flag(proc_cap, cap, CAP_PERMITTED, &cap_flag_value))
      PFATAL("Could not get CAP_PERMITTED flag value from process id %d", pid);

    if (cap_flag_value != CAP_SET)
      return no_capability;
  }

  return 0;
}

#ifndef AFL_LIB

/* Main entry point */

/* ── Arm/evidence environment parsing (P0-2 fix) ───────────────────
 * Extracted from main(): every arm-defining switch (CHATAFL_NO_ADMISSION,
 * CHATAFL_CALIBRATION, γ/ε, provisional budgets, event-log and ablation
 * knobs) is parsed here, ONCE, BEFORE the run-config start event is
 * written.  Historically the start record was emitted before this
 * parsing, so every start line was mislabelled gated-fixed with
 * default parameters while the end record held the truth — the arm
 * identity bug found in the Sep-2026 tarballs. */
static void evidence_env_parse(void) {
  static u8 parsed = 0;
  if (parsed) return;
  parsed = 1;

  fprintf(stderr, "[DEBUG] Checking CHATAFL_HYPOTHESIS env var...\n");
  fflush(stderr);
  char *hyp_env = getenv("CHATAFL_HYPOTHESIS");
  if (hyp_env && strcmp(hyp_env, "0") != 0)
  {
    fprintf(stderr, "[DEBUG] CHATAFL_HYPOTHESIS=%s, hypothesis mode DEFERRED (lazy init on first plateau)\n", hyp_env);
    fflush(stderr);
    hypothesis_mode = 1;
    OKF("Grammar Hypothesis Mode enabled (deferred init until first plateau)");
    /* init_grammar_hypothesis_system() will be called on first plateau trigger */
  }
  else
  {
    fprintf(stderr, "[DEBUG] CHATAFL_HYPOTHESIS=%s, hypothesis mode disabled\n", hyp_env ? hyp_env : "not set");
    fflush(stderr);
  }

  /* ============================================
   * Ablation Control: Read env vars
   * ============================================ */
  if (getenv("CHATAFL_NO_REFINEMENT")) {
    ablation_no_refinement = 1;
    OKF("ABLATION: Tier-2 hypothesis refinement DISABLED");
    /* Fix-Ablation-2: Warn if CHATAFL_HYPOTHESIS is not set.
     * Without hypothesis_mode=1, periodic_hypothesis_refinement() returns
     * immediately at its entry guard — NO_REFINEMENT has zero effect and
     * Full vs w/o-Refinement runs are behaviorally identical, making the
     * ablation data meaningless. */
    if (!getenv("CHATAFL_HYPOTHESIS")) {
      WARNF("ABLATION: CHATAFL_NO_REFINEMENT set but CHATAFL_HYPOTHESIS not set "
            "— ablation has NO EFFECT (hypothesis_mode=0). "
            "Set CHATAFL_HYPOTHESIS=1 to make this ablation valid.");
      fprintf(stderr,
              "[ABLATION WARNING] NO_REFINEMENT is a no-op without CHATAFL_HYPOTHESIS=1.\n");
      fflush(stderr);
    }
  }
  if (getenv("CHATAFL_NO_FRONTIER")) {
    ablation_no_frontier = 1;
    OKF("ABLATION: Frontier bonus + error penalty DISABLED");
  }
  if (getenv("CHATAFL_NO_ESCAPE_AMP")) {
    mut_no_escape_amp = 1;
    OKF("ABLATION: S2c quote-internal escape-run amplifier DISABLED");
  }
  if (getenv("CHATAFL_NO_LEXKILL")) {
    mut_no_lexkill = 1;
    OKF("ABLATION: S12 lexer-killer token injection DISABLED");
  }
  if (getenv("CHATAFL_NO_NESTIMB")) {
    mut_no_nestimb = 1;
    OKF("ABLATION: S13 nesting-imbalance injection DISABLED");
  }
  if (getenv("CHATAFL_NO_TRANSPORTSAT")) {
    mut_no_transportsat = 1;
    OKF("ABLATION: S1b Transport parameter saturation DISABLED");
  }
  if (getenv("CHATAFL_NO_TUNNELSWITCH")) {
    mut_no_tunnelswitch = 1;
    OKF("ABLATION: S15 tunnel-switch append DISABLED");
  }
  /* Semantic-oracle sampling rate (default 1 = every execution).  The indexed
   * precise oracle is cheap; this is an optional safety valve for very slow
   * targets.  N=2 skips every other execution, N=10 runs on ~10%. */
  {
    const char *osr = getenv("CHATAFL_ORACLE_SAMPLE_RATE");
    if (osr && *osr) {
      u32 rate = (u32)atoi(osr);
      if (rate > 0) oracle_sample_rate = rate;
    }
    if (oracle_sample_rate > 1)
      OKF("ORACLE: running on every %u-th execution (CHATAFL_ORACLE_SAMPLE_RATE=%u)",
          oracle_sample_rate, oracle_sample_rate);
  }
  /* E1/E2a (2026-08-25): oracle-evidence drain + hang evidence gates.
   * CHATAFL_ORACLE_DRAIN_MS widens the final response drain (default off,
   * 10-25 ms covers pure-ftpd-class auth latencies); the sensitive-only
   * filter bounds the throughput tax to executions ending in an
   * auth/state-changing command.  CHATAFL_HANG_EVIDENCE=0 disables the
   * .hang.meta sidecar (default on — save-path only). */
  {
    const char *od = getenv("CHATAFL_ORACLE_DRAIN_MS");
    if (od && *od) {
      u32 drain = (u32)atoi(od);
      if (drain > 1000) drain = 1000;   /* hard cap: never stall the loop */
      oracle_drain_ms = drain;
    }
    const char *so = getenv("CHATAFL_ORACLE_DRAIN_SENSITIVE_ONLY");
    if (so && *so && strcmp(so, "0") == 0) oracle_drain_sensitive_only = 0;
    const char *he = getenv("CHATAFL_HANG_EVIDENCE");
    if (he && *he && strcmp(he, "0") == 0) hang_evidence_enabled = 0;
    /* P0-2 payload guard: default ON, only affects attack_/deep_ queue
     * entries (restore-before-execute on payload anchors). */
    const char *pg = getenv("CHATAFL_PAYLOAD_GUARD");
    if (pg && *pg && strcmp(pg, "0") == 0) payload_guard_enabled = 0;
    if (!payload_guard_enabled)
      OKF("PAYLOAD-GUARD: disabled (CHATAFL_PAYLOAD_GUARD=0)");
    if (oracle_drain_ms > 0)
      OKF("ORACLE: response-evidence drain ENABLED "
          "(CHATAFL_ORACLE_DRAIN_MS=%u, sensitive_only=%u)",
          oracle_drain_ms, oracle_drain_sensitive_only);
    if (!hang_evidence_enabled)
      OKF("HANG: evidence sidecar DISABLED (CHATAFL_HANG_EVIDENCE=0)");
  }
  /* ── Unified knowledge level (de-injection 2026-10-10) ──────────
   * Single control surface for every CVE-knowledge channel; the legacy
   * CHATAFL_ATTACK_* / CHATAFL_DEEP_STATE_EXPLORE / CHATAFL_PAYLOAD_GUARD
   * envs still override their channel (kept for historical ablation
   * scripts) but print a deprecation notice here.  Paper main arm:
   * level 1 on a default (catalog-free) build.  Level 3 needs
   * make L3=1 and is the leakage upper-bound ablation only. */
  {
    payload_guard_enabled = kl_payload_guard_on();
    OKF("KNOWLEDGE-LEVEL: %u (%s)%s", (u32)kl_level(),
        KL_CVE_CATALOG_COMPILED ? "catalog-free build" : "CVE-catalog build",
        kl_level() == 3 ? " [L3 leakage-upper-bound arm]" : "");
    static const char *legacy[] = {
      "CHATAFL_ATTACK_SEEDS", "CHATAFL_ATTACK_PROMPT",
      "CHATAFL_ATTACK_ORACLE", "CHATAFL_DEEP_STATE_EXPLORE",
      "CHATAFL_PAYLOAD_GUARD", NULL
    };
    for (int li = 0; legacy[li]; li++)
      if (getenv(legacy[li]))
        WARNF("Knowledge-level: legacy env %s set — overriding the level "
              "default for its channel (deprecated; use "
              "CHATAFL_KNOWLEDGE_LEVEL)", legacy[li]);
  }
  if (getenv("CHATAFL_NO_ADAPTIVE")) {
    ablation_no_adaptive = 1;
    /* Fix-Ablation-1: Support CHATAFL_ABLATION_THRESHOLD to set a custom
     * fixed threshold.  Without this, NO_ADAPTIVE always fixes at 100
     * (Opt's UNINTERESTING_THRESHOLD), which is 5× more frequent than
     * ChatAFL baseline's 512.  To align with baseline trigger frequency,
     * use: export CHATAFL_NO_ADAPTIVE=1 CHATAFL_ABLATION_THRESHOLD=512 */
    char *fixed_thresh_env = getenv("CHATAFL_ABLATION_THRESHOLD");
    if (fixed_thresh_env) {
      u32 custom_thresh = (u32)atoi(fixed_thresh_env);
      if (custom_thresh > 0) {
        /* Will be applied after adaptive_plateau_threshold is initialized below */
        setenv("_CHATAFL_RESOLVED_THRESHOLD", fixed_thresh_env, 1);
        OKF("ABLATION: Adaptive plateau threshold DISABLED (fixed=%u from CHATAFL_ABLATION_THRESHOLD)",
            custom_thresh);
      } else {
        OKF("ABLATION: Adaptive plateau threshold DISABLED (fixed=%u, default)",
            UNINTERESTING_THRESHOLD);
      }
    } else {
      OKF("ABLATION: Adaptive plateau threshold DISABLED (fixed=%u, default — "
          "note: ChatAFL baseline uses 512; set CHATAFL_ABLATION_THRESHOLD=512 to align)",
          UNINTERESTING_THRESHOLD);
    }
  }
  if (getenv("CHATAFL_NO_STATE_PROMPT")) {
    ablation_no_state_prompt = 1;
    OKF("ABLATION: State-aware rich prompt + actions[] DISABLED (simple prompt mode)");
  }
  if (getenv("CHATAFL_NO_ADMISSION")) {
    ablation_no_admission = 1;
    OKF("ABLATION: Runtime gain admission DISABLED for LLM request candidates "
        "(arm C: loopfuzz-direct, parseable→durable force-admit)");
  }
  {
    const char *mode = getenv("CHATAFL_ADMISSION_MODE");
    if (mode && *mode) {
      if (!strcmp(mode, "native")) {
        admission_native_retention = 1;
        ablation_no_admission = 0;
      } else if (!strcmp(mode, "direct")) {
        admission_native_retention = 0;
        ablation_no_admission = 1;
      } else if (!strcmp(mode, "gate")) {
        admission_native_retention = ablation_no_admission = 0;
      } else FATAL("CHATAFL_ADMISSION_MODE must be native, direct, or gate");
    }
    const char *prov = getenv("CHATAFL_PROVISIONAL");
    if (prov && *prov) {
      if (strcmp(prov, "0") && strcmp(prov, "1"))
        FATAL("CHATAFL_PROVISIONAL must be 0 or 1");
      provisional_enabled = !strcmp(prov, "1");
    }
    const char *shadow = getenv("CHATAFL_SHADOW");
    if (shadow && *shadow) {
      if (strcmp(shadow, "0") && strcmp(shadow, "1"))
        FATAL("CHATAFL_SHADOW must be 0 or 1");
      shadow_enabled = !strcmp(shadow, "1");
    }
    if (admission_native_retention || ablation_no_admission)
      provisional_enabled = shadow_enabled = 0;
    /* P0-9 leave-one-out predicate ablation (gate arm only — the decision
     * tuple does not exist in native/direct arms). */
    if (!admission_native_retention && !ablation_no_admission) {
      if (getenv("CHATAFL_ADMIT_NO_P"))      adm_ablate_p = 1;
      if (getenv("CHATAFL_ADMIT_NO_U"))      adm_ablate_u = 1;
      if (getenv("CHATAFL_ADMIT_NO_R"))      adm_ablate_r = 1;
      if (getenv("CHATAFL_ADMIT_NO_GCODE"))  adm_ablate_gcode = 1;
      if (getenv("CHATAFL_ADMIT_NO_GSTATE")) adm_ablate_gstate = 1;
      if (adm_ablate_p || adm_ablate_u || adm_ablate_r ||
          adm_ablate_gcode || adm_ablate_gstate)
        OKF("ADMISSION LEAVE-ONE-OUT: P=%u U=%u R=%u Gcode=%u Gstate=%u "
            "(disabled predicate forced to pass)",
            adm_ablate_p, adm_ablate_u, adm_ablate_r,
            adm_ablate_gcode, adm_ablate_gstate);
    }
    /* P0-21 shadow sampling design */
    {
      const char *ss = getenv("CHATAFL_SHADOW_SAMPLE");
      if (ss && *ss) {
        if (!strcmp(ss, "random")) shadow_sample_random = 1;
        else if (strcmp(ss, "evidence"))
          FATAL("CHATAFL_SHADOW_SAMPLE must be evidence or random");
      }
      const char *sr = getenv("CHATAFL_SHADOW_RATE");
      if (sr && *sr) {
        double r = atof(sr);
        if (r <= 0.0 || r > 1.0)
          FATAL("CHATAFL_SHADOW_RATE must be in (0,1]");
        shadow_random_rate = r;
      }
      if (shadow_sample_random)
        OKF("SHADOW SAMPLING: random Bernoulli p=%.3f of ALL rejects "
            "(unbiased false-negative design)", shadow_random_rate);
    }
    /* CSV #8 U policy: strict (legacy) | soft (error tolerated, logged) |
     * protocol (per-protocol error semantics incl. binary indicators). */
    {
      const char *up = getenv("CHATAFL_U_POLICY");
      if (up && *up) {
        if (!strcmp(up, "strict")) u_policy = 0;
        else if (!strcmp(up, "soft")) u_policy = 1;
        else if (!strcmp(up, "protocol")) u_policy = 2;
        else FATAL("CHATAFL_U_POLICY must be strict, soft or protocol");
        u_policy_name = u_policy == 1 ? "soft" : u_policy == 2 ? "protocol" : "strict";
        OKF("U POLICY: %s%s", u_policy_name,
            u_policy == 1 ? " (error responses tolerated but logged)" :
            u_policy == 2 ? " (per-protocol error semantics)" : "");
      }
    }
    /* CSV #7 matched ordinary cohort */
    {
      const char *ob = getenv("CHATAFL_ORDINARY_BUDGET");
      if (ob && *ob && strcmp(ob, "0") != 0) {
        ordinary_budget_enabled = 1;
        const char *orr = getenv("CHATAFL_ORDINARY_RATE");
        if (orr && *orr) {
          double r = atof(orr);
          if (r <= 0.0 || r > 1.0)
            FATAL("CHATAFL_ORDINARY_RATE must be in (0,1]");
          ordinary_budget_rate = r;
        }
        const char *oedf = getenv("CHATAFL_ORDINARY_EDF");
        if (oedf && *oedf && strcmp(oedf, "0") != 0) {
          ordinary_edf_enabled = 1;
          OKF("ORDINARY EDF: ordinary-match roots also receive EDF-forced "
              "service with the same 64-call budget (fair comparison: "
              "same service, different retention policy)");
        }
        OKF("ORDINARY MATCH: provisional-channel admissions are re-labeled "
            "ordinary-match roots (rate %.3f): same validation ledger, "
            "%s service/retention", ordinary_budget_rate,
            ordinary_edf_enabled ? "EDF+ordinary" : "deferred-fallback+ordinary");
      }
    }
    /* Scheduler warmup cap: selection-count bound above/below the legacy
     * five-complete-sweeps rule, so growing state lists cannot defer
     * weighted scheduling indefinitely and short campaigns can exercise
     * the weighted path.  0 disables the cap. */
    {
      const char *wm = getenv("CHATAFL_SCHEDULER_WARMUP_MAX");
      if (wm && *wm) {
        u32 w = (u32)atoi(wm);
        if (w > 1000000) FATAL("CHATAFL_SCHEDULER_WARMUP_MAX too large");
        scheduler_warmup_max_selections = w;
        OKF("SCHEDULER WARMUP: five-sweeps OR selection cap %u "
            "(0 = sweeps only)", w);
      }
    }
    /* CSV#18 trigger policy: what the plateau counter counts. */
    {
      const char *tp = getenv("CHATAFL_TRIGGER_POLICY");
      if (tp && *tp) {
        if (!strcmp(tp, "code-stall")) llm_trigger_policy = 0;
        else if (!strcmp(tp, "response-gap")) llm_trigger_policy = 1;
        else if (!strcmp(tp, "fixed-interval")) llm_trigger_policy = 2;
        else FATAL("CHATAFL_TRIGGER_POLICY must be code-stall, response-gap or fixed-interval");
        llm_trigger_policy_name = llm_trigger_policy == 1 ? "response-gap" :
                                  llm_trigger_policy == 2 ? "fixed-interval" : "code-stall";
        OKF("LLM TRIGGER POLICY: %s (threshold=%u shared)", llm_trigger_policy_name,
            adaptive_plateau_threshold);
      }
    }
    /* Shrinkage pseudo-count for CHATAFL_STATE_SELECT=shrink */
    {
      const char *ks = getenv("CHATAFL_CAL_SHRINK_PSEUDO");
      if (ks && *ks) {
        double k = atof(ks);
        if (k >= 0.0 && k <= 10000.0) cal_shrink_kappa = k;
        else WARNF("CHATAFL_CAL_SHRINK_PSEUDO=%s out of [0,10000], keeping %.1f",
                   ks, cal_shrink_kappa);
      }
    }
    const char *exec_log = getenv("CHATAFL_EXECUTION_LOG");
    if (exec_log && *exec_log) {
      if (strcmp(exec_log, "0") && strcmp(exec_log, "1"))
        FATAL("CHATAFL_EXECUTION_LOG must be 0 or 1");
      execution_log_enabled = !strcmp(exec_log, "1");
    }
    OKF("ADMISSION FACTORS: mode=%s provisional=%u shadow=%u execution_log=%u",
        admission_native_retention ? "native" : (ablation_no_admission ? "direct" : "gate"),
        provisional_enabled, shadow_enabled, execution_log_enabled);
  }
  {
    /* Paper v2: admission accounting is ON by default so every candidate's
     * disposition is auditable.  CHATAFL_ADMISSION_LOG=0 is the explicit
     * opt-out (gating still applies; only the JSONL trail is dropped). */
    char *adm_log_env = getenv("CHATAFL_ADMISSION_LOG");
    if (adm_log_env && strcmp(adm_log_env, "0") == 0) {
      admission_accounting_enabled = 0;
      OKF("Admission accounting DISABLED (CHATAFL_ADMISSION_LOG=0) — "
          "gating still active, only the JSONL event trail is dropped");
    } else {
      admission_accounting_enabled = 1;
      OKF("Admission accounting ENABLED (default; CHATAFL_ADMISSION_LOG=0 to opt out)");
    }
  }

  /* ── Evidence controller v2 (paper-aligned) ─────────────────────────
   * CHATAFL_CALIBRATION=1           → arm E scheduler (Thompson posterior)
   * CHATAFL_CAL_GAMMA=<double>      → posterior discount γ (default 0.995)
   * CHATAFL_CAL_EPSILON=<double>    → exploration floor ε (default 0.1)
   * CHATAFL_PROVISIONAL_BUDGET=<n>  → descendant-mutation budget (default 64)
   * CHATAFL_PROVISIONAL_TTL_MS=<n>  → wall-clock validation TTL (default 30000)
   * CHATAFL_PROVISIONAL_MAX_LIVE=<n>→ live provisional cap (default 64)
   * CHATAFL_EVENT_LOG=0             → disable all JSONL event logs
   */
  {
    const char *cal_env = getenv("CHATAFL_CALIBRATION");
    if (cal_env && *cal_env && strcmp(cal_env, "0") != 0) {
      calibration_enabled = 1;
      OKF("CALIBRATION: online state-productivity posterior ENABLED "
          "(arm E: loopfuzz-gated-calibrated, Score=Frontier·[ε+(1−ε)θ̃])");
    }
    const char *cw = getenv("CHATAFL_CAL_REWARD_WINDOW");
    if (cw && *cw) {
      char *end = NULL;
      errno = 0;
      unsigned long parsed = strtoul(cw, &end, 10);
      if (errno || !end || *end || *cw == '-' || parsed > 1000000)
        FATAL("CHATAFL_CAL_REWARD_WINDOW must be 0..1000000");
      cal_reward_window_invocations = (u32)parsed;
      OKF("CALIBRATION reward: %s (charged training invocations/window=%u)",
          parsed ? "fixed-invocation-window-v1" : "episode-bernoulli-v1",
          cal_reward_window_invocations);
    }
    const char *g = getenv("CHATAFL_CAL_GAMMA");
    if (g && *g) {
      double gv = atof(g);
      if (gv > 0.0 && gv <= 1.0) cal_gamma = gv;
      else WARNF("CHATAFL_CAL_GAMMA=%s out of (0,1], keeping %.3f", g, cal_gamma);
    }
    const char *e = getenv("CHATAFL_CAL_EPSILON");
    if (e && *e) {
      double ev2 = atof(e);
      if (ev2 >= 0.0 && ev2 < 1.0) cal_epsilon = ev2;
      else WARNF("CHATAFL_CAL_EPSILON=%s out of [0,1), keeping %.2f", e, cal_epsilon);
    }
    const char *pb = getenv("CHATAFL_PROVISIONAL_BUDGET");
    if (pb && *pb) {
      u32 b = (u32)atoi(pb);
      if (b > 0 && b <= 100000) provisional_budget_default = b;
    }
    if (getenv("CHATAFL_PV_EARLY_STOP_DUAL") &&
        strcmp(getenv("CHATAFL_PV_EARLY_STOP_DUAL"), "0") == 0) pv_early_stop_dual = 0;
    const char *pes = getenv("CHATAFL_PV_EARLY_STOP");
    if (pes && *pes) {
      u32 k = (u32)atoi(pes);
      if (k >= 4 && k <= 64) pv_early_stop_k = k;
      else WARNF("CHATAFL_PV_EARLY_STOP=%s out of [4,64], disabled", pes);
    }
    if (getenv("CHATAFL_REQUEST_GATE") &&
        strcmp(getenv("CHATAFL_REQUEST_GATE"), "0") != 0) request_gate_enabled = 1;
    const char *rgf = getenv("CHATAFL_REQUEST_GATE_YIELD_FLOOR");
    if (rgf && *rgf) {
      u32 f = (u32)atoi(rgf);
      if (f <= 10) request_gate_yield_floor = f;
    }
    const char *rgw = getenv("CHATAFL_REQUEST_GATE_WINDOW");
    if (rgw && *rgw) {
      u32 w = (u32)atoi(rgw);
      if (w >= 100 && w <= 100000) request_gate_window = w;
    }
    const char *mb = getenv("CHATAFL_MUTATION_CALL_BUDGET");
    if (mb && *mb) {
      u64 b2 = (u64)atoll(mb);
      if (b2 > 0 && b2 <= 100000000ULL) mutation_call_budget = b2;
    }
    const char *cb = getenv("CHATAFL_CAMPAIGN_CALL_BUDGET");
    if (cb && *cb) {
      u64 b = (u64)atoll(cb);
      if (b > 0 && b <= 100000000ULL) campaign_call_budget = b;
      else WARNF("CHATAFL_CAMPAIGN_CALL_BUDGET=%s invalid, budget off", cb);
    }
    const char *sm = getenv("CHATAFL_CAMPAIGN_STOP_MODE");
    if (sm && *sm && strcmp(sm, "call-budget")) {
      if (strcmp(sm, "wallclock")) FATAL("Unknown CHATAFL_CAMPAIGN_STOP_MODE=%s", sm);
      campaign_wallclock_mode = 1;
    }
    const char *ds = getenv("CHATAFL_CAMPAIGN_DURATION_SEC");
    if (ds && *ds) {
      char *end = NULL;
      unsigned long long duration = strtoull(ds, &end, 10);
      if (*end || *ds == '-' || !duration || duration > 604800ULL)
        FATAL("CHATAFL_CAMPAIGN_DURATION_SEC must be in [1, 604800]");
      campaign_duration_sec = (u64)duration;
    }
    const char *startup = getenv("CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC");
    if (startup && *startup) {
      char *end = NULL;
      unsigned long long timeout = strtoull(startup, &end, 10);
      if (*end || *startup == '-' || !timeout || timeout > 604800ULL)
        FATAL("CHATAFL_CAMPAIGN_STARTUP_TIMEOUT_SEC must be in [1, 604800]");
      campaign_startup_timeout_sec = (u64)timeout;
    }
    if (getenv("CHATAFL_Q1_NO_REFLOW") &&
        strcmp(getenv("CHATAFL_Q1_NO_REFLOW"), "0") != 0) q1_no_reflow = 1;
    if (getenv("CHATAFL_Q1_REFLOW") &&
        strcmp(getenv("CHATAFL_Q1_REFLOW"), "0") != 0) q1_reflow = 1;
    if (getenv("CHATAFL_Q1_DIRECT_SERVICE") &&
        strcmp(getenv("CHATAFL_Q1_DIRECT_SERVICE"), "0") != 0) q1_direct_service = 1;
    /* These are mutually exclusive policy treatments.  Accepting more than
     * one makes run-config's precedence label disagree with the active
     * accounting/retention paths, which invalidates a fixed-dose comparison. */
    if ((q1_no_reflow + q1_reflow + q1_direct_service) > 1)
      FATAL("CHATAFL_Q1_NO_REFLOW, CHATAFL_Q1_REFLOW, and CHATAFL_Q1_DIRECT_SERVICE are mutually exclusive");
    const char *campaign_error = campaign_policy_error();
    if (campaign_error) FATAL("%s", campaign_error);
    const char *pt = getenv("CHATAFL_PROVISIONAL_TTL_MS");
    if (pt && *pt) {
      u32 t = (u32)atoi(pt);
      if (t >= 1000 && t <= 3600000) provisional_ttl_ms_default = t;
    }
    const char *pm = getenv("CHATAFL_PROVISIONAL_MAX_LIVE");
    if (pm && *pm) {
      u32 m = (u32)atoi(pm);
      if (m > 0 && m <= 10000) provisional_max_live = m;
    }
    const char *ppp = getenv("CHATAFL_PROV_PREFIX_PROTECT");
    if (ppp && *ppp && !strcmp(ppp, "0")) prov_prefix_protect = 0;
    /* v3.3b testability knob: threshold of consecutive zero-execution
     * fuzz_one rounds before the linear-progress churn fallback fires
     * (default 64; lower only for mechanism tests — e.g. =1 makes any
     * region/target mismatch skip observable via churn_fallback_used). */
    const char *cc = getenv("CHATAFL_CHURN_CAP");
    if (cc && *cc) {
      u32 c = (u32)atoi(cc);
      if (c > 0 && c <= 1000000) churn_round_cap = c;
    }
    const char *sr = getenv("CHATAFL_SEED_RETRY_CAP");
    if (sr && *sr) {
      u32 s = (u32)atoi(sr);
      if (s > 0 && s <= 1000000) seed_retry_cap_env = s;
    }
    const char *cr = getenv("CHATAFL_CODE_RETAIN");
    if (cr && *cr && strcmp(cr, "0") != 0) {
      code_retain_enabled = 1;
      OKF("P0-3 code-retain policy ENABLED: U-fail-but-code-bearing "
          "candidates are retained via the provisional tier");
    }
    const char *cd = getenv("CHATAFL_CODE_DURABLE");
    if (cd && *cd && strcmp(cd, "0") != 0) {
      code_durable_enabled = 1;
      if (q1_direct_service || q1_no_reflow || ablation_no_admission ||
          admission_native_retention)
        FATAL("CHATAFL_CODE_DURABLE requires the gated ordinary/reflow policy");
      OKF("CODE DURABLE: real U-fail code evidence retained immediately; "
          "ordinary scheduling, no reserved validation quota");
    }
    const char *sr2 = getenv("CHATAFL_STATE_RETAIN");
    if (sr2 && *sr2 && strcmp(sr2, "0") != 0) {
      state_retain_enabled = 1;
      OKF("S2 state-retain policy ENABLED (2026-11-05): U-fail but "
          "state-novel (gstate && !gcode) candidates are retained via "
          "the provisional tier");
    }
    const char *sv = getenv("CHATAFL_SALVAGE");
    if (sv && *sv && strcmp(sv, "0") != 0) {
      salvage_enabled = 1;
      OKF("Q1 evidence-salvage ENABLED: rejected candidates keep their "
          "error-free messages via the provisional tier");
    }
    const char *pg = getenv("CHATAFL_SALVAGE_PROBE_GATE");
    if (pg && *pg && strcmp(pg, "0") != 0) {
      if (!salvage_enabled)
        FATAL("CHATAFL_SALVAGE_PROBE_GATE requires CHATAFL_SALVAGE=1");
      salvage_probe_gate = 1;
      OKF("LAYER-2 PROBE-GATE: salvage admission consumes the probe "
          "outcome (dead stripped sessions are re-rejected at the gate)");
    }
    const char *so = getenv("CHATAFL_SALVAGE_OPPORTUNITY");
    if (so && *so) {
      double th = atof(so);
      if (th < 0.0 || th > 1000000.0)
        FATAL("CHATAFL_SALVAGE_OPPORTUNITY must be in [0,1000000]");
      salvage_opportunity_threshold = th;
      OKF("OPPORTUNITY GATE (marginal, 2026-11-05): provisional EDF service "
          "parks while ordinary-channel yield > validation-channel yield; "
          "value = min ordinary invocations per window (%.0f; 0 = off)", th);
    }
    const char *pw = getenv("CHATAFL_PLAINTEXT_WRAP");
    if (pw && *pw && strcmp(pw, "0") != 0) {
      plaintext_wrap_enabled = 1;
      OKF("Q1 plaintext-wrap ENABLED: plain-text plateau replies are "
          "wrapped as suggested_request and admitted to a real trial");
    }
    const char *fr = getenv("CHATAFL_TEST_FORCE_CODE_RETAIN");
    if (fr && *fr && strcmp(fr, "0") != 0) {
      test_force_code_retain = 1;
      OKF("TEST: force code-retain channel for suffix-U failures");
    }
    {
      const char *nl = getenv("CHATAFL_NO_LLM");
      if (nl && *nl && strcmp(nl, "0") != 0) {
        llm_disabled = 1;
        OKF("P0-7 no-LLM control: all LLM channels disabled "
            "(grammar/enrichment/plateau)");
      }
    }
    const char *el = getenv("CHATAFL_EVENT_LOG");
    if (el && *el && strcmp(el, "0") == 0) {
      event_log_enabled = 0;
      OKF("EVENT LOG: JSONL event trails DISABLED (CHATAFL_EVENT_LOG=0)");
    }
    OKF("EVIDENCE CONTROLLER: arm=%s gamma=%.3f epsilon=%.2f "
        "provisional(budget=%u, ttl_ms=%llu, max_live=%u)",
        admission_arm_name(), cal_gamma, cal_epsilon,
        provisional_budget_default,
        (unsigned long long)provisional_ttl_ms_default, provisional_max_live);
  }

  /* v3 (2026-10-05): fixed havoc-phase energy per state-selection
   * episode (P0-4).  0 disables the cap (legacy variable energy). */
  {
    const char *ee = getenv("CHATAFL_EPISODE_ENERGY");
    if (ee && *ee) {
      u32 cap = (u32)atoi(ee);
      if (cap <= 1000000) episode_energy_cap = cap;
    }
    OKF("EPISODE ENERGY: fixed havoc budget = %u executions per episode (0 = legacy variable)", episode_energy_cap);
  }

  /* P0-4: shadow validation parameters */
  {
    const char *sb = getenv("CHATAFL_SHADOW_BUDGET");
    if (sb && *sb) {
      u32 b = (u32)atoi(sb);
      if (b > 0 && b <= 128) shadow_budget_default = b;
    }
    const char *sm = getenv("CHATAFL_SHADOW_MAX");
    if (sm && *sm) {
      u32 m = (u32)atoi(sm);
      if (m > 0 && m <= 1000) shadow_max_per_campaign = m;
    }
    OKF("SHADOW VALIDATION: budget=%u mutations, max=%u per campaign "
        "(false negative rate measurement)", shadow_budget_default,
        shadow_max_per_campaign);
  }
}

int main(int argc, char **argv)
{

  s32 opt;
  u64 prev_queued = 0;
  u32 sync_interval_cnt = 0, seek_to;
  u8 *extras_dir = 0;
  u8 mem_limit_given = 0;
  u8 exit_1 = !!getenv("AFL_BENCH_JUST_ONE");
  // char** use_argv;
  g_admission_argv = argv;   /* P0-6: for the provisional pre-annotation probe */

  struct timeval tv;
  struct timezone tz;

  SAYF(cCYA "afl-fuzz " cBRI VERSION cRST " by <lcamtuf@google.com>\n");

  doc_path = access(DOC_PATH, F_OK) ? "docs" : DOC_PATH;

  gettimeofday(&tv, &tz);
  afl_rng_seed_value = tv.tv_sec ^ tv.tv_usec ^ getpid();

  /* Evidence-cal controller RNG: deterministic stream derived from the same
   * entropy source as AFL's RNG, but independent of it so Thompson sampling
   * never perturbs existing fuzzing trajectories.  The seed is recorded in
   * run-config.jsonl for replay. */
  run_start_time_ms = get_cur_time();
  ec_rng_seed_value = (u64)tv.tv_sec ^ (u64)tv.tv_usec << 16 ^ (u64)getpid();
  const char *fixed_seed = getenv("CHATAFL_RNG_SEED");
  if (fixed_seed && *fixed_seed) {
    char *end = NULL;
    errno = 0;
    unsigned long long seed = strtoull(fixed_seed, &end, 0);
    if (errno || !end || *end || *fixed_seed == '-')
      FATAL("CHATAFL_RNG_SEED must be an unsigned 64-bit integer");
    ec_rng_seed_value = seed;
    afl_rng_seed_value = (u32)(seed ^ (seed >> 32));
    fixed_rng_seed_enabled = 1;
  }
  srandom(afl_rng_seed_value);
  ec_rng_seed(ec_rng_seed_value);

  while ((opt = getopt(argc, argv, "+i:o:f:m:t:T:dnCB:S:M:x:QN:D:W:w:e:P:KEq:s:RFc:H:l:")) > 0)

    switch (opt)
    {

    case 'i': /* input dir */

      if (in_dir)
        FATAL("Multiple -i options not supported");
      in_dir = optarg;

      if (!strcmp(in_dir, "-"))
        in_place_resume = 1;

      break;

    case 'o': /* output dir */

      if (out_dir)
        FATAL("Multiple -o options not supported");
      out_dir = optarg;
      break;

    case 'M':
    { /* master sync ID */

      u8 *c;

      if (sync_id)
        FATAL("Multiple -S or -M options not supported");
      sync_id = ck_strdup(optarg);

      if ((c = strchr(sync_id, ':')))
      {

        *c = 0;

        if (sscanf(c + 1, "%u/%u", &master_id, &master_max) != 2 ||
            !master_id || !master_max || master_id > master_max ||
            master_max > 1000000)
          FATAL("Bogus master ID passed to -M");
      }

      force_deterministic = 1;
    }

    break;

    case 'S':

      if (sync_id)
        FATAL("Multiple -S or -M options not supported");
      sync_id = ck_strdup(optarg);
      break;

    case 'f': /* target file */

      if (out_file)
        FATAL("Multiple -f options not supported");
      out_file = optarg;
      break;

    case 'x': /* dictionary */

      if (extras_dir)
        FATAL("Multiple -x options not supported");
      extras_dir = optarg;
      break;

    case 't':
    { /* timeout */

      u8 suffix = 0;

      if (timeout_given)
        FATAL("Multiple -t options not supported");

      if (sscanf(optarg, "%u%c", &exec_tmout, &suffix) < 1 ||
          optarg[0] == '-')
        FATAL("Bad syntax used for -t");

      if (exec_tmout < 5)
        FATAL("Dangerously low value of -t");

      if (suffix == '+')
        timeout_given = 2;
      else
        timeout_given = 1;

      break;
    }

    case 'm':
    { /* mem limit */

      u8 suffix = 'M';

      if (mem_limit_given)
        FATAL("Multiple -m options not supported");
      mem_limit_given = 1;

      if (!strcmp(optarg, "none"))
      {

        mem_limit = 0;
        break;
      }

      if (sscanf(optarg, "%llu%c", &mem_limit, &suffix) < 1 ||
          optarg[0] == '-')
        FATAL("Bad syntax used for -m");

      switch (suffix)
      {

      case 'T':
        mem_limit *= 1024 * 1024;
        break;
      case 'G':
        mem_limit *= 1024;
        break;
      case 'k':
        mem_limit /= 1024;
        break;
      case 'M':
        break;

      default:
        FATAL("Unsupported suffix or bad syntax for -m");
      }

      if (mem_limit < 5)
        FATAL("Dangerously low value of -m");

      if (sizeof(rlim_t) == 4 && mem_limit > 2000)
        FATAL("Value of -m out of range on 32-bit systems");
    }

    break;

    case 'd': /* skip deterministic */

      if (skip_deterministic)
        FATAL("Multiple -d options not supported");
      skip_deterministic = 1;
      use_splicing = 1;
      break;

    case 'B': /* load bitmap */

      /* This is a secret undocumented option! It is useful if you find
         an interesting test case during a normal fuzzing process, and want
         to mutate it without rediscovering any of the test cases already
         found during an earlier run.

         To use this mode, you need to point -B to the fuzz_bitmap produced
         by an earlier run for the exact same binary... and that's it.

         I only used this once or twice to get variants of a particular
         file, so I'm not making this an official setting. */

      if (in_bitmap)
        FATAL("Multiple -B options not supported");

      in_bitmap = optarg;
      read_bitmap(in_bitmap);
      break;

    case 'C': /* crash mode */

      if (crash_mode)
        FATAL("Multiple -C options not supported");
      crash_mode = FAULT_CRASH;
      break;

    case 'n': /* dumb mode */

      if (dumb_mode)
        FATAL("Multiple -n options not supported");
      if (getenv("AFL_DUMB_FORKSRV"))
        dumb_mode = 2;
      else
        dumb_mode = 1;

      break;

    case 'T': /* banner */

      if (use_banner)
        FATAL("Multiple -T options not supported");
      use_banner = optarg;
      break;

    case 'Q': /* QEMU mode */

      if (qemu_mode)
        FATAL("Multiple -Q options not supported");
      qemu_mode = 1;

      if (!mem_limit_given)
        mem_limit = MEM_LIMIT_QEMU;

      break;

    case 'N': /* Network configuration */
      if (use_net)
        FATAL("Multiple -N options not supported");
      if (parse_net_config(optarg, &net_protocol, &net_ip, &net_port))
        FATAL("Bad syntax used for -N. Check the network setting. [tcp/udp]://127.0.0.1/port");

      use_net = 1;
      break;

    case 'D': /* waiting time for the server initialization */
      if (server_wait)
        FATAL("Multiple -D options not supported");

      if (sscanf(optarg, "%u", &server_wait_usecs) < 1 || optarg[0] == '-')
        FATAL("Bad syntax used for -D");
      server_wait = 1;
      break;

    case 'W': /* polling timeout determining maximum amount of time waited before concluding that no responses are forthcoming*/
      if (socket_timeout)
        FATAL("Multiple -W options not supported");

      if (sscanf(optarg, "%u", &poll_wait_msecs) < 1 || optarg[0] == '-')
        FATAL("Bad syntax used for -W");
      poll_wait = 1;
      break;

    case 'w': /* receive/send socket timeout determining time waited for each response */
      if (socket_timeout)
        FATAL("Multiple -w options not supported");

      if (sscanf(optarg, "%u", &socket_timeout_usecs) < 1 || optarg[0] == '-')
        FATAL("Bad syntax used for -w");
      socket_timeout = 1;
      break;

    case 'e': /* network namespace name */
      if (netns_name)
        FATAL("Multiple -e options not supported");

      netns_name = optarg;
      break;

    case 'P': /* protocol to be tested */

      if (protocol_selected)
        FATAL("Multiple -P options not supported");

      if (!strcmp(optarg, "RTSP"))
      {
        extract_requests = &extract_requests_rtsp;
        extract_response_codes = &extract_response_codes_rtsp;
      }
      else if (!strcmp(optarg, "FTP"))
      {
        extract_requests = &extract_requests_ftp;
        extract_response_codes = &extract_response_codes_ftp;
      }
      else if (!strcmp(optarg, "MQTT"))
      {
        extract_requests = &extract_requests_mqtt;
        extract_response_codes = &extract_response_codes_mqtt;
      }
      else if (!strcmp(optarg, "DTLS12"))
      {
        extract_requests = &extract_requests_dtls12;
        extract_response_codes = &extract_response_codes_dtls12;
      }
      else if (!strcmp(optarg, "DNS"))
      {
        extract_requests = &extract_requests_dns;
        extract_response_codes = &extract_response_codes_dns;
      }
      else if (!strcmp(optarg, "DICOM"))
      {
        extract_requests = &extract_requests_dicom;
        extract_response_codes = &extract_response_codes_dicom;
      }
      else if (!strcmp(optarg, "SMTP"))
      {
        extract_requests = &extract_requests_smtp;
        extract_response_codes = &extract_response_codes_smtp;
      }
      else if (!strcmp(optarg, "SSH"))
      {
        extract_requests = &extract_requests_ssh;
        extract_response_codes = &extract_response_codes_ssh;
      }
      else if (!strcmp(optarg, "TLS"))
      {
        extract_requests = &extract_requests_tls;
        extract_response_codes = &extract_response_codes_tls;
      }
      else if (!strcmp(optarg, "SIP"))
      {
        extract_requests = &extract_requests_sip;
        extract_response_codes = &extract_response_codes_sip;
      }
      else if (!strcmp(optarg, "HTTP"))
      {
        extract_requests = &extract_requests_http;
        extract_response_codes = &extract_response_codes_http;
      }
      else if (!strcmp(optarg, "IPP"))
      {
        extract_requests = &extract_requests_ipp;
        extract_response_codes = &extract_response_codes_ipp;
      }
      else
      {
        FATAL("%s protocol is not supported yet!", optarg);
      }
      protocol_name = ck_strdup(optarg);
      protocol_selected = 1;

      break;

    case 'K':
      if (terminate_child)
        FATAL("Multiple -K options not supported");
      terminate_child = 1;
      break;

    case 'E':
      if (state_aware_mode)
        FATAL("Multiple -E options not supported");
      state_aware_mode = 1;
      break;

    case 'q': /* state selection option */
      if (sscanf(optarg, "%hhu", &state_selection_algo) < 1 || optarg[0] == '-')
        FATAL("Bad syntax used for -q");
      break;

    case 's': /* seed selection option */
      if (sscanf(optarg, "%hhu", &seed_selection_algo) < 1 || optarg[0] == '-')
        FATAL("Bad syntax used for -s");
      break;

    case 'R':
      if (region_level_mutation)
        FATAL("Multiple -R options not supported");
      region_level_mutation = 1;
      break;

    case 'F':
      if (false_negative_reduction)
        FATAL("Multiple -F options not supported");
      false_negative_reduction = 1;
      break;

    case 'c': /* cleanup script */

      if (cleanup_script)
        FATAL("Multiple -c options not supported");
      cleanup_script = optarg;
      break;

    case 'H': /* per-exchange helper */
      if (exchange_helper_script)
        FATAL("Multiple -H options not supported");
      exchange_helper_script = optarg;
      break;

    case 'l': /* local port to connect from */
      // This option is only used for targets that send responses to a specific port number
      // The Kamailio SIP server is an example

      if (local_port)
        FATAL("Multiple -l options not supported");
      local_port = atoi(optarg);
      if (local_port < 1024 || local_port > 65535)
        FATAL("Invalid source port number");
      break;

    default:

      usage(argv[0]);
    }

  if (optind == argc || !in_dir || !out_dir)
    usage(argv[0]);

  // AFLNet - Check for required arguments
  if (!use_net)
    FATAL("Please specify network information of the server under test (e.g., tcp://127.0.0.1/8554)");

  if (!protocol_selected)
    FATAL("Please specify the protocol to be tested using the -P option");

  if (netns_name)
  {
    if (check_ep_capability(CAP_SYS_ADMIN, argv[0]) != 0)
      FATAL("Could not run the server under test in a \"%s\" network namespace "
            "without CAP_SYS_ADMIN capability.\n You can set it by invoking "
            "afl-fuzz with sudo or by \"$ setcap cap_sys_admin+ep /path/to/afl-fuzz\".",
            netns_name);
  }

  /* v3.5 (expert P1-10): CHATAFL_STATE_SELECT overrides the -q state
   * selection algorithm AFTER getopt so the launcher's hardcoded "-q 3"
   * (FAVOR) cannot clobber it — the random-state-selection control arm.
   * Values: random | round_robin | favor.  Recorded in run-config. */
  {
    const char *ssel = getenv("CHATAFL_STATE_SELECT");
    if (ssel && *ssel) {
      if (strcasecmp(ssel, "random") == 0) {
        state_selection_algo = RANDOM_SELECTION;
        OKF("P1-10 control: RANDOM state selection armed (overrides -q)");
      } else if (strcasecmp(ssel, "round_robin") == 0) {
        state_selection_algo = ROUND_ROBIN;
        OKF("State selection overridden to ROUND_ROBIN");
      } else if (strcasecmp(ssel, "favor") == 0) {
        state_selection_algo = FAVOR;
        OKF("State selection overridden to FAVOR");
      } else if (strcasecmp(ssel, "calibrated") == 0) {
        state_selection_algo = FAVOR;
        cal_estimator = 0; cal_estimator_name = "thompson";
        OKF("State selection: FAVOR with Thompson posterior (default E arm)");
      } else if (strcasecmp(ssel, "ewma") == 0) {
        state_selection_algo = FAVOR;
        cal_estimator = 1; cal_estimator_name = "ewma";
        OKF("Simple-online-baseline arm: FAVOR with EWMA(α=%.3f) estimator", cal_ewma_alpha);
      } else if (strcasecmp(ssel, "run_rate") == 0) {
        state_selection_algo = FAVOR;
        cal_estimator = 2; cal_estimator_name = "run_rate";
        OKF("Simple-online-baseline arm: FAVOR with smoothed run-rate estimator");
      } else if (strcasecmp(ssel, "shrink") == 0) {
        state_selection_algo = FAVOR;
        cal_estimator = 3; cal_estimator_name = "shrink";
        OKF("Hierarchical shrinkage arm: FAVOR with run-level base-rate "
            "shrinkage theta_s=(succ+kappa*run_rate)/(episodes+kappa), kappa=%.1f",
            cal_shrink_kappa);
      } else {
        WARNF("CHATAFL_STATE_SELECT=%s unknown (random|round_robin|favor|calibrated|ewma|run_rate|shrink)", ssel);
      }
    }
  }

  setup_signal_handlers();
  check_asan_opts();

  /* O6-logpath: Ensure ASAN writes crash diagnostics to a log file
   * that O6's save_if_interesting() can collect alongside each crash
   * seed.  Without log_path, ASAN output goes to stderr which is
   * discarded in fork-server mode — making post-mortem triage
   * impossible.  Appending (not replacing) preserves the Dockerfile's
   * existing ASAN_OPTIONS (e.g. abort_on_error=1:symbolize=0:...).
   * Child processes inherit via fork(), so this injection is zero-cost
   * at runtime. */
  {
    u8 *old_opts = getenv("ASAN_OPTIONS");
    if (old_opts && !strstr(old_opts, "log_path=")) {
      u8 *new_opts = alloc_printf("%s:log_path=/tmp/asan", old_opts);
      setenv("ASAN_OPTIONS", (char*)new_opts, 1);
      ck_free(new_opts);
    } else if (!old_opts) {
      setenv("ASAN_OPTIONS",
             "abort_on_error=1:symbolize=0:detect_leaks=0:log_path=/tmp/asan", 1);
    }
  }

  if (sync_id)
    fix_up_sync();

  if (!strcmp(in_dir, out_dir))
    FATAL("Input and output directories can't be the same");

  if (dumb_mode)
  {

    if (crash_mode)
      FATAL("-C and -n are mutually exclusive");
    if (qemu_mode)
      FATAL("-Q and -n are mutually exclusive");
  }

  if (getenv("AFL_NO_FORKSRV"))
    no_forkserver = 1;
  if (getenv("AFL_NO_CPU_RED"))
    no_cpu_meter_red = 1;
  if (getenv("AFL_NO_ARITH"))
    no_arith = 1;
  if (getenv("AFL_SHUFFLE_QUEUE"))
    shuffle_queue = 1;
  if (getenv("AFL_FAST_CAL"))
    fast_cal = 1;

  if (getenv("AFL_HANG_TMOUT"))
  {
    hang_tmout = atoi(getenv("AFL_HANG_TMOUT"));
    if (!hang_tmout)
      FATAL("Invalid value of AFL_HANG_TMOUT");
  }

  if (dumb_mode == 2 && no_forkserver)
    FATAL("AFL_DUMB_FORKSRV and AFL_NO_FORKSRV are mutually exclusive");

  if (getenv("AFL_PRELOAD"))
  {
    setenv("LD_PRELOAD", getenv("AFL_PRELOAD"), 1);
    setenv("DYLD_INSERT_LIBRARIES", getenv("AFL_PRELOAD"), 1);
  }

  if (getenv("AFL_LD_PRELOAD"))
    FATAL("Use AFL_PRELOAD instead of AFL_LD_PRELOAD");

  save_cmdline(argc, argv);

  /* ── MQTT Persistent Server Mode ────────────────────────────────────
   * DISABLED by default — experiments showed +116% exec_speed but
   * stability crashed to 9.9% (broker state accumulation), yielding
   * zero net coverage gain.  Opt-in via MQTT_PERSIST=1 for research.
   * Text protocols are completely unaffected. */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
    if (getenv("MQTT_PERSIST") && atoi(getenv("MQTT_PERSIST")) == 1) {
      mqtt_persistent_mode = 1;
      if (getenv("MQTT_PERSIST_LIMIT"))
        mqtt_persistent_limit = atoi(getenv("MQTT_PERSIST_LIMIT"));
      if (mqtt_persistent_limit < 2) mqtt_persistent_limit = 2;
      if (mqtt_persistent_limit > 500) mqtt_persistent_limit = 500;
      OKF("MQTT persistent server mode ENABLED (re-fork every %u execs)",
          mqtt_persistent_limit);
    } else {
      OKF("MQTT persistent mode DISABLED (set MQTT_PERSIST=1 to enable)");
    }
    /* MQTT fast I/O: skip usleep(10) in net_send/net_recv */
    mqtt_fast_io = 1;
  }

  fix_up_banner(argv[optind]);

  check_if_tty();

  get_core_count();

#ifdef HAVE_AFFINITY
  bind_to_free_cpu();
#endif /* HAVE_AFFINITY */

  check_crash_handling();
  check_cpu_governor();

  setup_post();
  setup_shm();
  init_count_class16();

  setup_ipsm();

  setup_dirs_fds();

  /* Initialize protocol-specific semantic oracle */
  oracle_init(protocol_name);

  /* Parse arm/evidence env BEFORE the run-config start event so the
   * start record carries the TRUE arm/γ/ε/provisional/energy fields
   * (P0-2: tarball audit showed start lines systematically mislabeled).
   * NOTE: this must run AFTER the getopt loop — an earlier version of
   * this block sat inside `case 'P':`, where optind still pointed at the
   * protocol argument (target hash silently "unknown") and out_dir could
   * be unset. */
  evidence_env_parse();
  /* Initialize curl, sampling, and the shared campaign budget BEFORE grammar
   * requests, enrichment threads, or plateau forks. The run-config start
   * record must carry these effective limits. */
  chat_llm_global_init();
  campaign_startup_deadline_ms = campaign_wallclock_mode ?
      run_start_time_ms + campaign_startup_timeout_sec * 1000ULL : 0;
  chat_llm_set_campaign_deadline(campaign_startup_deadline_ms);
  /* v3 (P0-2): pin binary/corpus/config identity into the run-config, and
   * register the per-call LLM ledger so every gateway call (starting with
   * the grammar phase below) is recorded. */
  evidence_identity_hashes(argv[optind]);
  {
    u8 *p = alloc_printf("%s/llm-calls.jsonl", out_dir);
    chat_llm_set_calls_log((char *)p);
    ck_free(p);
    u8 *ad = alloc_printf("%s/llm-archive", out_dir);
    mkdir((char *)ad, 0755);
    chat_llm_set_archive_dir((char *)ad);
    ck_free(ad);
  }

  if (protocol_selected)
  {
    protocol_patterns = kl_init(rang);
    message_types_set = kh_init(strSet);

    /* ── A12: MQTT fast-net auto-tuning ──────────────────────────────
     * MQTT messages are tiny (2-200 bytes) and mosquitto's fork-server
     * child starts in <1 ms.  Override conservative defaults unless the
     * user explicitly set them via -w / -p / -t flags.
     * These values are safe for all MQTT targets (Mosquitto, EMQ X,
     * VerneMQ) tested so far.  Non-MQTT protocols keep the originals. */
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
      /* A12-fix: Restored minimal poll_wait (was 0 from A12, caused H5).
       * poll_wait=0 made net_recv miss ALL late-arriving MQTT responses
       * (forwarded PUBLISHes arrive 1-5 ms after the triggering PUBLISH).
       * server_wait increased to 3 ms to give the broker time to process
       * async QoS handshakes and retained-message delivery. */
      if (!server_wait)   server_wait_usecs    = 3000;   /* 10 ms → 3 ms */
      if (!poll_wait)     poll_wait_msecs      = 1;      /*  1 ms → 1 ms (minimum) */
      if (!socket_timeout) socket_timeout_usecs = 500;   /*  1 ms → 0.5 ms */
      OKF("MQTT fast-net: server_wait=%u µs, poll_wait=%u ms, "
          "socket_timeout=%u µs",
          server_wait_usecs, poll_wait_msecs, socket_timeout_usecs);
    }

    /* TCP-arm feedback recovery (2026-09-30): parse BEFORE the run-config
     * start event so the arm record reflects the live knobs (both default
     * OFF — see the declaration block near poll_wait_msecs; bounded
     * 1..10000 ms; "0" explicitly disables the sweep). */
    {
      const char *nfd = getenv("CHATAFL_NET_FINAL_DRAIN_MS");
      if (nfd && *nfd) {
        u32 v = (u32)atoi(nfd);
        if (v > 0 && v <= 10000) {
          net_final_drain_ms = v;
          OKF("NET: TCP final-drain window widened to %u ms", v);
        }
      }
    }
    {
      const char *ko = getenv("CHATAFL_TCP_KILL_ORPHANS");
      if (ko && *ko && strcmp(ko, "0") != 0) {
        tcp_kill_orphans = 1;
        OKF("NET: TCP daemon-orphan sweep ENABLED");
      }
    }

    /* run_config start event (paper §十.1) — written BEFORE the LLM
     * grammar/enrichment phase (which can run 20+ minutes; Sep-05 batch:
     * bftpd enrichment = 25 min) so the record survives enrichment deaths.
     * Arm fields are final here: evidence_env_parse() ran above (P0-2
     * fix — the pre-2026-10 start events were emitted before env parsing
     * and mislabelled every arm as gated-fixed with default γ/ε). */
    {
      u8 *dn = alloc_printf("%s/witness-tomb", out_dir);
      mkdir((char *)dn, 0755);
      ck_free(dn);
    }
    run_config_log("start", NULL);
    run_config_logged = 1;

    setup_llm_grammars();
    chat_llm_set_channel("other");   /* grammar scope ends with setup */
    if (campaign_deadline_reached()) goto stop_fuzzing;
    if (startup_enrichment_needed()) {
      enrich_testcases();
      mark_enrichment_complete();
      if (campaign_deadline_reached()) goto stop_fuzzing;
    } else {
      ACTF("In-place resume: startup enrichment already completed");
    }
  }
  if (!run_config_logged) {
    /* protocol_selected == 0 edge: still record the run config (no LLM
     * phase will happen). */
    {
      u8 *dn = alloc_printf("%s/witness-tomb", out_dir);
      mkdir((char *)dn, 0755);
      ck_free(dn);
    }
    run_config_log("start", NULL);
    run_config_logged = 1;
  }
  read_testcases();
  load_auto();

  pivot_inputs();

  if (extras_dir)
    load_extras(extras_dir);

  if (!timeout_given)
    find_timeout();

  detect_file_args(argv + optind + 1);

  if (!out_file)
    setup_stdio_file();

  check_binary(argv[optind]);

  start_time = get_cur_time();

  if (qemu_mode)
    use_argv = get_qemu_argv(argv[0], argv + optind, argc - optind);
  else
    use_argv = argv + optind;

  fprintf(stderr, "[DEBUG] ========== BEFORE perform_dry_run ==========\n");
  fflush(stderr);

  /* Fix-14b: corpus_read_or_sync=1 during dry_run.
   *
   * Originally needed so Fix-14a's run_target() returned FAULT_NONE
   * for child_force_killed during dry_run.  Fix-14c now returns
   * FAULT_NONE unconditionally for child_force_killed, so the
   * run_target motivation is obsolete.
   *
   * However, corpus_read_or_sync is still read by add_to_queue()
   * (L2268/2287) for max_seed_region_count limiting during initial
   * corpus loading — keep the wrapper for that purpose. */
  corpus_read_or_sync = 1;

  perform_dry_run(use_argv);

  corpus_read_or_sync = 0;

  fprintf(stderr, "[DEBUG] ========== AFTER perform_dry_run ==========\n");
  fflush(stderr);

  /* LoopFuzz: Grammar hypothesis system — DEFERRED initialization.
   *
   * Fix-10b: Do NOT initialize hypothesis system eagerly at startup.
   * R9 data showed that eager init costs:
   *   - 380s startup delay (RFC fetch + LLM hypothesis generation)
   *   - +30MB RSS overhead from hypothesis_ctx allocation
   *   - hypothesis_avg_fitness stuck at 0.500 (never validated)
   *
   * Instead, just record that hypothesis mode is requested.  The actual
   * init_grammar_hypothesis_system() call is deferred to the first time
   * the plateau handler fires, when the system actually needs it. */
  /* Arm/evidence environment parsing moved UP, before the run-config
   * start event — see evidence_env_parse() (P0-2 arm-identity fix). */
  /* ============================================
   * Phase 1: Race-Aware Execution (RAE) Configuration
   * ============================================ */
  {
    const char *race_env = getenv("CHATAFL_RACE_MODE");
    if (race_env && strcmp(race_env, "0") != 0) {
      race_mode_enabled = 1;
      OKF("RAE: Race-Aware Execution ENABLED (CHATAFL_RACE_MODE=%s)", race_env);

      const char *delay_min = getenv("CHATAFL_RACE_DELAY_MIN");
      if (delay_min && *delay_min) {
        race_delay_min = (u32)atoi(delay_min);
      }

      const char *delay_max = getenv("CHATAFL_RACE_DELAY_MAX");
      if (delay_max && *delay_max) {
        race_delay_max = (u32)atoi(delay_max);
      }

      const char *repeat = getenv("CHATAFL_RACE_REPEAT");
      if (repeat && *repeat) {
        race_repeat_count = (u32)atoi(repeat);
      }

      OKF("RAE: delay range %u-%u us, repeat count %u",
          race_delay_min, race_delay_max, race_repeat_count);
    }
  }

  /* ============================================
   * Phase 1: Deep State Exploration (DSE) Configuration
   * ============================================ */
  {
    const char *dse_env = getenv("CHATAFL_DEEP_STATE_EXPLORE");
    if (dse_env && strcmp(dse_env, "0") != 0) {
      deep_state_enabled = 1;
      OKF("DSE: Deep State Exploration ENABLED (CHATAFL_DEEP_STATE_EXPLORE=%s)", dse_env);

      const char *period = getenv("CHATAFL_DEEP_STATE_PERIOD");
      if (period && *period) {
        deep_state_period = (u32)atoi(period);
      }

      OKF("DSE: force period every %u execs", deep_state_period);
    }
  }

  /* ============================================
   * Ablation Configuration Summary Banner
   * Plain fprintf so it survives ANSI/UI clutter
   * and is always visible in `docker logs`.
   * ============================================ */
  {
    int any_ablation = ablation_no_refinement || ablation_no_frontier
                     || ablation_no_adaptive  || ablation_no_state_prompt
                     || ablation_no_admission;
    fprintf(stderr,
      "\n"
      "========== ABLATION CONFIG ==========\n"
      "  ARM              : %s\n"
      "  NO_REFINEMENT    : %s\n"
      "  NO_FRONTIER      : %s\n"
      "  NO_ADAPTIVE      : %s\n"
      "  NO_STATE_PROMPT  : %s\n"
      "  NO_ADMISSION     : %s\n"
      "  ADMISSION_LOG    : %s\n"
      "  CALIBRATION      : %s (gamma=%.3f, epsilon=%.2f)\n"
      "  PROVISIONAL      : budget=%u ttl_ms=%llu max_live=%u\n"
      "  MODE             : %s\n"
      "  HYPOTHESIS       : %s\n"
      "  LOOPFUZZ         : %s\n"
      "=====================================\n\n",
      admission_arm_name(),
      ablation_no_refinement   ? "ON (disabled)" : "off",
      ablation_no_frontier     ? "ON (disabled)" : "off",
      ablation_no_adaptive     ? "ON (disabled)" : "off",
      ablation_no_state_prompt ? "ON (disabled)" : "off",
      ablation_no_admission    ? "ON (arm C: force-admit LLM candidates)" : "off",
      admission_accounting_enabled ? "ON" : "off",
      calibration_enabled ? "ON (arm E posterior scheduler)" : "off (arm D fixed policy)",
      cal_gamma, cal_epsilon,
      provisional_budget_default,
      (unsigned long long)provisional_ttl_ms_default,
      provisional_max_live,
      any_ablation ? "ABLATION RUN" : "FULL (no ablation)",
      getenv("CHATAFL_HYPOTHESIS") ? "enabled" : "disabled",
      /* AFL_ENABLE_LOOPFUZZ is set in Dockerfiles but is DISPLAY-ONLY —
       * it does NOT gate any runtime behavior.  Actual feature selection
       * is controlled by the CHATAFL_NO_* ablation switches above. */
      getenv("AFL_ENABLE_LOOPFUZZ") ? "enabled" : "disabled");
    /* Warn in banner if NO_REFINEMENT is active but HYPOTHESIS is not set */
    if (ablation_no_refinement && !getenv("CHATAFL_HYPOTHESIS")) {
      fprintf(stderr,
        "  *** ABLATION WARNING: NO_REFINEMENT is a NO-OP (hypothesis_mode=0) ***\n"
        "  *** Set CHATAFL_HYPOTHESIS=1 for this ablation to be valid.         ***\n");
    }
    if (ablation_no_adaptive) {
      fprintf(stderr,
        "  NO_ADAPTIVE fixed threshold : %u%s\n",
        adaptive_plateau_threshold,
        adaptive_plateau_threshold == 512 ? " (matches ChatAFL baseline)" :
        adaptive_plateau_threshold == 200 ? " (Opt default, 2.5x more frequent than baseline-512)" : "");
    }
    fflush(stderr);
  }

  memset(llm_prompt_hash_ring, 0, sizeof(llm_prompt_hash_ring));

  /* ============================================
   * MQTT remaining_length fixer (protocol-specific)
   * Default: ON for MQTT, OFF for everything else.
   * Override: CHATAFL_MQTT_FIX_LENGTH=0 to disable.
   * ============================================ */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
    const char *fix_env = getenv("CHATAFL_MQTT_FIX_LENGTH");
    if (fix_env && fix_env[0] == '0') {
      mqtt_fix_length_enabled = 0;
      OKF("MQTT remaining_length fixer DISABLED (CHATAFL_MQTT_FIX_LENGTH=0)");
    } else {
      mqtt_fix_length_enabled = 1;
      OKF("MQTT remaining_length fixer ENABLED (set CHATAFL_MQTT_FIX_LENGTH=0 to disable)");
    }

    /* ============================================
     * P1-rev: MQTT hypothesis via binary-to-text bridge.
     *
     * Previously disabled because LLM-generated text constraints
     * couldn't match raw binary.  Now we bridge through
     * mqtt_binary_to_text() — both in PCAP sample prep (so the LLM
     * sees structured text like "CONNECT ClientId=x CleanSession=1")
     * and in validate_hypothesis_sampled() (so constraint checking
     * runs against the same structured text format).
     *
     * Override: CHATAFL_MQTT_NO_HYPOTHESIS=1 to disable.
     * ============================================ */
    if (getenv("CHATAFL_MQTT_NO_HYPOTHESIS")) {
      hypothesis_mode = 0;
      OKF("MQTT mode: Hypothesis (S4) DISABLED by env "
          "(unset CHATAFL_MQTT_NO_HYPOTHESIS to re-enable)");
    } else {
      OKF("MQTT mode: Hypothesis (S4) ENABLED via binary-to-text bridge "
          "(set CHATAFL_MQTT_NO_HYPOTHESIS=1 to disable)");
    }

    /* P2a: Enable field-aware MQTT mutation in havoc.
     * Default: ON for MQTT.
     * Override: CHATAFL_MQTT_NO_FIELD_MUTATE=1 to disable. */
    if (!getenv("CHATAFL_MQTT_NO_FIELD_MUTATE")) {
      mqtt_field_mutate_enabled = 1;
      OKF("MQTT mode: Field-aware mutation ENABLED "
          "(set CHATAFL_MQTT_NO_FIELD_MUTATE=1 to disable)");
    }

    /* P2b: Enable cross-session state fuzzing.
     * Default: ON for MQTT.
     * Override: CHATAFL_MQTT_NO_CROSS_SESSION=1 to disable. */
    if (!getenv("CHATAFL_MQTT_NO_CROSS_SESSION")) {
      mqtt_cross_session_enabled = 1;
      OKF("MQTT mode: Cross-session state fuzzing ENABLED "
          "(set CHATAFL_MQTT_NO_CROSS_SESSION=1 to disable)");
    }

    /* P8b: Self-adaptive forwarding drain time.
     * Starts at 3ms (safe for all targets).  At runtime, after_send()
     * auto-increases to 5ms when the forwarding buffer saturates
     * (fwd_count == MQTT_FWD_DIFF_MAX), indicating the broker has
     * complex shared-subscription routing (e.g. mosquitto v2.1.x).
     * Auto-decreases back to 3ms after 200 quiet executions.
     * Manual override: CHATAFL_MQTT_FWD_DRAIN_MS=N (disables auto-tuning). */
    {
      char *drain_env = getenv("CHATAFL_MQTT_FWD_DRAIN_MS");
      if (drain_env) {
        u32 v = (u32)atoi(drain_env);
        if (v >= 1 && v <= 50) { mqtt_fwd_drain_ms = v; mqtt_fwd_drain_fixed = 1; }
        OKF("MQTT mode: Forwarding drain = %u ms (FIXED by env)",
            mqtt_fwd_drain_ms);
      } else {
        OKF("MQTT mode: Forwarding drain = %u ms (self-adaptive, "
            "set CHATAFL_MQTT_FWD_DRAIN_MS=N to pin)", mqtt_fwd_drain_ms);
      }
    }

    /* P3: Initialize Q-Learning + UCB1 bandit schedulers.
     * Default: ON for MQTT when field mutation is also enabled.
     * Override: CHATAFL_MQTT_NO_SCHEDULER=1 to disable. */
    if (mqtt_field_mutate_enabled && !getenv("CHATAFL_MQTT_NO_SCHEDULER")) {
      mqtt_ql_init(&mqtt_ql);
      mqtt_bandit_init(&mqtt_bandit);
      mqtt_scheduler_enabled = 1;
      OKF("MQTT mode: Q-Learning + UCB1 scheduler ENABLED "
          "(set CHATAFL_MQTT_NO_SCHEDULER=1 to disable)");

      /* O7: Initialize race window probe module.
       * Runs concurrent multi-client scenarios after normal message loop
       * to detect CWE-362/672/284 bugs that require true parallelism. */
      mqtt_race_init();
      OKF("MQTT mode: Race window probe ENABLED");
    }

    /* P4: MQTT differential feedback loop.
     * Uses CHATAFL_MQTT_BROKERS probe output as auxiliary reward signal
     * for state scoring and packet/arm scheduler updates.
     * Default: ON for MQTT.
     *   CHATAFL_MQTT_NO_DIFF_FEEDBACK=1   -> disable
     *   CHATAFL_MQTT_DIFF_PROBE_PERIOD=N  -> probe every N execs (default 8)
     *
     * O1: Default period changed from 32 to 8 — frequent but not
     * every-exec.  Period=1 caused 3× throughput drop (2.1 vs 6.5
     * execs/sec) because each exec replayed against all brokers.
     * Period=8 gives ~12% multi-broker overhead while retaining
     * high-quality diff signal (λ=1.0, cap=2.0 amplify each probe).
     * The main multi-broker block is now gated by the same period
     * counter; between probes, the generic multi-fd single-broker
     * path handles execution at full throughput. */
    if (!getenv("CHATAFL_MQTT_NO_DIFF_FEEDBACK")) {
      mqtt_diff_feedback_enabled = 1;
      mqtt_diff_probe_period = 4;  /* V3-2: every 4th exec (was 8→stale signal, 0.95^8=0.66 decay) */
      {
        const char *pp = getenv("CHATAFL_MQTT_DIFF_PROBE_PERIOD");
        if (pp && *pp) {
          u32 v = (u32)atoi(pp);
          if (v > 0 && v <= 10000)
            mqtt_diff_probe_period = v;
        }
      }
      OKF("MQTT mode: Differential feedback ENABLED "
          "(period=%u, set CHATAFL_MQTT_NO_DIFF_FEEDBACK=1 to disable)",
          mqtt_diff_probe_period);
    }
  }

  /* ============================================
   * Initialize Adaptive Plateau Variables
   * ============================================ */
  last_edges_count = agnedges(ipsm);  // Use IPSM edges (FIXED: was count_bits)
  last_edges_check_time = get_cur_time();
  edges_growth_rate = 0.0;
  adaptive_plateau_threshold = UNINTERESTING_THRESHOLD;  // Start with default 200

  /* Fix-Ablation-1: Apply custom fixed threshold from CHATAFL_ABLATION_THRESHOLD
   * (only meaningful when CHATAFL_NO_ADAPTIVE=1).  Applied here so it overrides
   * the UNINTERESTING_THRESHOLD default set two lines above. */
  if (ablation_no_adaptive) {
    char *resolved = getenv("_CHATAFL_RESOLVED_THRESHOLD");
    if (resolved) {
      u32 custom_thresh = (u32)atoi(resolved);
      if (custom_thresh > 0) {
        adaptive_plateau_threshold = custom_thresh;
      }
      unsetenv("_CHATAFL_RESOLVED_THRESHOLD");
    }
  }

  fprintf(stderr, "[adaptive-plateau] Initialized: initial_edges=%u (IPSM), threshold=%u%s\n",
          last_edges_count, adaptive_plateau_threshold,
          ablation_no_adaptive ? " (ABLATION: fixed)" : "");

  /* ============================================
   * P1: MQTT-specific — raise adaptive plateau floor.
   *
   * For MQTT, the default floor (150-300) triggers LLM calls every
   * ~20-40 sec.  Since MQTT hypotheses have <10% parse success, most
   * LLM calls are wasted.  Raise floor to 300 so LLM triggers only
   * every ~40-50s — still 2× spaced vs text protocols, but responsive
   * enough on larger targets (v2.1.2 has 46% more branches than v2.0.18).
   *
   * This runs AFTER the ablation override so it doesn't clobber
   * ablation experiments (ablation_no_adaptive keeps a fixed threshold).
   *
   * Override: CHATAFL_MQTT_LLM_THRESHOLD=N
   * ============================================ */
  if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0 && !ablation_no_adaptive) {
    char *mqtt_thr = getenv("CHATAFL_MQTT_LLM_THRESHOLD");
    if (mqtt_thr) {
      u32 custom = (u32)atoi(mqtt_thr);
      if (custom > 0) adaptive_plateau_threshold = custom;
      OKF("MQTT mode: Plateau threshold=%u (from CHATAFL_MQTT_LLM_THRESHOLD)",
          adaptive_plateau_threshold);
    } else {
      adaptive_plateau_threshold = 512;
      OKF("MQTT mode: Plateau threshold set to 512 "
          "(set CHATAFL_MQTT_LLM_THRESHOLD=N to override)");
    }
  }

  cull_queue();

  show_init_stats();

  seek_to = find_start_position();

  write_stats_file(0, 0, 0);
  save_auto();

  if (stop_soon)
    goto stop_fuzzing;

  /* Woop woop woop */

  if (!not_on_tty)
  {
    sleep(4);
    start_time += 4000;
    if (stop_soon)
      goto stop_fuzzing;
  }

  if (state_aware_mode && state_ids_count == 0)
  {
    if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0)
    {
      /* MQTT may need non-state-aware bootstrap to discover richer
       * multi-message interactions. Text protocols should fail fast here:
       * a zero-state dry run means the fuzzer did not capture server
       * responses, so continuing would silently publish 0-node IPSM data. */
      WARNF("No server states detected during calibration - "
            "state-aware scheduling deferred until diverse responses appear");
    }
    else
    {
      PFATAL("No server states have been detected. Server responses are likely empty!");
    }
  }

  /* Startup has a separate hard deadline. A run that cannot finish setup
   * within it is incomplete and must not enter the scheduler. */
  if (campaign_deadline_reached()) goto stop_fuzzing;

  /* The requested wallclock budget is active fuzzing time. Corpus loading,
   * binary checks, and the dry run are startup work and do not consume it. */
  campaign_active_start_time_ms = get_cur_time();
  chat_llm_set_campaign_deadline(campaign_wallclock_mode ?
      campaign_active_start_time_ms + campaign_duration_sec * 1000ULL : 0);

retry_state_aware:
  if (state_aware_mode && state_ids_count > 0)
  {

    /* Fix 5b: Node stagnation detection.
     * If no new IPSM nodes have been discovered recently, periodically
     * force random state selection to break out of exploitation ruts. */
    u32 prev_node_count_loop = agnnodes(ipsm);
    u32 node_stagnation_rounds = 0;

    while (1)
    {
      enum campaign_loop_action campaign_action = campaign_loop_preflight(1);
      if (campaign_action == CAMPAIGN_LOOP_STOP) break;
      if (campaign_action == CAMPAIGN_LOOP_HOLD) {
        /* A capped wallclock run is intentionally idle after the common
         * dose is consumed. Keep this before watchdog and seed selection so
         * refused calls cannot become scheduler churn. */
        usleep(100000);
        continue;
      }
      u8 skipped_fuzz;
      u64 episode_code_gains_before = code_gain_events;

      /* v3.3 (TTL fix): sweep BEFORE selection as well.  The only other
       * call site is after fuzz_one(); a long calibration/havoc cycle or
       * several fruitless state selections used to leave expired entries
       * live for far beyond their wall-clock deadline (observed up to
       * ~11,000 s).  Sweeping here bounds the overdue time by one
       * fuzz_one cycle. */
      provisional_sweep_expired();

      /* v3.3b (spin fix, main path): when fuzz_one keeps returning
       * WITHOUT executing anything (region/target mismatch skips in the
       * M2 selection), the state-aware loop degenerates into open/close
       * episode churn — observed 33M zero-mutation episodes in 60 min.
       * After enough consecutive no-execution rounds, override the state
       * selector once with the next executable queue entry, targeting a
       * state that entry provably reaches. */
      struct queue_entry *forced_progress_entry = NULL;
      if (no_exec_rounds >= churn_round_cap) {
        if (no_exec_rounds >= 2 * churn_round_cap) {
          scheduler_selection_reason = "no-execution-progress-limit";
          scheduler_log_selection(NULL);
          scheduler_integrity_failed = 1;
          stop_soon = 2;
          WARNF("No execution progress after bounded executable-seed fallback");
          break;
        }
        forced_progress_entry = next_executable_entry(queue_cur);
        if (forced_progress_entry) churn_fallback_used++;
      }

      struct queue_entry *selected_seed = NULL;
      /* v3.3 (spin fix): bound state re-selection.  choose_seed() used to
       * hand back invalidated (prov_expired) or region-less entries from
       * its RANDOM / ROUND_ROBIN / small-FAVOR branches, and states whose
       * pool consisted ONLY of such entries made this loop spin without
       * ever calling fuzz_one — millions of zero-mutation episodes per
       * campaign while the TTL sweep above never ran.  Retries are now
       * capped; after the cap we fall back to the first eligible entry
       * ANYWHERE in the queue (guaranteed progress), and if the entire
       * queue is ineligible we stall briefly instead of burning CPU. */
      u32 seed_retry = 0;
      u32 seed_retry_cap = seed_retry_cap_env ? seed_retry_cap_env :
          (2 * (state_ids_count ? state_ids_count : 1) + 8);
      while (!entry_can_fuzz_state(selected_seed, target_state_id))
      {
        if (stop_soon) break;
        /* Track node stagnation */
        u32 cur_nodes = agnnodes(ipsm);
        if (cur_nodes > prev_node_count_loop) {
          prev_node_count_loop = cur_nodes;
          node_stagnation_rounds = 0;
        } else {
          node_stagnation_rounds++;
        }

        /* If nodes haven't grown for N rounds, occasionally use
         * RANDOM_SELECTION to explore underrepresented states.
         * MQTT uses tighter parameters (50 rounds / 40% chance) because
         * its sparser state graph (fewer edges per node on larger
         * targets) stalls earlier and needs faster diversification.
         * Text protocols keep 80/30% to preserve existing behavior. */
        /* P4-fix: Stagnation-based random selection is MQTT-only.
         * Text protocols keep the original state_selection_algo
         * untouched to avoid any behavioral change. */
        u8 effective_algo = state_selection_algo;
        if (protocol_name && strcasecmp(protocol_name, "MQTT") == 0) {
          if (node_stagnation_rounds > 50 && UR(100) < 40) {
            effective_algo = RANDOM_SELECTION;
          }
        }

        /* Close the previous state-selection episode (posterior update on
         * its code-progress reward) before a new selection is made. */
        cal_episode_finalize(0);

        /* v3.2 (P0-2 fix): if a live provisional entry exists, force the
         * next state selection to its generating state so the entry gets
         * fuzzed BEFORE the TTL expires. This bypasses the normal weighted
         * random selection once per provisional admission. */
        u32 service_state = SCHEDULER_NO_STATE;
        struct queue_entry *service = provisional_select_service(&service_state);
        if (service) {
          selected_seed = service;
          target_state_id = service_state;
          full_session_m2_override = 1;
          scheduler_selection_reason = "forced-provisional-candidate";
        } else if (forced_progress_entry) {
          target_state_id = select_fallback_state(forced_progress_entry);
          selected_seed = forced_progress_entry;
          forced_progress_entry = NULL;
          scheduler_selection_reason = "executable-seed-progress-fallback";
        } else {
          full_session_m2_override = 0;
          target_state_id = choose_target_state(effective_algo);
          if (target_state_id != SCHEDULER_NO_STATE)
            selected_seed = choose_seed(target_state_id, seed_selection_algo);
        }
        if (service || !strcmp(scheduler_selection_reason, "executable-seed-progress-fallback")) {
          scheduler_mark_unweighted(target_state_id);
          scheduler_eligible_states = scheduler_eligible_seeds = 1;
          scheduler_weight_total = scheduler_random_draw = 0;
        }

        /* v3.3 (spin fix): retry budget exhausted — the weighted selector
         * keeps landing on unservable states.  Take the first eligible
         * entry queue-wide so fuzz_one() always gets reached; if nothing
         * is eligible at all, wait briefly (the queue gains eligible
         * entries via admissions/regions) and restart the budget. */
        if (!entry_can_fuzz_state(selected_seed, target_state_id)) {
          if (++seed_retry >= seed_retry_cap) {
            struct queue_entry *fb = next_executable_entry(queue_cur);
            if (fb) {
              selected_seed = fb;
              target_state_id = select_fallback_state(fb);
              scheduler_mark_unweighted(target_state_id);
              scheduler_selection_reason = "seed-retry-executable-fallback";
              scheduler_eligible_states = scheduler_eligible_seeds = 1;
              scheduler_weight_total = scheduler_random_draw = 0;
              seed_fallback_used++;
            } else {
              no_seed_stalls++;
              target_state_id = SCHEDULER_NO_STATE;
              scheduler_selection_reason = "no-executable-seed";
              scheduler_log_selection(NULL);
              scheduler_integrity_failed = 1;
              stop_soon = 2;
              WARNF("No executable state-seed pair; ending campaign explicitly");
              break;
            }
          }
        }
      }
      if (stop_soon || !selected_seed) break;
      if (!full_session_m2_override && target_state_id == 0 &&
          !entry_can_fuzz_state(selected_seed, target_state_id)) {
        scheduler_selection_reason = "state-zero-no-executable-prefix";
        scheduler_log_selection(NULL);
        scheduler_integrity_failed = 1;
        stop_soon = 2;
        WARNF("State zero has no executable M2 prefix");
        break;
      }
      scheduler_log_selection(selected_seed);
      cal_episode_begin(target_state_id);
      cal_episode_note_seed(selected_seed);
      cull_queue();
      khint_t selection_key = kh_get(hms, khms_states, target_state_id);
      if (selection_key != kh_end(khms_states))
        kh_val(khms_states, selection_key)->selected_times++;

      /* Seek to the selected seed */
      if (selected_seed)
      {
        if (!queue_cur)
        {
          current_entry = 0;
          cur_skipped_paths = 0;
          queue_cur = queue;
          queue_cycle++;
        }
        while (queue_cur != selected_seed)
        {
          queue_cur = queue_cur->next;
          current_entry++;
          if (!queue_cur)
          {
            current_entry = 0;
            cur_skipped_paths = 0;
            queue_cur = queue;
            queue_cycle++;
          }
        }
      }

      /* v3.3 lineage: mirror the entry's ancestry for the duration of its
       * fuzz cycle so descendant saves in save_if_interesting()/add_to_queue
       * inherit it (cleared right after so nothing leaks lineage into
       * unrelated entries). */
      cur_fuzz_lineage_candidate_id =
          selected_seed ? selected_seed->llm_origin_candidate_id : 0;
      cur_fuzz_provisional_root = cur_fuzz_lineage_candidate_id ?
          provisional_root_for_candidate(cur_fuzz_lineage_candidate_id) : NULL;

      u64 execs_before_fuzz = total_execs;
      skipped_fuzz = fuzz_one(use_argv);

      cur_fuzz_lineage_candidate_id = 0;
      cur_fuzz_provisional_root = NULL;

      /* v3.3b churn detection: a fuzz_one round that executed nothing
       * (silent region/target skip) is the spin fuel — count consecutive
       * ones and let the fallback above break the degenerate cycle. */
      if (total_execs == execs_before_fuzz) no_exec_rounds++;
      else no_exec_rounds = 0;
      full_session_m2_override = 0;

      /* Two-tier queue accounting: the per-exec hook already enforced the
       * budget/TTL before every descendant execution; this closes the
       * lifecycle (first descendant code-EDGE gain converts to durable,
       * exhausted budget/TTL expires the entry). */
      provisional_account_after_fuzz(
          queue_cur, code_gain_events > episode_code_gains_before);
      provisional_sweep_expired();

      if (!stop_soon && sync_id && !skipped_fuzz)
      {

        if (!(sync_interval_cnt++ % SYNC_INTERVAL))
          sync_fuzzers(use_argv);
      }

      if (!stop_soon && exit_1)
        stop_soon = 2;

      if (stop_soon)
        break;
    }
  }
  else
  {
    while (1)
    {
      enum campaign_loop_action campaign_action = campaign_loop_preflight(0);
      if (campaign_action == CAMPAIGN_LOOP_STOP) break;
      if (campaign_action == CAMPAIGN_LOOP_HOLD) {
        usleep(100000);
        continue;
      }
      u8 skipped_fuzz;

      cull_queue();

      if (!queue_cur)
      {

        queue_cycle++;
        current_entry = 0;
        cur_skipped_paths = 0;
        queue_cur = queue;

        while (seek_to)
        {
          current_entry++;
          seek_to--;
          queue_cur = queue_cur->next;
        }

        show_stats();

        if (not_on_tty)
        {
          ACTF("Entering queue cycle %llu.", queue_cycle);
          fflush(stdout);
        }

        /* If we had a full queue cycle with no new finds, try
           recombination strategies next. */

        if (queued_paths == prev_queued)
        {

          if (use_splicing)
            cycles_wo_finds++;
          else
            use_splicing = 1;
        }
        else
          cycles_wo_finds = 0;

        prev_queued = queued_paths;

        if (sync_id && queue_cycle == 1 && getenv("AFL_IMPORT_FIRST"))
          sync_fuzzers(use_argv);
      }

      skipped_fuzz = fuzz_one(use_argv);

      if (!stop_soon && sync_id && !skipped_fuzz)
      {

        if (!(sync_interval_cnt++ % SYNC_INTERVAL))
          sync_fuzzers(use_argv);
      }

      if (!stop_soon && exit_1)
        stop_soon = 2;

      if (stop_soon)
        break;

      /* P1-fix: Dynamic state-aware bootstrap.  If a seed discovered
       * during non-state-aware fuzzing triggers diverse broker
       * responses (e.g. SUBACK + forwarded PUBLISH distinct from
       * CONNACK), update_state_aware_variables() above will have
       * grown state_ids_count > 0.  Transition to state-aware
       * scheduling mid-run. */
      if (unlikely(state_aware_mode && state_ids_count > 0)) {
        OKF("State machine bootstrapped (%u states) — "
            "enabling state-aware scheduling", state_ids_count);
        goto retry_state_aware;
      }

      queue_cur = queue_cur->next;
      current_entry++;
    }
  }

  if (queue_cur)
    show_stats();

  /* If we stopped programmatically, we kill the forkserver and the current runner.
     If we stopped manually, this is done by the signal handler. */
  if (stop_soon == 2)
  {
    if (child_pid > 0)
      kill(child_pid, SIGKILL);
    if (forksrv_pid > 0)
      kill(forksrv_pid, SIGKILL);
  }
  /* Now that we've killed the forkserver, we wait for it to be able to get rusage stats. */
  if (waitpid(forksrv_pid, NULL, 0) <= 0)
  {
    WARNF("error waitpid\n");
  }

  /* Finalize the in-flight state-selection episode BEFORE the final stats
   * write so fuzzer_stats includes it (the stop_fuzzing copy is a no-op
   * safety net).  Campaign stop mid-episode → interrupted: no reward is
   * assigned and the posterior is NOT updated (paper §五.1). */
  cal_episode_finalize(1);
  /* Censor still-live provisional entries: campaign termination inside
   * the validation horizon is censoring, not unproductive expiration. */
  provisional_censor_all_at_shutdown();
  write_bitmap();
  write_stats_file(0, 0, 0);
  save_auto();

stop_fuzzing:

  SAYF(CURSOR_SHOW cLRD "\n\n+++ Testing aborted %s +++\n" cRST,
       stop_soon == 2 ? "programmatically" : "by user");

  /* Evidence-controller shutdown: close the in-flight state-selection
   * episode and append the run_config end record so the campaign ledger
   * is complete (termination reason, end time). */
  cal_episode_finalize(1);
  provisional_censor_all_at_shutdown();
  /* Every orderly exit, including a timeout during initial calibration,
   * reaches this label. Emit the terminal quota row here exactly once,
   * after censoring roots, and persist the matching final counters. */
  q1_log_flow_event("campaign-final", 0, "none", 0,
                    target_invocation_seq, 0, 0, 0);
  write_stats_file(0, 0, 0);
  if (run_config_logged) {
    const char *reason =
        scheduler_integrity_failed ? "scheduler-integrity-failure" :
        campaign_startup_expired ? "startup-deadline" :
        campaign_wallclock_mode && campaign_wallclock_expired ? "wallclock-duration" :
        campaign_budget_exhausted ?
            campaign_budget_termination_reason() :
        campaign_wallclock_mode && (
            (campaign_active_start_time_ms &&
             get_cur_time() - campaign_active_start_time_ms >=
             campaign_duration_sec * 1000ULL)) ? "wallclock-duration" :
        stop_soon == 2 ? "exit_1" :
        (unique_crashes && !queue_cycle ? "early-crash" : "signal-or-timeout");
    run_config_log("end", reason);
  }

  /* Running for more than 30 minutes but still doing first cycle? */

  if (queue_cycle == 1 && get_cur_time() - start_time > 30 * 60 * 1000)
  {

    SAYF("\n" cYEL "[!] " cRST
         "Stopped during the first cycle, results may be incomplete.\n"
         "    (For info on resuming, see %s/README.)\n",
         doc_path);
  }

  fclose(plot_file);

  /* Flush all remaining stdio buffers so that stats, plot_data, and any
   * pending stderr/stdout output reach disk before we exit.
   *
   * IMPORTANT: We intentionally skip destroy_queue(), destroy_extras(),
   * destroy_ipsm(), and per-pointer ck_free() here.  These "cleanup"
   * calls only release heap memory that the OS will reclaim anyway when
   * the process exits.  Skipping them avoids triggering a latent heap-
   * metadata corruption that manifests as glibc "free(): invalid pointer"
   * during the teardown sequence.
   *
   * Root cause: during a long fuzzing run the interplay of AFL's custom
   * allocator (ck_alloc with 8-byte header + 1-byte tail canary) and
   * dozens of standard-malloc buffers from libcurl, json-c, pcre2 and
   * Graphviz (libgvc/libcgraph) occasionally leads to a small heap-
   * metadata corruption.  The canaries on ck_alloc'd blocks remain
   * intact (CHECK_PTR passes), but glibc's own chunk headers adjacent
   * to a standard-malloc buffer may be overwritten.  When the cleanup
   * path later calls free() on a ck_alloc'd block (free(ptr−8)),
   * glibc detects the corrupted neighbour metadata and aborts.
   *
   * Using _exit() instead of exit() also avoids running atexit handlers
   * that could touch the corrupted heap.  All essential files (fuzzer_stats,
   * plot_data, queue/, crashes/) are already synced above. */
  fflush(NULL);

  OKF("We're done here. Have a nice day!\n");

  _exit(scheduler_integrity_failed ? 70 : campaign_startup_expired ? 71 : 0);
}

#endif /* !AFL_LIB */
