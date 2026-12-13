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

#pragma once
#include "android-ashmem.h"
#define MESSAGES_TO_STDOUT

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64

#include "config.h"
#include "types.h"
#undef USE_COLOR
#include "debug.h"
#include "alloc-inl.h"
#include "hash.h"
#include "args.h"
#include "shm_info.h"
#include "shared_data.h"
#include "msg_queue.h"
#include "message.h"
#include "slave.h"
#include "cmss_config.h"
#include "log.h"
#include "readiness.h"

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <dirent.h>
#include <ctype.h>
#include <fcntl.h>

#include <dlfcn.h>
#include <sched.h>

#include <sys/wait.h>
#include <sys/time.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/mman.h>

#include <sys/file.h>
#include <sys/capability.h>

#include "aflnet.h"
#include <graphviz/gvc.h>
#include <math.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined (__OpenBSD__)
#  include <sys/sysctl.h>
#endif /* __APPLE__ || __FreeBSD__ || __OpenBSD__ */

/* For systems that have sched_setaffinity; right now just Linux, but one
   can hope... */

#ifdef __linux__
#define HAVE_AFFINITY 1
#endif

#include "fuzz_types.h"
#include "stats.h"
#include "cmss_client.h"
#include "adapter.h"

extern u8 * in_dir;
extern u8 * out_file;
extern u8 * out_dir;
extern u8 * use_banner;
extern u8 * in_bitmap;
extern u8 * doc_path;
extern u8 * target_path;
extern u8 * orig_cmdline;
extern u32 exec_tmout;
extern u32 hang_tmout;
extern u64 mem_limit;
extern u32 stats_update_freq;
extern u8 skip_deterministic;
extern u8 use_splicing;
extern u8 dumb_mode;
extern u8 score_changed;
extern u8 kill_signal;
extern u8 resuming_fuzz;
extern u8 timeout_given;
extern u8 uses_asan;
extern u8 no_forkserver;
extern u8 crash_mode;
extern u8 in_place_resume;
extern u8 auto_changed;
extern u8 no_arith;
extern u8 shuffle_queue;
extern u8 bitmap_changed;
extern u8 qemu_mode;
extern u8 skip_requested;
extern u8 run_over10m;
extern u8 persistent_mode;
extern u8 deferred_mode;
extern u8 fast_cal;
extern s32 out_fd;
extern s32 dev_urandom_fd;
extern s32 dev_null_fd;
extern s32 fsrv_ctl_fd;
extern s32 fsrv_st_fd;
extern s32 forksrv_pid;
extern s32 child_pid;
extern s32 out_dir_fd;
extern u8 * trace_bits;
extern u8 virgin_tmout[65536];
extern u8 virgin_crash[65536];
extern u8 var_bytes[65536];
extern s32 shm_id;
extern volatile u8 stop_soon;
extern volatile u8 child_timed_out;
extern u32 queued_paths;
extern u32 queued_variable;
extern u32 queued_at_start;
extern u32 queued_discovered;
extern u32 queued_imported;
extern u32 queued_favored;
extern u32 queued_with_cov;
extern u32 pending_not_fuzzed;
extern u32 pending_favored;
extern u32 cur_skipped_paths;
extern u32 cur_depth;
extern u32 max_depth;
extern u32 useless_at_start;
extern u32 var_byte_count;
extern u32 current_entry;
extern u32 havoc_div;
extern u64 total_crashes;
extern u64 unique_crashes;
extern u64 total_tmouts;
extern u64 unique_tmouts;
extern u64 unique_hangs;
extern u64 total_execs;
extern u64 slowest_exec_ms;
extern u64 start_time;
extern u64 last_path_time;
extern u64 last_crash_time;
extern u64 last_hang_time;
extern u64 last_crash_execs;
extern u64 queue_cycle;
extern u64 cycles_wo_finds;
extern u64 trim_execs;
extern u64 bytes_trim_in;
extern u64 bytes_trim_out;
extern u64 blocks_eff_total;
extern u64 blocks_eff_select;
extern u32 subseq_tmouts;
extern u8 * stage_name;
extern u8 * stage_short;
extern u8 * syncing_party;
extern s32 stage_cur;
extern s32 stage_max;
extern s32 splicing_with;
extern u32 syncing_case;
extern s32 stage_cur_byte;
extern s32 stage_cur_val;
extern u8 stage_val_type;
extern u64 stage_finds[32];
extern u64 stage_cycles[32];
extern u32 rand_cnt;
extern u64 total_cal_us;
extern u64 total_cal_cycles;
extern u64 total_bitmap_size;
extern u64 total_bitmap_entries;
extern s32 cpu_core_count;
extern s32 cpu_aff;
extern struct queue_entry * queue;
typedef struct {
  u8 **region_data;
  u32 *region_len;
  u32 region_count;
  u8 **splice_data;
  u32 *splice_len;
  u32 splice_count;
} cmss_active_donors_t;

extern struct queue_entry * queue_cur;
extern u8 active_task_mode;
extern const u8 *active_task_bytes;
extern u32 active_task_len;
extern u32 active_task_m2_start;
extern u32 active_task_m2_count;
extern u32 active_task_perf_score;
extern cmss_active_donors_t *active_donors;
extern struct queue_entry * queue_top;
extern struct queue_entry * q_prev100;
extern struct queue_entry * top_rated[65536];
extern struct extra_data * extras;
extern u32 extras_cnt;
extern struct extra_data * a_extras;
extern u32 a_extras_cnt;
extern u8 *(*post_handler)(u8 *, u32 *);
extern s8 interesting_8[9];
extern s16 interesting_16[19];
extern s32 interesting_32[27];
extern char ** use_argv;
extern u32 server_wait_usecs;
extern u32 poll_wait_msecs;
extern u32 socket_timeout_usecs;
extern u8 net_protocol;
extern u8 * net_ip;
extern u8 * protocol_name;
extern u32 net_port;
extern char * response_buf;
extern int response_buf_size;
extern u32 * response_bytes;
extern u32 max_annotated_regions;
extern u32 target_state_id;
extern u32 * state_ids;
extern u32 state_ids_count;
extern u32 selected_state_index;
extern u32 state_cycles;
extern u32 messages_sent;
extern u8 session_virgin_bits[65536];
extern u8 * cleanup_script;
extern u8 * netns_name;
extern char ** was_fuzzed_map;
extern u32 fuzzed_map_states;
extern u32 fuzzed_map_qentries;
extern u32 max_seed_region_count;
extern u32 local_port;
extern u8 use_net;
extern u8 poll_wait;
extern u8 server_wait;
extern u8 socket_timeout;
extern u8 protocol_selected;
extern u8 terminate_child;
extern u8 corpus_read_or_sync;
extern u8 state_aware_mode;
extern u8 region_level_mutation;
extern u8 state_selection_algo;
extern u8 seed_selection_algo;
extern u8 false_negative_reduction;
extern Agraph_t * ipsm;
extern FILE * ipsm_dot_file;
extern kl_lms_t * kl_messages;
extern kh_hs32_t * khs_ipsm_paths;
extern kh_hms_t * khms_states;
extern kl1_lms * M2_prev;
extern kl1_lms * M2_next;
extern unsigned int *(*extract_response_codes)(unsigned char *, unsigned int, unsigned int *);
extern region_t *(*extract_requests)(unsigned char *, unsigned int, unsigned int *);
extern fuzz_stats_ctx_t stats_ctx;
extern cmss_client_t client;
extern u8 last_exec_has_new_state;
void setup_ipsm();
void destroy_ipsm();
u32 get_state_index(u32 state_id);
void expand_was_fuzzed_map(u32 new_states, u32 new_qentries);
u32 get_unique_state_count(unsigned int *state_sequence, unsigned int state_count);
u8 is_state_sequence_interesting(unsigned int *state_sequence, unsigned int state_count);
void update_region_annotations(struct queue_entry* q);
u8* choose_source_region(u32 *out_len);
void update_fuzzs();
void cmss_reset_local_state_fuzzs(void);
void cmss_export_local_state_fuzzs(cmss_get_seed_req_t *req);
u32 index_search(u32 *A, u32 n, u32 val);
u32 update_scores_and_select_next_state(u8 mode);
unsigned int choose_target_state(u8 mode);
struct queue_entry *choose_seed(u32 target_state_id, u8 mode);
void update_state_aware_variables(struct queue_entry *q, u8 dry_run);
int send_over_network();
void run_cleanup_script(void);
u64 get_cur_time(void);
u64 get_cur_time_us(void);
u32 UR(u32 limit);
void shuffle_ptrs(void** ptrs, u32 cnt);
void locate_diffs(u8* ptr1, u8* ptr2, u32 len, s32* first, s32* last);
u8* DI(u64 val);
u8* DMS(u64 val);
void read_bitmap(u8* fname);
u8 has_new_bits(u8* virgin_map);
u32 count_bits(u8* mem);
u32 count_bytes(u8* mem);
u32 count_non_255_bytes(u8* mem);
#if defined(WORD_SIZE_64)
void simplify_trace(u64* mem);
#endif
#if !defined(WORD_SIZE_64)
void simplify_trace(u32* mem);
#endif
void init_count_class16(void);
#if defined(WORD_SIZE_64)
void classify_counts(u64* mem);
#endif
#if !defined(WORD_SIZE_64)
void classify_counts(u32* mem);
#endif
void remove_shm(void);
void minimize_bits(u8* dst, u8* src);
void update_bitmap_score(struct queue_entry* q);
void cull_queue(void);
void setup_shm(void);
void move_process_to_netns();
void init_forkserver(char** argv);
u8 run_target(char** argv, u32 timeout);
u8 calibrate_case(char** argv, struct queue_entry* q, u8* use_mem,
                         u32 handicap, u8 from_queue);
void check_map_coverage(void);
void mark_as_det_done(struct queue_entry* q);
void mark_as_variable(struct queue_entry* q);
void mark_as_redundant(struct queue_entry* q, u8 state);
void add_to_queue(u8* fname, u32 len, u8 passed_det);
void destroy_queue(void);
void setup_post(void);
void read_testcases(void);
int compare_extras_len(const void* p1, const void* p2);
int compare_extras_use_d(const void* p1, const void* p2);
void load_extras_file(u8* fname, u32* min_len, u32* max_len,
                             u32 dict_level);
void load_extras(u8* dir);
u8 memcmp_nocase(u8* m1, u8* m2, u32 len);
void maybe_add_auto(u8* mem, u32 len);
void save_auto(void);
void load_auto(void);
void destroy_extras(void);
void write_to_testcase(void* mem, u32 len);
void perform_dry_run(char** argv);
void link_or_copy(u8* old_path, u8* new_path);
void pivot_inputs(void);
u8* describe_op(u8 hnb);
void write_crash_readme(void);
u8 save_if_interesting(char** argv, void* mem, u32 len, u8 fault);
u32 find_start_position(void);
void find_timeout(void);
u8 delete_files(u8* path, u8* prefix);
void nuke_resume_dir(void);
void maybe_delete_out_dir(void);
void setup_dirs_fds(void);
void setup_stdio_file(void);
u8 common_fuzz_stuff_orig(char** argv, u8* out_buf, u32 len);
void slave_sync_seed_handler(const mss_message_t* receive_msg, char **argv);
void cmss_process_messages(char **argv);
u8 common_fuzz_stuff(char** argv, u8* out_buf, u32 len);
u32 choose_block_len(u32 limit);
u32 calculate_score(struct queue_entry* q);
u8 could_be_bitflip(u32 xor_val);
u8 could_be_arith(u32 old_val, u32 new_val, u8 blen);
u8 could_be_interest(u32 old_val, u32 new_val, u8 blen, u8 check_le);
u8 fuzz_one(char** argv);
void bind_to_free_cpu(void);
double get_runnable_processes(void);
void handle_stop_sig(int sig);
void handle_skipreq(int sig);
void handle_timeout(int sig);
void check_crash_handling(void);
void check_cpu_governor(void);
void get_core_count(void);
void check_asan_opts(void);
void setup_signal_handlers(void);
void args_setup(void);
void slave_init(void);
void show_init_stats(void);
void check_binary(u8* fname);
void fix_up_banner(u8* name);
void usage(u8* argv0);
void detect_file_args(char** argv);
char** get_qemu_argv(u8* own_loc, char** argv, int argc);
void save_cmdline(u32 argc, char** argv);
int check_ep_capability(cap_value_t cap, const char *filename);
void write_stats_file(double coverage, double stability, double eps);
void show_stats(void);

void fuzz_parse_options(int, char **, u8 **);
void fuzz_alloc_report(void);
