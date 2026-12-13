#pragma once

#include <array>
#include <string>
#include <cstddef>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern "C" {
#include "args.h"
#include "cmss_config.h"
#include "log.h"
#include "message.h"
#include "msg_queue.h"
#include "shared_data.h"
#include "shm_info.h"
#include "seed_info.h"
#include "pending.h"
}

class process_supervisor;

//=================== master utils ====================

bool log_init();
int cmss_configured_log_level();
uint64_t cmss_summary_interval_ms();
bool parse_instance_count(const char *arg, int *out);
char *resolve_executable_path(const char *arg, std::string *error_out);
struct task_root_guard {
  int fd = -1;
  pid_t owner = 0;
  bool retain = false;
  bool acquire(int count);
  bool release();
  ~task_root_guard();
};

std::string get_sha512_str(const char *str, std::size_t len);

ipc_status_t master_sync_seed_handler(
    int slave_cnt, shared_data_t *shada,
    std::unordered_map<std::string, seed_info_t> &seed_pool,
    const mss_message_t &receive_msg, ipc_pending_t *pending = nullptr,
    bool *archived_new = nullptr);

ipc_status_t master_send_one(int sid, shared_data_t* shada, const mss_message_t *msg, int len);

ipc_status_t master_send_all(int slave_cnt, shared_data_t* shada, const mss_message_t *msg, int len);

ipc_status_t master_send_all_except(int slave_cnt, int sid, shared_data_t* shada, const mss_message_t *msg, int len);

ipc_status_t master_try_fetch(msg_queue_t* msg_que, mss_message_t* msg, int count = MAX_PROCESS_CNT);

struct cmss_global_seed_t {
  uint32_t id = 0;
  int origin_sid = 0;
  uint32_t flags = 0;
  uint32_t generating_state_id = 0;
  uint32_t unique_state_count = 0;
  uint32_t bitmap_size = 0;
  uint32_t exec_cksum = 0;
  uint32_t depth = 0;
  uint32_t handicap = 0;
  uint64_t exec_us = 0;
  bool is_initial_seed = false;
  bool favored = false;
  bool det_assigned = false;
  bool det_done = false;
  std::vector<uint8_t> bytes;
  std::vector<cmss_wire_region_t> regions;
  std::vector<uint32_t> state_ids;
  std::vector<uint8_t> trace_mini;
  std::string queue_path;
  std::string replayable_path;
};

struct cmss_state_info_t {
  uint32_t id = 0;
  uint64_t fuzzs = 0;
  uint64_t selected_times = 0;
  uint64_t paths = 0;
  uint64_t paths_discovered = 0;
  uint32_t score = 1;
  size_t selected_seed_index = 0;
};

struct master_session {
  shared_data_t *shared;
  ipc_pending_t pending{};
  std::unordered_map<std::string, seed_info_t> seeds;
  std::vector<cmss_global_seed_t> global_pool;
  std::unordered_set<std::string> global_pool_hashes;
  std::set<uint32_t> global_states;
  std::vector<uint32_t> state_order;
  std::unordered_map<uint32_t, std::vector<size_t>> state_seeds;
  std::unordered_map<uint32_t, cmss_state_info_t> state_info;
  std::unordered_map<uint32_t, size_t> rr_seed_cursor;
  std::unordered_map<uint32_t, std::unordered_set<uint32_t>> was_fuzzed_map;
  std::set<std::pair<uint32_t, uint32_t>> global_ipsm_edges;
  std::array<int32_t, CVG_MAP_SIZE> top_rated{};
  bool score_changed = false;
  uint32_t queued_favored = 0;
  uint32_t state_cycles = 0;
  int state_aware_mode = 1;
  int state_selection_algo = 3; /* 1=RANDOM, 2=ROUND_ROBIN, 3=FAVOR */
  int seed_selection_algo = 3;  /* 1=RANDOM, 2=ROUND_ROBIN, 3=FAVOR */
  int skip_deterministic = 1;
  int region_level_mutation = 1;
  uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
  size_t rr_state_cursor = 0;
  size_t non_state_cursor = 0;
  size_t state_aware_cycle_dispatches = 0;
  uint32_t global_queue_cycle = 1;
  uint64_t global_total_cal_us = 0;
  uint64_t global_total_cal_cycles = 0;
  uint64_t global_total_bitmap_size = 0;
  uint64_t global_total_bitmap_entries = 0;
  uint64_t accepted[MAX_PROCESS_CNT]{}, bootstrap_accepted = 0, busy_since = 0;
  uint64_t submit_accepted[MAX_PROCESS_CNT]{};
  uint64_t get_seed_accepted[MAX_PROCESS_CNT]{};
  uint64_t last_stats_seq[MAX_PROCESS_CNT]{};
  cmss_slot_ref_t last_task_ref[MAX_PROCESS_CNT]{};
  uint64_t uplink_received = 0, seeds_received = 0, seeds_archived = 0;
  uint64_t seeds_deduped = 0, seeds_failed = 0, downlink_broadcasts = 0;
  uint64_t seeds_state_archived = 0, seeds_state_deduped = 0, seeds_state_capped = 0;
  uint64_t seeds_partial_cal = 0;
  uint32_t max_state_seeds = CMSS_DEFAULT_MAX_STATE_SEEDS;
  uint64_t get_seed_requests = 0, seed_tasks_dispatched = 0;
  uint64_t get_seed_served[MAX_PROCESS_CNT]{};
  uint64_t submit_received[MAX_PROCESS_CNT]{};
  uint32_t uplink_slot_hwm = 0, downlink_slot_hwm = 0;
  uint64_t stats_reports_merged = 0;
  uint64_t master_proc_count = 0, master_proc_sum_ms = 0, master_proc_max_ms = 0;
  uint64_t uplink_delay_count = 0, uplink_delay_sum_ms = 0, uplink_delay_max_ms = 0;
  bool configured[MAX_PROCESS_CNT]{};
  explicit master_session(shared_data_t *shared);
  ~master_session();
  ipc_status_t start();
  ipc_status_t service(bool *did_work = nullptr);
  void log_metrics_summary(const process_supervisor &processes, bool final) const;
};

char* get_slave_path(int argc, char **argv);

char** gen_slave_argv(int argc, char **argv);

bool master_dir_init();

bool master_save_seed(int from, const char* orig_name, const char* content, std::size_t len,
                      seed_info_t *archived = nullptr);
