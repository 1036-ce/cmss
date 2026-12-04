#pragma once

#include <string>
#include <cstddef>
#include <unordered_map>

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

struct master_session {
  shared_data_t *shared;
  ipc_pending_t pending{};
  std::unordered_map<std::string, seed_info_t> seeds;
  uint64_t accepted[MAX_PROCESS_CNT]{}, busy_since = 0;
  uint64_t uplink_received = 0, seeds_received = 0, seeds_archived = 0;
  uint64_t seeds_deduped = 0, seeds_failed = 0, downlink_broadcasts = 0;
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
