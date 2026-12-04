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

//=================== master utils ====================

bool log_init();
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
    const mss_message_t &receive_msg, ipc_pending_t *pending = nullptr);

ipc_status_t master_send_one(int sid, shared_data_t* shada, const mss_message_t *msg, int len);

ipc_status_t master_send_all(int slave_cnt, shared_data_t* shada, const mss_message_t *msg, int len);

ipc_status_t master_send_all_except(int slave_cnt, int sid, shared_data_t* shada, const mss_message_t *msg, int len);

ipc_status_t master_try_fetch(msg_queue_t* msg_que, mss_message_t* msg, int count = MAX_PROCESS_CNT);

struct master_session {
  shared_data_t *shared;
  ipc_pending_t pending{};
  std::unordered_map<std::string, seed_info_t> seeds;
  uint64_t accepted[MAX_PROCESS_CNT]{}, busy_since = 0;
  bool configured[MAX_PROCESS_CNT]{};
  explicit master_session(shared_data_t *shared);
  ~master_session();
  ipc_status_t start();
  ipc_status_t service();
};

char* get_slave_path(int argc, char **argv);

char** gen_slave_argv(int argc, char **argv);

bool master_dir_init();

bool master_save_seed(int from, const char* orig_name, const char* content, std::size_t len,
                      seed_info_t *archived = nullptr);
