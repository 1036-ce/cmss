#pragma once

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <limits.h>

#include "ring_buffer.h"
#include "msg_queue.h"
#include "cvg_map.h"

#define CMSS_SHARED_MAGIC UINT64_C(0x434d53535441534b)
#define CMSS_SHARED_VERSION 1u
typedef struct {
  uint64_t magic, total_size;
  uint32_t version, header_size, ready;
  pid_t creator;
  uint64_t root_device, root_inode;
  char task_id[33];
} shared_header_t;

typedef struct shared_data_t {
  shared_header_t header;
  int sid;
  int slave_count, ipc_failed, stopping;
  sem_t sid_mtx;
  ring_buffer_t ring_bufs[MAX_PROCESS_CNT];
  msg_queue_t msg_que;
  cvg_map_t cvg_map;
  pid_t coverage_finalized[MAX_PROCESS_CNT];
} shared_data_t;

void shared_data_init(const int slave_cnt, shared_data_t* shada);

void shared_data_dtor(const int slave_cnt, shared_data_t* shada);

/* Publication follows the final merge; readers acquire before inspecting it. */
void shared_data_publish_finalized(shared_data_t *shada, int sid, pid_t pid);
pid_t shared_data_finalized_pid(const shared_data_t *shada, int sid);
void shared_data_fail(shared_data_t *shada);
bool shared_data_failed(const shared_data_t *shada);
/* NULL means valid; no queue or semaphore is touched by this check. */
const char *shared_data_error(const shared_data_t *s, size_t mapped_size,
                              const char *expected_task, bool check_cwd);
