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

typedef struct shared_data_t {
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
