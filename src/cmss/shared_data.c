#include "shared_data.h"

void shared_data_init(const int slave_cnt, shared_data_t* shada) {
  shada->sid = 0;
  shada->slave_count = slave_cnt;
  shada->ipc_failed = shada->stopping = 0;
  for (int i = 0; i < MAX_PROCESS_CNT; ++i) {
    __atomic_store_n(&shada->coverage_finalized[i], 0, __ATOMIC_RELAXED);
  }
  sem_init(&shada->sid_mtx, 1, 1);
  for (int i = 0; i < slave_cnt; ++i) {
    if (ring_buf_init(&shada->ring_bufs[i]) != IPC_OK) shared_data_fail(shada);
  }
  if (msg_queue_init(&shada->msg_que) != IPC_OK) shared_data_fail(shada);
  cvg_map_init(&shada->cvg_map);
}

void shared_data_fail(shared_data_t *shada) { __atomic_store_n(&shada->ipc_failed, 1, __ATOMIC_RELEASE); }
bool shared_data_failed(const shared_data_t *shada) { return __atomic_load_n(&shada->ipc_failed, __ATOMIC_ACQUIRE); }

void shared_data_dtor(const int slave_cnt, shared_data_t* shada) {
  sem_destroy(&shada->sid_mtx);
  for (int i = 0; i < slave_cnt; ++i) {
    ring_buf_dtor(&shada->ring_bufs[i]);
  }
  msg_queue_dtor(&shada->msg_que);
  cvg_map_dtor(&shada->cvg_map);
}

void shared_data_publish_finalized(shared_data_t *shada, int sid, pid_t pid) {
  __atomic_store_n(&shada->coverage_finalized[sid], pid, __ATOMIC_RELEASE);
}

pid_t shared_data_finalized_pid(const shared_data_t *shada, int sid) {
  return __atomic_load_n(&shada->coverage_finalized[sid], __ATOMIC_ACQUIRE);
}
