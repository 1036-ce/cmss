#include "slave.h"
#include "types.h"
#include "log.h"
#include <string.h>

ipc_status_t slave_try_fetch(ring_buffer_t *ring_buf, mss_message_t *msg) {
  int len;
  ipc_status_t status = ring_buf_try_get_msg(ring_buf, (char *)msg, sizeof(*msg), &len);
  return status == IPC_OK ? message_validate(msg, len, MAX_PROCESS_CNT) : status;
}
ipc_status_t slave_send(msg_queue_t *queue, const mss_message_t *msg, int len) {
  ipc_status_t status = message_validate(msg, len, MAX_PROCESS_CNT);
  return status == IPC_OK ? msg_queue_push_msg(queue, (const char *)msg, len) : status;
}

bool slave_update_cvg_map(cvg_map_t *cvg_map, const uint8_t *virgin_map) {
  bool ret = false;
  for (int i = 0; i < (CVG_MAP_SIZE >> 3); ++i) {
    /* The public byte-buffer interface does not require local alignment. */
    uint64_t local;
    memcpy(&local, virgin_map + i * sizeof(local), sizeof(local));
    if (unlikely(local != UINT64_MAX)) {
      uint64_t old = cvg_map_fetch_and64(cvg_map, i, local);
      if (unlikely((old & local) != old)) ret = true;
    }
  }
  return ret;
}

int get_sid(shared_data_t *shada) {
  uint64_t deadline = ipc_now_ms() + CMSS_CONFIG_TIMEOUT_MS;
  ipc_status_t status;
  while ((status = ipc_try_lock(&shada->sid_mtx)) == IPC_BUSY) {
    if (ipc_now_ms() >= deadline || shared_data_failed(shada) ||
        __atomic_load_n(&shada->stopping, __ATOMIC_ACQUIRE)) {
      shared_data_fail(shada); return -1;
    }
    usleep(1000);
  }
  if (status != IPC_OK) { shared_data_fail(shada); return -1; }
	int sid = shada->sid;
	++shada->sid;
  if (sem_post(&shada->sid_mtx) || sid < 0 || sid >= shada->slave_count) {
    shared_data_fail(shada); return -1;
  }
	return sid;
}

ring_buffer_t *get_local_ring_buf(int sid, shared_data_t *shada) {
	return &shada->ring_bufs[sid];
}
