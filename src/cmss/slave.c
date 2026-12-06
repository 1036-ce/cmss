#include "slave.h"
#include "types.h"
#include "log.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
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

static uint8_t classify_claimed_word(uint64_t old_word, uint64_t cur_word) {
  uint8_t old_b[8], cur_b[8];
  memcpy(old_b, &old_word, sizeof(old_b));
  memcpy(cur_b, &cur_word, sizeof(cur_b));
  for (int b = 0; b < 8; ++b) {
    if (cur_b[b] && old_b[b] == 0xffu) return 2;
  }
  return 1;
}

uint8_t slave_claim_cvg_map(cvg_map_t *cvg_map, const uint8_t *trace_bits) {
  if (!cvg_map || !trace_bits) return 0;
  uint8_t ret = 0;
  for (int i = 0; i < (CVG_MAP_SIZE >> 3); ++i) {
    uint64_t cur;
    memcpy(&cur, trace_bits + (i << 3), sizeof(cur));
    if (unlikely(cur != 0)) {
      uint64_t vir = cvg_map_get64(cvg_map, i);
      if (unlikely((cur & vir) != 0)) {
        uint64_t old = cvg_map_fetch_and64(cvg_map, i, ~cur);
        if (unlikely((old & cur) != 0) && ret < 2) {
          ret = classify_claimed_word(old, cur);
        }
      }
    }
  }
  return ret;
}

static bool parse_instance_index(const char *env, int slave_count, int *out) {
  if (!env || env[0] < '0' || env[0] > '9') return false;
  for (const char *p = env; *p; ++p) {
    if (*p < '0' || *p > '9') return false;
  }
  errno = 0;
  char *end = NULL;
  long value = strtol(env, &end, 10);
  if (errno || !end || *end != '\0' || value < 0 || value >= slave_count || value >= MAX_PROCESS_CNT) {
    return false;
  }
  *out = (int)value;
  return true;
}

int get_sid(shared_data_t *shada) {
  if (!shada || shada->slave_count < 1 || shada->slave_count > MAX_PROCESS_CNT ||
      shada->header.instance_count != (uint32_t)shada->slave_count) {
    if (shada) shared_data_fail(shada);
    return -1;
  }
  const char *env = getenv(CMSS_INSTANCE_ENV);
  bool has_explicit = (env != NULL);
  int requested = -1;
  if (has_explicit && !parse_instance_index(env, shada->slave_count, &requested)) {
    log_error("slave: invalid %s='%s' (expected 0..%d)",
              CMSS_INSTANCE_ENV, env, shada->slave_count - 1);
    shared_data_fail(shada);
    return -1;
  }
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
  int sid = -1;
  pid_t self = getpid();
  if (has_explicit) {
    if (shada->slots[requested].owner_pid != 0) {
      log_error("slave: duplicate registration for sid=%d existing_pid=%ld current_pid=%ld",
                requested, (long)shada->slots[requested].owner_pid, (long)self);
    } else {
      shada->slots[requested].owner_pid = self;
      ++shada->sid;
      sid = requested;
    }
  } else {
    int candidate = 0;
    while (candidate < shada->slave_count && shada->slots[candidate].owner_pid != 0) {
      ++candidate;
    }
    if (candidate >= 0 && candidate < shada->slave_count) {
      shada->slots[candidate].owner_pid = self;
      if (candidate + 1 > shada->sid) shada->sid = candidate + 1;
      sid = candidate;
    } else {
      log_error("slave: no free instance slot available count=%d", shada->slave_count);
    }
  }
  if (sid >= 0 && sid < shada->slave_count) {
    __atomic_fetch_add(&shada->registered_instances, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&shada->metrics[sid].last_activity_ms, ipc_now_ms(), __ATOMIC_RELEASE);
  }
  if (sem_post(&shada->sid_mtx) || sid < 0 || sid >= shada->slave_count) {
    shared_data_fail(shada); return -1;
  }
  return sid;
}

ring_buffer_t *get_local_ring_buf(int sid, shared_data_t *shada) {
	return &shada->ring_bufs[sid];
}
