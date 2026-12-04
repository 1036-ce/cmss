#include "cmss_client.h"
#include "log.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>

static ipc_status_t fail(cmss_client_t *c, ipc_status_t status) {
  c->failed = 1;
  if (c->shada) shared_data_fail(c->shada);
  log_error("slave %d IPC failed: %s", c->sid, ipc_status_name(status));
  return status;
}
static ipc_status_t config_ack(cmss_client_t *c) {
  mss_message_t msg = {.cmd = ARGS_ENSURE, .from = c->sid, .to = -1,
    .request_id = c->config_request};
  return ipc_pending_add(&c->pending, 0, &msg, HELLO, ipc_now_ms(), 0);
}
ipc_status_t cmss_client_connect(cmss_client_t *c) {
  const char *shared_name = cmss_shm_name();
  if (!shared_name || !shm_lookup(shared_name, sizeof(shared_data_t), &c->shm_info)) {
    log_error("CMSS client shared lookup failed: %s", strerror(errno)); return fail(c, IPC_ERROR);
  }
  shared_data_t *candidate = (shared_data_t *)c->shm_info.data;
  const char *task = getenv(CMSS_TASK_ENV);
  const char *error = task ? shared_data_error(candidate, c->shm_info.size, task, true) : "missing CMSS_TASK_ID";
  if (error) {
    log_error("CMSS client refuses shared object %s: %s; object unchanged", shared_name, error);
    shm_dtor(&c->shm_info); return fail(c, IPC_INVALID);
  }
  c->shada = candidate;
  c->sid = get_sid(c->shada);
  if (c->sid < 0) return fail(c, IPC_TIMEOUT);
  char name[64]; snprintf(name, sizeof(name), "slave%d.log", c->sid);
  int fd = open(name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0666);
  FILE *fp = fd < 0 ? NULL : fdopen(fd, "w");
  if (!fp && fd >= 0) close(fd);
  if (!fp) return fail(c, IPC_ERROR);
  log_set_level(LOG_ERROR); log_add_fp(fp, LOG_TRACE);
  c->ring_buf = get_local_ring_buf(c->sid, c->shada);
  c->msg_que = &c->shada->msg_que; c->cvg_map = &c->shada->cvg_map;
  ipc_pending_init(&c->pending, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);
  uint64_t deadline = ipc_now_ms() + CMSS_CONFIG_TIMEOUT_MS;
  mss_message_t msg;
  for (;;) {
    if (shared_data_failed(c->shada)) return fail(c, IPC_ERROR);
    if (__atomic_load_n(&c->shada->stopping, __ATOMIC_ACQUIRE)) return IPC_STOPPED;
    ipc_status_t status = slave_try_fetch(c->ring_buf, &msg);
    if (status == IPC_OK) {
      if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK ||
          msg.cmd != ARGS || msg.to != c->sid) return fail(c, IPC_INVALID);
      c->config_request = msg.request_id; memcpy(&c->args, msg.data, sizeof(c->args));
      status = config_ack(c);
      if (status != IPC_OK) return fail(c, status);
      break;
    }
    if (status != IPC_EMPTY && status != IPC_BUSY) return fail(c, status);
    if (ipc_now_ms() >= deadline) return fail(c, IPC_TIMEOUT);
    usleep(1000);
  }
  /* The configuration confirmation must reach the uplink before setup. */
  while (c->pending.bytes) {
    ipc_status_t status = ipc_pending_pump(&c->pending, c->shada, true, ipc_now_ms());
    if (status != IPC_OK) return fail(c, status);
    if (shared_data_failed(c->shada)) return fail(c, IPC_ERROR);
    if (__atomic_load_n(&c->shada->stopping, __ATOMIC_ACQUIRE)) return IPC_STOPPED;
    if (c->pending.bytes) usleep(1000);
  }
  log_info("slave %d send ARGS_ENSURE request=%llu", c->sid, (unsigned long long)c->config_request);
  return IPC_OK;
}
ipc_status_t cmss_client_try_fetch(cmss_client_t *c, mss_message_t *msg) {
  if (c->failed || shared_data_failed(c->shada)) return fail(c, IPC_ERROR);
  /* Read confirmations before applying their timeout, even after a long run. */
  for (unsigned i = 0; i < 64; ++i) {
    ipc_status_t status = slave_try_fetch(c->ring_buf, msg);
    if (status == IPC_BUSY) {
      if (!c->busy_since) c->busy_since = ipc_now_ms();
      if (ipc_now_ms() - c->busy_since >= CMSS_REQUEST_TIMEOUT_MS) {
        log_error("slave %d downlink lock timeout", c->sid); return fail(c, IPC_TIMEOUT);
      }
      break;
    }
    c->busy_since = 0;
    if (status == IPC_EMPTY) break;
    if (status != IPC_OK || message_validate(msg, message_real_length(msg), c->shada->slave_count) != IPC_OK ||
        msg->from != -1 || (msg->to != c->sid && msg->to != -2)) return fail(c, IPC_INVALID);
    if (msg->cmd == SEED_ENSURE) {
      if (msg->request_id > c->next_request) return fail(c, IPC_INVALID);
      ipc_pending_ack(&c->pending, 0, SEED_ENSURE, msg->request_id);
    } else if (msg->cmd == ARGS && msg->request_id == c->config_request) {
      status = config_ack(c); if (status != IPC_OK) return fail(c, status);
    } else if (msg->cmd == SYNC_SEED) {
      status = ipc_pending_pump(&c->pending, c->shada, true, ipc_now_ms());
      return status == IPC_OK ? IPC_OK : fail(c, status);
    } else return fail(c, IPC_INVALID);
  }
  ipc_status_t status = ipc_pending_pump(&c->pending, c->shada, true, ipc_now_ms());
  return status == IPC_OK ? IPC_EMPTY : fail(c, status);
}
bool cmss_client_register_endpoint(cmss_client_t *c, uint8_t protocol, const char *host,
                                   uint16_t port, uint16_t source_port) {
  if (!c || !c->shada) return false;
  if (!shared_data_register_endpoint(c->shada, c->sid, protocol, host, port, source_port)) {
    fail(c, IPC_INVALID);
    return false;
  }
  log_info("slave %d registered endpoint proto=%u host=%s port=%u source_port=%u",
           c->sid, (unsigned)protocol, host, (unsigned)port, (unsigned)source_port);
  return true;
}
bool cmss_client_update_coverage(cmss_client_t *c, const uint8_t *bits) {
  return slave_update_cvg_map(c->cvg_map, bits);
}
ipc_status_t cmss_client_send_seed(cmss_client_t *c, const seed_info_t *seed) {
  if (c->next_request == UINT64_MAX) return fail(c, IPC_INVALID);
  mss_message_t msg = {.cmd = SYNC_SEED, .from = c->sid, .to = -1,
    .len = sizeof(*seed), .request_id = ++c->next_request};
  memcpy(msg.data, seed, sizeof(*seed));
  if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK) return fail(c, IPC_INVALID);
  ipc_status_t status = ipc_pending_add(&c->pending, 0, &msg, SEED_ENSURE, ipc_now_ms(), 0);
  if (status == IPC_OK) status = ipc_pending_pump(&c->pending, c->shada, true, ipc_now_ms());
  return status == IPC_OK ? status : fail(c, status);
}
ipc_status_t cmss_client_finish(cmss_client_t *c) {
  while (c->pending.bytes && !c->failed && !shared_data_failed(c->shada)) {
    mss_message_t msg;
    ipc_status_t status = cmss_client_try_fetch(c, &msg);
    if (status != IPC_OK && status != IPC_EMPTY) break;
    if (status == IPC_OK) log_info("slave %d cancel queued import during stop", c->sid);
    if (c->pending.bytes) usleep(1000);
  }
  ipc_pending_clear(&c->pending);
  return c->failed || shared_data_failed(c->shada) ? IPC_ERROR : IPC_OK;
}
void cmss_client_finalize_coverage(cmss_client_t *c, const uint8_t *bits) {
  slave_update_cvg_map(c->cvg_map, bits);
  shared_data_publish_finalized(c->shada, c->sid, getpid());
}
