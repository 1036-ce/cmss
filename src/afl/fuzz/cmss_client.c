#include "cmss_client.h"
#include "log.h"
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <errno.h>

static int client_configured_log_level(void) {
  const char *verbose = getenv(CMSS_VERBOSE_LOG_ENV);
  if (verbose && strcmp(verbose, "1") == 0) return LOG_TRACE;
  const char *level = getenv(CMSS_LOG_LEVEL_ENV);
  if (!level || !level[0]) return LOG_INFO;
  if (!strcasecmp(level, "trace")) return LOG_TRACE;
  if (!strcasecmp(level, "debug")) return LOG_DEBUG;
  if (!strcasecmp(level, "info")) return LOG_INFO;
  if (!strcasecmp(level, "warn") || !strcasecmp(level, "warning")) return LOG_WARN;
  if (!strcasecmp(level, "error")) return LOG_ERROR;
  return LOG_INFO;
}

static bool client_metrics_ready(const cmss_client_t *c) {
  return c && c->shada && c->sid >= 0 && c->sid < c->shada->slave_count &&
         c->sid < MAX_PROCESS_CNT;
}

static void record_latency_sample(uint64_t *count, uint64_t *sum_ms, uint64_t *max_ms, uint64_t delta) {
  __atomic_fetch_add(count, 1u, __ATOMIC_RELAXED);
  __atomic_fetch_add(sum_ms, delta, __ATOMIC_RELAXED);
  uint64_t prev = __atomic_load_n(max_ms, __ATOMIC_RELAXED);
  while (delta > prev &&
         !__atomic_compare_exchange_n(max_ms, &prev, delta, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

void cmss_client_sync_metrics(cmss_client_t *c) {
  if (!client_metrics_ready(c)) return;
  cmss_instance_metrics_t *m = &c->shada->metrics[c->sid];
  __atomic_store_n(&m->msg_sent, c->pending.msgs_sent, __ATOMIC_RELEASE);
  __atomic_store_n(&m->msg_retries, c->pending.retries, __ATOMIC_RELEASE);
  __atomic_store_n(&m->pending_ack_count, c->pending.pending_ack_count, __ATOMIC_RELEASE);
  __atomic_store_n(&m->pending_bytes_hwm, c->pending.bytes_high_water, __ATOMIC_RELEASE);
  __atomic_store_n(&m->gen_enq_count, c->pending.gen_enq_count, __ATOMIC_RELEASE);
  __atomic_store_n(&m->gen_enq_sum_ms, c->pending.gen_enq_sum_ms, __ATOMIC_RELEASE);
  __atomic_store_n(&m->gen_enq_max_ms, c->pending.gen_enq_max_ms, __ATOMIC_RELEASE);
  __atomic_store_n(&m->last_activity_ms, ipc_now_ms(), __ATOMIC_RELEASE);
}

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
  if (!shared_name || !shm_lookup_shared(shared_name, &c->shm_info)) {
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
  log_set_level(LOG_ERROR); log_add_fp(fp, client_configured_log_level());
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
static ipc_status_t receive_downlink(cmss_client_t *c) {
  if (c->failed || shared_data_failed(c->shada)) return fail(c, IPC_ERROR);
  mss_message_t incoming;
  mss_message_t *msg = &incoming;
  /* A ring contains at most this many minimum-sized frames. Scanning that
     bounded prefix reaches every ACK already queued on entry, even if new
     producers keep filling the ring. Defer imports in the same 4MiB budget. */
  const unsigned scan_limit = RING_BUF_SIZE / (sizeof(int) + offsetof(mss_message_t, data));
  bool busy = false;
  for (unsigned i = 0; i < scan_limit; ++i) {
    ipc_status_t status = slave_try_fetch(c->ring_buf, msg);
    if (status == IPC_BUSY) {
      busy = true;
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
    } else if (msg->cmd == BOOTSTRAP_ACK) {
      if (msg->request_id > c->next_bootstrap_request) return fail(c, IPC_INVALID);
      c->config_confirmed = 1;
      ipc_pending_ack(&c->pending, 0, BOOTSTRAP_ACK, msg->request_id);
    } else if (msg->cmd == SUBMIT_ACK) {
      if (msg->request_id > c->next_submit_request) return fail(c, IPC_INVALID);
      c->config_confirmed = 1;
      ipc_pending_ack(&c->pending, 0, SUBMIT_ACK, msg->request_id);
    } else if (msg->cmd == SEED_TASK) {
      if (msg->request_id > c->next_get_seed_request) return fail(c, IPC_INVALID);
      c->config_confirmed = 1;
      ipc_pending_ack(&c->pending, 0, SEED_TASK, msg->request_id);
      if (client_metrics_ready(c)) {
        __atomic_fetch_add(&c->shada->metrics[c->sid].msg_received, 1u, __ATOMIC_RELEASE);
      }
      status = ipc_pending_defer(&c->pending, msg);
      if (status != IPC_OK) return fail(c, status);
    } else if (msg->cmd == ARGS && msg->request_id == c->config_request) {
      if (c->config_confirmed || shared_data_bootstrap_state(c->shada) == CMSS_BOOTSTRAP_READY) {
        c->config_confirmed = 1;
      } else {
        status = config_ack(c); if (status != IPC_OK) return fail(c, status);
      }
    } else if (msg->cmd == SYNC_SEED) {
      if (client_metrics_ready(c)) {
        __atomic_fetch_add(&c->shada->metrics[c->sid].msg_received, 1u, __ATOMIC_RELEASE);
      }
      status = ipc_pending_defer(&c->pending, msg);
      if (status != IPC_OK) return fail(c, status);
    } else return fail(c, IPC_INVALID);
  }
  return busy ? IPC_BUSY : IPC_OK;
}
ipc_status_t cmss_client_try_fetch(cmss_client_t *c, mss_message_t *msg) {
  ipc_status_t received = receive_downlink(c);
  if (received != IPC_OK && received != IPC_BUSY) return received;
  /* When the ring lock is busy we cannot yet inspect arrived ACKs. Its own
     bounded lock deadline applies; resume request deadlines after inspection. */
  ipc_status_t status = received == IPC_BUSY ? IPC_OK : ipc_pending_pump(&c->pending, c->shada, true, ipc_now_ms());
  cmss_client_sync_metrics(c);
  if (status != IPC_OK) return fail(c, status);
  return ipc_pending_take_deferred(&c->pending, msg);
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
uint8_t cmss_client_has_new_bits(const cmss_client_t *c, const uint8_t *trace_bits) {
  if (!c || !c->cvg_map) return 0;
  return cvg_map_has_new_bits(c->cvg_map, trace_bits);
}
uint8_t cmss_client_claim_coverage(cmss_client_t *c, const uint8_t *trace_bits) {
  if (!c || !c->cvg_map) return 0;
  return slave_claim_cvg_map(c->cvg_map, trace_bits);
}
ipc_status_t cmss_client_send_seed_at(cmss_client_t *c, const seed_info_t *seed, uint64_t created_ms) {
  ipc_status_t received = receive_downlink(c);
  if (received != IPC_OK && received != IPC_BUSY) return received;
  if (c->next_request == UINT64_MAX) return fail(c, IPC_INVALID);
  uint64_t now = ipc_now_ms();
  uint64_t origin_ms = created_ms ? created_ms : now;
  mss_message_t msg = {.cmd = SYNC_SEED, .from = c->sid, .to = -1,
    .len = sizeof(*seed), .request_id = ++c->next_request,
    .created_ms = origin_ms, .origin_sid = c->sid};
  memcpy(msg.data, seed, sizeof(*seed));
  if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK) return fail(c, IPC_INVALID);
  ipc_status_t status = ipc_pending_add(&c->pending, 0, &msg, SEED_ENSURE, now, 0);
  if (status == IPC_OK && received != IPC_BUSY) status = ipc_pending_pump(&c->pending, c->shada, true, now);
  if (status == IPC_OK && client_metrics_ready(c)) {
    cmss_client_sync_metrics(c);
    log_debug("slave %d: pending SYNC_SEED request=%llu",
              c->sid, (unsigned long long)msg.request_id);
  }
  return status == IPC_OK ? status : fail(c, status);
}
ipc_status_t cmss_client_send_seed(cmss_client_t *c, const seed_info_t *seed) {
  return cmss_client_send_seed_at(c, seed, ipc_now_ms());
}
static ipc_status_t send_slot_seed(cmss_client_t *c, cmd_t cmd, cmd_t ack_cmd,
                                   uint64_t *req_counter,
                                   const cmss_seed_payload_hdr_t *hdr,
                                   const uint8_t *seed_bytes,
                                   const cmss_wire_region_t *regions,
                                   const uint32_t *state_ids) {
  if (!c || !c->shada || !hdr || !seed_bytes || !regions) {
    return c ? fail(c, IPC_INVALID) : IPC_INVALID;
  }
  if (hdr->total_state_entries && !state_ids) return fail(c, IPC_INVALID);
  if (c->pending.pending_ack_count > 0) return fail(c, IPC_BUSY);
  size_t total = 0;
  if (!cmss_seed_payload_total_bytes(hdr->seed_len, hdr->region_count, hdr->total_state_entries, &total)) {
    return fail(c, IPC_INVALID);
  }
  size_t cap = 0;
  uint8_t *slot = shared_data_uplink_slot(c->shada, c->sid, &cap);
  if (!slot || total > cap) return fail(c, IPC_INVALID);
  size_t off = 0;
  memcpy(slot + off, hdr, sizeof(*hdr));
  off += sizeof(*hdr);
  memcpy(slot + off, seed_bytes, hdr->seed_len);
  off += hdr->seed_len;
  size_t reg_bytes = (size_t)hdr->region_count * sizeof(cmss_wire_region_t);
  memcpy(slot + off, regions, reg_bytes);
  off += reg_bytes;
  if (hdr->total_state_entries) {
    size_t st_bytes = (size_t)hdr->total_state_entries * sizeof(uint32_t);
    memcpy(slot + off, state_ids, st_bytes);
    off += st_bytes;
  }
  __atomic_thread_fence(__ATOMIC_RELEASE);
  if (*req_counter == UINT64_MAX) return fail(c, IPC_INVALID);
  uint64_t now = ipc_now_ms();
  cmss_slot_ref_t ref = {.payload_len = (uint32_t)total, .reserved = 0};
  mss_message_t msg = {.cmd = cmd, .from = c->sid, .to = -1,
                       .len = (int)sizeof(ref), .request_id = ++(*req_counter),
                       .created_ms = now, .origin_sid = c->sid};
  memcpy(msg.data, &ref, sizeof(ref));
  if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK) {
    return fail(c, IPC_INVALID);
  }
  ipc_status_t status = ipc_pending_add(&c->pending, 0, &msg, ack_cmd, now, 0);
  if (status == IPC_OK) status = ipc_pending_pump(&c->pending, c->shada, true, now);
  return status == IPC_OK ? IPC_OK : fail(c, status);
}

ipc_status_t cmss_client_send_bootstrap_seed(cmss_client_t *c, const cmss_seed_payload_hdr_t *hdr,
                                             const uint8_t *seed_bytes,
                                             const cmss_wire_region_t *regions,
                                             const uint32_t *state_ids) {
  if (!c || c->sid != 0) return c ? fail(c, IPC_INVALID) : IPC_INVALID;
  return send_slot_seed(c, BOOTSTRAP_SEED, BOOTSTRAP_ACK, &c->next_bootstrap_request,
                        hdr, seed_bytes, regions, state_ids);
}

ipc_status_t cmss_client_submit_seed(cmss_client_t *c, const cmss_seed_payload_hdr_t *hdr,
                                     const uint8_t *seed_bytes,
                                     const cmss_wire_region_t *regions,
                                     const uint32_t *state_ids) {
  return send_slot_seed(c, SUBMIT_SEED, SUBMIT_ACK, &c->next_submit_request,
                        hdr, seed_bytes, regions, state_ids);
}

ipc_status_t cmss_client_wait_submit_ack(cmss_client_t *c, volatile uint8_t *stop_flag) {
  return cmss_client_wait_bootstrap_ack(c, stop_flag);
}

void cmss_seed_task_free(cmss_seed_task_t *task) {
  if (!task) return;
  free(task->bytes);
  free(task->regions);
  free(task->donor_regions);
  free(task->splice_donors);
  free(task->donor_blob);
  memset(task, 0, sizeof(*task));
}

ipc_status_t cmss_client_report_stats(cmss_client_t *c, const cmss_get_seed_req_t *req) {
  if (!c || !c->shada || !req) return IPC_INVALID;
  if (c->failed || shared_data_failed(c->shada)) return IPC_ERROR;
  if (!req->prev_has_seed && req->state_delta_count == 0) return IPC_OK;
  uint64_t now = ipc_now_ms();
  uint64_t req_id = c->next_get_seed_request < UINT64_MAX ? (c->next_get_seed_request + 1) : 1;
  mss_message_t msg = {.cmd = REPORT_STATS, .from = c->sid, .to = -1,
                       .len = (int)sizeof(*req), .request_id = req_id,
                       .created_ms = now, .origin_sid = c->sid};
  memcpy(msg.data, req, sizeof(*req));
  if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK) {
    return IPC_INVALID;
  }
  return slave_send(c->msg_que, &msg, message_real_length(&msg));
}

ipc_status_t cmss_client_get_seed(cmss_client_t *c, const cmss_get_seed_req_t *req,
                                  cmss_seed_task_t *task_out, volatile uint8_t *stop_flag) {
  if (!c || !c->shada || !task_out) return c ? fail(c, IPC_INVALID) : IPC_INVALID;
  memset(task_out, 0, sizeof(*task_out));
  if (c->pending.pending_ack_count > 0) return fail(c, IPC_BUSY);
  if (c->next_get_seed_request == UINT64_MAX) return fail(c, IPC_INVALID);
  cmss_get_seed_req_t body;
  if (req) body = *req;
  else memset(&body, 0, sizeof(body));
  uint64_t now = ipc_now_ms();
  uint64_t expected_id = ++c->next_get_seed_request;
  mss_message_t msg = {.cmd = GET_SEED, .from = c->sid, .to = -1,
                       .len = (int)sizeof(body), .request_id = expected_id,
                       .created_ms = now, .origin_sid = c->sid};
  memcpy(msg.data, &body, sizeof(body));
  if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK) {
    return fail(c, IPC_INVALID);
  }
  ipc_status_t status = ipc_pending_add(&c->pending, 0, &msg, SEED_TASK, now, 0);
  if (status == IPC_OK) status = ipc_pending_pump(&c->pending, c->shada, true, now);
  if (status != IPC_OK) return fail(c, status);

  for (;;) {
    if (c->failed || shared_data_failed(c->shada)) return fail(c, IPC_ERROR);
    if ((stop_flag && *stop_flag) || __atomic_load_n(&c->shada->stopping, __ATOMIC_ACQUIRE)) {
      return IPC_STOPPED;
    }
    mss_message_t resp;
    status = cmss_client_try_fetch(c, &resp);
    if (status == IPC_OK) {
      if (resp.cmd != SEED_TASK || resp.request_id != expected_id) {
        continue;
      }
      cmss_slot_ref_t ref;
      memcpy(&ref, resp.data, sizeof(ref));
      size_t cap = 0;
      uint8_t *slot = shared_data_downlink_slot(c->shada, c->sid, &cap);
      if (!slot || ref.payload_len < sizeof(cmss_seed_task_hdr_t) || ref.payload_len > cap) {
        return fail(c, IPC_INVALID);
      }
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      cmss_seed_task_hdr_t hdr;
      memcpy(&hdr, slot, sizeof(hdr));
      size_t expected_len = 0;
      if (hdr.magic != CMSS_SEED_TASK_MAGIC ||
          !cmss_seed_task_bundle_bytes(hdr.seed_len, hdr.region_count,
                                       hdr.donor_region_count, hdr.splice_donor_count,
                                       hdr.donor_blob_bytes, &expected_len) ||
          expected_len != ref.payload_len ||
          hdr.m2_start_region_id >= hdr.region_count ||
          hdr.m2_region_count == 0 ||
          hdr.m2_region_count > hdr.region_count - hdr.m2_start_region_id) {
        return fail(c, IPC_INVALID);
      }
      uint8_t *bytes = (uint8_t *)malloc(hdr.seed_len);
      cmss_wire_region_t *regs = (cmss_wire_region_t *)malloc((size_t)hdr.region_count * sizeof(*regs));
      cmss_donor_slice_t *dr = hdr.donor_region_count
                                   ? (cmss_donor_slice_t *)malloc((size_t)hdr.donor_region_count * sizeof(*dr))
                                   : NULL;
      cmss_donor_slice_t *sp = hdr.splice_donor_count
                                   ? (cmss_donor_slice_t *)malloc((size_t)hdr.splice_donor_count * sizeof(*sp))
                                   : NULL;
      uint8_t *blob = hdr.donor_blob_bytes ? (uint8_t *)malloc(hdr.donor_blob_bytes) : NULL;
      if (!bytes || !regs ||
          (hdr.donor_region_count && !dr) ||
          (hdr.splice_donor_count && !sp) ||
          (hdr.donor_blob_bytes && !blob)) {
        free(bytes); free(regs); free(dr); free(sp); free(blob);
        return fail(c, IPC_ERROR);
      }
      size_t off = sizeof(hdr);
      memcpy(bytes, slot + off, hdr.seed_len);
      off += hdr.seed_len;
      size_t reg_bytes = (size_t)hdr.region_count * sizeof(*regs);
      memcpy(regs, slot + off, reg_bytes);
      off += reg_bytes;
      if (hdr.donor_region_count) {
        size_t dr_bytes = (size_t)hdr.donor_region_count * sizeof(*dr);
        memcpy(dr, slot + off, dr_bytes);
        off += dr_bytes;
      }
      if (hdr.splice_donor_count) {
        size_t sp_bytes = (size_t)hdr.splice_donor_count * sizeof(*sp);
        memcpy(sp, slot + off, sp_bytes);
        off += sp_bytes;
      }
      if (hdr.donor_blob_bytes) {
        memcpy(blob, slot + off, hdr.donor_blob_bytes);
        off += hdr.donor_blob_bytes;
      }
      bool valid = true;
      for (uint32_t i = 0; i < hdr.region_count && valid; ++i) {
        if (regs[i].start_byte < 0 || regs[i].end_byte < regs[i].start_byte ||
            (uint32_t)regs[i].end_byte >= hdr.seed_len) {
          valid = false;
        }
      }
      for (uint32_t i = 0; i < hdr.donor_region_count && valid; ++i) {
        if (dr[i].len == 0 || dr[i].len > CMSS_MAX_DONOR_REGION_BYTES ||
            dr[i].offset > hdr.donor_blob_bytes ||
            dr[i].len > hdr.donor_blob_bytes - dr[i].offset) {
          valid = false;
        }
      }
      for (uint32_t i = 0; i < hdr.splice_donor_count && valid; ++i) {
        if (sp[i].len < 2 || sp[i].len > CMSS_MAX_SPLICE_DONOR_BYTES ||
            sp[i].offset > hdr.donor_blob_bytes ||
            sp[i].len > hdr.donor_blob_bytes - sp[i].offset) {
          valid = false;
        }
      }
      if (!valid) {
        free(bytes); free(regs); free(dr); free(sp); free(blob);
        return fail(c, IPC_INVALID);
      }
      task_out->hdr = hdr;
      task_out->bytes = bytes;
      task_out->regions = regs;
      task_out->donor_regions = dr;
      task_out->splice_donors = sp;
      task_out->donor_blob = blob;
      /* Drain any remaining unsent one-way control frames before entering
         fuzz_one(), so transient msg_que contention cannot age out a queued
         frame during a long fuzzing round. */
      while (c->pending.head[0] && c->pending.pending_ack_count == 0) {
        if (c->failed || shared_data_failed(c->shada)) {
          cmss_seed_task_free(task_out);
          return fail(c, IPC_ERROR);
        }
        if ((stop_flag && *stop_flag) || __atomic_load_n(&c->shada->stopping, __ATOMIC_ACQUIRE)) {
          cmss_seed_task_free(task_out);
          return IPC_STOPPED;
        }
        ipc_status_t drain = ipc_pending_pump(&c->pending, c->shada, true, ipc_now_ms());
        cmss_client_sync_metrics(c);
        if (drain != IPC_OK) {
          cmss_seed_task_free(task_out);
          return fail(c, drain);
        }
        if (c->pending.head[0]) usleep(500);
      }
      return IPC_OK;
    }
    if (status != IPC_EMPTY) return status;
    usleep(500);
  }
}
ipc_status_t cmss_client_send_bootstrap_done(cmss_client_t *c, uint32_t initial_seed_count,
                                             uint32_t state_aware, uint32_t state_count) {
  if (!c || !c->shada || c->sid != 0) return c ? fail(c, IPC_INVALID) : IPC_INVALID;
  if (c->pending.pending_ack_count > 0) return fail(c, IPC_BUSY);
  if (c->next_bootstrap_request == UINT64_MAX) return fail(c, IPC_INVALID);
  uint64_t now = ipc_now_ms();
  cmss_bootstrap_done_t done = {.initial_seed_count = initial_seed_count,
                                .state_aware = state_aware,
                                .state_count = state_count};
  mss_message_t msg = {.cmd = BOOTSTRAP_DONE, .from = c->sid, .to = -1,
                       .len = (int)sizeof(done), .request_id = ++c->next_bootstrap_request,
                       .created_ms = now, .origin_sid = c->sid};
  memcpy(msg.data, &done, sizeof(done));
  if (message_validate(&msg, message_real_length(&msg), c->shada->slave_count) != IPC_OK) {
    return fail(c, IPC_INVALID);
  }
  ipc_status_t status = ipc_pending_add(&c->pending, 0, &msg, BOOTSTRAP_ACK, now, 0);
  if (status == IPC_OK) status = ipc_pending_pump(&c->pending, c->shada, true, now);
  return status == IPC_OK ? IPC_OK : fail(c, status);
}
ipc_status_t cmss_client_wait_bootstrap_ack(cmss_client_t *c, volatile uint8_t *stop_flag) {
  if (!c || !c->shada) return IPC_ERROR;
  while (c->pending.bytes) {
    if (c->failed || shared_data_failed(c->shada)) return fail(c, IPC_ERROR);
    if ((stop_flag && *stop_flag) || __atomic_load_n(&c->shada->stopping, __ATOMIC_ACQUIRE)) {
      return IPC_STOPPED;
    }
    mss_message_t msg;
    ipc_status_t status = cmss_client_try_fetch(c, &msg);
    if (status != IPC_OK && status != IPC_EMPTY) return status;
    if (c->pending.bytes) usleep(1000);
  }
  return IPC_OK;
}
ipc_status_t cmss_client_wait_bootstrap_ready(cmss_client_t *c, volatile uint8_t *stop_flag) {
  if (!c || !c->shada) return IPC_ERROR;
  uint64_t deadline = ipc_now_ms() + CMSS_CONFIG_TIMEOUT_MS * 3u;
  for (;;) {
    uint32_t state = shared_data_bootstrap_state(c->shada);
    if (state == CMSS_BOOTSTRAP_READY) return IPC_OK;
    if (state == CMSS_BOOTSTRAP_FAILED || c->failed || shared_data_failed(c->shada)) {
      return fail(c, IPC_ERROR);
    }
    if ((stop_flag && *stop_flag) || __atomic_load_n(&c->shada->stopping, __ATOMIC_ACQUIRE)) {
      return IPC_STOPPED;
    }
    if (ipc_now_ms() >= deadline) return fail(c, IPC_TIMEOUT);
    usleep(1000);
  }
}
void cmss_client_record_exec(cmss_client_t *c, uint64_t total_execs) {
  if (!client_metrics_ready(c)) return;
  cmss_instance_metrics_t *m = &c->shada->metrics[c->sid];
  __atomic_store_n(&m->execs_done, total_execs, __ATOMIC_RELEASE);
  __atomic_store_n(&m->last_activity_ms, ipc_now_ms(), __ATOMIC_RELEASE);
}
void cmss_client_record_discovery(cmss_client_t *c, uint64_t count) {
  if (!client_metrics_ready(c) || !count) return;
  cmss_instance_metrics_t *m = &c->shada->metrics[c->sid];
  __atomic_fetch_add(&m->seeds_discovered, count, __ATOMIC_RELEASE);
  __atomic_store_n(&m->last_activity_ms, ipc_now_ms(), __ATOMIC_RELEASE);
}
void cmss_client_record_import(cmss_client_t *c, const mss_message_t *msg, uint8_t accepted, uint64_t done_ms) {
  if (!client_metrics_ready(c)) return;
  cmss_instance_metrics_t *m = &c->shada->metrics[c->sid];
  if (accepted) {
    __atomic_fetch_add(&m->seeds_imported, 1u, __ATOMIC_RELEASE);
  } else {
    __atomic_fetch_add(&m->seeds_import_no_cov, 1u, __ATOMIC_RELEASE);
  }
  uint64_t finish = done_ms ? done_ms : ipc_now_ms();
  if (msg && msg->master_done_ms && finish >= msg->master_done_ms) {
    record_latency_sample(&m->recv_imp_count, &m->recv_imp_sum_ms, &m->recv_imp_max_ms,
                          finish - msg->master_done_ms);
  }
  if (msg && msg->created_ms && finish >= msg->created_ms) {
    record_latency_sample(&m->e2e_count, &m->e2e_sum_ms, &m->e2e_max_ms,
                          finish - msg->created_ms);
  }
  __atomic_store_n(&m->last_activity_ms, finish, __ATOMIC_RELEASE);
}
void cmss_client_record_reject(cmss_client_t *c) {
  if (!client_metrics_ready(c)) return;
  cmss_instance_metrics_t *m = &c->shada->metrics[c->sid];
  __atomic_fetch_add(&m->seeds_rejected, 1u, __ATOMIC_RELEASE);
  __atomic_store_n(&m->last_activity_ms, ipc_now_ms(), __ATOMIC_RELEASE);
}
ipc_status_t cmss_client_finish(cmss_client_t *c) {
  if (!c || !c->shada) return IPC_ERROR;
  while (c->pending.bytes && !c->failed && !shared_data_failed(c->shada)) {
    mss_message_t msg;
    ipc_status_t status = cmss_client_try_fetch(c, &msg);
    if (status != IPC_OK && status != IPC_EMPTY) break;
    if (status == IPC_OK) log_info("slave %d cancel queued import during stop", c->sid);
    if (c->pending.bytes) usleep(1000);
  }
  ipc_pending_clear(&c->pending);
  cmss_client_sync_metrics(c);
  return c->failed || shared_data_failed(c->shada) ? IPC_ERROR : IPC_OK;
}
void cmss_client_finalize_coverage(cmss_client_t *c) {
  if (!c || !c->shada) return;
  shared_data_publish_finalized(c->shada, c->sid, getpid());
}
