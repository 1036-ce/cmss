/*
  Copyright 2013 Google LLC All rights reserved.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at:

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

#pragma once
#include "args.h"
#include "shm_info.h"
#include "slave.h"
#include "pending.h"
typedef struct {
  args_t args;
  shm_info_t shm_info;
  shared_data_t *shada;
  int sid;
  ring_buffer_t *ring_buf;
  msg_queue_t *msg_que;
  cvg_map_t *cvg_map;
  ipc_pending_t pending;
  uint64_t next_request, next_bootstrap_request, next_submit_request, next_get_seed_request;
  uint64_t config_request, busy_since;
  int config_confirmed;
  int failed;
} cmss_client_t;
typedef struct {
  cmss_seed_task_hdr_t hdr;
  uint8_t *bytes;
  cmss_wire_region_t *regions;
  cmss_donor_slice_t *donor_regions;
  cmss_donor_slice_t *splice_donors;
  uint8_t *donor_blob;
} cmss_seed_task_t;
ipc_status_t cmss_client_connect(cmss_client_t *);
bool cmss_client_register_endpoint(cmss_client_t *, uint8_t protocol, const char *host,
                                   uint16_t port, uint16_t source_port);
ipc_status_t cmss_client_try_fetch(cmss_client_t *, mss_message_t *);
bool cmss_client_update_coverage(cmss_client_t *, const uint8_t *);
uint8_t cmss_client_has_new_bits(const cmss_client_t *, const uint8_t *trace_bits);
uint8_t cmss_client_claim_coverage(cmss_client_t *, const uint8_t *trace_bits);
ipc_status_t cmss_client_send_seed(cmss_client_t *, const seed_info_t *);
ipc_status_t cmss_client_send_seed_at(cmss_client_t *, const seed_info_t *, uint64_t created_ms);
ipc_status_t cmss_client_send_bootstrap_seed(cmss_client_t *, const cmss_seed_payload_hdr_t *hdr,
                                             const uint8_t *seed_bytes,
                                             const cmss_wire_region_t *regions,
                                             const uint32_t *state_ids);
ipc_status_t cmss_client_send_bootstrap_done(cmss_client_t *, uint32_t initial_seed_count,
                                             uint32_t state_aware, uint32_t state_count);
ipc_status_t cmss_client_wait_bootstrap_ack(cmss_client_t *, volatile uint8_t *stop_flag);
ipc_status_t cmss_client_wait_bootstrap_ready(cmss_client_t *, volatile uint8_t *stop_flag);
ipc_status_t cmss_client_submit_seed(cmss_client_t *, const cmss_seed_payload_hdr_t *hdr,
                                     const uint8_t *seed_bytes,
                                     const cmss_wire_region_t *regions,
                                     const uint32_t *state_ids);
ipc_status_t cmss_client_wait_submit_ack(cmss_client_t *, volatile uint8_t *stop_flag);
ipc_status_t cmss_client_get_seed(cmss_client_t *, const cmss_get_seed_req_t *req,
                                  cmss_seed_task_t *task_out, volatile uint8_t *stop_flag);
ipc_status_t cmss_client_report_stats(cmss_client_t *, const cmss_get_seed_req_t *req);
void cmss_seed_task_free(cmss_seed_task_t *task);
void cmss_client_record_exec(cmss_client_t *, uint64_t total_execs);
void cmss_client_record_discovery(cmss_client_t *, uint64_t count);
void cmss_client_record_import(cmss_client_t *, const mss_message_t *msg, uint8_t accepted, uint64_t done_ms);
void cmss_client_record_reject(cmss_client_t *);
void cmss_client_sync_metrics(cmss_client_t *);
ipc_status_t cmss_client_finish(cmss_client_t *);
/* Final coverage publication only; does not enqueue seed notifications. */
void cmss_client_finalize_coverage(cmss_client_t *);
