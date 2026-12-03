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

#include "cmss_client.h"
#include "log.h"
void cmss_client_connect(cmss_client_t *c) {
  shm_lookup(CMSS_SHM_NAME, &c->shm_info);
  c->shada = (shared_data_t *)c->shm_info.data;
  c->sid = get_sid(c->shada);
  char name[64];
  snprintf(name, sizeof(name), "slave%d.log", c->sid);
  FILE *fp = fopen(name, "a");
  if (!fp) {
    perror(name);
    exit(1);
  }
  log_set_level(LOG_ERROR);
  log_add_fp(fp, LOG_TRACE);
  c->ring_buf = get_local_ring_buf(c->sid, c->shada);
  c->msg_que = &c->shada->msg_que;
  c->cvg_map = &c->shada->cvg_map;
  mss_message_t msg;
  slave_fetch(c->ring_buf, &msg);
  if (msg.cmd != ARGS) {
    fprintf(stderr, "slave init failed: wrong cmd\n");
    exit(1);
  }
  memcpy(&c->args, msg.data, msg.len);
  slave_send_args_ensure(c->msg_que, c->sid);
  log_info("slave %d send ARGS_ENSURE to master", c->sid);
}
bool cmss_client_try_fetch(cmss_client_t *c, mss_message_t *msg) {
  return slave_try_fetch(c->ring_buf, msg);
}
bool cmss_client_update_coverage(cmss_client_t *c, const uint8_t *bits) {
  return slave_update_cvg_map(c->cvg_map, bits);
}
void cmss_client_send_seed(cmss_client_t *c, const seed_info_t *seed) {
  slave_send_seed_info(c->msg_que, c->sid, seed);
}

void cmss_client_finalize_coverage(cmss_client_t *c, const uint8_t *bits) {
  slave_update_cvg_map(c->cvg_map, bits);
  shared_data_publish_finalized(c->shada, c->sid, getpid());
}
