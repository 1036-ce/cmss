#pragma once

#include "cmss_config.h"
#include "cmd.h"
#include "ipc.h"

typedef struct {
  cmd_t cmd;
  int from;  // -1 for master, other is sid
  int to;    // -1 for master, other is sid
  int num;   // for test
  int len;
  uint64_t request_id;
  uint64_t created_ms;
  uint64_t enqueued_ms;
  uint64_t master_done_ms;
  int origin_sid;
  char data[MESSAGE_SIZE];
} mss_message_t;

int message_real_length(const mss_message_t* msg);
ipc_status_t message_validate(const mss_message_t *msg, int frame_length, int slave_count);

void message_to_hex(const mss_message_t* msg);
