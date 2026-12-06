#include "message.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "args.h"
#include "seed_info.h"
#include "seed_payload.h"

int message_real_length(const mss_message_t *msg) {
  if (msg->len < 0 || msg->len > MESSAGE_SIZE) return -1;
  return offsetof(mss_message_t, data) + msg->len;
}

ipc_status_t message_validate(const mss_message_t *msg, int frame_length, int count) {
  if (count < 1 || count > MAX_PROCESS_CNT || frame_length < (int)offsetof(mss_message_t, data) ||
      frame_length != message_real_length(msg) || !msg->request_id ||
      msg->origin_sid < -1 || msg->origin_sid >= count) return IPC_INVALID;
  bool from_slave = msg->from >= 0 && msg->from < count && msg->to == -1;
  bool from_master = msg->from == -1 && msg->to >= 0 && msg->to < count;
  switch (msg->cmd) {
    case ARGS: {
      if (!from_master || msg->len != sizeof(args_t)) return IPC_INVALID;
      args_t a; memcpy(&a, msg->data, sizeof(a));
      if (!a.out_dir[0] || !memchr(a.out_dir, 0, sizeof(a.out_dir)) ||
          a.skip_deterministic < 0 || a.skip_deterministic > 1 ||
          a.state_aware_mode < 0 || a.state_aware_mode > 1 ||
          a.terminate_child < 0 || a.terminate_child > 1 ||
          a.region_level_mutation < 0 || a.region_level_mutation > 1 ||
          a.state_selection_algo < 1 || a.state_selection_algo > 3 ||
          a.seed_selection_algo < 1 || a.seed_selection_algo > 3) return IPC_INVALID;
      return IPC_OK;
    }
    case ARGS_ENSURE: return from_slave && !msg->len ? IPC_OK : IPC_INVALID;
    case SEED_ENSURE: return from_master && !msg->len ? IPC_OK : IPC_INVALID;
    case SYNC_SEED:
      if ((!from_slave && !(msg->from == -1 && (from_master || msg->to == -2))) ||
          msg->len != sizeof(seed_info_t) || !msg->data[0] ||
          !memchr(msg->data, 0, sizeof(seed_info_t))) return IPC_INVALID;
      return IPC_OK;
    case BOOTSTRAP_SEED:
      return (from_slave && msg->from == 0 && msg->len == (int)sizeof(cmss_slot_ref_t))
                 ? IPC_OK : IPC_INVALID;
    case BOOTSTRAP_DONE:
      return (from_slave && msg->from == 0 && msg->len == (int)sizeof(cmss_bootstrap_done_t))
                 ? IPC_OK : IPC_INVALID;
    case BOOTSTRAP_ACK:
      return (from_master && msg->to == 0 && !msg->len) ? IPC_OK : IPC_INVALID;
    case GET_SEED:
      return (from_slave && msg->len == (int)sizeof(cmss_get_seed_req_t)) ? IPC_OK : IPC_INVALID;
    case SEED_TASK:
      return (from_master && msg->len == (int)sizeof(cmss_slot_ref_t)) ? IPC_OK : IPC_INVALID;
    case SUBMIT_SEED:
      return (from_slave && msg->len == (int)sizeof(cmss_slot_ref_t)) ? IPC_OK : IPC_INVALID;
    case SUBMIT_ACK:
      return (from_master && !msg->len) ? IPC_OK : IPC_INVALID;
    case REPORT_STATS:
      return (from_slave && msg->len == (int)sizeof(cmss_get_seed_req_t)) ? IPC_OK : IPC_INVALID;
    default: return IPC_INVALID;
  }
}

void message_to_hex(const mss_message_t *msg) {
  int len = message_real_length(msg);
  char *data = (char *)msg;

  for (int i = 0; i < len; ++i) {
    unsigned char val = *(data + i);
    printf("%02x ", val);
  }
  printf("\n");
}
