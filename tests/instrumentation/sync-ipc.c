/* Test driver at the production shared-memory protocol boundary. */
#include "slave.h"
#include "shm_info.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  int sid = atoi(argv[2]);
  if (sid < 0 || sid >= MAX_PROCESS_CNT) return 2;
  shm_info_t mapping;
  if (!shm_lookup(cmss_shm_name(), sizeof(shared_data_t), &mapping)) return 2;
  shared_data_t *shared = (shared_data_t *)mapping.data;
  if (shared_data_error(shared, mapping.size, NULL, true)) { shm_dtor(&mapping); return 2; }
  bool ok = true;
  if (!strcmp(argv[1], "pending")) printf("%d\n", ring_buf_size(&shared->ring_bufs[sid]));
  else if (argc == 4 || argc == 5) {
    seed_info_t seed = {0}; seed_info_set_file_name(argv[3], strlen(argv[3]), &seed);
    uint64_t req_id = argc == 5 ? strtoull(argv[4], NULL, 10) : 1;
    mss_message_t message = {.cmd=SYNC_SEED, .len=sizeof(seed),
      .from=!strcmp(argv[1], "notify") ? sid : -1,
      .to=!strcmp(argv[1], "notify") ? -1 : sid, .request_id=req_id};
    memcpy(message.data, &seed, sizeof(seed));
    if (!strcmp(argv[1], "notify"))
      ok=msg_queue_push_msg(&shared->msg_que,(char *)&message,message_real_length(&message)) == IPC_OK;
    else if (!strcmp(argv[1], "deliver"))
      ok=ring_buf_push_msg(&shared->ring_bufs[sid],(char *)&message,message_real_length(&message)) == IPC_OK;
    else ok=false;
  } else ok=false;
  munmap(mapping.data,mapping.size); close(mapping.fd);
  return ok ? 0 : 2;
}
