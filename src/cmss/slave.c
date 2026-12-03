#include "slave.h"
#include "types.h"

bool slave_try_fetch(ring_buffer_t *ring_buf, mss_message_t *msg) {
	int len;
	bool success = ring_buf_try_get_msg(ring_buf, (char *)msg, &len);
	return success;
}

void slave_fetch(ring_buffer_t *ring_buf, mss_message_t *msg) {
	int len;
	ring_buf_get_msg(ring_buf, (char *)msg, &len);
}

void slave_send(msg_queue_t *msg_que, const mss_message_t *msg, const int len) {
	msg_queue_push_msg(msg_que, (const char *)msg, len);
}

void slave_send_args_ensure(msg_queue_t *msg_que, int sid) {
	mss_message_t msg;
	msg.from = sid;
	msg.to   = -1;
	msg.cmd  = ARGS_ENSURE;
	msg.len  = 0;
	slave_send(msg_que, &msg, message_real_length(&msg));
}

void slave_send_seed_info(msg_queue_t *msg_que, int sid,
                          const seed_info_t *seed_info) {
	mss_message_t msg;
	msg.from = sid;
	msg.to   = -1;
	msg.cmd  = SYNC_SEED;
	msg.len  = sizeof(seed_info_t);
	memcpy(msg.data, seed_info, sizeof(seed_info_t));
	slave_send(msg_que, &msg, message_real_length(&msg));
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
	sem_wait(&shada->sid_mtx);
	int sid = shada->sid;
	++shada->sid;
	sem_post(&shada->sid_mtx);
	return sid;
}

ring_buffer_t *get_local_ring_buf(int sid, shared_data_t *shada) {
	return &shada->ring_bufs[sid];
}
