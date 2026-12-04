#include "ring_buffer.h"
ipc_status_t ring_buf_init(ring_buffer_t *q) { return ipc_queue_init(&q->state, RING_BUF_SIZE); }
ipc_status_t ring_buf_push_msg(ring_buffer_t *q, const char *data, int len) {
  return ipc_queue_push(&q->state, q->data, data, len);
}
ipc_status_t ring_buf_try_get_msg(ring_buffer_t *q, char *data, size_t capacity, int *len) {
  return ipc_queue_pop(&q->state, q->data, data, capacity, len);
}
int ring_buf_size(ring_buffer_t *q) { return ipc_queue_size(&q->state); }
bool ring_buf_empty(ring_buffer_t *q) { return ring_buf_size(q) == 0; }
void ring_buf_dtor(ring_buffer_t *q) { sem_destroy(&q->state.mutex); }
