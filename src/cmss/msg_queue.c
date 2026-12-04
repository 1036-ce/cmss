#include "msg_queue.h"
ipc_status_t msg_queue_init(msg_queue_t *q) { return ipc_queue_init(&q->state, MSG_QUEUE_SIZE); }
ipc_status_t msg_queue_push_msg(msg_queue_t *q, const char *data, int len) {
  return ipc_queue_push(&q->state, q->data, data, len);
}
ipc_status_t msg_queue_try_get_msg(msg_queue_t *q, char *data, size_t capacity, int *len) {
  return ipc_queue_pop(&q->state, q->data, data, capacity, len);
}
void msg_queue_dtor(msg_queue_t *q) { sem_destroy(&q->state.mutex); }
