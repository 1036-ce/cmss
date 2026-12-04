#define _GNU_SOURCE
#include "msg_queue.h"
#include <errno.h>
#include <time.h>

ipc_status_t msg_queue_init(msg_queue_t *q) {
  __atomic_store_n(&q->wake_signaled, 0u, __ATOMIC_RELAXED);
  __atomic_store_n(&q->push_seq, 0u, __ATOMIC_RELAXED);
  ipc_status_t status = ipc_queue_init(&q->state, MSG_QUEUE_SIZE);
  if (status != IPC_OK) return status;
  return sem_init(&q->wake, 1, 0) ? IPC_ERROR : IPC_OK;
}

ipc_status_t msg_queue_push_msg(msg_queue_t *q, const char *data, int len) {
  ipc_status_t status = ipc_queue_push(&q->state, q->data, data, len);
  if (status == IPC_OK) {
    __atomic_fetch_add(&q->push_seq, 1u, __ATOMIC_SEQ_CST);
    if (__atomic_exchange_n(&q->wake_signaled, 1u, __ATOMIC_SEQ_CST) == 0u) {
      sem_post(&q->wake);
    }
  }
  return status;
}

ipc_status_t msg_queue_try_get_msg(msg_queue_t *q, char *data, size_t capacity, int *len) {
  return ipc_queue_pop(&q->state, q->data, data, capacity, len);
}

void msg_queue_wait(msg_queue_t *q, uint64_t seen_seq, uint32_t max_wait_ms) {
  if (!q || !max_wait_ms) return;
  if (__atomic_load_n(&q->push_seq, __ATOMIC_SEQ_CST) != seen_seq) return;
  __atomic_store_n(&q->wake_signaled, 0u, __ATOMIC_SEQ_CST);
  while (sem_trywait(&q->wake) == 0) {}
  /* Re-check after arming wake_signaled so an interleaved push cannot lose its wakeup. */
  if (__atomic_load_n(&q->push_seq, __ATOMIC_SEQ_CST) != seen_seq) return;
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return;
  uint64_t add_ns = (uint64_t)max_wait_ms * 1000000ull;
  ts.tv_sec += (time_t)(add_ns / 1000000000ull);
  ts.tv_nsec += (long)(add_ns % 1000000000ull);
  if (ts.tv_nsec >= 1000000000L) {
    ts.tv_sec += 1;
    ts.tv_nsec -= 1000000000L;
  }
  sem_clockwait(&q->wake, CLOCK_MONOTONIC, &ts);
}

void msg_queue_dtor(msg_queue_t *q) {
  sem_destroy(&q->state.mutex);
  sem_destroy(&q->wake);
}
