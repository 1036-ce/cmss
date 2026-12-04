#include "ipc.h"
#include <errno.h>
#include <time.h>
#include <string.h>
const char *ipc_status_name(ipc_status_t status) {
  static const char *names[] = {"ok", "empty", "full", "busy", "invalid", "system-error",
    "timeout", "budget-exhausted", "stopped"};
  return status >= IPC_OK && status <= IPC_STOPPED ? names[status] : "unknown";
}
uint64_t ipc_now_ms(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
  return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
ipc_status_t ipc_try_lock(sem_t *lock) {
  if (!sem_trywait(lock)) return IPC_OK;
  return errno == EAGAIN || errno == EINTR ? IPC_BUSY : IPC_ERROR;
}
ipc_status_t ipc_queue_init(ipc_queue_t *q, int capacity) {
  if (capacity <= (int)sizeof(int) + 1) return IPC_INVALID;
  q->head = q->tail = q->failed = 0; q->capacity = capacity;
  __atomic_store_n(&q->high_water, 0, __ATOMIC_RELAXED);
  return sem_init(&q->mutex, 1, 1) ? IPC_ERROR : IPC_OK;
}
static int used(const ipc_queue_t *q) { return (q->tail - q->head + q->capacity) % q->capacity; }
static int valid(const ipc_queue_t *q) {
  return !q->failed && q->head >= 0 && q->head < q->capacity && q->tail >= 0 && q->tail < q->capacity;
}
static void copy_out(const ipc_queue_t *q, const char *storage, int offset, void *data, int len) {
  char *out = data;
  for (int i = 0; i < len; ++i) out[i] = storage[(offset + i) % q->capacity];
}
static void copy_in(ipc_queue_t *q, char *storage, const void *data, int len) {
  const char *in = data;
  for (int i = 0; i < len; ++i) storage[(q->tail + i) % q->capacity] = in[i];
  q->tail = (q->tail + len) % q->capacity;
}
ipc_status_t ipc_queue_push(ipc_queue_t *q, char *storage, const void *data, int len) {
  if (!data || len <= 0 || len > q->capacity - 1 - (int)sizeof(int)) return IPC_INVALID;
  ipc_status_t status = ipc_try_lock(&q->mutex);
  if (status != IPC_OK) return status;
  if (!valid(q)) status = IPC_INVALID;
  else if (len + (int)sizeof(int) > q->capacity - 1 - used(q)) status = IPC_FULL;
  else {
    copy_in(q, storage, &len, sizeof(len)); copy_in(q, storage, data, len);
    int cur = used(q);
    if (cur > __atomic_load_n(&q->high_water, __ATOMIC_RELAXED)) {
      __atomic_store_n(&q->high_water, cur, __ATOMIC_RELEASE);
    }
  }
  if (sem_post(&q->mutex)) return IPC_ERROR;
  return status;
}
ipc_status_t ipc_queue_pop(ipc_queue_t *q, const char *storage, void *data, size_t capacity, int *len) {
  if (!data || !len) return IPC_INVALID;
  *len = 0;
  ipc_status_t status = ipc_try_lock(&q->mutex);
  if (status != IPC_OK) return status;
  if (!valid(q)) status = IPC_INVALID;
  else if (!used(q)) status = IPC_EMPTY;
  else {
    int length = 0;
    if (used(q) >= (int)sizeof(int)) copy_out(q, storage, q->head, &length, sizeof(length));
    if (length <= 0 || (size_t)length > capacity || length > used(q) - (int)sizeof(int)) {
      q->failed = 1; status = IPC_INVALID;
    } else {
      copy_out(q, storage, (q->head + sizeof(int)) % q->capacity, data, length);
      q->head = (q->head + sizeof(int) + length) % q->capacity; *len = length;
    }
  }
  if (sem_post(&q->mutex)) return IPC_ERROR;
  return status;
}
int ipc_queue_size(ipc_queue_t *q) {
  if (ipc_try_lock(&q->mutex) != IPC_OK) return -1;
  int size = valid(q) ? used(q) : -1;
  if (sem_post(&q->mutex)) return -1;
  return size;
}
int ipc_queue_high_water(const ipc_queue_t *q) {
  return q ? __atomic_load_n(&q->high_water, __ATOMIC_ACQUIRE) : -1;
}
