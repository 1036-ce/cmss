#pragma once
#include <stdint.h>
#include <stddef.h>
#include <semaphore.h>
#include <stdbool.h>
typedef enum {
  IPC_OK = 0, IPC_EMPTY, IPC_FULL, IPC_BUSY, IPC_INVALID, IPC_ERROR,
  IPC_TIMEOUT, IPC_BUDGET, IPC_STOPPED
} ipc_status_t;
const char *ipc_status_name(ipc_status_t status);
uint64_t ipc_now_ms(void);
ipc_status_t ipc_try_lock(sem_t *lock);
#ifndef CMSS_PENDING_BUDGET
#define CMSS_PENDING_BUDGET (4u * 1024u * 1024u)
#endif
#ifndef CMSS_REQUEST_TIMEOUT_MS
#define CMSS_REQUEST_TIMEOUT_MS 20000u
#endif
#ifndef CMSS_CONFIG_TIMEOUT_MS
#define CMSS_CONFIG_TIMEOUT_MS 45000u
#endif
#define CMSS_RETRY_MS 100u
typedef struct {
  sem_t mutex;
  int head, tail, capacity, failed, high_water;
} ipc_queue_t;
ipc_status_t ipc_queue_init(ipc_queue_t *q, int capacity);
ipc_status_t ipc_queue_push(ipc_queue_t *q, char *storage, const void *data, int len);
ipc_status_t ipc_queue_pop(ipc_queue_t *q, const char *storage, void *data, size_t capacity, int *len);
int ipc_queue_size(ipc_queue_t *q);
int ipc_queue_high_water(const ipc_queue_t *q);
