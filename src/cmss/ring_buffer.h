#pragma once
#include <stdbool.h>
#include "ipc.h"
#include "cmss_config.h"
typedef struct { ipc_queue_t state; char data[RING_BUF_SIZE]; } ring_buffer_t;
ipc_status_t ring_buf_init(ring_buffer_t *q);
ipc_status_t ring_buf_push_msg(ring_buffer_t *q, const char *data, int len);
ipc_status_t ring_buf_try_get_msg(ring_buffer_t *q, char *data, size_t capacity, int *len);
int ring_buf_size(ring_buffer_t *q);
bool ring_buf_empty(ring_buffer_t *q);
void ring_buf_dtor(ring_buffer_t *q);
