#pragma once
#include "ipc.h"
#include "cmss_config.h"
typedef struct { ipc_queue_t state; char data[MSG_QUEUE_SIZE]; } msg_queue_t;
ipc_status_t msg_queue_init(msg_queue_t *q);
ipc_status_t msg_queue_push_msg(msg_queue_t *q, const char *data, int len);
ipc_status_t msg_queue_try_get_msg(msg_queue_t *q, char *data, size_t capacity, int *len);
void msg_queue_dtor(msg_queue_t *q);
