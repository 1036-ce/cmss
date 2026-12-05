#pragma once
#include "message.h"
#include "shared_data.h"
typedef struct ipc_item ipc_item_t;
typedef struct {
  ipc_item_t *head[MAX_PROCESS_CNT], *tail[MAX_PROCESS_CNT];
  ipc_item_t *deferred_head, *deferred_tail;
  size_t bytes, budget, bytes_high_water, pending_items, pending_ack_count;
  uint64_t timeout_ms, msgs_sent, retries, dropped_or_failed;
  uint64_t gen_enq_count, gen_enq_sum_ms, gen_enq_max_ms;
  int initialized;
} ipc_pending_t;
void ipc_pending_init(ipc_pending_t *p, size_t budget, uint64_t timeout_ms);
ipc_status_t ipc_pending_add(ipc_pending_t *p, int peer, const mss_message_t *msg,
                             cmd_t ack, uint64_t now, uint64_t timeout_ms);
void ipc_pending_ack(ipc_pending_t *p, int peer, cmd_t ack, uint64_t request_id);
/* Received messages share the outgoing allocation budget and retain FIFO order. */
ipc_status_t ipc_pending_defer(ipc_pending_t *p, const mss_message_t *msg);
ipc_status_t ipc_pending_take_deferred(ipc_pending_t *p, mss_message_t *msg);
ipc_status_t ipc_pending_pump(ipc_pending_t *p, shared_data_t *shared, bool upstream, uint64_t now);
uint64_t ipc_pending_next_wake_ms(const ipc_pending_t *p, uint64_t now);
void ipc_pending_clear(ipc_pending_t *p);
