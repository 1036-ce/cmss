#include "pending.h"
#include "log.h"
#include <stdlib.h>
#include <string.h>
struct ipc_item {
  struct ipc_item *next;
  mss_message_t message;
  uint64_t created, last_sent, timeout;
  cmd_t ack;
  bool sent;
};
void ipc_pending_init(ipc_pending_t *p, size_t budget, uint64_t timeout_ms) {
  memset(p, 0, sizeof(*p)); p->budget = budget; p->timeout_ms = timeout_ms; p->initialized = 1;
}
static ipc_status_t append(ipc_pending_t *p, ipc_item_t **head, ipc_item_t **tail,
                           const mss_message_t *msg, cmd_t ack, uint64_t now, uint64_t timeout_ms) {
  if (!p->initialized) ipc_pending_init(p, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);
  if (message_real_length(msg) < 0) return IPC_INVALID;
  if (p->bytes > p->budget || sizeof(ipc_item_t) > p->budget - p->bytes) {
    ++p->dropped_or_failed;
    log_error("IPC budget-exhausted request=%llu bytes=%zu budget=%zu",
              (unsigned long long)msg->request_id, p->bytes, p->budget);
    return IPC_BUDGET;
  }
  ipc_item_t *item = calloc(1, sizeof(*item));
  if (!item) { ++p->dropped_or_failed; return IPC_ERROR; }
  item->message = *msg; item->created = now; item->ack = ack;
  item->timeout = timeout_ms ? timeout_ms : p->timeout_ms;
  if (*tail) (*tail)->next = item; else *head = item;
  *tail = item; p->bytes += sizeof(*item);
  ++p->pending_items;
  if (ack != HELLO) ++p->pending_ack_count;
  if (p->bytes > p->bytes_high_water) p->bytes_high_water = p->bytes;
  return IPC_OK;
}
ipc_status_t ipc_pending_add(ipc_pending_t *p, int peer, const mss_message_t *msg,
                             cmd_t ack, uint64_t now, uint64_t timeout_ms) {
  if (!p->initialized) ipc_pending_init(p, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);
  if (peer < 0 || peer >= MAX_PROCESS_CNT || message_real_length(msg) < 0) return IPC_INVALID;
  /* Coalesce pending confirmations without extending their first deadline. */
  if (msg->cmd == SEED_ENSURE || msg->cmd == ARGS_ENSURE) {
    for (ipc_item_t *item = p->head[peer]; item; item = item->next)
      if (item->message.cmd == msg->cmd && item->message.request_id == msg->request_id)
        return IPC_OK;
  }
  return append(p, &p->head[peer], &p->tail[peer], msg, ack, now, timeout_ms);
}
ipc_status_t ipc_pending_defer(ipc_pending_t *p, const mss_message_t *msg) {
  return append(p, &p->deferred_head, &p->deferred_tail, msg, HELLO, 0, 0);
}
ipc_status_t ipc_pending_take_deferred(ipc_pending_t *p, mss_message_t *msg) {
  ipc_item_t *item = p->deferred_head;
  if (!item) return IPC_EMPTY;
  *msg = item->message;
  p->deferred_head = item->next;
  if (!p->deferred_head) p->deferred_tail = NULL;
  --p->pending_items; p->bytes -= sizeof(*item); free(item);
  return IPC_OK;
}
static void erase(ipc_pending_t *p, int peer, ipc_item_t **link, ipc_item_t *previous) {
  ipc_item_t *item = *link; *link = item->next;
  if (p->tail[peer] == item) p->tail[peer] = previous;
  if (p->pending_items > 0) --p->pending_items;
  if (item->ack != HELLO && p->pending_ack_count > 0) --p->pending_ack_count;
  free(item); p->bytes -= sizeof(*item);
}
void ipc_pending_ack(ipc_pending_t *p, int peer, cmd_t ack, uint64_t request_id) {
  if (peer < 0 || peer >= MAX_PROCESS_CNT) return;
  ipc_item_t **link = &p->head[peer], *previous = NULL;
  while (*link) {
    ipc_item_t *item = *link;
    if (item->ack == ack && item->message.request_id == request_id) erase(p, peer, link, previous);
    else { previous = item; link = &item->next; }
  }
}
ipc_status_t ipc_pending_pump(ipc_pending_t *p, shared_data_t *shared, bool upstream, uint64_t now) {
  for (int peer = 0; peer < (upstream ? 1 : shared->slave_count); ++peer) {
    ipc_item_t **link = &p->head[peer], *previous = NULL;
    unsigned attempts = 0;
    while (*link && attempts < 16) {
      ipc_item_t *item = *link;
      if (now - item->created >= item->timeout) {
        ++p->dropped_or_failed;
        log_error("IPC timeout peer=%d request=%llu cmd=%d age_ms=%llu", peer,
                  (unsigned long long)item->message.request_id, item->message.cmd,
                  (unsigned long long)(now - item->created));
        return IPC_TIMEOUT;
      }
      if (item->sent && now - item->last_sent < CMSS_RETRY_MS) {
        previous = item; link = &item->next; continue;
      }
      ++attempts;
      bool was_sent = item->sent;
      mss_message_t wire = item->message;
      if (!was_sent && upstream) wire.enqueued_ms = now;
      int length = message_real_length(&item->message);
      ipc_status_t status = upstream ?
        msg_queue_push_msg(&shared->msg_que, (char *)&wire, length) :
        ring_buf_push_msg(&shared->ring_bufs[peer], (char *)&item->message, length);
      if (status == IPC_BUSY || status == IPC_FULL) break;
      if (status != IPC_OK) { ++p->dropped_or_failed; return status; }
      if (!was_sent && upstream) {
        item->message.enqueued_ms = wire.enqueued_ms;
        if (wire.cmd == SYNC_SEED && wire.created_ms && now >= wire.created_ms) {
          uint64_t delta = now - wire.created_ms;
          ++p->gen_enq_count; p->gen_enq_sum_ms += delta;
          if (delta > p->gen_enq_max_ms) p->gen_enq_max_ms = delta;
          log_debug("slave %d: published SYNC_SEED request=%llu gen_enq_ms=%llu",
                    wire.from, (unsigned long long)wire.request_id, (unsigned long long)delta);
        }
      }
      ++p->msgs_sent;
      if (was_sent) ++p->retries;
      item->sent = true; item->last_sent = now;
      if (item->ack == HELLO) erase(p, peer, link, previous);
      else { previous = item; link = &item->next; }
    }
  }
  return IPC_OK;
}
uint64_t ipc_pending_next_wake_ms(const ipc_pending_t *p, uint64_t now) {
  if (!p || !p->bytes) return UINT64_MAX;
  uint64_t min_wait = UINT64_MAX;
  for (int peer = 0; peer < MAX_PROCESS_CNT; ++peer) {
    for (ipc_item_t *item = p->head[peer]; item; item = item->next) {
      uint64_t wait_ms;
      if (!item->sent) {
        /* Back off briefly when IPC_FULL/IPC_BUSY prevented immediate send. */
        wait_ms = 10;
      } else {
        uint64_t elapsed = now >= item->last_sent ? (now - item->last_sent) : 0;
        wait_ms = elapsed >= CMSS_RETRY_MS ? 1 : (CMSS_RETRY_MS - elapsed);
      }
      if (wait_ms < min_wait) min_wait = wait_ms;
    }
  }
  return min_wait;
}
void ipc_pending_clear(ipc_pending_t *p) {
  for (int peer = 0; peer < MAX_PROCESS_CNT; ++peer)
    while (p->head[peer]) erase(p, peer, &p->head[peer], NULL);
  mss_message_t msg;
  while (ipc_pending_take_deferred(p, &msg) == IPC_OK) {}
}
