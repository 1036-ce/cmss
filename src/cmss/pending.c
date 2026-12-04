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
ipc_status_t ipc_pending_add(ipc_pending_t *p, int peer, const mss_message_t *msg,
                             cmd_t ack, uint64_t now, uint64_t timeout_ms) {
  if (!p->initialized) ipc_pending_init(p, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);
  if (peer < 0 || peer >= MAX_PROCESS_CNT || message_real_length(msg) < 0) return IPC_INVALID;
  /* Retransmitted requests need an ACK, not another copy of an ACK which is
     already waiting for the same recipient. Preserve its original deadline. */
  if (msg->cmd == SEED_ENSURE || msg->cmd == ARGS_ENSURE) {
    for (ipc_item_t *item = p->head[peer]; item; item = item->next)
      if (item->message.cmd == msg->cmd && item->message.request_id == msg->request_id)
        return IPC_OK;
  }
  if (p->bytes > p->budget || sizeof(ipc_item_t) > p->budget - p->bytes) {
    log_error("IPC budget-exhausted peer=%d request=%llu bytes=%zu budget=%zu", peer,
              (unsigned long long)msg->request_id, p->bytes, p->budget);
    return IPC_BUDGET;
  }
  ipc_item_t *item = calloc(1, sizeof(*item));
  if (!item) return IPC_ERROR;
  item->message = *msg; item->created = now; item->ack = ack;
  item->timeout = timeout_ms ? timeout_ms : p->timeout_ms;
  if (p->tail[peer]) p->tail[peer]->next = item; else p->head[peer] = item;
  p->tail[peer] = item; p->bytes += sizeof(*item);
  return IPC_OK;
}
static void erase(ipc_pending_t *p, int peer, ipc_item_t **link, ipc_item_t *previous) {
  ipc_item_t *item = *link; *link = item->next;
  if (p->tail[peer] == item) p->tail[peer] = previous;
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
        log_error("IPC timeout peer=%d request=%llu cmd=%d age_ms=%llu", peer,
                  (unsigned long long)item->message.request_id, item->message.cmd,
                  (unsigned long long)(now - item->created));
        return IPC_TIMEOUT;
      }
      if (item->sent && now - item->last_sent < CMSS_RETRY_MS) {
        previous = item; link = &item->next; continue;
      }
      ++attempts;
      int length = message_real_length(&item->message);
      ipc_status_t status = upstream ?
        msg_queue_push_msg(&shared->msg_que, (char *)&item->message, length) :
        ring_buf_push_msg(&shared->ring_bufs[peer], (char *)&item->message, length);
      if (status == IPC_BUSY || status == IPC_FULL) break;
      if (status != IPC_OK) return status;
      item->sent = true; item->last_sent = now;
      if (item->ack == HELLO) erase(p, peer, link, previous);
      else { previous = item; link = &item->next; }
    }
  }
  return IPC_OK;
}
void ipc_pending_clear(ipc_pending_t *p) {
  for (int peer = 0; peer < MAX_PROCESS_CNT; ++peer)
    while (p->head[peer]) erase(p, peer, &p->head[peer], NULL);
}
