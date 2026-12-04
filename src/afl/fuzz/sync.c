#include "internal.h"

/* Import a bounded snapshot. The source queue file may disappear after open;
   constructing messages from these same bytes avoids reopening another file. */
void slave_sync_seed_handler(const mss_message_t *msg, char **argv) {
  seed_info_t seed;
  int fd = -1;
  u8 *bytes = NULL;
  region_t *regions = NULL;
  kl_lms_t *imported = NULL;
  u32 count = 0;
  bool active = false;
  kl_lms_t *old_messages = kl_messages;
  char *old_response = response_buf;
  u32 *old_response_bytes = response_bytes;
  int old_response_size = response_buf_size;
  u32 old_sent = messages_sent;
  u8 old_sync = corpus_read_or_sync;

  if (stop_soon) return;
  if (msg->len != sizeof(seed)) {
    log_warn("slave %d: invalid sync seed payload length %d", client.sid, msg->len);
    return;
  }
  memcpy(&seed, msg->data, sizeof(seed));
  if (!memchr(seed.seed_file_name, 0, sizeof(seed.seed_file_name)) ||
      !seed.seed_file_name[0]) {
    log_warn("slave %d: invalid sync seed path", client.sid);
    return;
  }
  log_info("slave %d: receive seed %s from master", client.sid, seed.seed_file_name);
  fd = open(seed.seed_file_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) {
    log_warn("slave %d: cannot read sync seed %s: %s", client.sid,
             seed.seed_file_name, strerror(errno));
    goto cleanup;
  }
  if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > MAX_FILE) {
    log_warn("slave %d: reject sync seed type/size: %s", client.sid, seed.seed_file_name);
    goto cleanup;
  }
  u32 length = st.st_size;
  bytes = ck_alloc(length);
  for (u32 used = 0; used < length;) {
    if (stop_soon) goto cleanup;
    ssize_t got = read(fd, bytes + used, length - used);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) {
      log_warn("slave %d: incomplete sync seed read: %s", client.sid, seed.seed_file_name);
      goto cleanup;
    }
    used += got;
  }
  if (close(fd)) {
    log_warn("slave %d: close sync seed failed: %s", client.sid, seed.seed_file_name);
    fd = -1; goto cleanup;
  }
  fd = -1;
  regions = (*extract_requests)(bytes, length, &count);
  if (!regions || !count || count > length) {
    log_warn("slave %d: invalid sync seed parse result: %s", client.sid, seed.seed_file_name);
    goto cleanup;
  }
  for (u32 i = 0; i < count; ++i) {
    if (regions[i].start_byte < 0 || regions[i].end_byte < regions[i].start_byte ||
        (u32)regions[i].end_byte >= length) {
      log_warn("slave %d: invalid sync seed region: %s", client.sid, seed.seed_file_name);
      goto cleanup;
    }
  }
  imported = kl_init(lms);
  for (u32 i = 0; i < count; ++i) {
    message_t *message = ck_alloc(sizeof(*message));
    message->msize = regions[i].end_byte - regions[i].start_byte + 1;
    message->mdata = ck_memdup(bytes + regions[i].start_byte, message->msize);
    *kl_pushp(lms, imported) = message;
  }

  kl_messages = imported;
  response_buf = NULL;
  response_bytes = NULL;
  response_buf_size = 0;
  messages_sent = 0;
  corpus_read_or_sync = 2;
  active = true;
  if (!stop_soon) {
    u8 fault = run_target(argv, exec_tmout);
    if (!stop_soon && fault == FAULT_ERROR)
      log_error("slave %d: sync seed execution failed: %s", client.sid, seed.seed_file_name);
    if (!stop_soon && fault != FAULT_ERROR && messages_sent) {
      u8 accepted = save_if_interesting(argv, bytes, length, fault);
      queued_imported += accepted;
      log_info("slave %d: import seed %s accepted=%u paths_imported=%u",
               client.sid, seed.seed_file_name, accepted, queued_imported);
    }
  }

cleanup:
  if (active) {
    ck_free(response_buf);
    ck_free(response_bytes);
    response_buf = old_response;
    response_bytes = old_response_bytes;
    response_buf_size = old_response_size;
    messages_sent = old_sent;
    corpus_read_or_sync = old_sync;
    kl_messages = old_messages;
  }
  if (imported) delete_kl_messages(imported);
  ck_free(regions);
  ck_free(bytes);
  if (fd >= 0) close(fd);
}

void cmss_process_messages(char **argv) {
  mss_message_t msg;
  for (unsigned processed = 0; !stop_soon && processed < 64; ++processed) {
    ipc_status_t status = cmss_client_try_fetch(&client, &msg);
    if (status == IPC_EMPTY) break;
    if (status != IPC_OK) { stop_soon = 1; break; }
    switch (msg.cmd) {
      case SEED_ENSURE:
        log_info("slave %d: receive SEED_ENSURE from master", client.sid);
        break;
      case SYNC_SEED:
        slave_sync_seed_handler(&msg, argv);
        break;
      default:
        log_warn("slave %d: unexpected CMSS command %d", client.sid, msg.cmd);
        break;
    }
  }
}
