#include "internal.h"

static bool parse_archive_provenance(const char *path, u32 *seed_id_out, int *from_sid_out) {
  if (!path) return false;
  const char *base = strrchr(path, '/');
  base = base ? base + 1 : path;
  unsigned long seed_id = 0;
  int from_sid = -1;
  if (sscanf(base, "seed:%lu,from:%d,", &seed_id, &from_sid) != 2 || from_sid < 0) return false;
  *seed_id_out = (u32)seed_id;
  *from_sid_out = from_sid;
  return true;
}

static void record_import_meta(const char *local_path, const char *archive_path,
                               int from_sid, const char *adapter, u32 rewrites,
                               const char *host, u32 port) {
  if (!out_dir || !local_path || !archive_path) return;
  u8 *meta_path = alloc_printf("%s/cmss_import_meta.log", out_dir);
  int fd = open((const char *)meta_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd >= 0) {
    dprintf(fd, "local=%s archive=%s from_sid=%d adapter=%s rewrites=%u endpoint=%s:%u\n",
            local_path, archive_path, from_sid, adapter, rewrites,
            host ? host : "", port);
    close(fd);
  }
  ck_free(meta_path);
}

/* Import a bounded snapshot. The source queue file may disappear after open;
   constructing messages from these same bytes avoids reopening another file. */
void slave_sync_seed_handler(const mss_message_t *msg, char **argv) {
  seed_info_t seed;
  int fd = -1;
  u8 *bytes = NULL;
  region_t *regions = NULL;
  cmss_adapted_seed_t adapted = {0};
  adapted.source_endpoint_sid = -1;
  kl_lms_t *imported = NULL;
  u32 count = 0;
  bool active = false;
  kl_lms_t *old_messages = kl_messages;
  char *old_response = response_buf;
  u32 *old_response_bytes = response_bytes;
  int old_response_size = response_buf_size;
  u32 old_sent = messages_sent;
  u8 old_sync = corpus_read_or_sync;
  u8 *old_syncing_party = syncing_party;
  u32 old_syncing_case = syncing_case;
  u8 party_buf[64];

  if (stop_soon) return;
  if (msg->len != sizeof(seed)) {
    cmss_client_record_reject(&client);
    log_warn("slave %d: invalid sync seed payload length %d", client.sid, msg->len);
    return;
  }
  memcpy(&seed, msg->data, sizeof(seed));
  if (!memchr(seed.seed_file_name, 0, sizeof(seed.seed_file_name)) ||
      !seed.seed_file_name[0]) {
    cmss_client_record_reject(&client);
    log_warn("slave %d: invalid sync seed path", client.sid);
    return;
  }
  log_info("slave %d: receive seed %s from master request=%llu origin_sid=%d",
           client.sid, seed.seed_file_name, (unsigned long long)msg->request_id, msg->origin_sid);
  fd = open(seed.seed_file_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  struct stat st;
  if (fd < 0 || fstat(fd, &st)) {
    cmss_client_record_reject(&client);
    log_warn("slave %d: cannot read sync seed %s: %s", client.sid,
             seed.seed_file_name, strerror(errno));
    goto cleanup;
  }
  if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > MAX_FILE) {
    cmss_client_record_reject(&client);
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
      cmss_client_record_reject(&client);
      log_warn("slave %d: incomplete sync seed read: %s", client.sid, seed.seed_file_name);
      goto cleanup;
    }
    used += got;
  }
  if (close(fd)) {
    cmss_client_record_reject(&client);
    log_warn("slave %d: close sync seed failed: %s", client.sid, seed.seed_file_name);
    fd = -1; goto cleanup;
  }
  fd = -1;
  regions = (*extract_requests)(bytes, length, &count);
  if (!regions || !count || count > length) {
    cmss_client_record_reject(&client);
    log_warn("slave %d: invalid sync seed parse result: %s", client.sid, seed.seed_file_name);
    goto cleanup;
  }
  for (u32 i = 0; i < count; ++i) {
    if (regions[i].start_byte < 0 || regions[i].end_byte < regions[i].start_byte ||
        (u32)regions[i].end_byte >= length) {
      cmss_client_record_reject(&client);
      log_warn("slave %d: invalid sync seed region: %s", client.sid, seed.seed_file_name);
      goto cleanup;
    }
  }

  const char *proto = protocol_name ? (const char *)protocol_name
                                    : (extract_requests == &extract_requests_rtsp ? "RTSP" : NULL);
  char reject_reason[256] = {0};
  if (!cmss_adapt_seed_for_import(client.shada, client.sid, net_protocol,
                                  (const char *)net_ip, (uint16_t)net_port,
                                  bytes, length, regions, count, cmss_adapter_mode, proto,
                                  &adapted, reject_reason, sizeof(reject_reason))) {
    cmss_client_record_reject(&client);
    log_warn("slave %d: reject sync seed %s: %s", client.sid,
             seed.seed_file_name, reject_reason[0] ? reject_reason : "unmigratable seed");
    goto cleanup;
  }

  imported = kl_init(lms);
  for (u32 i = 0; i < adapted.region_count; ++i) {
    message_t *message = ck_alloc(sizeof(*message));
    message->msize = adapted.regions[i].end_byte - adapted.regions[i].start_byte + 1;
    message->mdata = ck_memdup(adapted.bytes + adapted.regions[i].start_byte, message->msize);
    *kl_pushp(lms, imported) = message;
  }

  kl_messages = imported;
  response_buf = NULL;
  response_bytes = NULL;
  response_buf_size = 0;
  messages_sent = 0;
  corpus_read_or_sync = 2;
  u32 parsed_seed_id = 0;
  int parsed_from_sid = adapted.source_endpoint_sid;
  if (parse_archive_provenance(seed.seed_file_name, &parsed_seed_id, &parsed_from_sid)) {
    snprintf((char *)party_buf, sizeof(party_buf), "cmss_fuzzer%d", parsed_from_sid);
    syncing_party = party_buf;
    syncing_case = parsed_seed_id;
  } else {
    syncing_party = NULL;
    syncing_case = 0;
  }
  active = true;
  if (!stop_soon) {
    u8 fault = run_target(argv, exec_tmout);
    if (!stop_soon && fault == FAULT_ERROR) {
      cmss_client_record_reject(&client);
      log_error("slave %d: sync seed execution failed: %s", client.sid, seed.seed_file_name);
    }
    if (!stop_soon && fault != FAULT_ERROR && messages_sent) {
      u8 accepted = save_if_interesting(argv, adapted.bytes, adapted.len, fault);
      queued_imported += accepted;
      uint64_t done_ms = ipc_now_ms();
      cmss_client_record_import(&client, msg, accepted, done_ms);
      uint64_t recv_import_ms = (msg->master_done_ms && done_ms >= msg->master_done_ms)
                                    ? (done_ms - msg->master_done_ms)
                                    : 0;
      uint64_t e2e_ms = (msg->created_ms && done_ms >= msg->created_ms)
                            ? (done_ms - msg->created_ms)
                            : 0;
      log_info("slave %d: import seed %s accepted=%u paths_imported=%u",
               client.sid, seed.seed_file_name, accepted, queued_imported);
      log_debug("slave %d: sync import timing request=%llu origin_sid=%d accepted=%u recv_import_ms=%llu e2e_ms=%llu",
                client.sid, (unsigned long long)msg->request_id, msg->origin_sid,
                accepted, (unsigned long long)recv_import_ms, (unsigned long long)e2e_ms);
      if (accepted) {
        const char *local_name = queue_top && queue_top->fname ? (const char *)queue_top->fname : "";
        const char *adapter_label = cmss_adapter_name();
        record_import_meta(local_name, seed.seed_file_name, parsed_from_sid,
                           adapter_label, adapted.rewrites,
                           (const char *)net_ip, net_port);
        log_info("slave %d: import provenance local=%s archive=%s from_sid=%d adapter=%s rewrites=%u endpoint=%s:%u",
                 client.sid, local_name, seed.seed_file_name, parsed_from_sid,
                 adapter_label, adapted.rewrites, net_ip ? (const char *)net_ip : "", net_port);
      }
    } else if (!stop_soon && fault != FAULT_ERROR && !messages_sent) {
      cmss_client_record_reject(&client);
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
    syncing_party = old_syncing_party;
    syncing_case = old_syncing_case;
    kl_messages = old_messages;
  }
  if (imported) delete_kl_messages(imported);
  cmss_adapted_seed_free(&adapted);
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
