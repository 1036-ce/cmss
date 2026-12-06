#include <sys/stat.h>
#include <openssl/sha.h>
#include <filesystem>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <vector>
#include "config.h"

#include "master.h"
#include "supervisor.h"

int cmss_configured_log_level() {
  const char *verbose = getenv(CMSS_VERBOSE_LOG_ENV);
  if (verbose && strcmp(verbose, "1") == 0) return LOG_TRACE;
  const char *level = getenv(CMSS_LOG_LEVEL_ENV);
  if (!level || !level[0]) return LOG_INFO;
  if (!strcasecmp(level, "trace")) return LOG_TRACE;
  if (!strcasecmp(level, "debug")) return LOG_DEBUG;
  if (!strcasecmp(level, "info")) return LOG_INFO;
  if (!strcasecmp(level, "warn") || !strcasecmp(level, "warning")) return LOG_WARN;
  if (!strcasecmp(level, "error")) return LOG_ERROR;
  return LOG_INFO;
}

uint64_t cmss_summary_interval_ms() {
  const char *env = getenv(CMSS_SUMMARY_INTERVAL_ENV);
  if (!env || env[0] < '0' || env[0] > '9') return CMSS_DEFAULT_SUMMARY_INTERVAL_MS;
  for (const char *p = env; *p; ++p) {
    if (*p < '0' || *p > '9') return CMSS_DEFAULT_SUMMARY_INTERVAL_MS;
  }
  errno = 0;
  char *end = nullptr;
  unsigned long long v = strtoull(env, &end, 10);
  if (errno || !end || *end != '\0' || v < 100ULL || v > 3600000ULL) {
    return CMSS_DEFAULT_SUMMARY_INTERVAL_MS;
  }
  return static_cast<uint64_t>(v);
}

bool parse_instance_count(const char *arg, int *out) {
  if (!arg || arg[0] < '0' || arg[0] > '9') return false;
  for (const char *p = arg; *p; ++p) {
    if (*p < '0' || *p > '9') return false;
  }
  errno = 0;
  char *end = nullptr;
  long parsed = strtol(arg, &end, 10);
  if (errno || !end || *end != '\0' || parsed < 1 || parsed > MAX_PROCESS_CNT) return false;
  if (out) *out = static_cast<int>(parsed);
  return true;
}

char *resolve_executable_path(const char *arg, std::string *error_out) {
  if (!arg || !arg[0]) {
    if (error_out) *error_out = "empty executable path";
    errno = EINVAL;
    return nullptr;
  }
  char *resolved = realpath(arg, nullptr);
  if (!resolved) {
    if (error_out) *error_out = strerror(errno);
    return nullptr;
  }
  struct stat st{};
  if (stat(resolved, &st) != 0) {
    if (error_out) *error_out = strerror(errno);
    free(resolved);
    return nullptr;
  }
  if (!S_ISREG(st.st_mode)) {
    if (error_out) *error_out = "path is not a regular executable file";
    free(resolved);
    errno = EACCES;
    return nullptr;
  }
  if (access(resolved, X_OK) != 0) {
    if (error_out) *error_out = strerror(errno);
    free(resolved);
    return nullptr;
  }
  return resolved;
}

bool log_init() {
  int fd = open("master.log", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0666);
  if (fd < 0) return false;
  FILE *fp = fdopen(fd, "w");
  if (!fp) { close(fd); return false; }
	log_set_level(LOG_ERROR);
	log_add_fp(fp, cmss_configured_log_level());
  return true;
}

static bool outputs_available(int count, bool include_lock) {
  std::vector<std::string> paths = {"master", "master.log", "cvg_map", "cvg_map.partial",
    "cvg_map.tmp", "cvg_map.partial.tmp"};
  if (include_lock) paths.push_back(".cmss-task.lock");
  for (int sid = 0; sid < count; ++sid) {
    paths.push_back("fuzzer" + std::to_string(sid));
    paths.push_back("slave" + std::to_string(sid) + ".log");
  }
  for (const auto &path : paths) {
    struct stat st;
    if (!lstat(path.c_str(), &st) || errno != ENOENT) {
      fprintf(stderr, "CMSS refuses existing/uninspectable output %s; choose a fresh run directory\n", path.c_str());
      return false;
    }
  }
  return true;
}
bool task_root_guard::acquire(int count) {
  if (!outputs_available(count, true)) return false;
  fd = open(".cmss-task.lock", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
  if (fd < 0) { perror("CMSS run directory already reserved"); return false; }
  owner = getpid();
  return outputs_available(count, false);
}
bool task_root_guard::release() {
  if (fd < 0) return true;
  bool ok = true;
  if (owner == getpid() && !retain) {
    struct stat own, named;
    if (!fstat(fd, &own) && !lstat(".cmss-task.lock", &named) &&
        own.st_dev == named.st_dev && own.st_ino == named.st_ino) {
      if (unlink(".cmss-task.lock")) { perror("CMSS remove own task reservation"); ok = false; }
    } else { fprintf(stderr,"CMSS task reservation missing/replaced/unverifiable; not removed\n"); ok = false; }
  } else if (retain && owner == getpid()) {
    fprintf(stderr,"CMSS retaining task reservation; inspect all task processes before manual cleanup\n"); ok = false;
  }
  if (close(fd)) { perror("CMSS close task reservation"); ok = false; }
  fd = -1;
  return ok;
}
task_root_guard::~task_root_guard() { release(); }

std::string get_sha512_str(const char *str, std::size_t len) {
	unsigned char hash[SHA512_DIGEST_LENGTH];
	SHA512((const unsigned char *)str, len, hash);
	return std::string(reinterpret_cast<const char *>(hash), SHA512_DIGEST_LENGTH);
}

/* Queue files are immutable after publication. Copy the bounded mapping so
   hashing and archiving use the same bytes, with input resources closed first. */
static bool read_seed(const char *path, std::string &content) {
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) {
    log_error("master: open sync seed %s failed: %s", path, strerror(errno));
    return false;
  }
  struct stat st;
  void *mapping = MAP_FAILED;
  size_t length = 0;
  bool success = false;
  do {
    if (fstat(fd, &st)) {
      log_error("master: stat sync seed %s failed: %s", path, strerror(errno));
      break;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > MAX_FILE) {
      log_error("master: reject sync seed type/size: %s", path);
      break;
    }
    length = static_cast<size_t>(st.st_size);
    mapping = mmap(nullptr, length, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED) {
      log_error("master: map sync seed %s failed: %s", path, strerror(errno));
      break;
    }
    content.assign(static_cast<const char *>(mapping), length);
    success = true;
  } while (false);
  if (mapping != MAP_FAILED && munmap(mapping, length)) {
    log_error("master: unmap sync seed %s failed: %s", path, strerror(errno));
    success = false;
  }
  if (close(fd)) {
    log_error("master: close sync seed %s failed: %s", path, strerror(errno));
    success = false;
  }
  return success;
}

static ipc_status_t send_or_queue(int sid, shared_data_t *shared, const mss_message_t &msg,
                                  ipc_pending_t *pending) {
  if (pending) return ipc_pending_add(pending, sid, &msg, HELLO, ipc_now_ms(), 0);
  return master_send_one(sid, shared, &msg, message_real_length(&msg));
}
static ipc_status_t acknowledge_cmd(shared_data_t *shared, int to_sid, cmd_t cmd,
                                    uint64_t request_id, ipc_pending_t *pending) {
  mss_message_t ack{}; ack.from = -1; ack.to = to_sid;
  ack.cmd = cmd; ack.request_id = request_id;
  return send_or_queue(to_sid, shared, ack, pending);
}
static ipc_status_t acknowledge(shared_data_t *shared, const mss_message_t &received,
                                ipc_pending_t *pending) {
  return acknowledge_cmd(shared, received.from, SEED_ENSURE, received.request_id, pending);
}

static bool write_all_exclusive(const std::string &path, const void *data, size_t len) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
  if (fd < 0) {
    log_error("master: create file %s failed: %s", path.c_str(), strerror(errno));
    return false;
  }
  const char *ptr = static_cast<const char *>(data);
  bool ok = true;
  for (size_t written = 0; written < len;) {
    ssize_t res = write(fd, ptr + written, len - written);
    if (res < 0 && errno == EINTR) continue;
    if (res <= 0) {
      log_error("master: write file %s failed: %s", path.c_str(),
                res ? strerror(errno) : "zero-byte write");
      ok = false;
      break;
    }
    written += static_cast<size_t>(res);
  }
  if (close(fd)) {
    log_error("master: close file %s failed: %s", path.c_str(), strerror(errno));
    ok = false;
  }
  if (!ok) unlink(path.c_str());
  return ok;
}

static bool write_ipsm_dot(const std::set<uint32_t> &states,
                           const std::set<std::pair<uint32_t, uint32_t>> &edges) {
  std::string tmp = std::string(MASTER_DIR_NAME) + "/ipsm.dot.tmp";
  std::string dst = std::string(MASTER_DIR_NAME) + "/ipsm.dot";
  std::string out = "digraph g {\n";
  for (uint32_t s : states) {
    out += "  " + std::to_string(s) + " [color=blue];\n";
  }
  for (const auto &e : edges) {
    out += "  " + std::to_string(e.first) + " -> " + std::to_string(e.second) + " [color=blue];\n";
  }
  out += "}\n";
  unlink(tmp.c_str());
  if (!write_all_exclusive(tmp, out.data(), out.size())) return false;
  if (rename(tmp.c_str(), dst.c_str()) != 0) {
    log_error("master: rename %s -> %s failed: %s", tmp.c_str(), dst.c_str(), strerror(errno));
    unlink(tmp.c_str());
    return false;
  }
  return true;
}

static ipc_status_t ingest_slot_seed(master_session &sess, const mss_message_t &msg) {
  cmss_slot_ref_t ref{};
  memcpy(&ref, msg.data, sizeof(ref));
  size_t cap = 0;
  uint8_t *slot = shared_data_uplink_slot(sess.shared, msg.from, &cap);
  if (!slot || ref.payload_len < sizeof(cmss_seed_payload_hdr_t) || ref.payload_len > cap) {
    log_error("master: invalid payload slot ref from=%d len=%u cap=%zu",
              msg.from, ref.payload_len, cap);
    return IPC_INVALID;
  }
  __atomic_thread_fence(__ATOMIC_ACQUIRE);
  cmss_seed_payload_hdr_t hdr{};
  memcpy(&hdr, slot, sizeof(hdr));
  size_t expected = 0;
  if (hdr.magic != CMSS_SEED_PAYLOAD_MAGIC || hdr.seed_len > MAX_FILE ||
      !cmss_seed_payload_total_bytes(hdr.seed_len, hdr.region_count, hdr.total_state_entries, &expected) ||
      expected != ref.payload_len) {
    log_error("master: malformed seed payload header from=%d magic=0x%x seed_len=%u regions=%u states=%u",
              msg.from, hdr.magic, hdr.seed_len, hdr.region_count, hdr.total_state_entries);
    return IPC_INVALID;
  }
  const uint8_t *seed_ptr = slot + sizeof(hdr);
  const uint8_t *reg_ptr = seed_ptr + hdr.seed_len;
  const uint8_t *st_ptr = reg_ptr + static_cast<size_t>(hdr.region_count) * sizeof(cmss_wire_region_t);

  std::vector<cmss_wire_region_t> regions(hdr.region_count);
  memcpy(regions.data(), reg_ptr, regions.size() * sizeof(cmss_wire_region_t));
  for (const auto &r : regions) {
    if (r.start_byte < 0 || r.end_byte < r.start_byte ||
        static_cast<uint32_t>(r.end_byte) >= hdr.seed_len ||
        r.state_offset > hdr.total_state_entries ||
        r.state_count > hdr.total_state_entries - r.state_offset) {
      log_error("master: out-of-bounds region in seed payload from=%d", msg.from);
      return IPC_INVALID;
    }
  }
  std::vector<uint32_t> state_ids(hdr.total_state_entries);
  if (hdr.total_state_entries) {
    memcpy(state_ids.data(), st_ptr, state_ids.size() * sizeof(uint32_t));
  }

  std::string digest = get_sha512_str(reinterpret_cast<const char *>(seed_ptr), hdr.seed_len);
  if (sess.global_pool_hashes.count(digest)) {
    ++sess.seeds_deduped;
    return acknowledge_cmd(sess.shared, msg.from, BOOTSTRAP_ACK, msg.request_id, &sess.pending);
  }

  cmss_global_seed_t entry{};
  entry.id = static_cast<uint32_t>(sess.global_pool.size());
  entry.origin_sid = msg.from;
  entry.flags = hdr.flags;
  entry.generating_state_id = hdr.generating_state_id;
  entry.unique_state_count = hdr.unique_state_count;
  entry.bitmap_size = hdr.bitmap_size;
  entry.exec_cksum = hdr.exec_cksum;
  entry.depth = hdr.depth;
  entry.exec_us = hdr.exec_us;
  entry.bytes.assign(seed_ptr, seed_ptr + hdr.seed_len);
  entry.regions = std::move(regions);
  entry.state_ids = std::move(state_ids);
  entry.trace_mini.assign(hdr.trace_mini, hdr.trace_mini + sizeof(hdr.trace_mini));

  std::string qdir = std::string(MASTER_DIR_NAME) + "/queue";
  std::string rqdir = std::string(MASTER_DIR_NAME) + "/replayable-queue";
  if ((mkdir(qdir.c_str(), 0700) != 0 && errno != EEXIST) ||
      (mkdir(rqdir.c_str(), 0700) != 0 && errno != EEXIST)) {
    log_error("master: ensure queue dirs failed: %s", strerror(errno));
    return IPC_ERROR;
  }

  char suffix[64];
  snprintf(suffix, sizeof(suffix), "id:%06u,orig:sid%d", entry.id, msg.from);
  entry.queue_path = qdir + "/" + suffix;
  entry.replayable_path = rqdir + "/" + suffix;

  if (!write_all_exclusive(entry.queue_path, entry.bytes.data(), entry.bytes.size())) {
    return IPC_ERROR;
  }
  std::string replay_buf;
  replay_buf.reserve(entry.bytes.size() + entry.regions.size() * 4u);
  for (const auto &r : entry.regions) {
    uint32_t mlen = static_cast<uint32_t>(r.end_byte - r.start_byte + 1);
    replay_buf.append(reinterpret_cast<const char *>(&mlen), sizeof(mlen));
    replay_buf.append(reinterpret_cast<const char *>(entry.bytes.data() + r.start_byte), mlen);
  }
  if (!write_all_exclusive(entry.replayable_path, replay_buf.data(), replay_buf.size())) {
    unlink(entry.queue_path.c_str());
    return IPC_ERROR;
  }

  bool graph_changed = false;
  for (const auto &r : entry.regions) {
    if (r.state_count <= 1) continue;
    for (uint32_t k = 0; k < r.state_count; ++k) {
      uint32_t cur = entry.state_ids[r.state_offset + k];
      if (sess.global_states.insert(cur).second) graph_changed = true;
      if (k > 0) {
        uint32_t prev = entry.state_ids[r.state_offset + k - 1];
        if (sess.global_ipsm_edges.insert({prev, cur}).second) graph_changed = true;
      }
    }
  }
  if (graph_changed && !write_ipsm_dot(sess.global_states, sess.global_ipsm_edges)) {
    return IPC_ERROR;
  }

  sess.global_pool_hashes.insert(std::move(digest));
  sess.global_pool.push_back(std::move(entry));
  ++sess.seeds_archived;
  return acknowledge_cmd(sess.shared, msg.from, BOOTSTRAP_ACK, msg.request_id, &sess.pending);
}

ipc_status_t master_sync_seed_handler(
    int slave_cnt, shared_data_t *shada,
    std::unordered_map<std::string, seed_info_t> &seed_pool,
    const mss_message_t &receive_msg, ipc_pending_t *pending, bool *archived_new) {

  if (archived_new) *archived_new = false;
  seed_info_t seed_info{};
  if (receive_msg.cmd != SYNC_SEED || !receive_msg.request_id ||
      receive_msg.len != sizeof(seed_info) || receive_msg.from < 0 ||
      receive_msg.from >= slave_cnt || slave_cnt > MAX_PROCESS_CNT) {
    log_error("master: invalid sync seed notification from=%d length=%d",
              receive_msg.from, receive_msg.len);
    return IPC_INVALID;
  }
  memcpy(&seed_info, receive_msg.data, sizeof(seed_info));
  if (!seed_info.seed_file_name[0] ||
      !memchr(seed_info.seed_file_name, 0, sizeof(seed_info.seed_file_name))) {
    log_error("master: invalid sync seed path from=%d", receive_msg.from);
    return IPC_INVALID;
  }
	log_info("master: receive SYNC_SEED from slave %d request=%llu seed_file_name=%s",
	         receive_msg.from, (unsigned long long)receive_msg.request_id, seed_info.seed_file_name);

  std::string content;
  if (!read_seed(seed_info.seed_file_name, content)) return IPC_ERROR;
  std::string sha512 = get_sha512_str(content.data(), content.size());
  if (seed_pool.count(sha512)) {
    log_info("seed: %s has existed in global seed pool from=%d request=%llu",
             seed_info.seed_file_name, receive_msg.from, (unsigned long long)receive_msg.request_id);
    return acknowledge(shada, receive_msg, pending);
  }
  seed_info_t archived{};
  if (!master_save_seed(receive_msg.from, seed_info.seed_file_name,
                        content.data(), content.size(), &archived)) return IPC_ERROR;
  seed_pool.emplace(std::move(sha512), archived);
  if (archived_new) *archived_new = true;

	mss_message_t send_msg{};
  send_msg.request_id = receive_msg.request_id;
  send_msg.created_ms = receive_msg.created_ms;
  send_msg.enqueued_ms = receive_msg.enqueued_ms;
  send_msg.origin_sid = receive_msg.from;
	send_msg.from = -1;
	send_msg.to   = -2;
	send_msg.cmd  = SYNC_SEED;
	send_msg.len  = receive_msg.len;
	memcpy(send_msg.data, &archived, sizeof(archived));
  send_msg.master_done_ms = ipc_now_ms();
  for (int sid = 0; sid < slave_cnt; ++sid) {
    if (sid == receive_msg.from) continue;
    ipc_status_t status = send_or_queue(sid, shada, send_msg, pending);
    if (status != IPC_OK) return status;
  }
	log_info("master: broadcast SYNC_SEED request=%llu from=%d archive=%s",
	         (unsigned long long)receive_msg.request_id, receive_msg.from, archived.seed_file_name);

  return acknowledge(shada, receive_msg, pending);
}


ipc_status_t master_send_one(int sid, shared_data_t* shada, const mss_message_t *msg, int len) {
  if (sid < 0 || sid >= shada->slave_count || message_validate(msg, len, shada->slave_count) != IPC_OK)
    return IPC_INVALID;
  ring_buffer_t *ring_buf = &shada->ring_bufs[sid];
  return ring_buf_push_msg(ring_buf, (const char*)msg, len);
}

ipc_status_t master_send_all(int slave_cnt, shared_data_t* shada, const mss_message_t *msg, int len) {
  return master_send_all_except(slave_cnt, -1, shada, msg, len);
}

ipc_status_t master_send_all_except(int slave_cnt, int sid, shared_data_t* shada, const mss_message_t *msg, int len) {
  if (slave_cnt < 1 || slave_cnt > shada->slave_count) return IPC_INVALID;
  ipc_status_t result = IPC_OK;
  for (int id = 0; id < slave_cnt; ++id) {
    if (id == sid) {
      continue;
    }
    ipc_status_t status = master_send_one(id, shada, msg, len);
    if (status != IPC_OK) result = status;
  }
  return result;
}

ipc_status_t master_try_fetch(msg_queue_t* msg_que, mss_message_t* msg, int count) {
  int len;
  ipc_status_t status = msg_queue_try_get_msg(msg_que, (char*)msg, sizeof(*msg), &len);
  return status == IPC_OK ? message_validate(msg, len, count) : status;
}

master_session::master_session(shared_data_t *s) : shared(s) {
  ipc_pending_init(&pending, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);
}
master_session::~master_session() { ipc_pending_clear(&pending); }
ipc_status_t master_session::start() {
  for (int sid = 0; sid < shared->slave_count; ++sid) {
    mss_message_t msg{}; msg.cmd = ARGS; msg.from = -1; msg.to = sid; msg.request_id = 1;
    args_t args = args_common(sid); msg.len = sizeof(args); memcpy(msg.data, &args, sizeof(args));
    ipc_status_t status = ipc_pending_add(&pending, sid, &msg, ARGS_ENSURE, ipc_now_ms(), CMSS_CONFIG_TIMEOUT_MS);
    if (status != IPC_OK) return status;
  }
  return IPC_OK;
}
ipc_status_t master_session::service(bool *did_work) {
  if (did_work) *did_work = false;
  for (unsigned processed = 0; processed < 64; ++processed) {
    mss_message_t msg{};
    ipc_status_t status = master_try_fetch(&shared->msg_que, &msg, shared->slave_count);
    if (status == IPC_BUSY) {
      if (!busy_since) busy_since = ipc_now_ms();
      if (ipc_now_ms() - busy_since >= CMSS_REQUEST_TIMEOUT_MS) {
        log_error("master: uplink lock timeout"); return IPC_TIMEOUT;
      }
      break;
    }
    busy_since = 0;
    if (status == IPC_EMPTY) break;
    if (did_work) *did_work = true;
    if (status != IPC_OK || msg.to != -1 || msg.from < 0) return IPC_INVALID;
    ++uplink_received;
    if (msg.cmd == ARGS_ENSURE && msg.request_id == 1) {
      configured[msg.from] = true;
      ipc_pending_ack(&pending, msg.from, ARGS_ENSURE, msg.request_id);
      log_debug("master: ARGS_ENSURE from=%d request=%llu", msg.from, (unsigned long long)msg.request_id);
    } else if (msg.cmd == SYNC_SEED && configured[msg.from]) {
      uint64_t proc_start = ipc_now_ms();
      if (msg.enqueued_ms && proc_start >= msg.enqueued_ms) {
        uint64_t uplink_ms = proc_start - msg.enqueued_ms;
        ++uplink_delay_count;
        uplink_delay_sum_ms += uplink_ms;
        if (uplink_ms > uplink_delay_max_ms) uplink_delay_max_ms = uplink_ms;
      }
      if (msg.request_id <= accepted[msg.from]) status = acknowledge(shared, msg, &pending);
      else if (msg.request_id != accepted[msg.from] + 1) return IPC_INVALID;
      else {
        ++seeds_received;
        bool archived_new = false;
        status = master_sync_seed_handler(shared->slave_count, shared, seeds, msg, &pending, &archived_new);
        if (status == IPC_OK) {
          accepted[msg.from] = msg.request_id;
          if (archived_new) {
            ++seeds_archived;
            downlink_broadcasts += static_cast<uint64_t>(shared->slave_count > 1 ? shared->slave_count - 1 : 0);
          } else {
            ++seeds_deduped;
          }
        } else {
          ++seeds_failed;
        }
      }
      uint64_t proc_end = ipc_now_ms();
      uint64_t proc_ms = proc_end >= proc_start ? (proc_end - proc_start) : 0;
      ++master_proc_count;
      master_proc_sum_ms += proc_ms;
      if (proc_ms > master_proc_max_ms) master_proc_max_ms = proc_ms;
      log_debug("master: processed SYNC_SEED from=%d request=%llu proc_ms=%llu",
                msg.from, (unsigned long long)msg.request_id, (unsigned long long)proc_ms);
      if (status != IPC_OK) return status;
    } else if (msg.cmd == BOOTSTRAP_SEED && msg.from == 0 && configured[0]) {
      if (msg.request_id <= bootstrap_accepted) {
        status = acknowledge_cmd(shared, 0, BOOTSTRAP_ACK, msg.request_id, &pending);
      } else if (msg.request_id != bootstrap_accepted + 1) {
        return IPC_INVALID;
      } else {
        ++seeds_received;
        status = ingest_slot_seed(*this, msg);
        if (status == IPC_OK) bootstrap_accepted = msg.request_id;
        else ++seeds_failed;
      }
      if (status != IPC_OK) return status;
    } else if (msg.cmd == BOOTSTRAP_DONE && msg.from == 0 && configured[0]) {
      if (msg.request_id <= bootstrap_accepted) {
        status = acknowledge_cmd(shared, 0, BOOTSTRAP_ACK, msg.request_id, &pending);
      } else if (msg.request_id != bootstrap_accepted + 1) {
        return IPC_INVALID;
      } else {
        cmss_bootstrap_done_t done{};
        memcpy(&done, msg.data, sizeof(done));
        if (global_pool.empty() ||
            (done.state_aware && (global_states.empty() || done.state_count == 0))) {
          log_error("master: bootstrap failed initial_pool=%zu states=%zu state_aware=%u reported_states=%u",
                    global_pool.size(), global_states.size(), done.state_aware, done.state_count);
          shared_data_set_bootstrap_state(shared, CMSS_BOOTSTRAP_FAILED);
          shared_data_fail(shared);
          return IPC_INVALID;
        }
        bootstrap_accepted = msg.request_id;
        shared_data_set_bootstrap_state(shared, CMSS_BOOTSTRAP_READY);
        log_info("master: bootstrap ready pool=%zu states=%zu edges=%zu",
                 global_pool.size(), global_states.size(), global_ipsm_edges.size());
        status = acknowledge_cmd(shared, 0, BOOTSTRAP_ACK, msg.request_id, &pending);
      }
      if (status != IPC_OK) return status;
    } else return IPC_INVALID;
  }
  uint64_t sent_before = pending.msgs_sent;
  ipc_status_t pump_status = ipc_pending_pump(&pending, shared, false, ipc_now_ms());
  if (did_work && pending.msgs_sent != sent_before) *did_work = true;
  return pump_status;
}

void master_session::log_metrics_summary(const process_supervisor &processes, bool final) const {
  uint32_t registered = __atomic_load_n(&shared->registered_instances, __ATOMIC_ACQUIRE);
  size_t active_children = 0;
  for (const auto &c : processes.children) {
    if (!c.reaped) ++active_children;
  }
  int uplink_hwm = ipc_queue_high_water(&shared->msg_que.state);
  int downlink_hwm_max = 0;
  for (int sid = 0; sid < shared->slave_count; ++sid) {
    int h = ipc_queue_high_water(&shared->ring_bufs[sid].state);
    if (h > downlink_hwm_max) downlink_hwm_max = h;
  }
  uint64_t mproc_avg = master_proc_count ? (master_proc_sum_ms / master_proc_count) : 0;
  uint64_t uwait_avg = uplink_delay_count ? (uplink_delay_sum_ms / uplink_delay_count) : 0;
  log_info("master: metrics summary final=%d registered=%u/%d active=%zu uplink_rx=%llu seeds_rx=%llu "
           "seeds_archived=%llu deduped=%llu failed=%llu broadcasts=%llu uplink_hwm=%d downlink_hwm_max=%d "
           "pending_acks=%zu pending_retries=%llu pending_dropped=%llu master_proc_avg_ms=%llu master_proc_max_ms=%llu "
           "uplink_wait_avg_ms=%llu uplink_wait_max_ms=%llu",
           final ? 1 : 0, registered, shared->slave_count, active_children,
           (unsigned long long)uplink_received, (unsigned long long)seeds_received,
           (unsigned long long)seeds_archived, (unsigned long long)seeds_deduped,
           (unsigned long long)seeds_failed, (unsigned long long)downlink_broadcasts,
           uplink_hwm, downlink_hwm_max, pending.pending_ack_count,
           (unsigned long long)pending.retries, (unsigned long long)pending.dropped_or_failed,
           (unsigned long long)mproc_avg, (unsigned long long)master_proc_max_ms,
           (unsigned long long)uwait_avg, (unsigned long long)uplink_delay_max_ms);
  for (int sid = 0; sid < shared->slave_count; ++sid) {
    const cmss_instance_metrics_t *m = &shared->metrics[sid];
    int alive = (sid < static_cast<int>(processes.children.size()) && !processes.children[sid].reaped) ? 1 : 0;
    uint64_t sent = __atomic_load_n(&m->msg_sent, __ATOMIC_ACQUIRE);
    uint64_t retries = __atomic_load_n(&m->msg_retries, __ATOMIC_ACQUIRE);
    uint64_t received = __atomic_load_n(&m->msg_received, __ATOMIC_ACQUIRE);
    uint64_t disc = __atomic_load_n(&m->seeds_discovered, __ATOMIC_ACQUIRE);
    uint64_t imp = __atomic_load_n(&m->seeds_imported, __ATOMIC_ACQUIRE);
    uint64_t no_cov = __atomic_load_n(&m->seeds_import_no_cov, __ATOMIC_ACQUIRE);
    uint64_t rej = __atomic_load_n(&m->seeds_rejected, __ATOMIC_ACQUIRE);
    uint64_t execs = __atomic_load_n(&m->execs_done, __ATOMIC_ACQUIRE);
    uint64_t last_act = __atomic_load_n(&m->last_activity_ms, __ATOMIC_ACQUIRE);
    uint64_t packs = __atomic_load_n(&m->pending_ack_count, __ATOMIC_ACQUIRE);
    uint64_t phwm = __atomic_load_n(&m->pending_bytes_hwm, __ATOMIC_ACQUIRE);
    uint64_t gc = __atomic_load_n(&m->gen_enq_count, __ATOMIC_ACQUIRE);
    uint64_t gsum = __atomic_load_n(&m->gen_enq_sum_ms, __ATOMIC_ACQUIRE);
    uint64_t gmax = __atomic_load_n(&m->gen_enq_max_ms, __ATOMIC_ACQUIRE);
    uint64_t rc = __atomic_load_n(&m->recv_imp_count, __ATOMIC_ACQUIRE);
    uint64_t rsum = __atomic_load_n(&m->recv_imp_sum_ms, __ATOMIC_ACQUIRE);
    uint64_t rmax = __atomic_load_n(&m->recv_imp_max_ms, __ATOMIC_ACQUIRE);
    uint64_t ec = __atomic_load_n(&m->e2e_count, __ATOMIC_ACQUIRE);
    uint64_t esum = __atomic_load_n(&m->e2e_sum_ms, __ATOMIC_ACQUIRE);
    uint64_t emax = __atomic_load_n(&m->e2e_max_ms, __ATOMIC_ACQUIRE);
    int dl_hwm = ipc_queue_high_water(&shared->ring_bufs[sid].state);
    log_info("master: instance metrics sid=%d alive=%d execs=%llu discovered=%llu imported=%llu import_no_cov=%llu "
             "rejected=%llu sent=%llu retries=%llu received=%llu downlink_hwm=%d pending_acks=%llu pending_hwm_bytes=%llu "
             "last_activity_ms=%llu gen_enq_avg_ms=%llu gen_enq_max_ms=%llu recv_imp_avg_ms=%llu recv_imp_max_ms=%llu "
             "e2e_avg_ms=%llu e2e_max_ms=%llu",
             sid, alive, (unsigned long long)execs, (unsigned long long)disc,
             (unsigned long long)imp, (unsigned long long)no_cov, (unsigned long long)rej,
             (unsigned long long)sent, (unsigned long long)retries, (unsigned long long)received,
             dl_hwm, (unsigned long long)packs, (unsigned long long)phwm, (unsigned long long)last_act,
             (unsigned long long)(gc ? gsum / gc : 0), (unsigned long long)gmax,
             (unsigned long long)(rc ? rsum / rc : 0), (unsigned long long)rmax,
             (unsigned long long)(ec ? esum / ec : 0), (unsigned long long)emax);
  }
}

char* get_slave_path(int argc, char **argv) {
  char *path = realpath(*(argv + 2), NULL);
  return path;
}

char** gen_slave_argv(int argc, char **argv) {
  char** slave_argv = (char**)malloc(sizeof(char*) * (argc - 1));

  for (int i = 2; i < argc; ++i) {
    slave_argv[i - 2] = argv[i];
  }
  slave_argv[argc - 2] = NULL;

  return slave_argv;
}

bool master_dir_init() {
  if (mkdir(MASTER_DIR_NAME, 0700)) { perror("CMSS create master archive"); return false; }
  log_info("master_dir_init success");
  return true;
}

bool master_save_seed(int from, const char* orig_name, const char* content, std::size_t len, seed_info_t *archived) {
  static size_t seed_id = 0;

  std::string name = std::filesystem::path(orig_name).filename().string();
  size_t pos = name.find("id:");
  std::string orig_id = pos == std::string::npos ? "unknown" : name.substr(pos + 3, 6);
  if (orig_id.find('/') != std::string::npos) orig_id = "unknown";
  std::string prefix{MASTER_DIR_NAME};
  std::string seed_file_path = prefix + "/seed:" + std::to_string(seed_id) + ",from:" + std::to_string(from) + ",orig_id:" + orig_id;
  if (seed_file_path.size() >= FILE_NAME_SIZE) {
    log_error("master: archive path exceeds wire limit"); return false;
  }

  int fd = open(seed_file_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
  if (fd < 0) {
    log_error("master: create archive %s for %s failed: %s",
              seed_file_path.c_str(), orig_name, strerror(errno));
    return false;
  }
  bool success = true;
  for (size_t written = 0; written < len;) {
    ssize_t result = write(fd, content + written, len - written);
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) {
      log_error("master: write archive %s failed: %s", seed_file_path.c_str(),
                result ? strerror(errno) : "zero-byte write");
      success = false;
      break;
    }
    written += static_cast<size_t>(result);
  }
  if (close(fd)) {
    log_error("master: close archive %s failed: %s", seed_file_path.c_str(), strerror(errno));
    success = false;
  }
  if (!success) {
    if (unlink(seed_file_path.c_str()))
      log_error("master: remove incomplete archive %s failed: %s", seed_file_path.c_str(), strerror(errno));
    return false;
  }
  ++seed_id;
  if (archived) {
    memset(archived, 0, sizeof(*archived));
    memcpy(archived->seed_file_name, seed_file_path.c_str(), seed_file_path.size() + 1);
  }
  log_info("master: save seed %s as %s", orig_name, seed_file_path.c_str());
  return true;
}
