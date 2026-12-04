#include <sys/stat.h>
#include <openssl/sha.h>
#include <filesystem>
#include <cerrno>
#include <cstring>
#include "config.h"

#include "master.h"

void log_init() {
	FILE *fp = fopen("master.log", "a");
	log_set_level(LOG_ERROR);
	log_add_fp(fp, LOG_TRACE);
}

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
static ipc_status_t acknowledge(shared_data_t *shared, const mss_message_t &received,
                                ipc_pending_t *pending) {
  mss_message_t ack{}; ack.from = -1; ack.to = received.from;
  ack.cmd = SEED_ENSURE; ack.request_id = received.request_id;
  return send_or_queue(received.from, shared, ack, pending);
}

ipc_status_t master_sync_seed_handler(
    int slave_cnt, shared_data_t *shada,
    std::unordered_map<std::string, seed_info_t> &seed_pool,
    const mss_message_t &receive_msg, ipc_pending_t *pending) {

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
	log_info("master: receive SYNC_SEED from slave %d, "
	         "seed_file_name is: %s",
	         receive_msg.from, seed_info.seed_file_name);

  std::string content;
  if (!read_seed(seed_info.seed_file_name, content)) return IPC_ERROR;
  std::string sha512 = get_sha512_str(content.data(), content.size());
  if (seed_pool.count(sha512)) {
    log_info("seed: %s has existed in global seed pool", seed_info.seed_file_name);
    return acknowledge(shada, receive_msg, pending);
  }
  if (!master_save_seed(receive_msg.from, seed_info.seed_file_name,
                        content.data(), content.size())) return IPC_ERROR;
  seed_pool.emplace(std::move(sha512), seed_info);

	mss_message_t send_msg{};
  send_msg.request_id = receive_msg.request_id;
	send_msg.from = -1;
	send_msg.to   = -2;
	send_msg.cmd  = SYNC_SEED;
	send_msg.len  = receive_msg.len;
	memcpy(send_msg.data, &seed_info, receive_msg.len);
  for (int sid = 0; sid < slave_cnt; ++sid) {
    if (sid == receive_msg.from) continue;
    ipc_status_t status = send_or_queue(sid, shada, send_msg, pending);
    if (status != IPC_OK) return status;
  }
	log_info("master: send all other slaves SYNC_SEED");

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
ipc_status_t master_session::service() {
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
    if (status != IPC_OK || msg.to != -1 || msg.from < 0) return IPC_INVALID;
    if (msg.cmd == ARGS_ENSURE && msg.request_id == 1) {
      configured[msg.from] = true;
      ipc_pending_ack(&pending, msg.from, ARGS_ENSURE, msg.request_id);
    } else if (msg.cmd == SYNC_SEED && configured[msg.from]) {
      if (msg.request_id <= accepted[msg.from]) status = acknowledge(shared, msg, &pending);
      else if (msg.request_id != accepted[msg.from] + 1) return IPC_INVALID;
      else {
        status = master_sync_seed_handler(shared->slave_count, shared, seeds, msg, &pending);
        if (status == IPC_OK) accepted[msg.from] = msg.request_id;
      }
      if (status != IPC_OK) return status;
    } else return IPC_INVALID;
  }
  return ipc_pending_pump(&pending, shared, false, ipc_now_ms());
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

void master_dir_init() {
  if (std::filesystem::exists(MASTER_DIR_NAME)) {
    std::filesystem::remove_all(MASTER_DIR_NAME);
  }
  std::filesystem::create_directory(MASTER_DIR_NAME);
  log_info("master_dir_init success");
}

bool master_save_seed(int from, const char* orig_name, const char* content, std::size_t len) {
  static size_t seed_id = 0;

  std::string name(orig_name);
  size_t pos = name.find("id:");
  std::string orig_id = pos == std::string::npos ? "unknown" : name.substr(pos + 3, 6);
  std::string prefix{MASTER_DIR_NAME};
  std::string seed_file_path = prefix + "/seed:" + std::to_string(seed_id) + ",from:" + std::to_string(from) + ",orig_id:" + orig_id;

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
  log_info("master: save seed %s as %s", orig_name, seed_file_path.c_str());
  return true;
}
