#include <sys/stat.h>
#include <openssl/sha.h>
#include <filesystem>
#include <cerrno>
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

void master_sync_seed_handler(
    int slave_cnt, shared_data_t *shada,
    std::unordered_map<std::string, seed_info_t> &seed_pool,
    const mss_message_t &receive_msg) {

  seed_info_t seed_info{};
  if (receive_msg.len != sizeof(seed_info) || receive_msg.from < 0 ||
      receive_msg.from >= slave_cnt || slave_cnt > MAX_PROCESS_CNT) {
    log_error("master: invalid sync seed notification from=%d length=%d",
              receive_msg.from, receive_msg.len);
    return;
  }
  memcpy(&seed_info, receive_msg.data, sizeof(seed_info));
  if (!seed_info.seed_file_name[0] ||
      !memchr(seed_info.seed_file_name, 0, sizeof(seed_info.seed_file_name))) {
    log_error("master: invalid sync seed path from=%d", receive_msg.from);
    return;
  }
	log_info("master: receive SYNC_SEED from slave %d, "
	         "seed_file_name is: %s",
	         receive_msg.from, seed_info.seed_file_name);

  std::string content;
  if (!read_seed(seed_info.seed_file_name, content)) return;
  std::string sha512 = get_sha512_str(content.data(), content.size());
  if (seed_pool.count(sha512)) {
    log_info("seed: %s has existed in global seed pool", seed_info.seed_file_name);
    return;
  }
  if (!master_save_seed(receive_msg.from, seed_info.seed_file_name,
                        content.data(), content.size())) return;
  seed_pool.emplace(std::move(sha512), seed_info);

	mss_message_t send_msg;
	send_msg.from = -1;
	send_msg.to   = -2;
	send_msg.cmd  = SYNC_SEED;
	send_msg.len  = receive_msg.len;
	memcpy(send_msg.data, &seed_info, receive_msg.len);
	master_send_all_except(slave_cnt, receive_msg.from, shada, &send_msg,
	                       message_real_length(&send_msg));
	log_info("master: send all other slaves SYNC_SEED");

	send_msg.from = -1;
	send_msg.to   = receive_msg.from;
	send_msg.cmd  = SEED_ENSURE;
	send_msg.len  = 0;
	master_send_one(receive_msg.from, shada, &send_msg,
	                message_real_length(&send_msg));
	log_info("master: send slave %d SEED_ENSURE", receive_msg.from);

}


void master_send_one(int sid, shared_data_t* shada, const mss_message_t *msg, const int len) {
  ring_buffer_t *ring_buf = &shada->ring_bufs[sid];
  ring_buf_push_msg(ring_buf, (const char*)msg, len);
}

void master_send_all(int slave_cnt, shared_data_t* shada, const mss_message_t *msg, const int len) {
  for (int sid = 0; sid < slave_cnt; ++sid) {
    master_send_one(sid, shada, msg, len);
  }
}

void master_send_all_except(int slave_cnt, int sid, shared_data_t* shada, const mss_message_t *msg, const int len) {
  for (int id = 0; id < slave_cnt; ++id) {
    if (id == sid) {
      continue;
    }
    master_send_one(id, shada, msg, len);
  }
}

bool master_try_fetch(msg_queue_t* msg_que, mss_message_t* msg) {
  int len;
  bool success = msg_queue_try_get_msg(msg_que, (char*)msg, &len);
  return success;
}

void master_fetch(msg_queue_t* msg_que, mss_message_t* msg) {
  int len;
  msg_queue_get_msg(msg_que, (char*)msg, &len);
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
