#include <sys/stat.h>
#include <openssl/sha.h>
#include <filesystem>
#include <cerrno>
#include <cmath>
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

static uint64_t parse_env_u64(const char *name, uint64_t min_val, uint64_t max_val, uint64_t def_val) {
  const char *env = getenv(name);
  if (!env || env[0] < '0' || env[0] > '9') return def_val;
  for (const char *p = env; *p; ++p) {
    if (*p < '0' || *p > '9') return def_val;
  }
  errno = 0;
  char *end = nullptr;
  unsigned long long v = strtoull(env, &end, 10);
  if (errno || !end || *end != '\0' || v < min_val || v > max_val) return def_val;
  return static_cast<uint64_t>(v);
}

uint64_t cmss_summary_interval_ms() {
  return parse_env_u64(CMSS_SUMMARY_INTERVAL_ENV, 100ULL, 3600000ULL, CMSS_DEFAULT_SUMMARY_INTERVAL_MS);
}

static uint32_t cmss_configured_max_state_seeds() {
  return static_cast<uint32_t>(parse_env_u64(CMSS_MAX_STATE_SEEDS_ENV, 0ULL, 1000000ULL,
                                             CMSS_DEFAULT_MAX_STATE_SEEDS));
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
  size_t slash = path.find_last_of('/');
  std::string dir = (slash == std::string::npos) ? "." : path.substr(0, slash);
  std::string base = (slash == std::string::npos) ? path : path.substr(slash + 1);
  std::string tmp = dir + "/.tmp." + std::to_string(getpid()) + "." + base;
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
  if (fd < 0) {
    log_error("master: create temp file %s failed: %s", tmp.c_str(), strerror(errno));
    return false;
  }
  const char *ptr = static_cast<const char *>(data);
  bool ok = true;
  for (size_t written = 0; written < len;) {
    ssize_t res = write(fd, ptr + written, len - written);
    if (res < 0 && errno == EINTR) continue;
    if (res <= 0) {
      log_error("master: write file %s failed: %s", tmp.c_str(),
                res ? strerror(errno) : "zero-byte write");
      ok = false;
      break;
    }
    written += static_cast<size_t>(res);
  }
  if (close(fd)) {
    log_error("master: close file %s failed: %s", tmp.c_str(), strerror(errno));
    ok = false;
  }
  if (ok && link(tmp.c_str(), path.c_str()) != 0) {
    log_error("master: publish file %s failed: %s", path.c_str(), strerror(errno));
    ok = false;
  }
  unlink(tmp.c_str());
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

static uint64_t master_rng_next64(uint64_t *state, uint64_t limit) {
  if (limit <= 1) return 0;
  uint64_t x = *state ? *state : 0x9e3779b97f4a7c15ULL;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *state = x;
  return (x * 2685821657736338717ULL) % limit;
}

static uint32_t master_rng_next(uint64_t *state, uint32_t limit) {
  return static_cast<uint32_t>(master_rng_next64(state, limit));
}

static uint64_t sat_mul_u64(uint64_t a, uint64_t b) {
  if (!a || !b) return 0;
  return (a > UINT64_MAX / b) ? UINT64_MAX : (a * b);
}

static bool compute_m2_for_seed(const cmss_global_seed_t &seed, bool state_aware,
                                uint32_t target_state_id, uint64_t *rng_state,
                                uint32_t *m2_start_out, uint32_t *m2_count_out) {
  uint32_t total_region = static_cast<uint32_t>(seed.regions.size());
  if (!total_region) return false;
  uint32_t m2_start = 0, m2_count = 0;
  if (state_aware) {
    if (target_state_id == 0) {
      m2_start = 0;
      uint32_t first_sc = seed.regions[0].state_count;
      for (uint32_t i = 0; i < total_region; ++i) {
        if (seed.regions[i].state_count != first_sc) break;
        ++m2_count;
      }
      if (!m2_count) return false;
    } else {
      for (uint32_t i = 0; i < total_region; ++i) {
        uint32_t sc = seed.regions[i].state_count;
        if (sc == 0) return false;
        uint32_t reachable = seed.state_ids[seed.regions[i].state_offset + sc - 1];
        ++m2_start;
        if (reachable == target_state_id) break;
      }
      if (m2_start >= total_region) return false;
      uint32_t start_sc = seed.regions[m2_start].state_count;
      for (uint32_t i = m2_start; i < total_region; ++i) {
        if (seed.regions[i].state_count != start_sc) break;
        ++m2_count;
      }
      if (!m2_count) return false;
    }
  } else {
    m2_start = master_rng_next(rng_state, total_region);
    m2_count = master_rng_next(rng_state, total_region - m2_start);
    if (!m2_count) m2_count = 1;
  }
  *m2_start_out = m2_start;
  *m2_count_out = m2_count;
  return true;
}

static uint32_t compute_perf_score(master_session &sess, cmss_global_seed_t &seed) {
  uint32_t avg_exec_us = sess.global_total_cal_cycles
                             ? static_cast<uint32_t>(sess.global_total_cal_us / sess.global_total_cal_cycles)
                             : 1000u;
  uint32_t avg_bitmap_size = sess.global_total_bitmap_entries
                                 ? static_cast<uint32_t>(sess.global_total_bitmap_size / sess.global_total_bitmap_entries)
                                 : 1u;
  uint32_t perf_score = 100u;
  uint64_t exec_us = seed.exec_us ? seed.exec_us : 1u;
  if (exec_us * 0.1 > avg_exec_us) perf_score = 10;
  else if (exec_us * 0.25 > avg_exec_us) perf_score = 25;
  else if (exec_us * 0.5 > avg_exec_us) perf_score = 50;
  else if (exec_us * 0.75 > avg_exec_us) perf_score = 75;
  else if (exec_us * 4 < avg_exec_us) perf_score = 300;
  else if (exec_us * 3 < avg_exec_us) perf_score = 200;
  else if (exec_us * 2 < avg_exec_us) perf_score = 150;

  if (seed.bitmap_size * 0.3 > avg_bitmap_size) perf_score *= 3;
  else if (seed.bitmap_size * 0.5 > avg_bitmap_size) perf_score *= 2;
  else if (seed.bitmap_size * 0.75 > avg_bitmap_size) perf_score = perf_score * 3 / 2;
  else if (seed.bitmap_size * 3 < avg_bitmap_size) perf_score = perf_score / 4;
  else if (seed.bitmap_size * 2 < avg_bitmap_size) perf_score = perf_score / 2;
  else if (seed.bitmap_size * 1.5 < avg_bitmap_size) perf_score = perf_score * 3 / 4;

  if (seed.handicap >= 4) {
    perf_score *= 4;
    seed.handicap -= 4;
  } else if (seed.handicap) {
    perf_score *= 2;
    seed.handicap--;
  }

  switch (seed.depth) {
    case 0 ... 3: break;
    case 4 ... 7: perf_score *= 2; break;
    case 8 ... 13: perf_score *= 3; break;
    case 14 ... 25: perf_score *= 4; break;
    default: perf_score *= 5; break;
  }
  if (perf_score > 1600u) perf_score = 1600u;
  if (perf_score < 10u) perf_score = 10u;
  return perf_score;
}

static ipc_status_t send_seed_task_msg(master_session &sess, int sid, uint64_t req_id,
                                       const cmss_slot_ref_t &ref) {
  mss_message_t resp{};
  resp.cmd = SEED_TASK;
  resp.from = -1;
  resp.to = sid;
  resp.request_id = req_id;
  resp.origin_sid = -1;
  resp.len = sizeof(ref);
  memcpy(resp.data, &ref, sizeof(ref));
  uint64_t now = ipc_now_ms();
  resp.created_ms = now;
  resp.master_done_ms = now;
  ipc_status_t st = ipc_pending_add(&sess.pending, sid, &resp, HELLO, now, 0);
  if (st == IPC_OK) st = ipc_pending_pump(&sess.pending, sess.shared, false, now);
  return st;
}

static bool is_seed_fuzzed_for_state(const master_session &sess, uint32_t state_id, uint32_t seed_id) {
  auto it = sess.was_fuzzed_map.find(state_id);
  return it != sess.was_fuzzed_map.end() && it->second.count(seed_id) != 0;
}

static void update_bitmap_score(master_session &sess, size_t pool_idx) {
  const auto &entry = sess.global_pool[pool_idx];
  if (entry.trace_mini.size() != (CVG_MAP_SIZE >> 3)) return;
  uint64_t entry_exec = entry.exec_us ? entry.exec_us : 1u;
  uint64_t entry_fav = sat_mul_u64(entry_exec, static_cast<uint64_t>(entry.bytes.size()));
  for (uint32_t i = 0; i < CVG_MAP_SIZE; ++i) {
    if (!(entry.trace_mini[i >> 3] & (1u << (i & 7)))) continue;
    int32_t cur_idx = sess.top_rated[i];
    if (cur_idx >= 0) {
      const auto &cur = sess.global_pool[static_cast<size_t>(cur_idx)];
      if (entry.unique_state_count < cur.unique_state_count) continue;
      if (entry.unique_state_count == cur.unique_state_count) {
        uint64_t cur_exec = cur.exec_us ? cur.exec_us : 1u;
        uint64_t cur_fav = sat_mul_u64(cur_exec, static_cast<uint64_t>(cur.bytes.size()));
        if (entry_fav >= cur_fav) continue;
      }
    }
    sess.top_rated[i] = static_cast<int32_t>(pool_idx);
    sess.score_changed = true;
  }
}

static uint32_t cull_global_queue(master_session &sess, uint32_t target_state_id, bool state_aware) {
  if (sess.score_changed) {
    sess.score_changed = false;
    sess.queued_favored = 0;
    for (auto &seed : sess.global_pool) {
      if (!seed.is_initial_seed) seed.favored = false;
      else seed.favored = true;
    }
    uint8_t temp_v[CVG_MAP_SIZE >> 3];
    memset(temp_v, 0xff, sizeof(temp_v));
    for (uint32_t i = 0; i < CVG_MAP_SIZE; ++i) {
      int32_t idx = sess.top_rated[i];
      if (idx >= 0 && (temp_v[i >> 3] & (1u << (i & 7)))) {
        auto &winner = sess.global_pool[static_cast<size_t>(idx)];
        if (winner.trace_mini.size() == sizeof(temp_v)) {
          for (size_t j = 0; j < sizeof(temp_v); ++j) {
            if (winner.trace_mini[j]) temp_v[j] &= static_cast<uint8_t>(~winner.trace_mini[j]);
          }
        }
        winner.favored = true;
      }
    }
    for (const auto &seed : sess.global_pool) {
      if (seed.favored) ++sess.queued_favored;
    }
  }
  uint32_t pending_favored = 0;
  if (state_aware) {
    auto it = sess.state_seeds.find(target_state_id);
    if (it == sess.state_seeds.end()) return 0;
    for (size_t idx : it->second) {
      const auto &seed = sess.global_pool[idx];
      if (!seed.favored) continue;
      if ((seed.generating_state_id == target_state_id || seed.is_initial_seed) &&
          !is_seed_fuzzed_for_state(sess, target_state_id, seed.id)) {
        ++pending_favored;
      }
    }
  } else {
    for (const auto &seed : sess.global_pool) {
      if (seed.favored && !is_seed_fuzzed_for_state(sess, 0, seed.id)) {
        ++pending_favored;
      }
    }
  }
  return pending_favored;
}

static void merge_piggybacked_stats(master_session &sess, int sid, const cmss_get_seed_req_t &req) {
  if (sid < 0 || sid >= MAX_PROCESS_CNT) return;
  if (req.stats_seq != 0) {
    if (req.stats_seq <= sess.last_stats_seq[sid]) return;
    sess.last_stats_seq[sid] = req.stats_seq;
  }
  if (req.prev_has_seed) {
    if (req.prev_completed) {
      sess.was_fuzzed_map[req.prev_target_state_id].insert(req.prev_seed_id);
    }
    if (req.prev_det_completed && req.prev_seed_id < sess.global_pool.size()) {
      sess.global_pool[req.prev_seed_id].det_done = true;
    }
  }
  uint32_t count = req.state_delta_count;
  if (count > CMSS_MAX_PIGGYBACK_STATES) count = CMSS_MAX_PIGGYBACK_STATES;
  for (uint32_t i = 0; i < count; ++i) {
    auto it = sess.state_info.find(req.state_deltas[i].state_id);
    if (it != sess.state_info.end()) {
      it->second.fuzzs += req.state_deltas[i].fuzzs_delta;
    }
  }
  if (req.prev_has_seed || count > 0) {
    ++sess.stats_reports_merged;
  }
}

static uint32_t choose_target_state(master_session &sess) {
  size_t n = sess.state_order.size();
  if (!n) return 0;
  if (sess.state_selection_algo == 1) {
    return sess.state_order[master_rng_next(&sess.rng_state, static_cast<uint32_t>(n))];
  }
  if (sess.state_selection_algo == 2 || sess.state_cycles < 5) {
    uint32_t st = sess.state_order[sess.rr_state_cursor % n];
    ++sess.rr_state_cursor;
    if (sess.rr_state_cursor >= n) {
      sess.rr_state_cursor = 0;
      if (sess.state_selection_algo == 3) ++sess.state_cycles;
    }
    return st;
  }
  /* FAVOR weighted sampling after 5 round-robin cycles. */
  std::vector<uint64_t> prefix(n, 0);
  uint64_t total_score = 0;
  for (size_t i = 0; i < n; ++i) {
    uint32_t st_id = sess.state_order[i];
    auto &info = sess.state_info[st_id];
    double f = static_cast<double>(info.fuzzs);
    double sel = static_cast<double>(info.selected_times);
    double pd = static_cast<double>(info.paths_discovered);
    double raw = std::ceil(1000.0 *
                           std::pow(2.0, -std::log10(std::log10(f + 1.0) * sel + 1.0)) *
                           std::pow(2.0, std::log(pd + 1.0)));
    uint32_t sc = 1u;
    if (std::isnan(raw) || raw < 1.0) sc = 1u;
    else if (raw >= 1000000000.0) sc = 1000000000u;
    else sc = static_cast<uint32_t>(raw);
    info.score = sc;
    total_score += sc;
    prefix[i] = total_score;
  }
  if (!total_score) return sess.state_order[0];
  uint64_t rv = master_rng_next64(&sess.rng_state, total_score);
  for (size_t i = 0; i < n; ++i) {
    if (rv < prefix[i]) return sess.state_order[i];
  }
  return sess.state_order.back();
}

static size_t choose_seed_for_state(master_session &sess, uint32_t st_id,
                                    const std::vector<size_t> &candidates,
                                    uint32_t pending_favored) {
  size_t n = candidates.size();
  if (sess.seed_selection_algo == 1) {
    return candidates[master_rng_next(&sess.rng_state, static_cast<uint32_t>(n))];
  }
  size_t &cur = sess.rr_seed_cursor[st_id];
  if (sess.seed_selection_algo == 2 || n <= 10) {
    size_t pick = candidates[cur % n];
    cur = (cur + 1) % n;
    return pick;
  }
  /* FAVOR probabilistic seed selection (matches AFLNet choose_seed). */
  size_t pick = candidates[cur % n];
  uint32_t passed_cycles = 0;
  while (passed_cycles < 5) {
    pick = candidates[cur % n];
    if (cur + 1 >= n) {
      cur = 0;
      ++passed_cycles;
    } else {
      ++cur;
    }
    const auto &seed = sess.global_pool[pick];
    if (seed.generating_state_id != st_id && !seed.is_initial_seed &&
        master_rng_next(&sess.rng_state, 100) < 90) {
      continue;
    }
    bool fuzzed = is_seed_fuzzed_for_state(sess, st_id, seed.id);
    if (pending_favored > 0) {
      if ((fuzzed || !seed.favored) && master_rng_next(&sess.rng_state, 100) < SKIP_TO_NEW_PROB) {
        continue;
      }
      break;
    } else if (!seed.favored && sess.global_pool.size() > 10) {
      if (sess.global_queue_cycle > 1 && !fuzzed) {
        if (master_rng_next(&sess.rng_state, 100) < SKIP_NFAV_NEW_PROB) continue;
      } else {
        if (master_rng_next(&sess.rng_state, 100) < SKIP_NFAV_OLD_PROB) continue;
      }
      break;
    }
    break;
  }
  return pick;
}

static ipc_status_t handle_get_seed(master_session &sess, const mss_message_t &msg) {
  if (sess.global_pool.empty()) {
    log_error("master: GET_SEED from=%d with empty global pool", msg.from);
    return IPC_INVALID;
  }
  cmss_get_seed_req_t req{};
  memcpy(&req, msg.data, sizeof(req));
  merge_piggybacked_stats(sess, msg.from, req);

  bool use_state_aware = (sess.state_aware_mode != 0 && !sess.state_order.empty());
  uint32_t chosen_state = 0;
  size_t chosen_idx = 0;
  uint32_t m2_start = 0, m2_count = 0;
  bool found = false;

  if (use_state_aware) {
    if (++sess.state_aware_cycle_dispatches >= sess.global_pool.size()) {
      sess.state_aware_cycle_dispatches = 0;
      ++sess.global_queue_cycle;
    }
    size_t max_tries = std::max<size_t>(sess.state_order.size() * 2u, 16u);
    for (size_t attempt = 0; attempt < max_tries && !found; ++attempt) {
      uint32_t st_id = choose_target_state(sess);
      uint32_t pending_fav = cull_global_queue(sess, st_id, true);
      sess.state_info[st_id].selected_times++;
      auto it = sess.state_seeds.find(st_id);
      if (it == sess.state_seeds.end() || it->second.empty()) continue;
      size_t pick = choose_seed_for_state(sess, st_id, it->second, pending_fav);
      if (compute_m2_for_seed(sess.global_pool[pick], true, st_id, &sess.rng_state,
                              &m2_start, &m2_count)) {
        chosen_state = st_id;
        chosen_idx = pick;
        found = true;
      }
    }
    /* Safety fallback: scan pool with target_state_id = 0 so we never return an invalid M2. */
    for (size_t i = 0; i < sess.global_pool.size() && !found; ++i) {
      if (compute_m2_for_seed(sess.global_pool[i], true, 0, &sess.rng_state,
                              &m2_start, &m2_count)) {
        chosen_state = 0;
        chosen_idx = i;
        found = true;
      }
    }
  } else {
    uint32_t pending_fav = cull_global_queue(sess, 0, false);
    size_t n = sess.global_pool.size();
    for (size_t tries = 0; tries < n * 2u + 1u; ++tries) {
      chosen_idx = sess.non_state_cursor % n;
      ++sess.non_state_cursor;
      if (sess.non_state_cursor >= n) {
        sess.non_state_cursor = 0;
        ++sess.global_queue_cycle;
      }
      const auto &cand = sess.global_pool[chosen_idx];
      bool fuzzed = is_seed_fuzzed_for_state(sess, 0, cand.id);
      if (pending_fav > 0 && (fuzzed || !cand.favored) &&
          master_rng_next(&sess.rng_state, 100) < SKIP_TO_NEW_PROB) {
        continue;
      }
      if (!pending_fav && !cand.favored && n > 10) {
        uint32_t skip_prob = (sess.global_queue_cycle > 1 && !fuzzed) ? SKIP_NFAV_NEW_PROB : SKIP_NFAV_OLD_PROB;
        if (master_rng_next(&sess.rng_state, 100) < skip_prob) continue;
      }
      break;
    }
    chosen_state = 0;
    found = compute_m2_for_seed(sess.global_pool[chosen_idx], false, 0, &sess.rng_state,
                                &m2_start, &m2_count);
  }

  if (!found) {
    log_error("master: failed to find valid M2 seed for slave %d", msg.from);
    return IPC_INVALID;
  }

  auto &seed = sess.global_pool[chosen_idx];
  bool grant_det = false;
  if (!sess.skip_deterministic && !seed.det_assigned && !seed.det_done) {
    seed.det_assigned = true;
    grant_det = true;
  }

  size_t total_bytes = 0;
  if (!cmss_seed_task_total_bytes(static_cast<uint32_t>(seed.bytes.size()),
                                  static_cast<uint32_t>(seed.regions.size()), &total_bytes)) {
    return IPC_INVALID;
  }
  size_t cap = 0;
  uint8_t *slot = shared_data_downlink_slot(sess.shared, msg.from, &cap);
  if (!slot || total_bytes > cap) {
    log_error("master: seed task exceeds downlink slot slave=%d need=%zu cap=%zu",
              msg.from, total_bytes, cap);
    return IPC_INVALID;
  }

  /* Sample ephemeral donor bundle within remaining downlink slot capacity. */
  std::vector<cmss_donor_slice_t> donor_regions;
  std::vector<cmss_donor_slice_t> splice_donors;
  std::vector<uint8_t> donor_blob;
  size_t used_bytes = total_bytes;
  size_t pool_n = sess.global_pool.size();

  if (sess.region_level_mutation && pool_n > 1) {
    for (uint32_t attempt = 0; attempt < CMSS_MAX_DONOR_REGIONS * 2u &&
                               donor_regions.size() < CMSS_MAX_DONOR_REGIONS;
         ++attempt) {
      size_t other_idx = static_cast<size_t>(master_rng_next64(&sess.rng_state, pool_n));
      if (other_idx == chosen_idx) other_idx = (other_idx + 1u) % pool_n;
      const auto &other = sess.global_pool[other_idx];
      if (other.regions.empty()) continue;
      size_t ridx = static_cast<size_t>(master_rng_next64(&sess.rng_state, other.regions.size()));
      const auto &reg = other.regions[ridx];
      uint32_t rlen = static_cast<uint32_t>(reg.end_byte - reg.start_byte + 1);
      if (!rlen || rlen > CMSS_MAX_DONOR_REGION_BYTES) continue;
      size_t add_cost = sizeof(cmss_donor_slice_t) + static_cast<size_t>(rlen);
      if (used_bytes > cap || add_cost > cap - used_bytes) continue;
      cmss_donor_slice_t sl{};
      sl.offset = static_cast<uint32_t>(donor_blob.size());
      sl.len = rlen;
      sl.origin_sid = other.origin_sid;
      donor_regions.push_back(sl);
      const uint8_t *rp = other.bytes.data() + reg.start_byte;
      donor_blob.insert(donor_blob.end(), rp, rp + rlen);
      used_bytes += add_cost;
    }
  }

  if (pool_n > 1) {
    uint32_t target_splices = static_cast<uint32_t>(std::min<size_t>(CMSS_MAX_SPLICE_DONORS, pool_n - 1u));
    std::unordered_set<size_t> picked_splices;
    for (uint32_t attempt = 0; attempt < target_splices * 3u &&
                               splice_donors.size() < target_splices;
         ++attempt) {
      size_t other_idx = static_cast<size_t>(master_rng_next64(&sess.rng_state, pool_n));
      if (other_idx == chosen_idx) other_idx = (other_idx + 1u) % pool_n;
      if (!picked_splices.insert(other_idx).second) continue;
      const auto &other = sess.global_pool[other_idx];
      if (other.bytes.size() < 2u) continue;
      uint32_t slen = static_cast<uint32_t>(std::min<size_t>(other.bytes.size(), CMSS_MAX_SPLICE_DONOR_BYTES));
      size_t add_cost = sizeof(cmss_donor_slice_t) + static_cast<size_t>(slen);
      if (used_bytes > cap || add_cost > cap - used_bytes) continue;
      cmss_donor_slice_t sl{};
      sl.offset = static_cast<uint32_t>(donor_blob.size());
      sl.len = slen;
      sl.origin_sid = other.origin_sid;
      splice_donors.push_back(sl);
      donor_blob.insert(donor_blob.end(), other.bytes.data(), other.bytes.data() + slen);
      used_bytes += add_cost;
    }
  }

  cmss_seed_task_hdr_t hdr{};
  hdr.magic = CMSS_SEED_TASK_MAGIC;
  hdr.flags = (use_state_aware ? CMSS_TASK_FLAG_STATE_AWARE : 0u) |
              (grant_det ? CMSS_TASK_FLAG_RUN_DET : 0u);
  hdr.seed_id = seed.id;
  hdr.origin_sid = seed.origin_sid;
  hdr.target_state_id = chosen_state;
  hdr.m2_start_region_id = m2_start;
  hdr.m2_region_count = m2_count;
  hdr.perf_score = compute_perf_score(sess, seed);
  hdr.depth = seed.depth;
  hdr.exec_cksum = seed.exec_cksum;
  hdr.seed_len = static_cast<uint32_t>(seed.bytes.size());
  hdr.region_count = static_cast<uint32_t>(seed.regions.size());
  hdr.donor_region_count = static_cast<uint32_t>(donor_regions.size());
  hdr.splice_donor_count = static_cast<uint32_t>(splice_donors.size());
  hdr.donor_blob_bytes = static_cast<uint32_t>(donor_blob.size());
  hdr.global_pool_size = static_cast<uint32_t>(sess.global_pool.size());
  hdr.global_queue_cycle = sess.global_queue_cycle;

  size_t off = 0;
  memcpy(slot + off, &hdr, sizeof(hdr));
  off += sizeof(hdr);
  memcpy(slot + off, seed.bytes.data(), seed.bytes.size());
  off += seed.bytes.size();
  memcpy(slot + off, seed.regions.data(), seed.regions.size() * sizeof(cmss_wire_region_t));
  off += seed.regions.size() * sizeof(cmss_wire_region_t);
  if (!donor_regions.empty()) {
    size_t dr_bytes = donor_regions.size() * sizeof(cmss_donor_slice_t);
    memcpy(slot + off, donor_regions.data(), dr_bytes);
    off += dr_bytes;
  }
  if (!splice_donors.empty()) {
    size_t sp_bytes = splice_donors.size() * sizeof(cmss_donor_slice_t);
    memcpy(slot + off, splice_donors.data(), sp_bytes);
    off += sp_bytes;
  }
  if (!donor_blob.empty()) {
    memcpy(slot + off, donor_blob.data(), donor_blob.size());
    off += donor_blob.size();
  }
  __atomic_thread_fence(__ATOMIC_RELEASE);

  cmss_slot_ref_t ref{static_cast<uint32_t>(off), 0};
  ipc_status_t st = send_seed_task_msg(sess, msg.from, msg.request_id, ref);
  if (st == IPC_OK) {
    if (ref.payload_len > sess.downlink_slot_hwm) sess.downlink_slot_hwm = ref.payload_len;
    sess.last_task_ref[msg.from] = ref;
    ++sess.seed_tasks_dispatched;
    ++sess.get_seed_served[msg.from];
  }
  return st;
}

static ipc_status_t ingest_slot_seed(master_session &sess, const mss_message_t &msg, cmd_t ack_cmd) {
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
  if (ref.payload_len > sess.uplink_slot_hwm) sess.uplink_slot_hwm = ref.payload_len;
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
    return acknowledge_cmd(sess.shared, msg.from, ack_cmd, msg.request_id, &sess.pending);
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
  entry.handicap = (sess.global_queue_cycle > 1) ? (sess.global_queue_cycle - 1) : 0;
  entry.exec_us = hdr.exec_us;
  entry.is_initial_seed = (hdr.flags & CMSS_SEED_FLAG_INITIAL) != 0;
  entry.favored = entry.is_initial_seed;
  entry.bytes.assign(seed_ptr, seed_ptr + hdr.seed_len);
  entry.regions = std::move(regions);
  entry.state_ids = std::move(state_ids);
  entry.trace_mini.assign(hdr.trace_mini, hdr.trace_mini + sizeof(hdr.trace_mini));

  size_t pool_idx = sess.global_pool.size();
  std::set<uint32_t> next_states = sess.global_states;
  std::set<std::pair<uint32_t, uint32_t>> next_edges = sess.global_ipsm_edges;
  std::vector<uint32_t> added_states;
  std::unordered_set<uint32_t> seed_states;
  bool graph_changed = false;
  for (const auto &r : entry.regions) {
    if (r.state_count <= 1) continue;
    for (uint32_t k = 0; k < r.state_count; ++k) {
      uint32_t cur = entry.state_ids[r.state_offset + k];
      if (next_states.insert(cur).second) {
        added_states.push_back(cur);
        graph_changed = true;
      }
      seed_states.insert(cur);
      if (k > 0) {
        uint32_t prev = entry.state_ids[r.state_offset + k - 1];
        if (next_edges.insert({prev, cur}).second) graph_changed = true;
      }
    }
  }

  bool state_only = (entry.flags & CMSS_SEED_FLAG_STATE_ONLY) != 0;
  if (state_only) {
    if (!graph_changed) {
      ++sess.seeds_state_deduped;
      return acknowledge_cmd(sess.shared, msg.from, ack_cmd, msg.request_id, &sess.pending);
    }
    if (sess.seeds_state_archived >= sess.max_state_seeds) {
      ++sess.seeds_state_capped;
      if (sess.seeds_state_capped == 1) {
        log_info("master: state-only seed cap reached (max=%u), skipping further state-only seeds",
                 sess.max_state_seeds);
      }
      return acknowledge_cmd(sess.shared, msg.from, ack_cmd, msg.request_id, &sess.pending);
    }
  }

  std::string qdir = std::string(MASTER_DIR_NAME) + "/queue";
  std::string rqdir = std::string(MASTER_DIR_NAME) + "/replayable-queue";
  if ((mkdir(qdir.c_str(), 0700) != 0 && errno != EEXIST) ||
      (mkdir(rqdir.c_str(), 0700) != 0 && errno != EEXIST)) {
    log_error("master: ensure queue dirs failed: %s", strerror(errno));
    return IPC_ERROR;
  }

  char suffix[64];
  snprintf(suffix, sizeof(suffix), "id:%06u,%s:sid%d%s", entry.id,
           ack_cmd == BOOTSTRAP_ACK ? "orig" : "src", msg.from,
           state_only ? ",state" : "");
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

  if (graph_changed && !write_ipsm_dot(next_states, next_edges)) {
    unlink(entry.queue_path.c_str());
    unlink(entry.replayable_path.c_str());
    return IPC_ERROR;
  }

  /* Commit in-memory state only after all disk writes have succeeded. */
  sess.global_states = std::move(next_states);
  sess.global_ipsm_edges = std::move(next_edges);
  for (uint32_t st : added_states) {
    sess.state_order.push_back(st);
    auto &info = sess.state_info[st];
    info.id = st;
    info.score = 1;
  }
  for (uint32_t st : seed_states) {
    sess.state_seeds[st].push_back(pool_idx);
    auto &info = sess.state_info[st];
    info.id = st;
    info.paths++;
  }
  if (!entry.is_initial_seed && sess.state_info.count(entry.generating_state_id)) {
    sess.state_info[entry.generating_state_id].paths_discovered++;
  }

  sess.global_total_cal_us += entry.exec_us ? entry.exec_us : 1u;
  sess.global_total_cal_cycles += 1u;
  sess.global_total_bitmap_size += entry.bitmap_size ? entry.bitmap_size : 1u;
  sess.global_total_bitmap_entries += 1u;

  bool partial_cal = (entry.flags & CMSS_SEED_FLAG_PARTIAL_CAL) != 0;
  std::string saved_path = entry.queue_path;
  sess.global_pool_hashes.insert(std::move(digest));
  sess.global_pool.push_back(std::move(entry));
  update_bitmap_score(sess, pool_idx);
  ++sess.seeds_archived;
  if (partial_cal) ++sess.seeds_partial_cal;
  if (state_only) {
    ++sess.seeds_state_archived;
    __atomic_fetch_add(&sess.shared->state_map.state_only_count, 1u, __ATOMIC_ACQ_REL);
    log_info("master: archived state-only seed id=%zu from_sid=%d states=%zu edges=%zu path=%s",
             pool_idx, msg.from, sess.global_states.size(), sess.global_ipsm_edges.size(),
             saved_path.c_str());
  }
  return acknowledge_cmd(sess.shared, msg.from, ack_cmd, msg.request_id, &sess.pending);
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
  top_rated.fill(-1);
  args_t defaults = args_common(0);
  state_aware_mode = defaults.state_aware_mode;
  state_selection_algo = defaults.state_selection_algo;
  seed_selection_algo = defaults.seed_selection_algo;
  skip_deterministic = defaults.skip_deterministic;
  region_level_mutation = defaults.region_level_mutation;
  max_state_seeds = cmss_configured_max_state_seeds();
  if (shared) {
    __atomic_store_n(&shared->state_map.max_state_seeds, max_state_seeds, __ATOMIC_RELEASE);
  }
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
        status = ingest_slot_seed(*this, msg, BOOTSTRAP_ACK);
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
        state_aware_mode = done.state_aware ? 1 : 0;
        bootstrap_accepted = msg.request_id;
        shared_data_set_bootstrap_state(shared, CMSS_BOOTSTRAP_READY);
        log_info("master: bootstrap ready pool=%zu states=%zu edges=%zu",
                 global_pool.size(), global_states.size(), global_ipsm_edges.size());
        status = acknowledge_cmd(shared, 0, BOOTSTRAP_ACK, msg.request_id, &pending);
      }
      if (status != IPC_OK) return status;
    } else if (msg.cmd == SUBMIT_SEED && configured[msg.from]) {
      uint64_t proc_start = ipc_now_ms();
      if (msg.enqueued_ms && proc_start >= msg.enqueued_ms) {
        uint64_t uplink_ms = proc_start - msg.enqueued_ms;
        ++uplink_delay_count;
        uplink_delay_sum_ms += uplink_ms;
        if (uplink_ms > uplink_delay_max_ms) uplink_delay_max_ms = uplink_ms;
      }
      if (msg.request_id <= submit_accepted[msg.from]) {
        status = acknowledge_cmd(shared, msg.from, SUBMIT_ACK, msg.request_id, &pending);
      } else if (msg.request_id != submit_accepted[msg.from] + 1) {
        return IPC_INVALID;
      } else {
        ++seeds_received;
        ++submit_received[msg.from];
        status = ingest_slot_seed(*this, msg, SUBMIT_ACK);
        if (status == IPC_OK) submit_accepted[msg.from] = msg.request_id;
        else ++seeds_failed;
      }
      uint64_t proc_end = ipc_now_ms();
      uint64_t proc_ms = proc_end >= proc_start ? (proc_end - proc_start) : 0;
      ++master_proc_count;
      master_proc_sum_ms += proc_ms;
      if (proc_ms > master_proc_max_ms) master_proc_max_ms = proc_ms;
      log_debug("master: processed SUBMIT_SEED from=%d request=%llu proc_ms=%llu",
                msg.from, (unsigned long long)msg.request_id, (unsigned long long)proc_ms);
      if (status != IPC_OK) return status;
    } else if (msg.cmd == GET_SEED && configured[msg.from]) {
      uint64_t proc_start = ipc_now_ms();
      if (msg.enqueued_ms && proc_start >= msg.enqueued_ms) {
        uint64_t uplink_ms = proc_start - msg.enqueued_ms;
        ++uplink_delay_count;
        uplink_delay_sum_ms += uplink_ms;
        if (uplink_ms > uplink_delay_max_ms) uplink_delay_max_ms = uplink_ms;
      }
      ++get_seed_requests;
      if (msg.request_id <= get_seed_accepted[msg.from]) {
        status = send_seed_task_msg(*this, msg.from, msg.request_id, last_task_ref[msg.from]);
      } else if (msg.request_id != get_seed_accepted[msg.from] + 1) {
        return IPC_INVALID;
      } else {
        status = handle_get_seed(*this, msg);
        if (status == IPC_OK) get_seed_accepted[msg.from] = msg.request_id;
      }
      uint64_t proc_end = ipc_now_ms();
      uint64_t proc_ms = proc_end >= proc_start ? (proc_end - proc_start) : 0;
      ++master_proc_count;
      master_proc_sum_ms += proc_ms;
      if (proc_ms > master_proc_max_ms) master_proc_max_ms = proc_ms;
      log_debug("master: processed GET_SEED from=%d request=%llu proc_ms=%llu",
                msg.from, (unsigned long long)msg.request_id, (unsigned long long)proc_ms);
      if (status != IPC_OK) return status;
    } else if (msg.cmd == REPORT_STATS && configured[msg.from]) {
      cmss_get_seed_req_t req{};
      memcpy(&req, msg.data, sizeof(req));
      merge_piggybacked_stats(*this, msg.from, req);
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
           "seeds_archived=%llu deduped=%llu failed=%llu broadcasts=%llu get_seed_rx=%llu tasks_tx=%llu "
           "pool=%zu states=%zu uplink_hwm=%d downlink_hwm_max=%d uplink_slot_hwm=%u downlink_slot_hwm=%u "
           "pending_acks=%zu pending_retries=%llu pending_dropped=%llu master_proc_avg_ms=%llu master_proc_max_ms=%llu "
           "uplink_wait_avg_ms=%llu uplink_wait_max_ms=%llu "
           "state_seeds=%llu/%llu/%llu state_seeds_max=%u partial_cal=%llu",
           final ? 1 : 0, registered, shared->slave_count, active_children,
           (unsigned long long)uplink_received, (unsigned long long)seeds_received,
           (unsigned long long)seeds_archived, (unsigned long long)seeds_deduped,
           (unsigned long long)seeds_failed, (unsigned long long)downlink_broadcasts,
           (unsigned long long)get_seed_requests, (unsigned long long)seed_tasks_dispatched,
           global_pool.size(), global_states.size(),
           uplink_hwm, downlink_hwm_max, uplink_slot_hwm, downlink_slot_hwm, pending.pending_ack_count,
           (unsigned long long)pending.retries, (unsigned long long)pending.dropped_or_failed,
           (unsigned long long)mproc_avg, (unsigned long long)master_proc_max_ms,
           (unsigned long long)uwait_avg, (unsigned long long)uplink_delay_max_ms,
           (unsigned long long)seeds_state_archived, (unsigned long long)seeds_state_deduped,
           (unsigned long long)seeds_state_capped, max_state_seeds,
           (unsigned long long)seeds_partial_cal);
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
    log_info("master: instance metrics sid=%d alive=%d execs=%llu tasks_served=%llu submits=%llu "
             "discovered=%llu imported=%llu import_no_cov=%llu "
             "rejected=%llu sent=%llu retries=%llu received=%llu downlink_hwm=%d pending_acks=%llu pending_hwm_bytes=%llu "
             "last_activity_ms=%llu gen_enq_avg_ms=%llu gen_enq_max_ms=%llu recv_imp_avg_ms=%llu recv_imp_max_ms=%llu "
             "e2e_avg_ms=%llu e2e_max_ms=%llu",
             sid, alive, (unsigned long long)execs,
             (unsigned long long)get_seed_served[sid], (unsigned long long)submit_received[sid],
             (unsigned long long)disc,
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
