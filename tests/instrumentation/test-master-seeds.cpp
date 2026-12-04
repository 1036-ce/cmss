#include "master.h"
#include <filesystem>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <iterator>
#include <sys/stat.h>
#include <set>
#include "config.h"

extern "C" void seed_io_fault(const char *);
extern "C" int seed_io_hits();
extern "C" int seed_io_mappings();

#define CHECK(condition) do { if (!(condition)) { \
  fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #condition); \
  exit(2); \
} } while (0)

/* Fixed inputs and full expected hashes generated independently with Python
   hashlib. Each input contains two embedded NUL bytes. */
struct fixture { const char *name, *input, *hash; };
static const fixture fixtures[] = {
  {"first-zero", "434d53530053484135313200363830",
   "00c2a038a9d14a21104a40e54dcf5371b4a8f5b05ea1f9defe6fb9ea56c74cf03f0239f90ab17f6a45fe0a776b5d9b10408f85d4f2e20be56fbe28757ca06ae9"},
  {"first-zero-2", "434d53530053484135313200373833",
   "0033cd0e55cf45d31bdfee585536c22925c8e0cd434e8d098df99d2dce3bb7ca22972bef37c14a9f4a2c0072c7921cecc000aee3d7acc90d435549b3153fd84d"},
  {"middle-zero", "434d5353005348413531320036",
   "ee2356f34d71372ede5bf92d412ea446c86a77913a2b652783be802652310ccc9be8758e2881b62cee8d02f0850044d3b175decc9422116f75fd85a43d2a67a5"},
  {"no-zero", "434d5353005348413531320030",
   "3c868c83ce8fcbd3a6f23a395248ad2791640411456b7602d9754ed5f1ac81a52603496905369f7704c458183b5c67dccfc660436bc9a4b4b19329229f28bf3b"}
};

static std::string unhex(const char *hex) {
  std::string result;
  for (size_t i = 0; hex[i]; i += 2) {
    unsigned byte;
    CHECK(sscanf(hex + i, "%2x", &byte) == 1);
    result.push_back(static_cast<char>(byte));
  }
  return result;
}

static void check_digest(const fixture &f) {
  std::string input = unhex(f.input);
  std::string hash = get_sha512_str(input.data(), input.size());
  CHECK(hash == unhex(f.hash));
  CHECK(hash.size() == 64);
  printf("PASS: %s complete binary SHA512\n", f.name);
}

static void write_file(const char *name, const std::string &bytes) {
  std::ofstream out(name, std::ios::binary);
  out.write(bytes.data(), bytes.size()); out.close(); CHECK(out.good());
}

static size_t descriptors() {
  DIR *dir = opendir("/proc/self/fd"); CHECK(dir);
  size_t count = 0; while (readdir(dir)) ++count;
  closedir(dir); return count;
}

static size_t archives(const std::string &expected) {
  size_t count = 0;
  for (const auto &entry : std::filesystem::directory_iterator("master")) {
    std::ifstream in(entry.path(), std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(in)), {});
    CHECK(bytes == expected); ++count;
  }
  return count;
}

static void check_notifications(shared_data_t *shared, bool expected, bool broadcast = true) {
  for (int sid = 0; sid < 2; ++sid) {
    mss_message_t msg{}; int length = 0;
    bool received = expected && (!sid || broadcast);
    CHECK(ring_buf_try_get_msg(&shared->ring_bufs[sid], reinterpret_cast<char *>(&msg), sizeof(msg), &length) == (received ? IPC_OK : IPC_EMPTY));
    if (received) {
      CHECK(msg.cmd == (sid ? SYNC_SEED : SEED_ENSURE));
      CHECK(msg.to == (sid ? -2 : 0) && msg.from == -1);
      CHECK(length == message_real_length(&msg));
    }
    CHECK(ring_buf_empty(&shared->ring_bufs[sid]));
  }
}

static void check_archive_retry(const char *output) {
  std::string path = std::string(output) + "/master-seeds-XXXXXX";
  CHECK(mkdtemp(path.data())); CHECK(!chdir(path.c_str()));
  auto *shared = new shared_data_t{}; shared_data_init(2, shared);
  std::unordered_map<std::string, seed_info_t> pool;
  std::string bytes = unhex(fixtures[0].input);
  write_file("id:000001,raw", bytes);
  seed_info_t seed{}; seed_info_set_file_name("id:000001,raw", 13, &seed);
  mss_message_t msg{}; msg.from = 0; msg.cmd = SYNC_SEED; msg.len = sizeof(seed); msg.request_id = 1;
  memcpy(msg.data, &seed, sizeof(seed));
  size_t before = descriptors();
  /* Destination directory is absent: no archive, pool entry or notification. */
  master_sync_seed_handler(2, shared, pool, msg);
  CHECK(pool.empty()); CHECK(descriptors() == before);
  check_notifications(shared, false);
  CHECK(!mkdir("master", 0700));
  master_sync_seed_handler(2, shared, pool, msg);
  CHECK(pool.size() == 1 && archives(bytes) == 1);
  check_notifications(shared, true);
  CHECK(descriptors() == before);
  shared_data_dtor(2, shared); delete shared;
  puts("PASS: failed archive does not suppress repaired retry");
}

static void enter_directory(const char *output) {
  std::string path = std::string(output) + "/master-seeds-XXXXXX";
  CHECK(mkdtemp(path.data())); CHECK(!chdir(path.c_str()));
  CHECK(!mkdir("master", 0700));
}

static mss_message_t notification(const char *path) {
  seed_info_t seed{}; seed_info_set_file_name(path, strlen(path), &seed);
  mss_message_t msg{}; msg.cmd = SYNC_SEED; msg.from = 0; msg.len = sizeof(seed); msg.request_id = 1;
  memcpy(msg.data, &seed, sizeof(seed)); return msg;
}

static void check_dedup(const char *output) {
  enter_directory(output);
  auto *shared = new shared_data_t{}; shared_data_init(2, shared);
  std::unordered_map<std::string, seed_info_t> pool;
  std::multiset<std::string> expected;
  size_t before = descriptors();
  for (const auto &f : fixtures) {
    std::string bytes = unhex(f.input); expected.insert(bytes);
    write_file("id:000001,raw", bytes);
    auto msg = notification("id:000001,raw");
    master_sync_seed_handler(2, shared, pool, msg);
    CHECK(pool.size() == expected.size());
    for (const auto &entry : pool) CHECK(entry.first.size() == 64);
    check_notifications(shared, true);
    /* Same bytes at a different filename are still a duplicate. */
    write_file("id:000002,copy", bytes); msg = notification("id:000002,copy");
    master_sync_seed_handler(2, shared, pool, msg);
    CHECK(pool.size() == expected.size()); check_notifications(shared, true, false);
    std::multiset<std::string> actual;
    for (const auto &entry : std::filesystem::directory_iterator("master")) {
      std::ifstream in(entry.path(), std::ios::binary);
      actual.emplace(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    CHECK(actual == expected); CHECK(descriptors() == before && !seed_io_mappings());
  }
  shared_data_dtor(2, shared); delete shared;
  puts("PASS: raw binary archives; content dedup across names; distinct full hashes sharing a zero prefix");
}

static void check_faults(const char *output) {
  enter_directory(output);
  auto *shared = new shared_data_t{}; shared_data_init(2, shared);
  std::unordered_map<std::string, seed_info_t> pool;
  std::string bytes = unhex(fixtures[0].input);
  auto msg = notification("id:000001,raw");
  size_t before = descriptors();
  const char *failures[] = {"missing", "empty", "oversize", "directory", "fifo", "unreadable",
    "stat", "map", "close-source", "create", "write", "write-zero", "write-partial", "close-archive"};
  for (const char *fault : failures) {
    std::filesystem::remove("id:000001,raw");
    if (!strcmp(fault, "empty")) write_file("id:000001,raw", "");
    else if (!strcmp(fault, "oversize")) {
      int fd = open("id:000001,raw", O_CREAT|O_WRONLY, 0600); CHECK(fd >= 0);
      CHECK(!ftruncate(fd, static_cast<off_t>(MAX_FILE) + 1)); CHECK(!close(fd));
    } else if (!strcmp(fault, "directory")) CHECK(!mkdir("id:000001,raw", 0700));
    else if (!strcmp(fault, "fifo")) CHECK(!mkfifo("id:000001,raw", 0600));
    else if (strcmp(fault, "missing")) write_file("id:000001,raw", bytes);
    bool injected = strcmp(fault, "missing") && strcmp(fault, "empty") && strcmp(fault, "oversize") &&
                    strcmp(fault, "directory") && strcmp(fault, "fifo");
    seed_io_fault(injected ? fault : nullptr);
    master_sync_seed_handler(2, shared, pool, msg);
    if (injected) CHECK(seed_io_hits() == 1);
    seed_io_fault(nullptr);
    CHECK(pool.empty() && archives(bytes) == 0); check_notifications(shared, false);
    CHECK(descriptors() == before && !seed_io_mappings());
    std::filesystem::remove("id:000001,raw"); write_file("id:000001,raw", bytes);
    master_sync_seed_handler(2, shared, pool, msg);
    CHECK(pool.size() == 1 && archives(bytes) == 1); check_notifications(shared, true);
    CHECK(descriptors() == before && !seed_io_mappings());
    printf("PASS: %s fails without state/notification/resource residue, repaired retry admitted\n", fault);
    pool.clear(); std::filesystem::remove_all("master"); CHECK(!mkdir("master", 0700));
  }
  for (const char *fault : {"write-eintr", "write-short"}) {
    seed_io_fault(fault); master_sync_seed_handler(2, shared, pool, msg);
    CHECK(seed_io_hits() == 1 && pool.size() == 1 && archives(bytes) == 1);
    check_notifications(shared, true);
    CHECK(descriptors() == before && !seed_io_mappings());
    pool.clear(); std::filesystem::remove_all("master"); CHECK(!mkdir("master", 0700));
    printf("PASS: %s completes the entire raw archive\n", fault);
  }
  /* Boundary size accepted, not truncated by the digest or archive. */
  bytes.assign(MAX_FILE, '\0'); bytes[0] = 'A'; bytes.back() = 'Z';
  write_file("id:000001,raw", bytes);
  master_sync_seed_handler(2, shared, pool, msg);
  CHECK(pool.size() == 1 && archives(bytes) == 1); check_notifications(shared, true);
  CHECK(descriptors() == before && !seed_io_mappings());
  shared_data_dtor(2, shared); delete shared;
  puts("PASS: MAX_FILE bytes accepted intact");
}

int main(int argc, char **argv) {
  CHECK(argc == 2 || argc == 3);
  if (!strcmp(argv[1], "dedup") || !strcmp(argv[1], "faults")) {
    CHECK(argc == 3);
    if (!strcmp(argv[1], "dedup")) check_dedup(argv[2]); else check_faults(argv[2]);
    return 0;
  }
  if (!strcmp(argv[1], "archive-retry")) {
    CHECK(argc == 3); check_archive_retry(argv[2]); return 0;
  }
  bool checked = false;
  for (const auto &f : fixtures)
    if (!strcmp(argv[1], "digest") || !strcmp(argv[1], f.name)) { check_digest(f); checked = true; }
  CHECK(checked);
  return 0;
}
