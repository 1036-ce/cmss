#include "master.h"
extern "C" {
#include "fuzz/cmss_client.h"
void test_rtsp_adapter(void);
}

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

#define CHECK(c)                                                              \
  do {                                                                        \
    if (!(c)) {                                                               \
      fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #c);         \
      exit(2);                                                                \
    }                                                                         \
  } while (0)

static void write_text(const fs::path &p, const std::string &content) {
  std::ofstream out(p, std::ios::binary);
  CHECK(out.good());
  out.write(content.data(), content.size());
  out.close();
  CHECK(out.good());
}

static uint16_t pick_free_tcp_port(int *keep_fd) {
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  CHECK(fd >= 0);
  int one = 1;
  CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
  socklen_t len = sizeof(addr);
  CHECK(getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0);
  uint16_t port = ntohs(addr.sin_port);
  if (keep_fd) {
    CHECK(listen(fd, 1) == 0);
    *keep_fd = fd;
  } else {
    close(fd);
  }
  return port;
}

static void test_instance_slots_and_endpoints(void) {
  auto *s = static_cast<shared_data_t *>(
      mmap(nullptr, sizeof(shared_data_t), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
  CHECK(s != MAP_FAILED);
  shared_data_init(3, s);
  CHECK(!shared_data_failed(s));

  pid_t c1 = fork();
  CHECK(c1 >= 0);
  if (!c1) {
    setenv(CMSS_INSTANCE_ENV, "1", 1);
    int sid = get_sid(s);
    _exit(sid == 1 ? 0 : 10);
  }
  int status = 0;
  CHECK(waitpid(c1, &status, 0) == c1 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(s->slots[1].owner_pid == c1);

  pid_t c0 = fork();
  CHECK(c0 >= 0);
  if (!c0) {
    setenv(CMSS_INSTANCE_ENV, "0", 1);
    int sid = get_sid(s);
    _exit(sid == 0 ? 0 : 10);
  }
  CHECK(waitpid(c0, &status, 0) == c0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(s->slots[0].owner_pid == c0);

  /* Duplicate CMSS_INSTANCE_INDEX must fail and mark shared_data failed. */
  pid_t dup = fork();
  CHECK(dup >= 0);
  if (!dup) {
    setenv(CMSS_INSTANCE_ENV, "1", 1);
    int sid = get_sid(s);
    _exit(sid == -1 ? 0 : 11);
  }
  CHECK(waitpid(dup, &status, 0) == dup && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(shared_data_failed(s));
  shared_data_dtor(3, s);

  /* Invalid CMSS_INSTANCE_INDEX strings must be rejected before claiming a slot. */
  for (const char *bad : {"", "-1", "3", "01 ", "1a", "99999999999999999999"}) {
    shared_data_init(3, s);
    setenv(CMSS_INSTANCE_ENV, bad, 1);
    CHECK(get_sid(s) == -1);
    CHECK(shared_data_failed(s));
    shared_data_dtor(3, s);
  }

  /* Legacy fallback (unset CMSS_INSTANCE_INDEX) skips occupied explicit slots cleanly. */
  shared_data_init(3, s);
  unsetenv(CMSS_INSTANCE_ENV);
  CHECK(get_sid(s) == 0);
  setenv(CMSS_INSTANCE_ENV, "1", 1);
  CHECK(get_sid(s) == 1);
  unsetenv(CMSS_INSTANCE_ENV);
  CHECK(get_sid(s) == 2);
  CHECK(get_sid(s) == -1);
  shared_data_dtor(3, s);

  /* Explicit high slot first must not starve lower fallback slots. */
  shared_data_init(3, s);
  setenv(CMSS_INSTANCE_ENV, "2", 1);
  CHECK(get_sid(s) == 2);
  unsetenv(CMSS_INSTANCE_ENV);
  CHECK(get_sid(s) == 0);
  CHECK(get_sid(s) == 1);
  CHECK(get_sid(s) == -1);
  shared_data_dtor(3, s);

  /* Endpoint registration and conflict detection. */
  shared_data_init(2, s);
  unsetenv(CMSS_INSTANCE_ENV);
  CHECK(get_sid(s) == 0);
  CHECK(get_sid(s) == 1);
  s->slots[0].owner_pid = getpid();
  s->slots[1].owner_pid = getpid();
  CHECK(shared_data_register_endpoint(s, 0, 0, "127.0.0.1", 8554, 15000));
  /* Duplicate endpoint on sid 1 must fail. */
  CHECK(!shared_data_register_endpoint(s, 1, 0, "127.0.0.1", 8554, 15001));
  CHECK(shared_data_failed(s));
  shared_data_dtor(2, s);

  /* Source port collision with peer port or peer source_port must fail. */
  shared_data_init(2, s);
  CHECK(get_sid(s) == 0 && get_sid(s) == 1);
  s->slots[0].owner_pid = getpid();
  s->slots[1].owner_pid = getpid();
  CHECK(shared_data_register_endpoint(s, 0, 0, "127.0.0.1", 8554, 15000));
  CHECK(!shared_data_register_endpoint(s, 1, 0, "127.0.0.1", 8555, 15000));
  shared_data_dtor(2, s);

  shared_data_init(2, s);
  CHECK(get_sid(s) == 0 && get_sid(s) == 1);
  s->slots[0].owner_pid = getpid();
  s->slots[1].owner_pid = getpid();
  CHECK(shared_data_register_endpoint(s, 0, 0, "127.0.0.1", 8554, 15000));
  CHECK(!shared_data_register_endpoint(s, 1, 0, "127.0.0.1", 15000, 15002));
  shared_data_dtor(2, s);
  munmap(s, sizeof(shared_data_t));
  unsetenv(CMSS_INSTANCE_ENV);
  puts("PASS: stable instance slots and endpoint conflict checks");
}

static int run_launcher_cmd(const std::string &launcher, const std::vector<std::string> &args,
                            const char *slot_env) {
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (!pid) {
    if (slot_env) setenv(CMSS_INSTANCE_ENV, slot_env, 1);
    else unsetenv(CMSS_INSTANCE_ENV);
    std::vector<char *> argv;
    argv.push_back(const_cast<char *>(launcher.c_str()));
    for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    execv(launcher.c_str(), argv.data());
    _exit(127);
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
  return WEXITSTATUS(status);
}

static void test_launch_validation(const fs::path &bin_dir, const fs::path &scratch_base) {
  std::string launcher = (bin_dir / "cmss-launch").string();
  std::string dir_tmpl = (scratch_base / "launch-unit-XXXXXX").string();
  std::vector<char> buf(dir_tmpl.begin(), dir_tmpl.end());
  buf.push_back('\0');
  CHECK(mkdtemp(buf.data()) != nullptr);
  fs::path root(buf.data());

  fs::create_directories(root / "in0");
  fs::create_directories(root / "in1");
  fs::create_directories(root / "work0");
  fs::create_directories(root / "work1");
  fs::path fake_fuzzer = root / "fake-fuzzer";
  fs::path fake_target = root / "fake-target";
  write_text(fake_fuzzer, "#!/bin/sh\nexit 0\n");
  write_text(fake_target, "#!/bin/sh\nexit 0\n");
  CHECK(chmod(fake_fuzzer.c_str(), 0700) == 0);
  CHECK(chmod(fake_target.c_str(), 0700) == 0);

  uint16_t p0 = pick_free_tcp_port(nullptr);
  uint16_t p1 = pick_free_tcp_port(nullptr);
  while (p1 == p0) p1 = pick_free_tcp_port(nullptr);
  uint16_t sp0 = pick_free_tcp_port(nullptr);
  while (sp0 == p0 || sp0 == p1) sp0 = pick_free_tcp_port(nullptr);

  auto make_conf = [&](int instances, const std::string &adapter,
                       const std::string &proto0, uint16_t port0, uint16_t src0,
                       const std::string &in1, const std::string &res1,
                       const std::string &extra0 = "", bool omit1 = false) {
    std::string cfg = "[task]\ninstances = " + std::to_string(instances) +
                      "\nadapter = " + adapter + "\n\n";
    cfg += "[instance.0]\nprotocol = " + proto0 + "\nhost = 127.0.0.1\nport = " +
           std::to_string(port0) + "\n";
    if (src0) cfg += "source_port = " + std::to_string(src0) + "\n";
    cfg += "input_dir = " + (root / "in0").string() + "\n"
           "fuzzer = " + fake_fuzzer.string() + "\n"
           "target = " + fake_target.string() + "\n"
           "resource = " + (root / "work0").string() + "\n" + extra0 + "\n";
    if (!omit1) {
      cfg += "[instance.1]\nprotocol = tcp\nhost = 127.0.0.1\nport = " +
             std::to_string(p1) + "\n"
             "input_dir = " + in1 + "\n"
             "fuzzer = " + fake_fuzzer.string() + "\n"
             "target = " + fake_target.string() + "\n"
             "resource = " + res1 + "\n"
             "fuzzer_arg = -P\nfuzzer_arg = RTSP\n";
    }
    return cfg;
  };

  fs::path conf = root / "valid.conf";
  write_text(conf, make_conf(2, "live555-rtsp", "tcp", p0, sp0, (root / "in1").string(),
                             (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n"));
  CHECK(run_launcher_cmd(launcher, {"--validate", conf.string()}, nullptr) == 0);
  /* Missing or out-of-range CMSS_INSTANCE_INDEX must fail on non-validate launch. */
  CHECK(run_launcher_cmd(launcher, {conf.string()}, nullptr) != 0);
  CHECK(run_launcher_cmd(launcher, {conf.string()}, "2") != 0);
  CHECK(run_launcher_cmd(launcher, {conf.string()}, "-1") != 0);

  /* Invalid configs must fail validation. */
  struct bad_case {
    const char *name;
    std::string content;
  };
  std::vector<bad_case> bad_cases = {
      {"dup-port", make_conf(2, "live555-rtsp", "tcp", p1, 0, (root / "in1").string(),
                             (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"zero-port", make_conf(2, "live555-rtsp", "tcp", 0, 0, (root / "in1").string(),
                              (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"src-port-conflict", make_conf(2, "live555-rtsp", "tcp", p0, p1, (root / "in1").string(),
                                      (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"dup-input", make_conf(2, "live555-rtsp", "tcp", p0, 0, (root / "in0").string(),
                              (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"overlap-res", make_conf(2, "live555-rtsp", "tcp", p0, 0, (root / "in1").string(),
                                (root / "work0/nested").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"missing-inst", make_conf(2, "live555-rtsp", "tcp", p0, 0, (root / "in1").string(),
                                 (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n", true)},
      {"bad-adapter", make_conf(2, "unknown", "tcp", p0, 0, (root / "in1").string(),
                                (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"udp-live555", make_conf(2, "live555-rtsp", "udp", p0, 0, (root / "in1").string(),
                                (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n")},
      {"missing-rtsp-flag", make_conf(2, "live555-rtsp", "tcp", p0, 0, (root / "in1").string(),
                                      (root / "work1").string(), "")},
      {"reserved-arg", make_conf(2, "live555-rtsp", "tcp", p0, 0, (root / "in1").string(),
                                 (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\nfuzzer_arg = -N\n")},
  };
  /* Non-existent resource path with trailing slash must still catch parent/child overlap. */
  std::string nx_slash_conf =
      "[task]\ninstances = 2\nadapter = live555-rtsp\n\n"
      "[instance.0]\nprotocol = tcp\nhost = 127.0.0.1\nport = " + std::to_string(p0) + "\n"
      "input_dir = " + (root / "in0").string() + "\n"
      "fuzzer = " + fake_fuzzer.string() + "\n"
      "target = " + fake_target.string() + "\n"
      "resource = " + (root / "nx").string() + "/\n"
      "fuzzer_arg = -P\nfuzzer_arg = RTSP\n\n"
      "[instance.1]\nprotocol = tcp\nhost = 127.0.0.1\nport = " + std::to_string(p1) + "\n"
      "input_dir = " + (root / "in1").string() + "\n"
      "fuzzer = " + fake_fuzzer.string() + "\n"
      "target = " + fake_target.string() + "\n"
      "resource = " + (root / "nx/nested").string() + "\n"
      "fuzzer_arg = -P\nfuzzer_arg = RTSP\n";
  bad_cases.push_back({"nonexist-slash-res", nx_slash_conf});

  for (const auto &bc : bad_cases) {
    fs::path p = root / (std::string(bc.name) + ".conf");
    write_text(p, bc.content);
    CHECK(run_launcher_cmd(launcher, {"--validate", p.string()}, nullptr) != 0);
  }

  /* Occupied port must fail preflight bind check. */
  int occupied_fd = -1;
  uint16_t busy_port = pick_free_tcp_port(&occupied_fd);
  fs::path busy_conf = root / "busy.conf";
  write_text(busy_conf, make_conf(2, "live555-rtsp", "tcp", busy_port, 0, (root / "in1").string(),
                                  (root / "work1").string(), "fuzzer_arg = -P\nfuzzer_arg = RTSP\n"));
  CHECK(run_launcher_cmd(launcher, {"--validate", busy_conf.string()}, nullptr) != 0);
  close(occupied_fd);

  puts("PASS: cmss-launch config validation and preflight checks");
}

int main(int argc, char **argv) {
  CHECK(argc == 3);
  alarm(20);
  test_instance_slots_and_endpoints();
  test_rtsp_adapter();
  test_launch_validation(fs::path(argv[1]), fs::path(argv[2]));
  return 0;
}
