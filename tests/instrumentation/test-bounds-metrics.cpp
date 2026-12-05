#include "master.h"
extern "C" {
#include "fuzz/cmss_client.h"
}

#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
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

struct run_out {
  int code;
  std::string err;
};

static run_out run_cmss_expect_fail(const fs::path &cmss_bin, const fs::path &cwd,
                                    const std::string &shm_name,
                                    const std::vector<std::string> &args) {
  int pipefd[2];
  CHECK(pipe(pipefd) == 0);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (!pid) {
    close(pipefd[0]);
    dup2(pipefd[1], STDERR_FILENO);
    dup2(pipefd[1], STDOUT_FILENO);
    close(pipefd[1]);
    CHECK(chdir(cwd.c_str()) == 0);
    setenv(CMSS_SHM_ENV, shm_name.c_str(), 1);
    std::vector<char *> argv;
    argv.push_back(const_cast<char *>(cmss_bin.c_str()));
    for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
    argv.push_back(nullptr);
    execv(cmss_bin.c_str(), argv.data());
    _exit(127);
  }
  close(pipefd[1]);
  std::string out;
  char buf[512];
  for (;;) {
    ssize_t got = read(pipefd[0], buf, sizeof(buf));
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) break;
    out.append(buf, static_cast<size_t>(got));
  }
  close(pipefd[0]);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
  return {WEXITSTATUS(status), out};
}

static void assert_dir_untouched(const fs::path &dir, const fs::path &shm_path) {
  for (const char *name : {".cmss-task.lock", "master", "master.log", "cvg_map",
                           "cvg_map.partial", "slave0.log", "fuzzer0"}) {
    CHECK(!fs::exists(dir / name));
  }
  CHECK(!fs::exists(shm_path));
  std::ifstream in(dir / "sentinel.txt");
  std::string text;
  std::getline(in, text);
  CHECK(text == "untouched");
}

static void test_startup_arg_and_path_bounds(const fs::path &bin_dir, const fs::path &scratch) {
  int parsed = -1;
  CHECK(parse_instance_count("1", &parsed) && parsed == 1);
  CHECK(parse_instance_count("128", &parsed) && parsed == 128);
  for (const char *bad : {"", " 2", "2 ", "+2", "abc", "2a", "-1", "0", "129",
                          "9999999999999999999999"}) {
    CHECK(!parse_instance_count(bad, &parsed));
  }

  /* Summary interval env parsing rejects negatives, whitespace, overflow, and small/huge values. */
  unsetenv(CMSS_SUMMARY_INTERVAL_ENV);
  CHECK(cmss_summary_interval_ms() == CMSS_DEFAULT_SUMMARY_INTERVAL_MS);
  for (const char *bad_intv : {"-1", "-100", " 500", "500 ", "99", "3600001", "99999999999999999999999"}) {
    setenv(CMSS_SUMMARY_INTERVAL_ENV, bad_intv, 1);
    CHECK(cmss_summary_interval_ms() == CMSS_DEFAULT_SUMMARY_INTERVAL_MS);
  }
  setenv(CMSS_SUMMARY_INTERVAL_ENV, "250", 1);
  CHECK(cmss_summary_interval_ms() == 250);
  unsetenv(CMSS_SUMMARY_INTERVAL_ENV);

  std::string dir_tmpl = (scratch / "bounds-XXXXXX").string();
  std::vector<char> buf(dir_tmpl.begin(), dir_tmpl.end());
  buf.push_back('\0');
  CHECK(mkdtemp(buf.data()) != nullptr);
  fs::path work(buf.data());
  {
    std::ofstream s(work / "sentinel.txt");
    s << "untouched\n";
  }
  fs::path dir_target = work / "dir_target";
  fs::create_directories(dir_target);
  fs::path nonexec_file = work / "nonexec";
  {
    std::ofstream s(nonexec_file);
    s << "#!/bin/sh\nexit 0\n";
  }
  CHECK(chmod(nonexec_file.c_str(), 0644) == 0);

  fs::path cmss_bin = bin_dir / "cmss";
  fs::path client_bin = bin_dir / "checks/shutdown-client";
  std::string shm_name = "cmss-008-unit-" + std::to_string((long)getpid());
  fs::path shm_path = fs::path("/dev/shm") / shm_name;

  /* Missing arguments */
  for (const auto &argv : std::vector<std::vector<std::string>>{{}, {"2"}}) {
    run_out r = run_cmss_expect_fail(cmss_bin, work, shm_name, argv);
    CHECK(r.code != 0 && !r.err.empty());
    assert_dir_untouched(work, shm_path);
  }

  /* Invalid instance counts */
  for (const char *bad : {"", " 2", "2 ", "+2", "abc", "2a", "-1", "0", "129",
                          "9999999999999999999999"}) {
    run_out r = run_cmss_expect_fail(cmss_bin, work, shm_name, {bad, client_bin.string()});
    CHECK(r.code != 0 && !r.err.empty());
    assert_dir_untouched(work, shm_path);
  }

  /* Unresolvable / directory / non-executable launcher paths before side effects */
  for (const std::string &bad_path : {(work / "missing-exe").string(),
                                      dir_target.string(),
                                      nonexec_file.string()}) {
    run_out r = run_cmss_expect_fail(cmss_bin, work, shm_name, {"2", bad_path});
    CHECK(r.code != 0 && !r.err.empty());
    assert_dir_untouched(work, shm_path);
  }

  /* Single-instance clean start & shutdown boundary */
  fs::path single_dir = work / "single";
  fs::create_directories(single_dir);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (!pid) {
    CHECK(chdir(single_dir.c_str()) == 0);
    setenv(CMSS_SHM_ENV, shm_name.c_str(), 1);
    std::string client_str = client_bin.string();
    char *argv[] = {const_cast<char *>(cmss_bin.c_str()), const_cast<char *>("1"),
                    const_cast<char *>(client_str.c_str()), nullptr};
    execv(cmss_bin.c_str(), argv);
    _exit(127);
  }
  bool ready = false;
  for (int i = 0; i < 300; ++i) {
    if (fs::exists(single_dir / "ready-0")) {
      ready = true;
      break;
    }
    usleep(10000);
  }
  CHECK(ready);
  CHECK(kill(pid, SIGINT) == 0);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(fs::exists(single_dir / "cvg_map"));
  CHECK(!fs::exists(single_dir / ".cmss-task.lock"));
  CHECK(!fs::exists(shm_path));
  unsetenv(CMSS_SHM_ENV);
  puts("PASS: startup args, paths before side effects, and single-instance boundary");
}

static void test_capacity_128_and_registration_bounds(void) {
  auto *s = static_cast<shared_data_t *>(
      mmap(nullptr, sizeof(shared_data_t), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
  CHECK(s != MAP_FAILED);

  shared_data_init(0, s);
  CHECK(shared_data_failed(s));
  shared_data_init(MAX_PROCESS_CNT + 1, s);
  CHECK(shared_data_failed(s));

  shared_data_init(MAX_PROCESS_CNT, s);
  CHECK(!shared_data_failed(s));
  CHECK(s->header.version == CMSS_SHARED_VERSION);
  CHECK(s->header.instance_count == MAX_PROCESS_CNT);
  CHECK(shared_data_error(s, sizeof(*s), s->header.task_id, false) == nullptr);

  /* Header instance_count tampering must be caught by shared_data_error(). */
  s->header.instance_count = 64;
  CHECK(shared_data_error(s, sizeof(*s), s->header.task_id, false) != nullptr);
  s->header.instance_count = MAX_PROCESS_CNT;

  /* Explicit registration for all 0..127 slots must succeed; 128 and duplicates fail cleanly. */
  for (int i = 0; i < MAX_PROCESS_CNT; ++i) {
    char idx[16];
    snprintf(idx, sizeof(idx), "%d", i);
    setenv(CMSS_INSTANCE_ENV, idx, 1);
    CHECK(get_sid(s) == i);
  }
  CHECK(__atomic_load_n(&s->registered_instances, __ATOMIC_ACQUIRE) == MAX_PROCESS_CNT);

  setenv(CMSS_INSTANCE_ENV, "128", 1);
  CHECK(get_sid(s) == -1);
  CHECK(shared_data_failed(s));
  shared_data_dtor(MAX_PROCESS_CNT, s);

  /* Duplicate explicit slot on clean shared_data must fail. */
  shared_data_init(4, s);
  setenv(CMSS_INSTANCE_ENV, "2", 1);
  CHECK(get_sid(s) == 2);
  CHECK(get_sid(s) == -1);
  CHECK(shared_data_failed(s));
  shared_data_dtor(4, s);

  unsetenv(CMSS_INSTANCE_ENV);
  munmap(s, sizeof(*s));
  puts("PASS: capacity boundary 1..128 and registration bounds");
}

static void test_queue_hwm_and_metrics_latency(const fs::path &scratch) {
  std::string dir_tmpl = (scratch / "metrics-XXXXXX").string();
  std::vector<char> buf(dir_tmpl.begin(), dir_tmpl.end());
  buf.push_back('\0');
  CHECK(mkdtemp(buf.data()) != nullptr);
  fs::path prev_cwd = fs::current_path();
  CHECK(chdir(buf.data()) == 0);
  CHECK(mkdir("master", 0700) == 0);

  auto *s = static_cast<shared_data_t *>(
      mmap(nullptr, sizeof(shared_data_t), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
  CHECK(s != MAP_FAILED);
  shared_data_init(2, s);
  unsetenv(CMSS_INSTANCE_ENV);

  cmss_client_t c0{}, c1{};
  c0.sid = get_sid(s);
  c1.sid = get_sid(s);
  CHECK(c0.sid == 0 && c1.sid == 1);
  c0.shada = c1.shada = s;
  c0.ring_buf = &s->ring_bufs[0];
  c1.ring_buf = &s->ring_bufs[1];
  c0.msg_que = c1.msg_que = &s->msg_que;
  c0.cvg_map = c1.cvg_map = &s->cvg_map;
  c0.config_request = c1.config_request = 1;
  ipc_pending_init(&c0.pending, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);
  ipc_pending_init(&c1.pending, CMSS_PENDING_BUDGET, CMSS_REQUEST_TIMEOUT_MS);

  master_session master(s);
  CHECK(master.start() == IPC_OK);
  CHECK(master.pending.pending_ack_count == 2);
  CHECK(master.pending.bytes_high_water == master.pending.bytes &&
        master.pending.bytes_high_water > 0);
  bool did_work = false;
  CHECK(master.service(&did_work) == IPC_OK && did_work);
  for (int sid = 0; sid < 2; ++sid) {
    mss_message_t cfg{};
    CHECK(slave_try_fetch(&s->ring_bufs[sid], &cfg) == IPC_OK && cfg.cmd == ARGS);
    mss_message_t ack{};
    ack.cmd = ARGS_ENSURE;
    ack.from = sid;
    ack.to = -1;
    ack.request_id = 1;
    CHECK(slave_send(&s->msg_que, &ack, message_real_length(&ack)) == IPC_OK);
    CHECK(master.service(&did_work) == IPC_OK && did_work);
  }
  CHECK(master.pending.pending_ack_count == 0);
  CHECK(master.pending.msgs_sent >= 2);

  /* Write a seed file and measure discovery vs import separation + 3-stage latencies. */
  {
    std::ofstream sf("id:000001,src");
    sf << "OPTIONS rtsp://127.0.0.1:8554/a RTSP/1.0\r\nCSeq: 1\r\n\r\n";
  }
  seed_info_t seed{};
  seed_info_set_file_name("id:000001,src", strlen("id:000001,src"), &seed);
  uint64_t t_disc = ipc_now_ms();
  if (t_disc > 5) t_disc -= 5;
  cmss_client_record_exec(&c0, 42);
  cmss_client_record_discovery(&c0, 1);
  CHECK(cmss_client_send_seed_at(&c0, &seed, t_disc) == IPC_OK);
  CHECK(ipc_queue_high_water(&s->msg_que.state) > 0);

  CHECK(master.service(&did_work) == IPC_OK && did_work);
  CHECK(master.seeds_received == 1 && master.seeds_archived == 1);
  CHECK(ipc_queue_high_water(&s->ring_bufs[1].state) > 0);

  mss_message_t recv{};
  CHECK(cmss_client_try_fetch(&c1, &recv) == IPC_OK && recv.cmd == SYNC_SEED);
  CHECK(recv.request_id == 1);
  CHECK(recv.origin_sid == 0);
  CHECK(recv.created_ms == t_disc);
  CHECK(recv.enqueued_ms >= recv.created_ms);
  CHECK(recv.master_done_ms >= recv.enqueued_ms);
  cmss_client_record_import(&c1, &recv, 1, ipc_now_ms());
  cmss_client_record_reject(&c1);
  cmss_client_sync_metrics(&c0);
  cmss_client_sync_metrics(&c1);

  /* Discovery and import counters remain strictly separated. */
  CHECK(__atomic_load_n(&s->metrics[0].seeds_discovered, __ATOMIC_ACQUIRE) == 1);
  CHECK(__atomic_load_n(&s->metrics[0].seeds_imported, __ATOMIC_ACQUIRE) == 0);
  CHECK(__atomic_load_n(&s->metrics[0].execs_done, __ATOMIC_ACQUIRE) == 42);
  CHECK(__atomic_load_n(&s->metrics[1].seeds_discovered, __ATOMIC_ACQUIRE) == 0);
  CHECK(__atomic_load_n(&s->metrics[1].seeds_imported, __ATOMIC_ACQUIRE) == 1);
  CHECK(__atomic_load_n(&s->metrics[1].seeds_rejected, __ATOMIC_ACQUIRE) == 1);
  CHECK(__atomic_load_n(&s->metrics[0].gen_enq_count, __ATOMIC_ACQUIRE) == 1);
  CHECK(__atomic_load_n(&s->metrics[1].recv_imp_count, __ATOMIC_ACQUIRE) == 1);
  CHECK(__atomic_load_n(&s->metrics[1].e2e_count, __ATOMIC_ACQUIRE) == 1);
  CHECK(__atomic_load_n(&s->metrics[1].last_activity_ms, __ATOMIC_ACQUIRE) > 0);
  CHECK(ipc_pending_next_wake_ms(&master.pending, ipc_now_ms()) == UINT64_MAX);

  /* Pump ACK back to c0 */
  CHECK(cmss_client_try_fetch(&c0, &recv) == IPC_EMPTY);
  CHECK(c0.pending.pending_ack_count == 0);

  ipc_pending_clear(&c0.pending);
  ipc_pending_clear(&c1.pending);
  shared_data_dtor(2, s);
  munmap(s, sizeof(*s));
  CHECK(chdir(prev_cwd.c_str()) == 0);
  puts("PASS: queue HWM, pending counters, separated discovery/import, and 3-stage latencies");
}

static void test_pending_wait_latency(void) {
  for (bool busy : {false, true}) {
    auto *s = static_cast<shared_data_t *>(mmap(nullptr,sizeof(shared_data_t),
        PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0));
    CHECK(s != MAP_FAILED);shared_data_init(2,s);
    cmss_client_t c{};c.shada=s;c.sid=0;c.ring_buf=&s->ring_bufs[0];
    c.msg_que=&s->msg_que;c.cvg_map=&s->cvg_map;
    s->msg_que.state.capacity=512;
    char filler[400]{};
    if (busy) CHECK(ipc_try_lock(&s->msg_que.state.mutex)==IPC_OK);
    else CHECK(msg_queue_push_msg(&s->msg_que,filler,sizeof(filler))==IPC_OK);
    seed_info_t seed{};strcpy(seed.seed_file_name,"queue/id:000000");
    uint64_t generated=ipc_now_ms();
    CHECK(cmss_client_send_seed_at(&c,&seed,generated)==IPC_OK);
    fprintf(stderr,"pending %s: premature gen_enq_count=%llu\n",busy?"BUSY":"FULL",
            (unsigned long long)s->metrics[0].gen_enq_count);
    CHECK(s->metrics[0].gen_enq_count==0);
    int length=0;char drain[512];
    if (busy) CHECK(sem_post(&s->msg_que.state.mutex)==0);
    else CHECK(msg_queue_try_get_msg(&s->msg_que,drain,sizeof(drain),&length)==IPC_OK);
    // Explicit monotonic clock parameter makes the 5s wait deterministic.
    CHECK(ipc_pending_pump(&c.pending,s,true,generated+5000)==IPC_OK);
    cmss_client_sync_metrics(&c);
    mss_message_t first{}, retry{};
    CHECK(msg_queue_try_get_msg(&s->msg_que,(char*)&first,sizeof(first),&length)==IPC_OK);
    CHECK(first.created_ms==generated && first.enqueued_ms==generated+5000);
    CHECK(s->metrics[0].gen_enq_count==1 && s->metrics[0].gen_enq_sum_ms==5000 &&
          s->metrics[0].gen_enq_max_ms==5000);
    CHECK(ipc_pending_pump(&c.pending,s,true,generated+5000+CMSS_RETRY_MS)==IPC_OK);
    cmss_client_sync_metrics(&c);
    CHECK(msg_queue_try_get_msg(&s->msg_que,(char*)&retry,sizeof(retry),&length)==IPC_OK);
    CHECK(retry.enqueued_ms==first.enqueued_ms && s->metrics[0].gen_enq_count==1 &&
          s->metrics[0].gen_enq_sum_ms==5000);
    ipc_pending_clear(&c.pending);shared_data_dtor(2,s);munmap(s,sizeof(*s));
  }
  puts("PASS: FULL/BUSY wait belongs to first enqueue latency and retries preserve timestamp/sample");
}

int main(int argc, char **argv) {
  CHECK(argc == 3);
  alarm(20);
  test_startup_arg_and_path_bounds(fs::path(argv[1]), fs::path(argv[2]));
  test_capacity_128_and_registration_bounds();
  test_queue_hwm_and_metrics_latency(fs::path(argv[2]));
  test_pending_wait_latency();
  return 0;
}
