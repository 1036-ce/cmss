#include "master.h"
#include "supervisor.h"
#include <cerrno>
#include <cstring>
#include <set>
#include <sys/wait.h>

static volatile sig_atomic_t stop_signal;
static void handle_stop(int sig) { if (!stop_signal) stop_signal = sig; }
static void handle_child(int sig) { (void)sig; }
static bool sig_setup() {
  struct sigaction action{}; action.sa_handler = handle_stop; action.sa_flags = SA_RESTART;
  sigemptyset(&action.sa_mask);
  for (int sig : {SIGINT, SIGTERM, SIGHUP}) if (sigaction(sig, &action, nullptr)) return false;
  struct sigaction child_action{}; child_action.sa_handler = handle_child;
  child_action.sa_flags = SA_NOCLDSTOP | SA_RESTART;
  sigemptyset(&child_action.sa_mask);
  if (sigaction(SIGCHLD, &child_action, nullptr)) return false;
  return true;
}

static int finish_shutdown(int count, shared_data_t *shared, shm_info_t *mapping,
                           process_supervisor &processes, master_session &session) {
  bool complete = !shared_data_failed(shared) && !processes.failed() && processes.children.size() == (size_t)count;
  if (processes.children.size() != (size_t)count)
    log_error("master: incomplete startup requested=%d started=%zu", count, processes.children.size());
  log_info("master: shutdown requested signal=%d supervision_failed=%d ipc_failed=%d", (int)stop_signal,
            processes.failed(), shared_data_failed(shared));
  __atomic_store_n(&shared->stopping, 1, __ATOMIC_RELEASE);
  processes.begin_shutdown();
  uint64_t deadline = ipc_now_ms() + 10000;
  unsigned stage = 0;
  for (;;) {
    if (!shared_data_failed(shared)) {
      ipc_status_t status = session.service();
      if (status != IPC_OK) {
        log_error("master: IPC shutdown service failed: %s", ipc_status_name(status));
        shared_data_fail(shared); complete = false;
      }
    }
    processes.poll();
    if (processes.empty()) break;
    if (ipc_now_ms() >= deadline) {
      complete = false;
      if (stage == 2) {
        log_error("master: shutdown reap timeout; task descendants remain, retaining resources");
        processes.report_remaining();
        break;
      }
      processes.escalate(stage++ ? SIGKILL : SIGTERM);
      deadline = ipc_now_ms() + 3000;
    }
    usleep(1000);
  }
  if (processes.failed() || shared_data_failed(shared)) complete = false;
  if (session.pending.bytes)
    log_info("master: stop cancels pending_downlink_bytes=%zu after child shutdown", session.pending.bytes);
  std::set<pid_t> pending;
  for (const auto &child : processes.children) pending.insert(child.pid);
  for (int sid = 0; sid < count; ++sid) {
    pid_t owner = shared_data_finalized_pid(shared, sid);
    if (!owner) { log_error("master: missing final merge completion sid=%d", sid); complete = false; }
    else if (!pending.erase(owner)) {
      log_error("master: unexpected or duplicate completion sid=%d pid=%ld", sid, (long)owner); complete = false;
    }
  }
  for (pid_t pid : pending) { log_error("master: no final merge completion for pid=%ld", (long)pid); complete = false; }
  const char *output = complete ? "cvg_map" : "cvg_map.partial";
  std::string temporary = std::string(output) + ".tmp";
  bool temporary_owned = cvg_map_dump_exclusive(&shared->cvg_map, temporary.c_str());
  bool exported = temporary_owned && link(temporary.c_str(), output) == 0;
  if (!exported) { log_error("master: coverage export failed file=%s: %s", output, strerror(errno)); complete = false; }
  else log_info("master: coverage saved file=%s complete=%d", output, complete);
  if (temporary_owned && unlink(temporary.c_str())) { log_error("master: remove own coverage temporary failed"); complete = false; }
  if (processes.empty()) {
    session.log_metrics_summary(processes, true);
    shared_data_dtor(count, shared);
  }
  else {
    session.log_metrics_summary(processes, true);
    mapping->retain = true;
    log_error("master: skipping shared semaphore destruction for unreaped descendants");
  }
  if (!shm_dtor(mapping)) { log_error("master: shared object cleanup failed"); complete = false; }
  log_info("master: fuzzing done complete=%d", complete);
  return complete ? 0 : 1;
}

static int server(int count, shared_data_t *shared, shm_info_t *mapping, process_supervisor &processes) {
  uint64_t summary_interval = cmss_summary_interval_ms();
  log_info("master: fuzzing start");
  log_info("master: idle wait strategy=sem_clockwait max_wait_ms=%u summary_interval_ms=%llu",
           CMSS_IDLE_WAIT_MS, (unsigned long long)summary_interval);
  master_session session(shared);
  if (session.start() != IPC_OK) shared_data_fail(shared);
  uint64_t next_summary = ipc_now_ms() + summary_interval;
  for (;;) {
    processes.poll();
    if (stop_signal || processes.failed() || shared_data_failed(shared) || processes.children.size() != (size_t)count)
      return finish_shutdown(count, shared, mapping, processes, session);
    uint64_t seq_before = __atomic_load_n(&shared->msg_que.push_seq, __ATOMIC_SEQ_CST);
    bool did_work = false;
    ipc_status_t status = session.service(&did_work);
    if (status != IPC_OK) {
      log_error("master: IPC service failed: %s", ipc_status_name(status)); shared_data_fail(shared);
    }
    uint64_t now = ipc_now_ms();
    if (now >= next_summary) {
      session.log_metrics_summary(processes, false);
      next_summary = now + summary_interval;
    }
    if (!did_work && !stop_signal && !processes.failed() && !shared_data_failed(shared)) {
      uint64_t wait_ms = CMSS_IDLE_WAIT_MS;
      uint64_t until_summary = next_summary > now ? (next_summary - now) : 0;
      if (until_summary < wait_ms) wait_ms = until_summary;
      uint64_t pending_wake = ipc_pending_next_wake_ms(&session.pending, now);
      if (pending_wake < wait_ms) wait_ms = pending_wake;
      if (wait_ms > 0) msg_queue_wait(&shared->msg_que, seq_before, static_cast<uint32_t>(wait_ms));
    }
  }
}

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "Usage: cmss <instances> <launcher> [arguments...]\n"); return 1; }
  int count = 0;
  if (!parse_instance_count(argv[1], &count)) {
    fprintf(stderr, "CMSS instances must be strict decimal 1..%d\n", MAX_PROCESS_CNT);
    return 1;
  }
  const char *name = cmss_shm_name();
  if (!name) { perror("CMSS invalid CMSS_SHM_NAME"); return 1; }
  std::string resolve_error;
  char *file = resolve_executable_path(argv[2], &resolve_error);
  if (!file) {
    fprintf(stderr, "CMSS invalid child executable '%s': %s\n", argv[2], resolve_error.c_str());
    return 1;
  }
  if (!sig_setup()) { perror("CMSS setup stop signals"); free(file); return 1; }
  task_root_guard root;
  if (!root.acquire(count)) { free(file); return 1; }
  process_supervisor processes(&stop_signal);
  if (!processes.enable() || stop_signal) { free(file); return 1; }
  shm_info_t mapping;
  size_t shm_size = shared_data_total_size(count);
  if (!shm_size || !shm_init(name, shm_size, &mapping)) {
    int error = errno; fprintf(stderr, "CMSS create shared object %s failed: %s\n", name, strerror(error));
    if (error == EEXIST) shm_describe(name);
    free(file);
    return 1;
  }
  auto *shared = (shared_data_t *)mapping.data;
  shared_data_init_sized(count, shared, mapping.size);
  if (shared_data_failed(shared) || setenv(CMSS_TASK_ENV, shared->header.task_id, 1) ||
      dprintf(root.fd, "creator=%ld task=%s shm=%s\n", (long)getpid(), shared->header.task_id, name) < 0) {
    fprintf(stderr, "CMSS shared task identity initialization failed\n");
    if (!shared_data_failed(shared)) shared_data_dtor(count, shared);
    shm_dtor(&mapping);
    free(file);
    return 1;
  }
  if (!log_init() || !master_dir_init()) {
    perror("CMSS create task outputs"); shared_data_dtor(count, shared); shm_dtor(&mapping); free(file); return 1;
  }
  log_info("master: task=%s creator=%ld shm=%s cwd_device=%llu cwd_inode=%llu", shared->header.task_id,
            (long)getpid(), name, (unsigned long long)shared->header.root_device, (unsigned long long)shared->header.root_inode);
  char **arguments = gen_slave_argv(argc, argv);
  for (int i = 0; i < count && !stop_signal && !processes.failed(); ++i) {
    if (!processes.launch(file, arguments)) break;
    processes.poll();
  }
  int result = server(count, shared, &mapping, processes);
  root.retain = mapping.retain;
  free(arguments); free(file);
  if (!root.release()) result = 1;
  return result;
}
