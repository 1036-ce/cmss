#include "master.h"
#include "supervisor.h"
#include <cerrno>
#include <cstring>
#include <set>
#include <sys/wait.h>

static volatile sig_atomic_t stop_signal;
static void handle_stop(int sig) { if (!stop_signal) stop_signal = sig; }
static bool sig_setup() {
  struct sigaction action{}; action.sa_handler = handle_stop; action.sa_flags = SA_RESTART;
  sigemptyset(&action.sa_mask);
  for (int sig : {SIGINT, SIGTERM, SIGHUP}) if (sigaction(sig, &action, nullptr)) return false;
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
  if (processes.empty()) shared_data_dtor(count, shared);
  else { mapping->retain = true; log_error("master: skipping shared semaphore destruction for unreaped descendants"); }
  if (!shm_dtor(mapping)) { log_error("master: shared object cleanup failed"); complete = false; }
  log_info("master: fuzzing done complete=%d", complete);
  return complete ? 0 : 1;
}

static int server(int count, shared_data_t *shared, shm_info_t *mapping, process_supervisor &processes) {
  log_info("master: fuzzing start");
  master_session session(shared);
  if (session.start() != IPC_OK) shared_data_fail(shared);
  for (;;) {
    processes.poll();
    if (stop_signal || processes.failed() || shared_data_failed(shared) || processes.children.size() != (size_t)count)
      return finish_shutdown(count, shared, mapping, processes, session);
    ipc_status_t status = session.service();
    if (status != IPC_OK) {
      log_error("master: IPC service failed: %s", ipc_status_name(status)); shared_data_fail(shared);
    }
    usleep(1000);
  }
}

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "Usage: cmss <instances> <launcher> [arguments...]\n"); return 1; }
  char *end; errno = 0; long parsed = strtol(argv[1], &end, 10);
  if (errno || *end || parsed < 1 || parsed > MAX_PROCESS_CNT) {
    fprintf(stderr, "CMSS instances must be 1..%d\n", MAX_PROCESS_CNT); return 1;
  }
  int count = parsed;
  const char *name = cmss_shm_name();
  if (!name) { perror("CMSS invalid CMSS_SHM_NAME"); return 1; }
  if (!sig_setup()) { perror("CMSS setup stop signals"); return 1; }
  task_root_guard root;
  if (!root.acquire(count)) return 1;
  process_supervisor processes(&stop_signal);
  if (!processes.enable() || stop_signal) return 1;
  shm_info_t mapping;
  if (!shm_init(name, sizeof(shared_data_t), &mapping)) {
    int error = errno; fprintf(stderr, "CMSS create shared object %s failed: %s\n", name, strerror(error));
    if (error == EEXIST) shm_describe(name);
    return 1;
  }
  auto *shared = (shared_data_t *)mapping.data;
  shared_data_init(count, shared);
  if (shared_data_failed(shared) || setenv(CMSS_TASK_ENV, shared->header.task_id, 1) ||
      dprintf(root.fd, "creator=%ld task=%s shm=%s\n", (long)getpid(), shared->header.task_id, name) < 0) {
    fprintf(stderr, "CMSS shared task identity initialization failed\n");
    if (!shared_data_failed(shared)) shared_data_dtor(count, shared);
    shm_dtor(&mapping);
    return 1;
  }
  if (!log_init() || !master_dir_init()) {
    perror("CMSS create task outputs"); shared_data_dtor(count, shared); shm_dtor(&mapping); return 1;
  }
  log_info("master: task=%s creator=%ld shm=%s cwd_device=%llu cwd_inode=%llu", shared->header.task_id,
            (long)getpid(), name, (unsigned long long)shared->header.root_device, (unsigned long long)shared->header.root_inode);
  char *file = get_slave_path(argc, argv);
  int resolve_error = errno;
  char **arguments = gen_slave_argv(argc, argv);
  if (!file) { log_error("master: cannot resolve child executable: %s", strerror(resolve_error)); processes.fail("resolve child executable"); }
  for (int i = 0; file && i < count && !stop_signal && !processes.failed(); ++i) {
    if (!processes.launch(file, arguments)) break;
    processes.poll();
  }
  int result = server(count, shared, &mapping, processes);
  root.retain = mapping.retain;
  free(arguments); free(file);
  if (!root.release()) result = 1;
  return result;
}
