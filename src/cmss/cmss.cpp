#include <fcntl.h>
#include <limits.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>
#include <set>
#include <errno.h>
#include <cstring>

extern "C" {
#include "args.h"
#include "cmss_config.h"
#include "log.h"
#include "message.h"
#include "msg_queue.h"
#include "shared_data.h"
#include "shm_info.h"
}

#include "master.h"

// indicates whether the program should stop
static volatile sig_atomic_t should_stop = 0;

static void handle_stop_sig(int sig) {
	should_stop = true;
}

void sig_setup() {
	struct sigaction sa;

	sa.sa_handler   = NULL;
	sa.sa_flags     = SA_RESTART;
	sa.sa_sigaction = NULL;

	sigemptyset(&sa.sa_mask);
	sa.sa_handler = handle_stop_sig;
	sigaction(SIGINT, &sa, NULL);
}


static int finish_shutdown(int slave_cnt, shared_data_t *shada,
                           shm_info_t *shm_info, const std::vector<pid_t> &children,
                           master_session *session = nullptr) {
  bool complete = !shared_data_failed(shada) && children.size() == static_cast<size_t>(slave_cnt);
  if (children.size() != static_cast<size_t>(slave_cnt)) log_error("master: incomplete startup requested=%d started=%zu",
                          slave_cnt, children.size());
  __atomic_store_n(&shada->stopping, 1, __ATOMIC_RELEASE);
  for (pid_t pid : children) kill(pid, SIGINT);
  std::set<pid_t> waiting(children.begin(), children.end());
  uint64_t deadline = ipc_now_ms() + 10000;
  unsigned escalation = 0;
  while (!waiting.empty()) {
    if (session && !shared_data_failed(shada)) {
      ipc_status_t status = session->service();
      if (status != IPC_OK) {
        log_error("master: IPC shutdown service failed: %s", ipc_status_name(status));
        shared_data_fail(shada); complete = false;
      }
    }
    for (auto it = waiting.begin(); it != waiting.end();) {
    pid_t pid = *it;
    int status;
    pid_t waited;
    do { waited = waitpid(pid, &status, WNOHANG); }
    while (waited < 0 && errno == EINTR);
    if (!waited) { ++it; continue; }
    if (waited != pid) {
      log_error("master: waitpid failed pid=%ld: %s", (long)pid, strerror(errno));
      complete = false;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      if (WIFSIGNALED(status)) {
        log_error("master: child pid=%ld terminated signal=%d", (long)pid, WTERMSIG(status));
      } else if (WIFEXITED(status)) {
        log_error("master: child pid=%ld exited status=%d", (long)pid, WEXITSTATUS(status));
      } else {
        log_error("master: child pid=%ld has unexpected wait status=%d", (long)pid, status);
      }
      complete = false;
    }
    it = waiting.erase(it);
    }
    if (waiting.empty()) break;
    if (ipc_now_ms() >= deadline) {
      complete = false;
      if (escalation == 2) {
        log_error("master: shutdown reap timeout remaining=%zu", waiting.size());
        break;
      }
      int sig = escalation++ ? SIGKILL : SIGTERM;
      log_error("master: shutdown timeout escalate signal=%d remaining=%zu", sig, waiting.size());
      for (pid_t pid : waiting) kill(pid, sig);
      deadline = ipc_now_ms() + 3000;
    }
    usleep(1000);
  }
  if (shared_data_failed(shada)) complete = false;
  if (session && session->pending.bytes)
    log_info("master: stop cancels pending_downlink_bytes=%zu after child shutdown", session->pending.bytes);
  std::set<pid_t> pending(children.begin(), children.end());
  for (int sid = 0; sid < slave_cnt; ++sid) {
    pid_t owner = shared_data_finalized_pid(shada, sid);
    if (!owner) {
      log_error("master: missing final merge completion sid=%d", sid);
      complete = false;
    } else if (!pending.erase(owner)) {
      log_error("master: unexpected or duplicate completion sid=%d pid=%ld", sid, (long)owner);
      complete = false;
    }
  }
  for (pid_t pid : pending) {
    log_error("master: no final merge completion for pid=%ld", (long)pid);
    complete = false;
  }
  const char *output = complete ? "cvg_map" : "cvg_map.partial";
  std::string temporary = std::string(output) + ".tmp";
  bool temporary_owned = cvg_map_dump_exclusive(&shada->cvg_map, temporary.c_str());
  bool exported = temporary_owned && link(temporary.c_str(), output) == 0;
  if (!exported) {
    log_error("master: coverage export failed file=%s: %s", output, strerror(errno));
    complete = false;
  } else {
    log_info("master: coverage saved file=%s complete=%d", output, complete);
  }
  if (temporary_owned && unlink(temporary.c_str())) { log_error("master: remove own coverage temporary failed"); complete = false; }
  if (waiting.empty()) shared_data_dtor(slave_cnt, shada);
  else {
    log_error("master: shared semaphore destruction skipped: children still unreaped; retaining task resources");
    shm_info->retain = true;
  }
  if (!shm_dtor(shm_info)) { log_error("master: shared object cleanup failed"); complete = false; }
  log_info("master: fuzzing done complete=%d", complete);
  return complete ? 0 : 1;
}

int server(int slave_cnt, shared_data_t *shada, shm_info_t *shm_info,
           const std::vector<pid_t> &children) {
	log_info("master: fuzzing start");
  master_session session(shada);
  ipc_status_t status = session.start();
  if (status != IPC_OK) shared_data_fail(shada);
  std::set<pid_t> completed;

	while (true) {
		if (should_stop || shared_data_failed(shada) || children.size() != static_cast<size_t>(slave_cnt)) {
      return finish_shutdown(slave_cnt, shada, shm_info, children, &session);
		}
    status = session.service();
    if (status != IPC_OK) {
      log_error("master: IPC service failed: %s", ipc_status_name(status));
      shared_data_fail(shada);
    }
    for (pid_t pid : children) {
      if (completed.count(pid)) continue;
      siginfo_t info{};
      if (waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) || info.si_pid) {
        bool finalized = false;
        for (int sid = 0; sid < slave_cnt; ++sid)
          if (shared_data_finalized_pid(shada, sid) == pid) finalized = true;
        if (info.si_pid && info.si_code == CLD_EXITED && !info.si_status && finalized) {
          completed.insert(pid);
          log_info("master: child completed final merge pid=%ld", (long)pid);
          continue;
        }
        log_error("master: child exited during IPC service pid=%ld", (long)pid);
        shared_data_fail(shada); break;
      }
    }
    usleep(1000);
	}
}

pid_t exec_fuzzer(char *slave_path, char **slave_argv) {
  /* A partial-startup stop may arrive before exec. Do not let the child
     consume it with the master's inherited flag-only handler and then lose
     that flag when exec replaces its address space. */
  sigset_t blocked, previous;
  sigemptyset(&blocked);
  sigaddset(&blocked, SIGINT);
  if (sigprocmask(SIG_BLOCK, &blocked, &previous) != 0) {
    perror("sigprocmask");
    return -1;
  }
  pid_t pid = fork();
  int fork_error = errno;
  if (pid == 0) {
    struct sigaction action = {};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) != 0 ||
        sigprocmask(SIG_SETMASK, &previous, NULL) != 0) _exit(127);
		execv(slave_path, slave_argv);
		perror("slave");
		_exit(127);
  }
  if (sigprocmask(SIG_SETMASK, &previous, NULL) != 0) {
    perror("sigprocmask");
    should_stop = 1;
  }
  if (pid == -1) {
    errno = fork_error;
    perror("fork");
    return -1;
  }
  return pid;
}

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "Usage: cmss <instances> <launcher> [arguments...]\n"); return 1; }
  char *end; errno = 0; long parsed = strtol(argv[1], &end, 10);
  if (errno || *end || parsed < 1 || parsed > MAX_PROCESS_CNT) {
    fprintf(stderr, "CMSS instances must be 1..%d\n", MAX_PROCESS_CNT); return 1;
  }
  int slave_cnt = parsed;
  const char *name = cmss_shm_name();
  if (!name) { perror("CMSS invalid CMSS_SHM_NAME"); return 1; }
  task_root_guard root;
  if (!root.acquire(slave_cnt)) return 1;
  sig_setup();
  shm_info_t shm_info;
  if (!shm_init(name, sizeof(shared_data_t), &shm_info)) {
    int error = errno; fprintf(stderr, "CMSS create shared object %s failed: %s\n", name, strerror(error));
    if (error == EEXIST) shm_describe(name);
    return 1;
  }
	shared_data_t *shada = (shared_data_t *)(shm_info.data);
	shared_data_init(slave_cnt, shada);
  if (shared_data_failed(shada) || setenv(CMSS_TASK_ENV, shada->header.task_id, 1) ||
      dprintf(root.fd, "creator=%ld task=%s shm=%s\n", (long)getpid(), shada->header.task_id, name) < 0) {
    fprintf(stderr, "CMSS shared task identity initialization failed\n"); shm_dtor(&shm_info); return 1;
  }
  if (!log_init() || !master_dir_init()) { perror("CMSS create task outputs"); shared_data_dtor(slave_cnt, shada); shm_dtor(&shm_info); return 1; }
  log_info("master: task=%s creator=%ld shm=%s cwd_device=%llu cwd_inode=%llu", shada->header.task_id,
            (long)getpid(), name, (unsigned long long)shada->header.root_device, (unsigned long long)shada->header.root_inode);
	char *slave_path  = get_slave_path(argc, argv);
	char **slave_argv = gen_slave_argv(argc, argv);

  std::vector<pid_t> children;
  for (int i = 0; slave_path && i < slave_cnt; ++i) {
    pid_t pid = exec_fuzzer(slave_path, slave_argv);
    if (pid < 0) break;
    children.push_back(pid);
  }
  if (!slave_path) log_error("master: cannot resolve child executable: %s", strerror(errno));

	int result = server(slave_cnt, shada, &shm_info, children);
  root.retain = shm_info.retain;
	free(slave_argv);
	free(slave_path);
  if (!root.release()) result = 1;

	return result;
}
