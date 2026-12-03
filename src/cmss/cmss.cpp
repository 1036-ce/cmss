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
                           shm_info_t *shm_info, const std::vector<pid_t> &children) {
  bool complete = children.size() == static_cast<size_t>(slave_cnt);
  if (!complete) log_error("master: incomplete startup requested=%d started=%zu",
                          slave_cnt, children.size());
  for (pid_t pid : children) kill(pid, SIGINT);
  for (pid_t pid : children) {
    int status;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); }
    while (waited < 0 && errno == EINTR);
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
  }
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
  bool exported = cvg_map_dump(&shada->cvg_map, temporary.c_str());
  if (exported && rename(temporary.c_str(), output) != 0) exported = false;
  if (!exported) {
    log_error("master: coverage export failed file=%s: %s", output, strerror(errno));
    unlink(temporary.c_str());
    complete = false;
  } else {
    log_info("master: coverage saved file=%s complete=%d", output, complete);
  }
  shared_data_dtor(slave_cnt, shada);
  shm_dtor(shm_info);
  log_info("master: fuzzing done complete=%d", complete);
  return complete ? 0 : 1;
}

int server(int slave_cnt, shared_data_t *shada, shm_info_t *shm_info,
           const std::vector<pid_t> &children) {
	log_info("master: fuzzing start");
	msg_queue_t *msg_que = &(shada->msg_que);

	// key is sha512 string
	std::unordered_map<std::string, seed_info_t> seed_pool;
	mss_message_t receive_msg;
	mss_message_t send_msg;
	int len;

	send_msg.from = -1;
	send_msg.num  = 1;
	for (int i = 0; i < slave_cnt; ++i) {
		args_t args = args_common(i);
		memcpy(send_msg.data, &args, sizeof(args_t));
		send_msg.len = sizeof(args_t);
		send_msg.to  = i;
		send_msg.cmd = ARGS;
		master_send_one(i, shada, &send_msg, message_real_length(&send_msg));
		log_info("master: send args to slave %d", i);
	}

	while (true) {
		if (should_stop || children.size() != static_cast<size_t>(slave_cnt)) {
      return finish_shutdown(slave_cnt, shada, shm_info, children);
		}
		if (master_try_fetch(msg_que, &receive_msg)) {
			// msg_queue_dump(msg_que);
			switch (receive_msg.cmd) {
			case ARGS_ENSURE: {
				log_info("master: receive ARGS_ENSURE from slave %d",
				         receive_msg.from);
				break;
			}
			case SEED_ENSURE: {
				log_info("master: receive SEED_ENSURE from slave %d",
				         receive_msg.from);
				break;
			}
			case SYNC_SEED: {
				master_sync_seed_handler(slave_cnt, shada, seed_pool,
				                         receive_msg);
				break;
			}
			default: {
				log_warn("master: receive wrong cmd from slave %d",
				         receive_msg.from);
				break;
			}
			}
		} else {
			sleep(1);
		}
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

	sig_setup();
	log_init();

	int slave_cnt = atoi(argv[1]);
	shm_info_t shm_info;
	shm_init(CMSS_SHM_NAME, sizeof(shared_data_t), &shm_info);
	shared_data_t *shada = (shared_data_t *)(shm_info.data);
	shared_data_init(slave_cnt, shada);
	char *slave_path  = get_slave_path(argc, argv);
	char **slave_argv = gen_slave_argv(argc, argv);

  std::vector<pid_t> children;
  for (int i = 0; slave_path && i < slave_cnt; ++i) {
    pid_t pid = exec_fuzzer(slave_path, slave_argv);
    if (pid < 0) break;
    children.push_back(pid);
  }
  if (!slave_path) log_error("master: cannot resolve child executable: %s", strerror(errno));

  master_dir_init();
	int result = server(slave_cnt, shada, &shm_info, children);
	free(slave_argv);
	free(slave_path);

	return result;
}
