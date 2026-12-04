/* Test-only OS-boundary scheduling and exit faults for the real fuzzer. */
#include "shared_data.h"
#include "shm_info.h"
#include <signal.h>
#include <string.h>
#include <stdio.h>

void __real_exit(int status) __attribute__((noreturn));
void __wrap_exit(int status) __attribute__((noreturn));
int __real_sigaction(int, const struct sigaction *, struct sigaction *);
pid_t __real_fork(void);

static unsigned int fork_calls;

static void hold_before_fork(void) {
  char ready[96], release[96];
  snprintf(ready, sizeof(ready), "before-fork-ready-%ld", (long)getpid());
  snprintf(release, sizeof(release), "before-fork-release-%ld", (long)getpid());
  FILE *file = fopen(ready, "w");
  if (!file) __real_exit(125);
  fprintf(file, "%u\n", fork_calls);
  if (fclose(file)) __real_exit(125);
  for (int attempt = 0; attempt < 10000; ++attempt) {
    if (!access(release, F_OK)) return;
    usleep(1000);
  }
  __real_exit(126);
}

int __wrap_sigaction(int sig, const struct sigaction *action,
                     struct sigaction *previous) {
  int result = __real_sigaction(sig, action, previous);
  const char *mode = getenv("CMSS_TEST_EXIT");
  if (!result && sig == SIGPIPE && action && mode &&
      !strcmp(mode, "before-fork")) {
    /* SIGPIPE is the last handler installed by the real fuzzer. Hold at this
       OS boundary so the driver can verify identity and deliver SIGINT. */
    hold_before_fork();
  }
  return result;
}

pid_t __wrap_fork(void) {
  const char *mode = getenv("CMSS_TEST_EXIT");
  if (!fork_calls && mode && !strcmp(mode, "during-fork")) hold_before_fork();
  ++fork_calls;
  pid_t pid = __real_fork();
  if (pid > 0 && fork_calls == 1 && mode &&
      (!strcmp(mode, "before-fork") || !strcmp(mode, "during-fork"))) {
    char name[96];
    snprintf(name, sizeof(name), "unexpected-fork-%ld", (long)getpid());
    FILE *file = fopen(name, "w");
    if (!file) __real_exit(125);
    fprintf(file, "%ld\n", (long)pid);
    if (fclose(file)) __real_exit(125);
  }
  return pid;
}

static void terminate_after_cleanup(void) { raise(SIGKILL); }

/* Register before the engine registers remove_shm. Exit handlers run in
   reverse order, so the signal fault follows real AFL resource cleanup. */
static void configure_signal_fault(void) __attribute__((constructor));
static void configure_signal_fault(void) {
  const char *mode = getenv("CMSS_TEST_EXIT");
  if (mode && !strcmp(mode, "signaled") && atexit(terminate_after_cleanup))
    __real_exit(125);
}

void __wrap_exit(int status) {
  const char *mode = getenv("CMSS_TEST_EXIT");
  if (status == 0 && mode) {
    if (!strcmp(mode, "nonzero")) __real_exit(7);
    if (!strcmp(mode, "missing")) {
      shm_info_t mapping;
      if (!shm_lookup(cmss_shm_name(), sizeof(shared_data_t), &mapping)) __real_exit(125);
      shared_data_t *shared = (shared_data_t *)mapping.data;
      for (int sid = 0; sid < MAX_PROCESS_CNT; ++sid) {
        if (shared_data_finalized_pid(shared, sid) == getpid())
          shared_data_publish_finalized(shared, sid, 0);
      }
      munmap(mapping.data, mapping.size);
      close(mapping.fd);
    }
  }
  __real_exit(status);
}
