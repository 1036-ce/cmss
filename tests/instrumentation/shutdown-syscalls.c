/* OS-boundary fault injection, linked only into the controller test binary. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

pid_t __real_fork(void);
pid_t __real_waitpid(pid_t, int *, int);

pid_t __wrap_fork(void) {
  static int calls;
  const char *mode = getenv("CMSS_TEST_MODE");
  if (mode && !strcmp(mode, "fork-failure")) {
    if (++calls == 2) { errno = EAGAIN; return -1; }
    pid_t pid = __real_fork();
    /* Expose SIGINT arriving before exec resets inherited handlers. */
    if (!pid) usleep(200000);
    return pid;
  }
  return __real_fork();
}

pid_t __wrap_waitpid(pid_t pid, int *status, int options) {
  static int interrupted;
  const char *mode = getenv("CMSS_TEST_MODE");
  if (mode && !strcmp(mode, "wait-eintr") && !interrupted++) {
    errno = EINTR;
    return -1;
  }
  return __real_waitpid(pid, status, options);
}
