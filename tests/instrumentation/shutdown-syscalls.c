/* OS-boundary fault injection, linked only into the controller test binary. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>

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
  pid_t pid = __real_fork();
  if (pid > 0 && mode && !strcmp(mode, "startup-stop")) kill(getpid(), SIGHUP);
  return pid;
}

pid_t __wrap_waitpid(pid_t pid, int *status, int options) {
  static int interrupted;
  const char *mode = getenv("CMSS_TEST_MODE");
  if (mode && !strcmp(mode, "wait-stuck")) return 0;
  if (mode && !strcmp(mode, "wait-eintr") && !interrupted++) {
    errno = EINTR;
    return -1;
  }
  return __real_waitpid(pid, status, options);
}

size_t __real_fwrite(const void *, size_t, size_t, FILE *);
size_t __wrap_fwrite(const void *data, size_t size, size_t count, FILE *file) {
  const char *mode = getenv("CMSS_TEST_MODE");
  if (mode && !strcmp(mode, "write-error")) {
    char link[64], path[4096]; snprintf(link, sizeof(link), "/proc/self/fd/%d", fileno(file));
    ssize_t n = readlink(link, path, sizeof(path)-1);
    if (n > 0) { path[n] = 0; if (strstr(path, "/cvg_map.tmp")) { errno = ENOSPC; return 0; } }
  }
  return __real_fwrite(data, size, count, file);
}
