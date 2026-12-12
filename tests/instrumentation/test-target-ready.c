#define _GNU_SOURCE
#include "fuzz/readiness.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int deny_proc;
FILE *__real_fopen(const char *, const char *);
FILE *__wrap_fopen(const char *name, const char *mode) {
  if (deny_proc && strstr(name, "/net/")) { errno = EACCES; return NULL; }
  return __real_fopen(name, mode);
}

static int bound_socket(int type, unsigned address, unsigned *port) {
  int fd = socket(AF_INET, type, 0);
  assert(fd >= 0);
  struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(address)};
  assert(!bind(fd, (void *)&local, sizeof(local)));
  socklen_t size = sizeof(local);
  assert(!getsockname(fd, (void *)&local, &size));
  *port = ntohs(local.sin_port);
  return fd;
}

static int probe(pid_t root, int tcp, const char *host, unsigned port) {
  char reason[128] = {0};
  int status = cmss_target_socket_ready(root, tcp, host, port, reason, sizeof(reason));
  if (status < 0) assert(reason[0]);
  return status;
}

int main(void) {
  assert(!cmss_target_ready_configure(NULL) && !cmss_target_ready_socket);
  assert(!cmss_target_ready_configure("socket") && cmss_target_ready_socket);
  assert(cmss_target_ready_configure("") < 0);
  assert(cmss_target_ready_configure("typo") < 0);
  unsigned port;
  int fd = bound_socket(SOCK_DGRAM, INADDR_LOOPBACK, &port);
  assert(probe(getpid(), 0, "127.0.0.1", port) == 1);
  assert(probe(getpid(), 1, "127.0.0.1", port) == 0);
  assert(probe(getpid(), 0, "127.0.0.2", port) == 0);
  assert(probe(getpid(), 0, "invalid", port) == -1);
  deny_proc = 1;
  assert(probe(getpid(), 0, "127.0.0.1", port) == -1);
  deny_proc = 0;
  close(fd);
  fd = bound_socket(SOCK_STREAM, INADDR_ANY, &port);
  assert(probe(getpid(), 1, "127.0.0.1", port) == 0);
  assert(!listen(fd, 1));
  assert(probe(getpid(), 1, "127.0.0.1", port) == 1);
  close(fd);

  /* Fork before creating the unrelated listener: the child must not inherit it. */
  int ctl[2];
  assert(!pipe(ctl));
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    close(ctl[1]);
    char byte;
    assert(read(ctl[0], &byte, 1) == 1);
    _exit(0);
  }
  close(ctl[0]);
  fd = bound_socket(SOCK_DGRAM, INADDR_LOOPBACK, &port);
  assert(probe(child, 0, "127.0.0.1", port) == 0);
  assert(write(ctl[1], "x", 1) == 1);
  close(ctl[1]);
  assert(waitpid(child, NULL, 0) == child);
  assert(probe(child, 0, "127.0.0.1", port) == 0);
  close(fd);

  /* The socket is owned only by a grandchild, not by the target's leader. */
  int report[2], stop[2];
  assert(!pipe(report) && !pipe(stop));
  child = fork();
  assert(child >= 0);
  if (!child) {
    close(report[0]); close(stop[1]);
    pid_t grandchild = fork();
    assert(grandchild >= 0);
    if (!grandchild) {
      fd = bound_socket(SOCK_DGRAM, INADDR_LOOPBACK, &port);
      assert(write(report[1], &port, sizeof(port)) == sizeof(port));
      char byte;
      assert(read(stop[0], &byte, 1) == 1);
      _exit(0);
    }
    close(report[1]); close(stop[0]);
    assert(waitpid(grandchild, NULL, 0) == grandchild);
    _exit(0);
  }
  close(report[1]); close(stop[0]);
  assert(read(report[0], &port, sizeof(port)) == sizeof(port));
  assert(probe(child, 0, "127.0.0.1", port) == 1);
  assert(write(stop[1], "x", 1) == 1);
  close(report[0]); close(stop[1]);
  assert(waitpid(child, NULL, 0) == child);
  puts("Target socket readiness tests passed");
}
