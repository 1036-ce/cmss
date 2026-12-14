#define _GNU_SOURCE
#include "fuzz/readiness.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int deny_proc, missing_ipv6, deny_fd, diag_mode;
FILE *__real_fopen(const char *, const char *);
FILE *__wrap_fopen(const char *name, const char *mode) {
  if (deny_proc && strstr(name, "/net/")) { errno = EACCES; return NULL; }
  if (missing_ipv6 && (strstr(name, "/net/tcp6") || strstr(name, "/net/udp6"))) { errno = ENOENT; return NULL; }
  return __real_fopen(name, mode);
}

ssize_t __real_readlink(const char *, char *, size_t);
ssize_t __wrap_readlink(const char *path, char *buffer, size_t size) {
  if (deny_fd && strstr(path, "/fd/")) { errno = EACCES; return -1; }
  return __real_readlink(path, buffer, size);
}

ssize_t __real_recvmsg(int, struct msghdr *, int);
ssize_t __wrap_recvmsg(int fd, struct msghdr *message, int flags) {
  if (diag_mode == 1 || diag_mode == 3) { errno = diag_mode == 1 ? EACCES : EINTR; return -1; }
  ssize_t size = __real_recvmsg(fd, message, flags);
  if (size <= 0) return size;
  if (diag_mode == 4) message->msg_flags |= MSG_TRUNC;
  if (diag_mode != 2) return size;
  int remaining = size;
  for (struct nlmsghdr *header = message->msg_iov[0].iov_base; NLMSG_OK(header, remaining);
       header = NLMSG_NEXT(header, remaining)) {
    if (header->nlmsg_type != SOCK_DIAG_BY_FAMILY || header->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg))) continue;
    int length = header->nlmsg_len - NLMSG_LENGTH(sizeof(struct inet_diag_msg));
    struct inet_diag_msg *info = NLMSG_DATA(header);
    for (struct rtattr *attr = (void *)((char *)info + NLMSG_ALIGN(sizeof(*info)));
         RTA_OK(attr, length); attr = RTA_NEXT(attr, length))
      if (attr->rta_type == INET_DIAG_SKV6ONLY) attr->rta_type = INET_DIAG_TCLASS;
  }
  return size;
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

static int bound_socket6(int type, const char *address, int only, unsigned *port) {
  int fd = socket(AF_INET6, type, 0);
  assert(fd >= 0);
  assert(!setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only)));
  struct sockaddr_in6 local = {.sin6_family = AF_INET6};
  assert(inet_pton(AF_INET6, address, &local.sin6_addr) == 1);
  assert(!bind(fd, (void *)&local, sizeof(local)));
  socklen_t size = sizeof(local);
  assert(!getsockname(fd, (void *)&local, &size));
  *port = ntohs(local.sin6_port);
  return fd;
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

  for (int tcp = 0; tcp <= 1; ++tcp) {
    int type = tcp ? SOCK_STREAM : SOCK_DGRAM;
    fd = bound_socket6(type, "::", 0, &port);
    if (tcp) {
      assert(probe(getpid(), tcp, "127.0.0.1", port) == 0);
      assert(!listen(fd, 1));
    }
    assert(probe(getpid(), tcp, "127.0.0.1", port) == 1);
    assert(probe(getpid(), tcp, "127.0.0.1", port == 65535 ? port - 1 : port + 1) == 0);
    missing_ipv6 = 1;
    assert(probe(getpid(), tcp, "127.0.0.1", port) == 0);
    missing_ipv6 = 0;
    deny_fd = 1;
    assert(probe(getpid(), tcp, "127.0.0.1", port) == -1 && errno == EACCES);
    deny_fd = 0;
    for (diag_mode = 1; diag_mode <= 4; ++diag_mode) {
      int expected = diag_mode == 3 ? 0 : -1;
      assert(probe(getpid(), tcp, "127.0.0.1", port) == expected);
      if (diag_mode == 1) assert(errno == EACCES);
      if (diag_mode == 2) assert(errno == EOPNOTSUPP);
      if (diag_mode == 4) assert(errno == EPROTO);
    }
    diag_mode = 0;
    close(fd);
    fd = bound_socket6(type, "::", 1, &port);
    if (tcp) assert(!listen(fd, 1));
    assert(probe(getpid(), tcp, "127.0.0.1", port) == 0);
    close(fd);
    fd = bound_socket6(type, "::1", 0, &port);
    if (tcp) assert(!listen(fd, 1));
    assert(probe(getpid(), tcp, "127.0.0.1", port) == 0);
    close(fd);
    fd = bound_socket6(type, "::ffff:127.0.0.1", 0, &port);
    if (tcp) assert(!listen(fd, 1));
    assert(probe(getpid(), tcp, "127.0.0.1", port) == 1);
    assert(probe(getpid(), tcp, "127.0.0.2", port) == 0);
    close(fd);
  }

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
  int ipv6_fd = bound_socket6(SOCK_STREAM, "::", 0, &port);
  assert(!listen(ipv6_fd, 1));
  assert(probe(child, 1, "127.0.0.1", port) == 0);
  close(ipv6_fd);
  assert(write(ctl[1], "x", 1) == 1);
  close(ctl[1]);
  assert(waitpid(child, NULL, 0) == child);
  assert(probe(child, 0, "127.0.0.1", port) == 0);
  close(fd);

  /* The socket is owned only by a grandchild, not by the target's leader. */
  for (int tcp = 0; tcp <= 1; ++tcp) {
    int report[2], stop[2];
    assert(!pipe(report) && !pipe(stop));
    child = fork();
    assert(child >= 0);
    if (!child) {
      close(report[0]); close(stop[1]);
      pid_t grandchild = fork();
      assert(grandchild >= 0);
      if (!grandchild) {
        fd = tcp ? bound_socket6(SOCK_STREAM, "::", 0, &port)
                 : bound_socket(SOCK_DGRAM, INADDR_LOOPBACK, &port);
        if (tcp) assert(!listen(fd, 1));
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
    assert(probe(child, tcp, "127.0.0.1", port) == 1);
    assert(write(stop[1], "x", 1) == 1);
    close(report[0]); close(stop[1]);
    assert(waitpid(child, NULL, 0) == child);
  }
  puts("Target socket readiness tests passed");
}
