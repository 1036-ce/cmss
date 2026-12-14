#define _GNU_SOURCE
#include "readiness.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

bool cmss_target_ready_socket;

int cmss_target_ready_configure(const char *mode) {
  cmss_target_ready_socket = false;
  if (!mode) return 0;
  if (strcmp(mode, "socket")) return -1;
  cmss_target_ready_socket = true;
  return 0;
}

/* Bounds apply to one iteration's process tree and matching endpoint, not to
   all host processes/sockets. Exceeding them is a diagnosed probe error. */
#define READY_LIMIT 4096
struct identity { pid_t pid; unsigned long long start; };

static bool vanished(void) { return errno == ENOENT || errno == ESRCH; }

static int identity(pid_t pid, unsigned long long *start, pid_t *parent) {
  char path[64], line[4096];
  snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
  FILE *file = fopen(path, "r");
  if (!file) return vanished() ? 0 : -1;
  char *read = fgets(line, sizeof(line), file);
  fclose(file);
  char *tail = read ? strrchr(line, ')') : NULL;
  if (!tail) { errno = EIO; return -1; }
  char *save, *field = strtok_r(tail + 1, " \n", &save);
  if (!field) { errno = EIO; return -1; }
  if (strchr("ZX", field[0])) return 0;
  if (parent) {
    long ppid;
    if (sscanf(save, "%ld", &ppid) != 1 || ppid < 0 || ppid > INT_MAX) { errno = EIO; return -1; }
    *parent = ppid;
  }
  for (int i = 0; i < 19 && field; ++i) field = strtok_r(NULL, " \n", &save);
  if (!field) { errno = EIO; return -1; }
  char *end;
  *start = strtoull(field, &end, 10);
  if (*end) { errno = EIO; return -1; }
  return 1;
}

static int append_process(struct identity *tree, size_t *count, pid_t pid, pid_t expected_parent) {
  for (size_t i = 0; i < *count; ++i) if (tree[i].pid == pid) return 0;
  unsigned long long start;
  pid_t parent;
  int status = identity(pid, &start, &parent);
  if (status <= 0) return status;
  if (parent != expected_parent) return 0;
  if (*count == READY_LIMIT) { errno = E2BIG; return -1; }
  tree[(*count)++] = (struct identity){pid, start};
  return 0;
}

static int children(struct identity *tree, size_t *count, pid_t pid) {
  char path[128];
  snprintf(path, sizeof(path), "/proc/%ld/task", (long)pid);
  DIR *tasks = opendir(path);
  if (!tasks) return vanished() ? 0 : -1;
  struct dirent *task;
  int result = 0;
  /* A child can have been forked by any thread, not only the group leader. */
  while ((task = readdir(tasks))) {
    if (task->d_name[0] < '0' || task->d_name[0] > '9') continue;
    snprintf(path, sizeof(path), "/proc/%ld/task/%.20s/children", (long)pid, task->d_name);
    FILE *file = fopen(path, "r");
    if (!file) { if (vanished()) continue; result = -1; break; }
    long child;
    while (fscanf(file, "%ld", &child) == 1) {
      if (child <= 0 || child > INT_MAX || append_process(tree, count, child, pid) < 0) {
        result = -1; break;
      }
    }
    if (ferror(file)) { errno = EIO; result = -1; }
    int saved = errno;
    fclose(file);
    errno = saved;
    if (result < 0) break;
  }
  int saved = errno;
  closedir(tasks);
  errno = saved;
  return result;
}

/* /proc's IPv6 wildcard does not distinguish dual-stack from V6ONLY.
   Query the kernel passively, in the same network namespace as the target. */
static int ipv4_usable(pid_t pid, bool tcp, unsigned port, unsigned long long inode) {
  char path[64];
  struct stat target, self;
  snprintf(path, sizeof(path), "/proc/%ld/ns/net", (long)pid);
  if (stat(path, &target)) return vanished() ? 0 : -1;
  if (stat("/proc/self/ns/net", &self)) return -1;
  if (target.st_dev != self.st_dev || target.st_ino != self.st_ino) { errno = EXDEV; return -1; }
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_SOCK_DIAG);
  if (fd < 0) return -1;
  struct {
    struct nlmsghdr header;
    struct inet_diag_req_v2 request;
  } query = {
    .header = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct inet_diag_req_v2)),
               .nlmsg_type = SOCK_DIAG_BY_FAMILY, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
               .nlmsg_seq = 1},
    .request = {.sdiag_family = AF_INET6, .sdiag_protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP,
                .idiag_states = tcp ? (1U << 10) : ((1U << 7) | (1U << 1)),
                .id = {.idiag_sport = htons(port), .idiag_cookie = {INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE}}}
  };
  struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
  int result = -1;
  struct timespec start, now;
  if (clock_gettime(CLOCK_MONOTONIC, &start)) goto out;
  if (sendto(fd, &query, query.header.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) != query.header.nlmsg_len)
    goto out;
  unsigned messages = 0;
  for (;;) {
    if (clock_gettime(CLOCK_MONOTONIC, &now)) goto out;
    long elapsed = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
    if (elapsed >= 100) { errno = ETIMEDOUT; goto out; }
    struct pollfd waiting = {.fd = fd, .events = POLLIN};
    int status = poll(&waiting, 1, 100 - elapsed);
    if (status < 0) goto out; /* EINTR returns to the outer execution/stop checks. */
    if (!status) { errno = ETIMEDOUT; goto out; }
    union { struct nlmsghdr aligned; unsigned char bytes[32768]; } buffer;
    struct sockaddr_nl sender = {0};
    struct iovec iov = {.iov_base = buffer.bytes, .iov_len = sizeof(buffer.bytes)};
    struct msghdr message = {.msg_name = &sender, .msg_namelen = sizeof(sender),
                             .msg_iov = &iov, .msg_iovlen = 1};
    ssize_t size = recvmsg(fd, &message, MSG_DONTWAIT);
    if (size < 0) { if (errno == EAGAIN || errno == EWOULDBLOCK) continue; goto out; }
    if (!size || (message.msg_flags & MSG_TRUNC) || sender.nl_pid) { errno = EPROTO; goto out; }
    int remaining = size;
    for (struct nlmsghdr *header = (void *)buffer.bytes; NLMSG_OK(header, remaining);
         header = NLMSG_NEXT(header, remaining)) {
      if (++messages > READY_LIMIT) { errno = E2BIG; goto out; }
      if (header->nlmsg_seq != query.header.nlmsg_seq) { errno = EPROTO; goto out; }
      if (header->nlmsg_flags & NLM_F_DUMP_INTR) { errno = EAGAIN; goto out; }
      if (header->nlmsg_type == NLMSG_DONE) { result = 0; goto out; }
      if (header->nlmsg_type == NLMSG_ERROR) {
        if (header->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) { errno = EPROTO; goto out; }
        int error = ((struct nlmsgerr *)NLMSG_DATA(header))->error;
        if (error) { errno = error < 0 ? -error : EPROTO; goto out; }
        continue;
      }
      if (header->nlmsg_type != SOCK_DIAG_BY_FAMILY ||
          header->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg))) { errno = EPROTO; goto out; }
      struct inet_diag_msg *info = NLMSG_DATA(header);
      if (info->idiag_family != AF_INET6 || ntohs(info->id.idiag_sport) != port ||
          info->idiag_inode != inode) continue;
      int length = header->nlmsg_len - NLMSG_LENGTH(sizeof(*info));
      for (struct rtattr *attr = (void *)((char *)info + NLMSG_ALIGN(sizeof(*info)));
           RTA_OK(attr, length); attr = RTA_NEXT(attr, length)) {
        if ((attr->rta_type & NLA_TYPE_MASK) != INET_DIAG_SKV6ONLY) continue;
        if (RTA_PAYLOAD(attr) != 1 || *(unsigned char *)RTA_DATA(attr) > 1) { errno = EPROTO; goto out; }
        result = !*(unsigned char *)RTA_DATA(attr);
        goto out;
      }
      errno = length ? EPROTO : EOPNOTSUPP;
      goto out;
    }
    if (remaining) { errno = EPROTO; goto out; }
  }
out:;
  int saved = errno;
  close(fd);
  errno = saved;
  return result;
}

static int sockets(pid_t pid, bool tcp, bool ipv6, uint32_t address, unsigned port,
                   unsigned long long *inodes, size_t *count) {
  char path[64], *line = NULL;
  size_t capacity = 0;
  snprintf(path, sizeof(path), "/proc/%ld/net/%s%s", (long)pid, tcp ? "tcp" : "udp", ipv6 ? "6" : "");
  FILE *file = fopen(path, "r");
  if (!file) return vanished() ? 0 : -1;
  while (getline(&line, &capacity, file) >= 0) {
    char *save, *fields[10];
    fields[0] = strtok_r(line, " \t\n", &save);
    for (int i = 1; i < 10; ++i) fields[i] = strtok_r(NULL, " \t\n", &save);
    if (!fields[9] || !strchr(fields[0], ':')) continue; /* header */
    unsigned ip, p, state;
    if (sscanf(fields[3], "%x", &state) != 1) { errno = EIO; goto fail; }
    if (ipv6) {
      uint32_t words[4];
      struct in6_addr ip6;
      if (strlen(fields[1]) < 34 || fields[1][32] != ':' ||
          sscanf(fields[1], "%8x%8x%8x%8x:%x", &words[0], &words[1], &words[2], &words[3], &p) != 5) {
        errno = EIO; goto fail;
      }
      /* Linux prints each native-endian 32-bit word, including on big endian. */
      memcpy(&ip6, words, sizeof(ip6));
      if (!IN6_IS_ADDR_UNSPECIFIED(&ip6) &&
          !(IN6_IS_ADDR_V4MAPPED(&ip6) && !memcmp(&ip6.s6_addr[12], &address, sizeof(address)))) continue;
    } else {
      if (sscanf(fields[1], "%x:%x", &ip, &p) != 2) { errno = EIO; goto fail; }
      if (ip != 0 && ip != address) continue;
    }
    if (p != port ||
        (tcp ? state != 0x0a : (state != 7 && state != 1))) continue;
    char *end;
    unsigned long long inode = strtoull(fields[9], &end, 10);
    if (*end) { errno = EIO; goto fail; }
    if (!inode) continue;
    if (ipv6) {
      int usable = ipv4_usable(pid, tcp, port, inode);
      if (usable < 0) goto fail;
      if (!usable) continue;
    }
    if (*count == READY_LIMIT) { errno = E2BIG; goto fail; }
    inodes[(*count)++] = inode;
  }
  if (ferror(file)) { errno = EIO; goto fail; }
  free(line); fclose(file);
  return 0;
fail:;
  int saved = errno;
  free(line); fclose(file); errno = saved;
  return -1;
}

static int owns_socket(struct identity process, const unsigned long long *inodes, size_t count) {
  char path[128], link[128];
  snprintf(path, sizeof(path), "/proc/%ld/fd", (long)process.pid);
  DIR *fds = opendir(path);
  if (!fds) return vanished() ? 0 : -1;
  int result = 0;
  struct dirent *fd;
  while ((fd = readdir(fds))) {
    if (fd->d_name[0] < '0' || fd->d_name[0] > '9') continue;
    snprintf(path, sizeof(path), "/proc/%ld/fd/%.20s", (long)process.pid, fd->d_name);
    ssize_t len = readlink(path, link, sizeof(link) - 1);
    if (len < 0) { if (vanished()) continue; result = -1; break; }
    link[len] = 0;
    unsigned long long inode;
    if (sscanf(link, "socket:[%llu]", &inode) != 1) continue;
    for (size_t i = 0; i < count; ++i) if (inodes[i] == inode) { result = 1; break; }
    if (result) break;
  }
  int saved = errno;
  closedir(fds);
  errno = saved;
  if (result == 1) {
    unsigned long long start;
    int status = identity(process.pid, &start, NULL);
    return status == 1 ? start == process.start : status;
  }
  return result;
}

int cmss_target_socket_ready(pid_t root, bool tcp, const char *host, unsigned port,
                             char *reason, size_t capacity) {
  struct in_addr address;
  struct identity tree[READY_LIMIT];
  unsigned long long inodes[READY_LIMIT];
  size_t count = 0, inode_count = 0;
  if (root <= 0 || !host || !port || port > 65535 || inet_pton(AF_INET, host, &address) != 1) {
    errno = EINVAL; goto fail;
  }
  int status = identity(root, &tree[0].start, NULL);
  if (status <= 0) { if (status < 0) goto fail; return 0; }
  tree[0].pid = root;
  count = 1;
  const char *operation = "IPv4 sockets";
  for (int ipv6 = 0; ipv6 <= 1; ++ipv6) {
    operation = ipv6 ? "IPv6 sockets/diagnostics" : "IPv4 sockets";
    inode_count = 0;
    if (sockets(root, tcp, ipv6, address.s_addr, port, inodes, &inode_count) < 0) goto fail_probe;
    if (!inode_count) continue;
    for (size_t i = 0; i < count; ++i) {
      operation = "socket ownership";
      status = owns_socket(tree[i], inodes, inode_count);
      if (status < 0) goto fail_probe;
      if (status == 1) {
        unsigned long long start;
        status = identity(root, &start, NULL);
        if (status < 0) goto fail_probe;
        return status == 1 && start == tree[0].start;
      }
      operation = "descendant identity";
      if (children(tree, &count, tree[i].pid) < 0) goto fail_probe;
    }
  }
  return 0;
fail_probe:
  if (errno == EINTR) return 0;
  if (reason && capacity) snprintf(reason, capacity, "%s: %s", operation, strerror(errno));
  return -1;
fail:
  if (reason && capacity) snprintf(reason, capacity, "%s", strerror(errno));
  return -1;
}
