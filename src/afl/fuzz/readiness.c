#define _GNU_SOURCE
#include "readiness.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static int sockets(pid_t pid, bool tcp, uint32_t address, unsigned port,
                   unsigned long long *inodes, size_t *count) {
  char path[64], *line = NULL;
  size_t capacity = 0;
  snprintf(path, sizeof(path), "/proc/%ld/net/%s", (long)pid, tcp ? "tcp" : "udp");
  FILE *file = fopen(path, "r");
  if (!file) return vanished() ? 0 : -1;
  while (getline(&line, &capacity, file) >= 0) {
    char *save, *fields[10];
    fields[0] = strtok_r(line, " \t\n", &save);
    for (int i = 1; i < 10; ++i) fields[i] = strtok_r(NULL, " \t\n", &save);
    if (!fields[9] || !strchr(fields[0], ':')) continue; /* header */
    unsigned ip, p, state;
    if (sscanf(fields[1], "%x:%x", &ip, &p) != 2 || sscanf(fields[3], "%x", &state) != 1) {
      errno = EIO; goto fail;
    }
    if (p != port || (ip != 0 && ip != address) ||
        (tcp ? state != 0x0a : (state != 7 && state != 1))) continue;
    char *end;
    unsigned long long inode = strtoull(fields[9], &end, 10);
    if (*end) { errno = EIO; goto fail; }
    if (!inode) continue;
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
  if (sockets(root, tcp, address.s_addr, port, inodes, &inode_count) < 0) goto fail;
  if (!inode_count) return 0;
  for (size_t i = 0; i < count; ++i) {
    status = owns_socket(tree[i], inodes, inode_count);
    if (status < 0) goto fail;
    if (status == 1) {
      unsigned long long start;
      status = identity(root, &start, NULL);
      if (status < 0) goto fail;
      return status == 1 && start == tree[0].start;
    }
    if (children(tree, &count, tree[i].pid) < 0) goto fail;
  }
  return 0;
fail:
  if (reason && capacity) snprintf(reason, capacity, "%s", strerror(errno));
  return -1;
}
