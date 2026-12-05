#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Test-only interposition at the filesystem boundary; no production hooks. */
static void race_destination(const char *destination) {
  const char *path = getenv("CMSS_TEST_STATE_RACE");
  if (!path || strcmp(path, destination)) return;
  int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
  if (fd < 0) _exit(90);
  const char sentinel[] = "RACING_OWNER\n";
  if (write(fd, sentinel, sizeof(sentinel) - 1) != (ssize_t)(sizeof(sentinel) - 1) || close(fd)) _exit(91);
}

int rename(const char *oldpath, const char *newpath) {
  int (*original)(const char *, const char *) = dlsym(RTLD_NEXT, "rename");
  if (!original) _exit(92);
  race_destination(newpath);
  return original(oldpath, newpath);
}

int link(const char *oldpath, const char *newpath) {
  int (*original)(const char *, const char *) = dlsym(RTLD_NEXT, "link");
  if (!original) _exit(92);
  race_destination(newpath);
  return original(oldpath, newpath);
}
