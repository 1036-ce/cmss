/* Faults only at real OS file boundaries. Successful calls use the actual
   filesystem; neither hashing, archiving nor IPC is replaced. */
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdarg>
#include <cerrno>
#include <cstring>
#include <cstdio>

static const char *armed;
static int hits;
static int mappings;
static bool partial;
extern "C" void seed_io_fault(const char *fault) { armed = fault; hits = 0; partial = false; }
extern "C" int seed_io_hits() { return hits; }
extern "C" int seed_io_mappings() { return mappings; }
static bool take(const char *name) {
  if (!armed || strcmp(armed, name)) return false;
  armed = nullptr; ++hits; errno = EIO; return true;
}
static bool archive(int fd) {
  char link[64], path[4096];
  snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
  ssize_t n = readlink(link, path, sizeof(path)-1);
  if (n < 0) return false;
  path[n] = 0; return strstr(path, "/master/seed:");
}
extern "C" int __real_open(const char *, int, ...);
extern "C" int __wrap_open(const char *path, int flags, ...) {
  mode_t mode = 0;
  if (flags & O_CREAT) {
    va_list args; va_start(args, flags); mode = va_arg(args, int); va_end(args);
  }
  if (!strcmp(path, "id:000001,raw") && take("unreadable")) { errno = EACCES; return -1; }
  if (!strncmp(path, "master/", 7) && take("create")) { errno = ENOSPC; return -1; }
  return __real_open(path, flags, mode);
}
extern "C" int __real_fstat(int, struct stat *);
extern "C" int __wrap_fstat(int fd, struct stat *st) {
  if (take("stat")) return -1;
  return __real_fstat(fd, st);
}
extern "C" void *__real_mmap(void *, size_t, int, int, int, off_t);
extern "C" void *__wrap_mmap(void *address, size_t size, int protection, int flags, int fd, off_t offset) {
  if (take("map")) { errno = ENOMEM; return MAP_FAILED; }
  void *result = __real_mmap(address, size, protection, flags, fd, offset);
  if (result != MAP_FAILED) ++mappings;
  return result;
}
extern "C" int __real_munmap(void *, size_t);
extern "C" int __wrap_munmap(void *address, size_t size) {
  int result = __real_munmap(address, size);
  if (!result) --mappings;
  return result;
}
extern "C" ssize_t __real_write(int, const void *, size_t);
extern "C" ssize_t __wrap_write(int fd, const void *bytes, size_t size) {
  if (archive(fd)) {
    if (take("write")) { errno = ENOSPC; return -1; }
    if (take("write-zero")) return 0;
    if (take("write-eintr")) { errno = EINTR; return -1; }
    if (take("write-short")) return __real_write(fd, bytes, size > 3 ? 3 : size);
    if (armed && !strcmp(armed, "write-partial")) {
      if (!partial) { partial = true; return __real_write(fd, bytes, size > 3 ? 3 : size); }
      take("write-partial"); errno = ENOSPC; return -1;
    }
  }
  return __real_write(fd, bytes, size);
}
extern "C" int __real_close(int);
extern "C" int __wrap_close(int fd) {
  bool output = archive(fd);
  int result = __real_close(fd);
  /* Linux closes the descriptor even when close reports an I/O error. */
  if (take(output ? "close-archive" : "close-source")) return -1;
  return result;
}
