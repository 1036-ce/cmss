#include "shm_info.h"
#include "shared_data.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>

static bool valid_name(const char *name) {
  if (!name) return false;
  const char *component = *name == '/' ? name + 1 : name;
  return *component && strlen(component) <= NAME_MAX && !strchr(component, '/');
}
const char *cmss_shm_name(void) {
  const char *name = getenv(CMSS_SHM_ENV);
  if (!name) name = CMSS_DEFAULT_SHM_NAME;
  if (!valid_name(name)) { errno = EINVAL; return NULL; }
  return name;
}
static bool prepare(const char *name, shm_info_t *s) {
  memset(s, 0, sizeof(*s)); s->fd = -1; s->data = MAP_FAILED;
  if (!valid_name(name)) { errno = EINVAL; return false; }
  strcpy(s->name, name); return true;
}
bool shm_init(const char *name, size_t size, shm_info_t *s) {
  if (!prepare(name, s) || !size || size > INT_MAX) { errno = EINVAL; return false; }
  s->fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0666);
  if (s->fd < 0) return false;
  s->created = true; s->creator = getpid(); s->size = size;
  if (ftruncate(s->fd, size) ||
      (s->data = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0)) == MAP_FAILED) {
    int error = errno; shm_dtor(s); errno = error; return false;
  }
  memset(s->data, 0, size); /* only the newly created, exclusively owned object */
  return true;
}
bool shm_lookup(const char *name, size_t expected_size, shm_info_t *s) {
  if (!prepare(name, s) || !expected_size || expected_size > INT_MAX) { errno = EINVAL; return false; }
  s->fd = shm_open(name, O_RDWR | O_CLOEXEC, 0);
  if (s->fd < 0) return false;
  struct stat st;
  if (fstat(s->fd, &st)) { int error = errno; shm_dtor(s); errno = error; return false; }
  if (st.st_size != (off_t)expected_size) {
    fprintf(stderr, "CMSS incompatible shared size name=%s actual=%lld expected=%zu; not modified\n",
            name, (long long)st.st_size, expected_size);
    shm_dtor(s); errno = EPROTO; return false;
  }
  s->size = expected_size;
  s->data = mmap(NULL, s->size, PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0);
  if (s->data == MAP_FAILED) { int error = errno; shm_dtor(s); errno = error; return false; }
  return true;
}
bool shm_lookup_shared(const char *name, shm_info_t *s) {
  if (!prepare(name, s)) { errno = EINVAL; return false; }
  s->fd = shm_open(name, O_RDWR | O_CLOEXEC, 0);
  if (s->fd < 0) return false;
  struct stat st;
  if (fstat(s->fd, &st)) { int error = errno; shm_dtor(s); errno = error; return false; }
  size_t min_size = sizeof(shared_data_t);
  size_t max_size = shared_data_total_size(MAX_PROCESS_CNT);
  if (st.st_size < (off_t)min_size || (size_t)st.st_size > max_size) {
    fprintf(stderr, "CMSS incompatible shared size name=%s actual=%lld range=%zu..%zu; not modified\n",
            name, (long long)st.st_size, min_size, max_size);
    shm_dtor(s); errno = EPROTO; return false;
  }
  s->size = (size_t)st.st_size;
  s->data = mmap(NULL, s->size, PROT_READ | PROT_WRITE, MAP_SHARED, s->fd, 0);
  if (s->data == MAP_FAILED) { int error = errno; shm_dtor(s); errno = error; return false; }
  return true;
}
bool shm_dtor(shm_info_t *s) {
  bool ok = true;
  if (s->created && !s->retain && s->creator == getpid() && s->fd >= 0) {
    /* Compare the named object with this run's open descriptor. A replacement
       made by an external operator must never be removed by this destructor. */
    int current = shm_open(s->name, O_RDONLY | O_CLOEXEC, 0);
    if (current < 0) {
      if (errno != ENOENT) ok = false;
    } else {
      struct stat own, named;
      if (fstat(s->fd, &own) || fstat(current, &named) ||
          own.st_dev != named.st_dev || own.st_ino != named.st_ino) {
        fprintf(stderr, "CMSS refuses to unlink replaced/unverifiable object %s\n", s->name); ok = false;
      } else if (shm_unlink(s->name)) ok = false;
      if (close(current)) ok = false;
    }
  }
  if (s->data != MAP_FAILED && s->data && munmap(s->data, s->size)) ok = false;
  if (s->fd >= 0 && close(s->fd)) ok = false;
  s->fd = -1; s->data = MAP_FAILED; s->created = false;
  return ok;
}
void shm_describe(const char *name) {
  int fd = shm_open(name, O_RDONLY | O_CLOEXEC, 0);
  if (fd >= 0) {
    struct stat st;
    shared_header_t header = {0};
    if (!fstat(fd, &st)) {
      ssize_t got = pread(fd, &header, sizeof(header), 0);
      fprintf(stderr, "CMSS existing object name=%s size=%lld magic=%llx version=%u creator=%ld task=%.32s header_bytes=%zd\n",
              name, (long long)st.st_size, (unsigned long long)header.magic, header.version,
              (long)header.creator, header.task_id, got);
    }
    close(fd);
  }
  fprintf(stderr, "CMSS did not clear/unlink %s; choose a new CMSS_SHM_NAME and run directory.\n"
          "Inspect the task identity and all owners before manually removing an abandoned object.\n", name);
}
/* Legacy generic helpers are kept for source compatibility, not used by CMSS IPC. */
void shm_send(shm_info_t *s, const char *data, int len) {
  if (len < 0 || (size_t)len + sizeof(len) > s->size) return;
  memcpy(s->data, &len, sizeof(len)); memcpy(s->data + sizeof(len), data, len);
}
void shm_receive(shm_info_t *s, char *data, int *len) {
  memcpy(len, s->data, sizeof(*len));
  if (*len >= 0 && (size_t)*len + sizeof(*len) <= s->size) memcpy(data, s->data + sizeof(*len), *len);
}
void shm_clear(shm_info_t *s) { if (s->created && s->creator == getpid()) memset(s->data, 0, s->size); }
