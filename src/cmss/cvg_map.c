#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "cvg_map.h"

/* Process-shared atomics must not fall back to process-local library locks. */
_Static_assert(__atomic_always_lock_free(8, 0), "CMSS requires lock-free 64-bit atomics");
_Static_assert(_Alignof(cvg_map_t) >= 8, "coverage words must be aligned");
_Static_assert(CVG_MAP_SIZE % 8 == 0, "coverage map must contain complete words");

void cvg_map_init(cvg_map_t* cvg_map) {
  memset(cvg_map->data, 0xff, CVG_MAP_SIZE);
  // sem_init(&cvg_map->mutex, 1, 1);
}

uint64_t cvg_map_get64(cvg_map_t* cvg_map, int pos) {
  uint64_t ret;
  uint64_t *ptr = (uint64_t*)&(cvg_map->data[pos << 3]);
  __atomic_load(ptr, &ret, __ATOMIC_RELAXED);
  return ret;
}

uint8_t cvg_map_get(cvg_map_t* cvg_map, int pos) {
  char ret;
  __atomic_load(&(cvg_map->data[pos]), &ret, __ATOMIC_RELAXED);
  return ret;
}

void cvg_map_set64(cvg_map_t* cvg_map, int pos, uint64_t val) {
  uint64_t *ptr = (uint64_t*)&(cvg_map->data[pos << 3]);
  __atomic_store(ptr, &val, __ATOMIC_RELAXED);
}

void cvg_map_set(cvg_map_t* cvg_map, int pos, uint8_t val) {
  __atomic_store(&(cvg_map->data[pos]), &val, __ATOMIC_RELAXED);
}

void cvg_map_and_at(cvg_map_t* cvg_map, int pos, uint8_t val) {
  __atomic_and_fetch(&(cvg_map->data[pos]), val, __ATOMIC_RELAXED);
}

void cvg_map_and_at64(cvg_map_t* cvg_map, int pos, uint64_t val) {
  (void)cvg_map_fetch_and64(cvg_map, pos, val);
}

uint64_t cvg_map_fetch_and64(cvg_map_t* cvg_map, int pos, uint64_t val) {
  uint64_t *ptr = (uint64_t*)&(cvg_map->data[pos << 3]);
  return __atomic_fetch_and(ptr, val, __ATOMIC_ACQ_REL);
}

static inline uint8_t classify_claimed_word(uint64_t old_word, uint64_t cur_word) {
  uint8_t old_b[8], cur_b[8];
  memcpy(old_b, &old_word, sizeof(old_b));
  memcpy(cur_b, &cur_word, sizeof(cur_b));
  for (int b = 0; b < 8; ++b) {
    if (cur_b[b] && old_b[b] == 0xffu) return 2;
  }
  return 1;
}

uint8_t cvg_map_has_new_bits(const cvg_map_t *cvg_map, const uint8_t *trace_bits) {
  if (!cvg_map || !trace_bits) return 0;
  uint8_t ret = 0;
  for (int i = 0; i < (CVG_MAP_SIZE >> 3); ++i) {
    uint64_t cur;
    memcpy(&cur, trace_bits + (i << 3), sizeof(cur));
    if (!cur) continue;
    uint64_t vir;
    const uint64_t *ptr = (const uint64_t *)&(cvg_map->data[i << 3]);
    __atomic_load(ptr, &vir, __ATOMIC_RELAXED);
    if (cur & vir) {
      if (classify_claimed_word(vir, cur) == 2) return 2;
      ret = 1;
    }
  }
  return ret;
}

uint32_t cvg_map_count_non_255(const cvg_map_t *cvg_map) {
  if (!cvg_map) return 0;
  uint32_t ret = 0;
  for (int i = 0; i < (CVG_MAP_SIZE >> 3); ++i) {
    uint64_t vir;
    const uint64_t *ptr = (const uint64_t *)&(cvg_map->data[i << 3]);
    __atomic_load(ptr, &vir, __ATOMIC_RELAXED);
    if (vir == UINT64_MAX) continue;
    uint8_t b[8];
    memcpy(b, &vir, sizeof(b));
    for (int k = 0; k < 8; ++k) {
      if (b[k] != 0xffu) ++ret;
    }
  }
  return ret;
}

void cvg_map_or_at(cvg_map_t* cvg_map, int pos, uint8_t val) {
  __atomic_or_fetch(&(cvg_map->data[pos]), val, __ATOMIC_RELAXED);
}

void cvg_map_or_at64(cvg_map_t* cvg_map, int pos, uint64_t val) {
  uint64_t *ptr = (uint64_t*)&(cvg_map->data[pos << 3]);
  __atomic_or_fetch(ptr, val, __ATOMIC_RELAXED);
}

bool cvg_map_dump(cvg_map_t* cvg_map, const char* fname) {
  FILE *fp = fopen(fname, "w");
  if (!fp) return false;
  bool written = fwrite(cvg_map->data, 1, CVG_MAP_SIZE, fp) == CVG_MAP_SIZE;
  int error = written ? 0 : (errno ? errno : EIO);
  if (fclose(fp) != 0 && !error) error = errno ? errno : EIO;
  if (error) {
    errno = error;
    return false;
  }
  return true;
}

void cvg_map_dtor(cvg_map_t* cvg_map) {
  // sem_destroy(&cvg_map->mutex);
}

bool cvg_map_dump_exclusive(cvg_map_t *map, const char *name) {
  int fd = open(name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0666);
  if (fd < 0) return false;
  FILE *fp = fdopen(fd, "wb");
  if (!fp) { int error = errno; close(fd); unlink(name); errno = error; return false; }
  int error = fwrite(map->data, 1, CVG_MAP_SIZE, fp) == CVG_MAP_SIZE ? 0 : (errno ? errno : EIO);
  if (fclose(fp) && !error) error = errno ? errno : EIO;
  if (error) { unlink(name); errno = error; return false; }
  return true;
}
