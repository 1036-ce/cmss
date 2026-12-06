/* issue-001: schedule two real processes at the atomic merge boundary.
   The linker wrapper only controls scheduling; the real production merge
   supplies both the previous value and the resulting shared coverage. */
#include "slave.h"

#include <errno.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define REQUIRE(condition) do { \
  if (!(condition)) { \
    fprintf(stderr, "harness failure at line %d: %s (errno=%d)\n", \
            __LINE__, #condition, errno); \
    exit(2); \
  } \
} while (0)

typedef struct {
  cvg_map_t map;
  sem_t ready;
  sem_t release;
  sem_t first_merged;
  uint64_t old[2];
  bool changed[2];
  uint8_t claim_ret[2];
} race_t;

static race_t *shared;
static int role = -1;
static int first;

uint64_t __real_cvg_map_fetch_and64(cvg_map_t *, int, uint64_t);

static void wait_sem(sem_t *sem) {
  int result;
  do { result = sem_wait(sem); } while (result < 0 && errno == EINTR);
  REQUIRE(result == 0);
}

uint64_t __wrap_cvg_map_fetch_and64(cvg_map_t *map, int pos, uint64_t value) {
  if (role < 0 || pos != 0 || map != &shared->map)
    return __real_cvg_map_fetch_and64(map, pos, value);
  REQUIRE(sem_post(&shared->ready) == 0);
  wait_sem(&shared->release);
  if (first >= 0 && role != first) wait_sem(&shared->first_merged);
  uint64_t old = __real_cvg_map_fetch_and64(map, pos, value);
  shared->old[role] = old;
  if (first >= 0 && role == first)
    REQUIRE(sem_post(&shared->first_merged) == 0);
  return old;
}

static void test_sequential(void) {
  cvg_map_t map;
  /* Deliberately misalign the local map without changing its byte contract. */
  _Alignas(8) uint8_t storage[CVG_MAP_SIZE + 1];
  uint8_t *bits = storage + 1;
  REQUIRE((uintptr_t)map.data % 8 == 0);
  REQUIRE(offsetof(shared_data_t, cvg_map) % 8 == 0);
  REQUIRE((uintptr_t)bits % 8 == 1);
  cvg_map_init(&map);
  memset(bits, 255, CVG_MAP_SIZE);
  REQUIRE(!slave_update_cvg_map(&map, bits));
  bits[0] = 254;
  bits[CVG_MAP_SIZE - 1] = 127;
  REQUIRE(slave_update_cvg_map(&map, bits));
  REQUIRE(!slave_update_cvg_map(&map, bits));
  /* A stale local map cannot restore previously cleared shared bits. */
  memset(bits, 255, CVG_MAP_SIZE);
  bits[0] = 253;
  REQUIRE(slave_update_cvg_map(&map, bits));
  REQUIRE(cvg_map_get(&map, 0) == 252);
  REQUIRE(cvg_map_get(&map, CVG_MAP_SIZE - 1) == 127);
  REQUIRE(!slave_update_cvg_map(&map, bits));
  for (int pos = 1; pos < CVG_MAP_SIZE - 1; ++pos)
    REQUIRE(cvg_map_get(&map, pos) == 255);

  cvg_map_init(&map);
  uint64_t mask = UINT64_MAX & ~UINT64_C(1);
  REQUIRE(cvg_map_fetch_and64(&map, 0, mask) == UINT64_MAX);
  REQUIRE(cvg_map_fetch_and64(&map, 0, mask) == mask);
  REQUIRE(cvg_map_fetch_and64(&map, 0, UINT64_MAX) == mask);
  REQUIRE(cvg_map_fetch_and64(&map, 0, 0) == mask);
  REQUIRE(cvg_map_fetch_and64(&map, 0, UINT64_MAX) == 0);
  REQUIRE(cvg_map_get64(&map, 0) == 0);
  puts("PASS: previous-value API, no-op/repeat/stale maps, unaligned input, boundary words");
}

static void test_claim_readonly_and_atomic(void) {
  cvg_map_t map;
  _Alignas(8) uint8_t storage[CVG_MAP_SIZE + 1];
  uint8_t *trace = storage + 1;
  cvg_map_init(&map);
  memset(trace, 0, CVG_MAP_SIZE);

  REQUIRE(cvg_map_count_non_255(&map) == 0);
  REQUIRE(cvg_map_has_new_bits(&map, trace) == 0);
  REQUIRE(slave_claim_cvg_map(&map, trace) == 0);

  /* Read-only check must report 2 for a pristine edge without modifying cvg_map. */
  trace[0] = 0x01;
  trace[CVG_MAP_SIZE - 1] = 0x80;
  REQUIRE(cvg_map_has_new_bits(&map, trace) == 2);
  REQUIRE(cvg_map_get(&map, 0) == 0xff);
  REQUIRE(cvg_map_get(&map, CVG_MAP_SIZE - 1) == 0xff);
  REQUIRE(cvg_map_count_non_255(&map) == 0);

  /* Atomic claim must return 2 and clear both bits. */
  REQUIRE(slave_claim_cvg_map(&map, trace) == 2);
  REQUIRE(cvg_map_get(&map, 0) == 0xfe);
  REQUIRE(cvg_map_get(&map, CVG_MAP_SIZE - 1) == 0x7f);
  REQUIRE(cvg_map_count_non_255(&map) == 2);

  /* Repeat claim sees no new bits. */
  REQUIRE(cvg_map_has_new_bits(&map, trace) == 0);
  REQUIRE(slave_claim_cvg_map(&map, trace) == 0);

  /* Hit-count bucket change on an already-seen edge must report 1 (read-only & claim). */
  memset(trace, 0, CVG_MAP_SIZE);
  trace[0] = 0x02;
  REQUIRE(cvg_map_has_new_bits(&map, trace) == 1);
  REQUIRE(cvg_map_get(&map, 0) == 0xfe);
  REQUIRE(slave_claim_cvg_map(&map, trace) == 1);
  REQUIRE(cvg_map_get(&map, 0) == 0xfc);
  REQUIRE(slave_claim_cvg_map(&map, trace) == 0);
  REQUIRE(cvg_map_count_non_255(&map) == 2);

  puts("PASS: read-only cvg_map_has_new_bits and atomic slave_claim_cvg_map (0/1/2)");
}

static void test_concurrent_claim(bool same_bit, int first_writer) {
  first = first_writer;
  cvg_map_init(&shared->map);
  memset(shared->old, 0, sizeof(shared->old));
  memset(shared->claim_ret, 0, sizeof(shared->claim_ret));
  uint8_t bit_byte[2] = {0x01, same_bit ? 0x01 : 0x02};
  pid_t children[2];
  for (int writer = 0; writer < 2; ++writer) {
    children[writer] = fork();
    REQUIRE(children[writer] >= 0);
    if (!children[writer]) {
      alarm(5);
      role = writer;
      uint8_t trace[CVG_MAP_SIZE];
      memset(trace, 0, sizeof(trace));
      trace[0] = bit_byte[writer];
      shared->claim_ret[writer] = slave_claim_cvg_map(&shared->map, trace);
      _exit(0);
    }
  }
  wait_sem(&shared->ready);
  wait_sem(&shared->ready);
  REQUIRE(sem_post(&shared->release) == 0);
  REQUIRE(sem_post(&shared->release) == 0);
  for (int writer = 0; writer < 2; ++writer) {
    int status;
    pid_t waited;
    do { waited = waitpid(children[writer], &status, 0); }
    while (waited < 0 && errno == EINTR);
    REQUIRE(waited == children[writer]);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  uint8_t expected_byte0 = (uint8_t)(0xffu & ~(bit_byte[0] | bit_byte[1]));
  REQUIRE(cvg_map_get(&shared->map, 0) == expected_byte0);
  int winner = shared->old[0] == UINT64_MAX ? 0 : 1;
  if (first >= 0) REQUIRE(winner == first);
  if (same_bit) {
    REQUIRE(shared->claim_ret[winner] == 2);
    REQUIRE(shared->claim_ret[1 - winner] == 0);
  } else {
    REQUIRE(shared->claim_ret[winner] == 2);
    REQUIRE(shared->claim_ret[1 - winner] == 1);
  }
  printf("PASS: concurrent-claim %s first=%d ret=%u/%u byte0=0x%02x\n",
         same_bit ? "same-bit" : "different-bits", first,
         shared->claim_ret[0], shared->claim_ret[1], cvg_map_get(&shared->map, 0));
}

static void test_concurrent(bool same_bit, int first_writer) {
  first = first_writer;
  cvg_map_init(&shared->map);
  memset(shared->old, 0, sizeof(shared->old));
  memset(shared->changed, 0, sizeof(shared->changed));
  uint64_t masks[2] = {UINT64_MAX & ~UINT64_C(1),
                      UINT64_MAX & ~(same_bit ? UINT64_C(1) : UINT64_C(2))};
  pid_t children[2];
  for (int writer = 0; writer < 2; ++writer) {
    children[writer] = fork();
    REQUIRE(children[writer] >= 0);
    if (!children[writer]) {
      alarm(5);
      role = writer;
      uint64_t bits[CVG_MAP_SIZE / sizeof(uint64_t)];
      memset(bits, 255, sizeof(bits));
      bits[0] = masks[writer];
      shared->changed[writer] =
          slave_update_cvg_map(&shared->map, (uint8_t *)bits);
      _exit(0);
    }
  }
  wait_sem(&shared->ready);
  wait_sem(&shared->ready);
  REQUIRE(sem_post(&shared->release) == 0);
  REQUIRE(sem_post(&shared->release) == 0);
  for (int writer = 0; writer < 2; ++writer) {
    int status;
    pid_t waited;
    do { waited = waitpid(children[writer], &status, 0); }
    while (waited < 0 && errno == EINTR);
    REQUIRE(waited == children[writer]);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(shared->changed[writer] ==
            ((shared->old[writer] & masks[writer]) != shared->old[writer]));
  }
  uint64_t actual = cvg_map_get64(&shared->map, 0);
  REQUIRE(actual == (masks[0] & masks[1]));
  /* Exactly one operation observes the initial value. The second observes
     the first merge, rather than the stale initial word. */
  int winner = shared->old[0] == UINT64_MAX ? 0 : 1;
  REQUIRE(shared->old[winner] == UINT64_MAX);
  REQUIRE(shared->old[1 - winner] == masks[winner]);
  if (first >= 0) REQUIRE(winner == first);
  if (same_bit)
    REQUIRE(shared->changed[0] + shared->changed[1] == 1);
  else
    REQUIRE(shared->changed[0] && shared->changed[1]);
  for (int pos = 1; pos < CVG_MAP_SIZE / sizeof(uint64_t); ++pos)
    REQUIRE(cvg_map_get64(&shared->map, pos) == UINT64_MAX);
  printf("PASS: %s first=%d old_A=0x%016" PRIx64
         " old_B=0x%016" PRIx64 " actual=0x%016" PRIx64
         " changed=%d/%d\n", same_bit ? "same-bit" : "different-bits",
         first, shared->old[0], shared->old[1], actual,
         shared->changed[0], shared->changed[1]);
}

int main(void) {
  alarm(15);
  test_sequential();
  test_claim_readonly_and_atomic();
  shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  REQUIRE(shared != MAP_FAILED);
  memset(shared, 0, sizeof(*shared));
  REQUIRE(sem_init(&shared->ready, 1, 0) == 0);
  REQUIRE(sem_init(&shared->release, 1, 0) == 0);
  REQUIRE(sem_init(&shared->first_merged, 1, 0) == 0);
  for (int order = -1; order <= 1; ++order) {
    test_concurrent(false, order);
    test_concurrent(true, order);
    test_concurrent_claim(false, order);
    test_concurrent_claim(true, order);
  }
  REQUIRE(sem_destroy(&shared->ready) == 0);
  REQUIRE(sem_destroy(&shared->release) == 0);
  REQUIRE(sem_destroy(&shared->first_merged) == 0);
  REQUIRE(munmap(shared, sizeof(*shared)) == 0);
  alarm(0);
  return 0;
}
