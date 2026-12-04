#include "shared_data.h"
#include <sys/random.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>

void shared_data_init(const int slave_cnt, shared_data_t* shada) {
  memset(&shada->header, 0, sizeof(shada->header));
  shada->sid = 0;
  shada->slave_count = slave_cnt;
  shada->ipc_failed = shada->stopping = 0;
  for (int i = 0; i < MAX_PROCESS_CNT; ++i) {
    __atomic_store_n(&shada->coverage_finalized[i], 0, __ATOMIC_RELAXED);
  }
  if (slave_cnt < 1 || slave_cnt > MAX_PROCESS_CNT) { shared_data_fail(shada); return; }
  if (sem_init(&shada->sid_mtx, 1, 1)) shared_data_fail(shada);
  for (int i = 0; i < slave_cnt; ++i) {
    if (ring_buf_init(&shada->ring_bufs[i]) != IPC_OK) shared_data_fail(shada);
  }
  if (msg_queue_init(&shada->msg_que) != IPC_OK) shared_data_fail(shada);
  cvg_map_init(&shada->cvg_map);
  unsigned char id[16]; size_t used = 0;
  while (used < sizeof(id)) {
    ssize_t got = getrandom(id + used, sizeof(id) - used, 0);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0) { shared_data_fail(shada); return; }
    used += got;
  }
  struct stat root;
  if (stat(".", &root)) { shared_data_fail(shada); return; }
  const char hex[] = "0123456789abcdef";
  for (unsigned i = 0; i < sizeof(id); ++i) {
    shada->header.task_id[i * 2] = hex[id[i] >> 4]; shada->header.task_id[i * 2 + 1] = hex[id[i] & 15];
  }
  shada->header.magic = CMSS_SHARED_MAGIC; shada->header.version = CMSS_SHARED_VERSION;
  shada->header.header_size = sizeof(shared_header_t); shada->header.total_size = sizeof(*shada);
  shada->header.creator = getpid(); shada->header.root_device = root.st_dev; shada->header.root_inode = root.st_ino;
  if (!shared_data_failed(shada)) __atomic_store_n(&shada->header.ready, 1, __ATOMIC_RELEASE);
}

const char *shared_data_error(const shared_data_t *s, size_t size, const char *expected, bool check_cwd) {
  if (size != sizeof(*s)) return "shared size mismatch";
  if (__atomic_load_n(&s->header.ready, __ATOMIC_ACQUIRE) != 1) return "shared header not ready";
  if (s->header.magic != CMSS_SHARED_MAGIC) return "shared magic mismatch";
  if (s->header.version != CMSS_SHARED_VERSION || s->header.header_size != sizeof(shared_header_t)) return "shared version mismatch";
  if (s->header.total_size != size) return "shared total length mismatch";
  if (s->header.creator <= 0 || s->slave_count < 1 || s->slave_count > MAX_PROCESS_CNT) return "shared identity/count invalid";
  for (unsigned i = 0; i < 32; ++i)
    if (!strchr("0123456789abcdef", s->header.task_id[i]) || !s->header.task_id[i]) return "shared task identity invalid";
  if (s->header.task_id[32] || (expected && strcmp(expected, s->header.task_id))) return "shared task identity mismatch";
  if (check_cwd) {
    struct stat root;
    if (stat(".", &root) || (uint64_t)root.st_dev != s->header.root_device || (uint64_t)root.st_ino != s->header.root_inode)
      return "task cwd mismatch (launchers must preserve cwd)";
  }
  return NULL;
}

void shared_data_fail(shared_data_t *shada) { __atomic_store_n(&shada->ipc_failed, 1, __ATOMIC_RELEASE); }
bool shared_data_failed(const shared_data_t *shada) { return __atomic_load_n(&shada->ipc_failed, __ATOMIC_ACQUIRE); }

void shared_data_dtor(const int slave_cnt, shared_data_t* shada) {
  sem_destroy(&shada->sid_mtx);
  for (int i = 0; i < slave_cnt; ++i) {
    ring_buf_dtor(&shada->ring_bufs[i]);
  }
  msg_queue_dtor(&shada->msg_que);
  cvg_map_dtor(&shada->cvg_map);
}

void shared_data_publish_finalized(shared_data_t *shada, int sid, pid_t pid) {
  __atomic_store_n(&shada->coverage_finalized[sid], pid, __ATOMIC_RELEASE);
}

pid_t shared_data_finalized_pid(const shared_data_t *shada, int sid) {
  return __atomic_load_n(&shada->coverage_finalized[sid], __ATOMIC_ACQUIRE);
}
