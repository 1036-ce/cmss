#include "shared_data.h"
#include "ipc.h"
#include "log.h"
#include <sys/random.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>

size_t shared_data_total_size(int slave_cnt) {
  if (slave_cnt < 1 || slave_cnt > MAX_PROCESS_CNT) return 0;
  return sizeof(shared_data_t) + (size_t)slave_cnt * 2u * (size_t)CMSS_PAYLOAD_SLOT_SIZE;
}

void shared_data_init(const int slave_cnt, shared_data_t* shada) {
  shared_data_init_sized(slave_cnt, shada, sizeof(*shada));
}

void shared_data_init_sized(const int slave_cnt, shared_data_t* shada, size_t mapped_size) {
  memset(&shada->header, 0, sizeof(shada->header));
  memset(shada->slots, 0, sizeof(shada->slots));
  memset(shada->metrics, 0, sizeof(shada->metrics));
  shada->sid = 0;
  shada->slave_count = slave_cnt;
  shada->ipc_failed = shada->stopping = 0;
  __atomic_store_n(&shada->registered_instances, 0u, __ATOMIC_RELAXED);
  __atomic_store_n(&shada->bootstrap_ready, 0u, __ATOMIC_RELAXED);
  shada->payload_slot_size = 0;
  for (int i = 0; i < MAX_PROCESS_CNT; ++i) {
    __atomic_store_n(&shada->coverage_finalized[i], 0, __ATOMIC_RELAXED);
  }
  if (slave_cnt < 1 || slave_cnt > MAX_PROCESS_CNT) { shared_data_fail(shada); return; }
  size_t full_size = shared_data_total_size(slave_cnt);
  if (mapped_size == full_size) {
    shada->payload_slot_size = CMSS_PAYLOAD_SLOT_SIZE;
  } else if (mapped_size != sizeof(*shada)) {
    shared_data_fail(shada);
    return;
  }
  shada->header.instance_count = (uint32_t)slave_cnt;
  if (sem_init(&shada->sid_mtx, 1, 1)) shared_data_fail(shada);
  for (int i = 0; i < slave_cnt; ++i) {
    if (ring_buf_init(&shada->ring_bufs[i]) != IPC_OK) shared_data_fail(shada);
  }
  if (msg_queue_init(&shada->msg_que) != IPC_OK) shared_data_fail(shada);
  cvg_map_init(&shada->cvg_map);
  memset(&shada->state_map, 0, sizeof(shada->state_map));
  __atomic_store_n(&shada->state_map.max_state_seeds, CMSS_DEFAULT_MAX_STATE_SEEDS, __ATOMIC_RELAXED);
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
  shada->header.header_size = sizeof(shared_header_t); shada->header.total_size = mapped_size;
  shada->header.creator = getpid(); shada->header.root_device = root.st_dev; shada->header.root_inode = root.st_ino;
  if (!shared_data_failed(shada)) __atomic_store_n(&shada->header.ready, 1, __ATOMIC_RELEASE);
}

uint8_t *shared_data_uplink_slot(shared_data_t *shada, int sid, size_t *cap_out) {
  if (cap_out) *cap_out = 0;
  if (!shada || shada->payload_slot_size == 0 || sid < 0 || sid >= shada->slave_count ||
      shada->slave_count > MAX_PROCESS_CNT) {
    return NULL;
  }
  if (cap_out) *cap_out = shada->payload_slot_size;
  return (uint8_t *)shada + sizeof(shared_data_t) +
         (size_t)sid * 2u * (size_t)shada->payload_slot_size;
}

uint8_t *shared_data_downlink_slot(shared_data_t *shada, int sid, size_t *cap_out) {
  if (cap_out) *cap_out = 0;
  if (!shada || shada->payload_slot_size == 0 || sid < 0 || sid >= shada->slave_count ||
      shada->slave_count > MAX_PROCESS_CNT) {
    return NULL;
  }
  if (cap_out) *cap_out = shada->payload_slot_size;
  return (uint8_t *)shada + sizeof(shared_data_t) +
         ((size_t)sid * 2u + 1u) * (size_t)shada->payload_slot_size;
}

uint32_t shared_data_bootstrap_state(const shared_data_t *shada) {
  if (!shada) return CMSS_BOOTSTRAP_FAILED;
  return __atomic_load_n(&shada->bootstrap_ready, __ATOMIC_ACQUIRE);
}

void shared_data_set_bootstrap_state(shared_data_t *shada, uint32_t state) {
  if (!shada) return;
  __atomic_store_n(&shada->bootstrap_ready, state, __ATOMIC_RELEASE);
}

static uint32_t state_map_hash_u64(uint64_t x) {
  x += UINT64_C(0x9e3779b97f4a7c15);
  x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
  x = x ^ (x >> 31);
  return (uint32_t)(x & (CMSS_STATE_MAP_BITS - 1u));
}

static uint32_t state_map_state_bit(uint32_t state_id) {
  return state_map_hash_u64((UINT64_C(0x53544154) << 32) | (uint64_t)state_id);
}

static uint32_t state_map_edge_bit(uint32_t prev_id, uint32_t cur_id) {
  return state_map_hash_u64(((uint64_t)prev_id << 32) | (uint64_t)cur_id);
}

static bool state_map_bit_is_new(const cmss_state_map_t *sm, uint32_t bit) {
  uint8_t mask = (uint8_t)(1u << (bit & 7u));
  uint8_t v = __atomic_load_n(&sm->bits[bit >> 3], __ATOMIC_RELAXED);
  return (v & mask) == 0;
}

static bool state_map_bit_claim(cmss_state_map_t *sm, uint32_t bit) {
  uint8_t mask = (uint8_t)(1u << (bit & 7u));
  uint8_t prev = __atomic_fetch_or(&sm->bits[bit >> 3], mask, __ATOMIC_ACQ_REL);
  return (prev & mask) == 0;
}

bool cmss_state_map_has_new(const shared_data_t *shada, const uint32_t *seq, uint32_t count) {
  if (!shada || !seq || count <= 1u) return false;
  for (uint32_t i = 0; i < count; ++i) {
    if (state_map_bit_is_new(&shada->state_map, state_map_state_bit(seq[i]))) return true;
    if (i > 0 && state_map_bit_is_new(&shada->state_map, state_map_edge_bit(seq[i - 1], seq[i]))) {
      return true;
    }
  }
  return false;
}

bool cmss_state_map_claim(shared_data_t *shada, const uint32_t *seq, uint32_t count) {
  if (!shada || !seq || count <= 1u) return false;
  bool claimed = false;
  for (uint32_t i = 0; i < count; ++i) {
    if (state_map_bit_claim(&shada->state_map, state_map_state_bit(seq[i]))) claimed = true;
    if (i > 0 && state_map_bit_claim(&shada->state_map, state_map_edge_bit(seq[i - 1], seq[i]))) {
      claimed = true;
    }
  }
  return claimed;
}

void cmss_state_map_mark(shared_data_t *shada, const uint32_t *seq, uint32_t count) {
  (void)cmss_state_map_claim(shada, seq, count);
}

bool cmss_state_map_budget_available(const shared_data_t *shada) {
  if (!shada) return false;
  uint32_t cap = __atomic_load_n(&shada->state_map.max_state_seeds, __ATOMIC_ACQUIRE);
  if (!cap) return false;
  uint32_t used = __atomic_load_n(&shada->state_map.state_only_count, __ATOMIC_ACQUIRE);
  return used < cap;
}

const char *shared_data_error(const shared_data_t *s, size_t size, const char *expected, bool check_cwd) {
  if (size < sizeof(*s)) return "shared size mismatch";
  if (__atomic_load_n(&s->header.ready, __ATOMIC_ACQUIRE) != 1) return "shared header not ready";
  if (s->header.magic != CMSS_SHARED_MAGIC) return "shared magic mismatch";
  if (s->header.version != CMSS_SHARED_VERSION || s->header.header_size != sizeof(shared_header_t)) return "shared version mismatch";
  if (s->header.total_size != size) return "shared total length mismatch";
  if (s->header.creator <= 0 || s->slave_count < 1 || s->slave_count > MAX_PROCESS_CNT ||
      s->header.instance_count != (uint32_t)s->slave_count) return "shared identity/count invalid";
  if (s->payload_slot_size == 0) {
    if (size != sizeof(*s)) return "shared size mismatch";
  } else if (s->payload_slot_size != CMSS_PAYLOAD_SLOT_SIZE ||
             size != shared_data_total_size(s->slave_count)) {
    return "shared payload slot size mismatch";
  }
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
  if (!shada || slave_cnt < 1 || slave_cnt > MAX_PROCESS_CNT) return;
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

bool shared_data_register_endpoint(shared_data_t *shada, int sid, uint8_t protocol,
                                   const char *host, uint16_t port, uint16_t source_port) {
  if (!shada || sid < 0 || sid >= shada->slave_count || shada->slave_count > MAX_PROCESS_CNT ||
      !host || !host[0] || strlen(host) >= CMSS_ENDPOINT_HOST_SIZE || port == 0 ||
      (source_port != 0 && source_port == port)) {
    log_error("slave %d: invalid endpoint registration params host=%s port=%u source_port=%u",
              sid, host ? host : "(null)", (unsigned)port, (unsigned)source_port);
    if (shada) shared_data_fail(shada);
    return false;
  }
  uint64_t deadline = ipc_now_ms() + CMSS_CONFIG_TIMEOUT_MS;
  ipc_status_t status;
  while ((status = ipc_try_lock(&shada->sid_mtx)) == IPC_BUSY) {
    if (ipc_now_ms() >= deadline || shared_data_failed(shada) ||
        __atomic_load_n(&shada->stopping, __ATOMIC_ACQUIRE)) {
      shared_data_fail(shada);
      return false;
    }
    usleep(1000);
  }
  if (status != IPC_OK) {
    shared_data_fail(shada);
    return false;
  }
  bool ok = true;
  pid_t self = getpid();
  struct stat ns_st;
  bool has_net_ns = (stat("/proc/self/ns/net", &ns_st) == 0);
  uint64_t net_ns_dev = has_net_ns ? (uint64_t)ns_st.st_dev : 0;
  uint64_t net_ns_ino = has_net_ns ? (uint64_t)ns_st.st_ino : 0;
  cmss_instance_slot_t *slot = &shada->slots[sid];
  if (slot->owner_pid != self || __atomic_load_n(&slot->endpoint_registered, __ATOMIC_ACQUIRE)) {
    log_error("slave %d: invalid slot ownership or duplicate endpoint registration pid=%ld owner=%ld",
              sid, (long)self, (long)slot->owner_pid);
    ok = false;
  }
  for (int j = 0; ok && j < shada->slave_count; ++j) {
    if (j == sid) continue;
    const cmss_instance_slot_t *other = &shada->slots[j];
    if (!__atomic_load_n(&other->endpoint_registered, __ATOMIC_ACQUIRE)) continue;
    bool same_net_ns = (!has_net_ns || !other->net_ns_ino ||
                        (other->net_ns_dev == net_ns_dev && other->net_ns_ino == net_ns_ino));
    if (!same_net_ns) continue;
    if (other->protocol == protocol && other->port == port && strcmp(other->host, host) == 0) {
      log_error("slave %d: endpoint conflict proto=%u %s:%u already registered by sid=%d",
                sid, (unsigned)protocol, host, (unsigned)port, j);
      ok = false;
      break;
    }
    if (source_port != 0 && (other->source_port == source_port || other->port == source_port)) {
      log_error("slave %d: source_port %u conflicts with sid=%d", sid, (unsigned)source_port, j);
      ok = false;
      break;
    }
    if (other->source_port != 0 && other->source_port == port) {
      log_error("slave %d: port %u conflicts with sid=%d source_port", sid, (unsigned)port, j);
      ok = false;
      break;
    }
  }
  if (ok) {
    slot->protocol = protocol;
    slot->port = port;
    slot->source_port = source_port;
    slot->net_ns_dev = net_ns_dev;
    slot->net_ns_ino = net_ns_ino;
    memset(slot->host, 0, sizeof(slot->host));
    memcpy(slot->host, host, strlen(host) + 1);
    __atomic_store_n(&slot->endpoint_registered, 1, __ATOMIC_RELEASE);
  } else {
    shared_data_fail(shada);
  }
  if (sem_post(&shada->sid_mtx)) {
    shared_data_fail(shada);
    ok = false;
  }
  return ok;
}

bool shared_data_is_registered_endpoint(const shared_data_t *shada, uint8_t protocol,
                                        const char *host, uint16_t port, int *matched_sid) {
  if (!shada || !host || !host[0] || port == 0 || shada->slave_count < 1 ||
      shada->slave_count > MAX_PROCESS_CNT) {
    return false;
  }
  for (int i = 0; i < shada->slave_count; ++i) {
    const cmss_instance_slot_t *slot = &shada->slots[i];
    if (!__atomic_load_n(&slot->endpoint_registered, __ATOMIC_ACQUIRE)) continue;
    if (slot->protocol == protocol && slot->port == port && strcmp(slot->host, host) == 0) {
      if (matched_sid) *matched_sid = i;
      return true;
    }
  }
  return false;
}

bool shared_data_all_same_endpoint(const shared_data_t *shada, uint8_t protocol,
                                   const char *host, uint16_t port) {
  if (!shada || !host || !host[0] || port == 0 || shada->slave_count < 1 ||
      shada->slave_count > MAX_PROCESS_CNT) {
    return false;
  }
  int registered = 0;
  for (int i = 0; i < shada->slave_count; ++i) {
    const cmss_instance_slot_t *slot = &shada->slots[i];
    if (!__atomic_load_n(&slot->endpoint_registered, __ATOMIC_ACQUIRE)) continue;
    ++registered;
    if (slot->protocol != protocol || slot->port != port || strcmp(slot->host, host) != 0) {
      return false;
    }
  }
  return registered > 0;
}
