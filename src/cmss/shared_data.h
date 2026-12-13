#pragma once

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <limits.h>

#include "ring_buffer.h"
#include "msg_queue.h"
#include "cvg_map.h"
#include "seed_payload.h"

#define CMSS_SHARED_MAGIC UINT64_C(0x434d53535441534b)
#define CMSS_SHARED_VERSION 6u
typedef struct {
  uint64_t magic, total_size;
  uint32_t version, header_size, ready, instance_count;
  pid_t creator;
  uint64_t root_device, root_inode;
  char task_id[33];
} shared_header_t;

typedef struct {
  pid_t owner_pid;
  uint8_t endpoint_registered;
  uint8_t protocol;
  uint16_t port;
  uint16_t source_port;
  uint64_t net_ns_dev;
  uint64_t net_ns_ino;
  char host[CMSS_ENDPOINT_HOST_SIZE];
} cmss_instance_slot_t;

typedef struct {
  uint64_t msg_sent;
  uint64_t msg_retries;
  uint64_t msg_received;
  uint64_t seeds_discovered;
  uint64_t seeds_imported;
  uint64_t seeds_import_no_cov;
  uint64_t seeds_rejected;
  uint64_t execs_done;
  uint64_t last_activity_ms;
  uint64_t pending_ack_count;
  uint64_t pending_bytes_hwm;
  uint64_t gen_enq_count;
  uint64_t gen_enq_sum_ms;
  uint64_t gen_enq_max_ms;
  uint64_t recv_imp_count;
  uint64_t recv_imp_sum_ms;
  uint64_t recv_imp_max_ms;
  uint64_t e2e_count;
  uint64_t e2e_sum_ms;
  uint64_t e2e_max_ms;
} cmss_instance_metrics_t;

typedef struct {
  uint8_t bits[CMSS_STATE_MAP_BYTES];
  uint32_t max_state_seeds;
  uint32_t state_only_count;
} cmss_state_map_t;

typedef struct shared_data_t {
  shared_header_t header;
  int sid;
  int slave_count, ipc_failed, stopping;
  uint32_t registered_instances;
  uint32_t payload_slot_size;
  uint32_t bootstrap_ready;
  sem_t sid_mtx;
  cmss_instance_slot_t slots[MAX_PROCESS_CNT];
  cmss_instance_metrics_t metrics[MAX_PROCESS_CNT];
  ring_buffer_t ring_bufs[MAX_PROCESS_CNT];
  msg_queue_t msg_que;
  cvg_map_t cvg_map;
  cmss_state_map_t state_map;
  pid_t coverage_finalized[MAX_PROCESS_CNT];
} shared_data_t;

size_t shared_data_total_size(int slave_cnt);
void shared_data_init(const int slave_cnt, shared_data_t* shada);
void shared_data_init_sized(const int slave_cnt, shared_data_t* shada, size_t mapped_size);
uint8_t *shared_data_uplink_slot(shared_data_t *shada, int sid, size_t *cap_out);
uint8_t *shared_data_downlink_slot(shared_data_t *shada, int sid, size_t *cap_out);
uint32_t shared_data_bootstrap_state(const shared_data_t *shada);
void shared_data_set_bootstrap_state(shared_data_t *shada, uint32_t state);
bool cmss_state_map_has_new(const shared_data_t *shada, const uint32_t *seq, uint32_t count);
bool cmss_state_map_claim(shared_data_t *shada, const uint32_t *seq, uint32_t count);
void cmss_state_map_mark(shared_data_t *shada, const uint32_t *seq, uint32_t count);
bool cmss_state_map_budget_available(const shared_data_t *shada);

void shared_data_dtor(const int slave_cnt, shared_data_t* shada);

/* Publication follows the final merge; readers acquire before inspecting it. */
void shared_data_publish_finalized(shared_data_t *shada, int sid, pid_t pid);
pid_t shared_data_finalized_pid(const shared_data_t *shada, int sid);
void shared_data_fail(shared_data_t *shada);
bool shared_data_failed(const shared_data_t *shada);
bool shared_data_register_endpoint(shared_data_t *shada, int sid, uint8_t protocol,
                                   const char *host, uint16_t port, uint16_t source_port);
bool shared_data_is_registered_endpoint(const shared_data_t *shada, uint8_t protocol,
                                        const char *host, uint16_t port, int *matched_sid);
bool shared_data_all_same_endpoint(const shared_data_t *shada, uint8_t protocol,
                                   const char *host, uint16_t port);
/* NULL means valid; no queue or semaphore is touched by this check. */
const char *shared_data_error(const shared_data_t *s, size_t mapped_size,
                              const char *expected_task, bool check_cwd);
