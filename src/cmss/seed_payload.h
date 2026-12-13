#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cmss_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CMSS_SEED_PAYLOAD_MAGIC UINT32_C(0x53454544)
#define CMSS_SEED_TASK_MAGIC    UINT32_C(0x5441534B)
#define CMSS_SEED_FLAG_INITIAL     (1u << 0)
#define CMSS_SEED_FLAG_NEW_COV     (1u << 1)
#define CMSS_SEED_FLAG_VAR         (1u << 2)
#define CMSS_SEED_FLAG_NEW_STATE   (1u << 3)
#define CMSS_SEED_FLAG_STATE_ONLY  (1u << 4)
#define CMSS_SEED_FLAG_PARTIAL_CAL (1u << 5)

#define CMSS_TASK_FLAG_RUN_DET     (1u << 0)
#define CMSS_TASK_FLAG_STATE_AWARE (1u << 1)

#define CMSS_BOOTSTRAP_PENDING  UINT32_C(0)
#define CMSS_BOOTSTRAP_READY    UINT32_C(1)
#define CMSS_BOOTSTRAP_FAILED   UINT32_C(2)

#define CMSS_MAX_SEED_REGIONS       UINT32_C(4096)
#define CMSS_MAX_STATE_ENTRIES      UINT32_C(65536)
#define CMSS_MAX_PIGGYBACK_STATES   UINT32_C(64)
#define CMSS_MAX_DONOR_REGIONS      UINT32_C(16)
#define CMSS_MAX_SPLICE_DONORS      UINT32_C(6)
#define CMSS_MAX_DONOR_REGION_BYTES UINT32_C(65536)
#define CMSS_MAX_SPLICE_DONOR_BYTES UINT32_C(131072)

typedef struct {
  int32_t start_byte;
  int32_t end_byte;
  uint32_t state_offset;
  uint32_t state_count;
} cmss_wire_region_t;

typedef struct {
  uint32_t offset;
  uint32_t len;
  int32_t origin_sid;
} cmss_donor_slice_t;

typedef struct {
  uint32_t state_id;
  uint32_t fuzzs_delta;
} cmss_state_fuzz_delta_t;

typedef struct {
  uint32_t magic;
  uint32_t flags;
  uint32_t seed_len;
  uint32_t region_count;
  uint32_t total_state_entries;
  uint32_t generating_state_id;
  uint32_t unique_state_count;
  uint32_t bitmap_size;
  uint32_t exec_cksum;
  uint32_t depth;
  uint64_t exec_us;
  uint8_t trace_mini[CVG_MAP_SIZE >> 3];
} cmss_seed_payload_hdr_t;

typedef struct {
  uint32_t payload_len;
  uint32_t reserved;
} cmss_slot_ref_t;

typedef struct {
  uint32_t initial_seed_count;
  uint32_t state_aware;
  uint32_t state_count;
} cmss_bootstrap_done_t;

typedef struct {
  uint64_t stats_seq;
  uint32_t prev_seed_id;
  uint32_t prev_target_state_id;
  uint32_t prev_completed;
  uint32_t prev_has_seed;
  uint32_t prev_det_completed;
  uint32_t state_delta_count;
  cmss_state_fuzz_delta_t state_deltas[CMSS_MAX_PIGGYBACK_STATES];
} cmss_get_seed_req_t;

typedef struct {
  uint32_t magic;
  uint32_t flags;
  uint32_t seed_id;
  int32_t origin_sid;
  uint32_t target_state_id;
  uint32_t m2_start_region_id;
  uint32_t m2_region_count;
  uint32_t perf_score;
  uint32_t depth;
  uint32_t exec_cksum;
  uint32_t seed_len;
  uint32_t region_count;
  uint32_t donor_region_count;
  uint32_t splice_donor_count;
  uint32_t donor_blob_bytes;
  uint32_t global_pool_size;
  uint32_t global_queue_cycle;
} cmss_seed_task_hdr_t;

static inline bool cmss_seed_payload_total_bytes(uint32_t seed_len,
                                                 uint32_t region_count,
                                                 uint32_t total_state_entries,
                                                 size_t *out_bytes) {
  if (!seed_len || !region_count || region_count > CMSS_MAX_SEED_REGIONS ||
      total_state_entries > CMSS_MAX_STATE_ENTRIES) {
    return false;
  }
  size_t total = sizeof(cmss_seed_payload_hdr_t);
  size_t seed_bytes = (size_t)seed_len;
  size_t reg_bytes = (size_t)region_count * sizeof(cmss_wire_region_t);
  size_t st_bytes = (size_t)total_state_entries * sizeof(uint32_t);
  if (total > SIZE_MAX - seed_bytes) return false;
  total += seed_bytes;
  if (total > SIZE_MAX - reg_bytes) return false;
  total += reg_bytes;
  if (total > SIZE_MAX - st_bytes) return false;
  total += st_bytes;
  if (out_bytes) *out_bytes = total;
  return true;
}

static inline bool cmss_seed_task_total_bytes(uint32_t seed_len,
                                              uint32_t region_count,
                                              size_t *out_bytes) {
  if (!seed_len || !region_count || region_count > CMSS_MAX_SEED_REGIONS) {
    return false;
  }
  size_t total = sizeof(cmss_seed_task_hdr_t);
  size_t seed_bytes = (size_t)seed_len;
  size_t reg_bytes = (size_t)region_count * sizeof(cmss_wire_region_t);
  if (total > SIZE_MAX - seed_bytes) return false;
  total += seed_bytes;
  if (total > SIZE_MAX - reg_bytes) return false;
  total += reg_bytes;
  if (out_bytes) *out_bytes = total;
  return true;
}

static inline bool cmss_seed_task_bundle_bytes(uint32_t seed_len,
                                               uint32_t region_count,
                                               uint32_t donor_region_count,
                                               uint32_t splice_donor_count,
                                               uint32_t donor_blob_bytes,
                                               size_t *out_bytes) {
  if (donor_region_count > CMSS_MAX_DONOR_REGIONS ||
      splice_donor_count > CMSS_MAX_SPLICE_DONORS) {
    return false;
  }
  size_t total = 0;
  if (!cmss_seed_task_total_bytes(seed_len, region_count, &total)) return false;
  size_t dr_bytes = (size_t)donor_region_count * sizeof(cmss_donor_slice_t);
  size_t sp_bytes = (size_t)splice_donor_count * sizeof(cmss_donor_slice_t);
  size_t blob_bytes = (size_t)donor_blob_bytes;
  if (total > SIZE_MAX - dr_bytes) return false;
  total += dr_bytes;
  if (total > SIZE_MAX - sp_bytes) return false;
  total += sp_bytes;
  if (total > SIZE_MAX - blob_bytes) return false;
  total += blob_bytes;
  if (out_bytes) *out_bytes = total;
  return true;
}

#ifdef __cplusplus
}
#endif
