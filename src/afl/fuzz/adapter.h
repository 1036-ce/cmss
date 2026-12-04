#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "aflnet.h"
#include "shared_data.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  CMSS_ADAPTER_UNSET = 0,
  CMSS_ADAPTER_NONE = 1,
  CMSS_ADAPTER_LIVE555_RTSP = 2
} cmss_adapter_mode_t;

typedef struct {
  uint8_t *bytes;
  uint32_t len;
  region_t *regions;
  uint32_t region_count;
  uint32_t rewrites;
  int source_endpoint_sid;
} cmss_adapted_seed_t;

extern cmss_adapter_mode_t cmss_adapter_mode;

void cmss_adapter_init(const char *adapter_env, const char *protocol_name, uint8_t net_proto);
const char *cmss_adapter_name(void);

bool cmss_adapt_seed_for_import(const shared_data_t *shada, int self_sid,
                                uint8_t self_proto, const char *self_host, uint16_t self_port,
                                const uint8_t *in_bytes, uint32_t in_len,
                                const region_t *in_regions, uint32_t region_count,
                                cmss_adapter_mode_t adapter_mode, const char *protocol_name,
                                cmss_adapted_seed_t *out, char *reason, size_t reason_cap);

void cmss_adapted_seed_free(cmss_adapted_seed_t *seed);

#ifdef __cplusplus
}
#endif
