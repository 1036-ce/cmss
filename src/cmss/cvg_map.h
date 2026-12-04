#pragma once

#include <semaphore.h>
#include <stdint.h>
#include <stdbool.h>

#include "cmss_config.h"

typedef struct {
  // sem_t mutex;
  uint8_t data[CVG_MAP_SIZE] __attribute__((aligned(8)));
} cvg_map_t;

void cvg_map_init(cvg_map_t* cvg_map);

uint64_t cvg_map_get64(cvg_map_t* cvg_map, int pos);

uint8_t cvg_map_get(cvg_map_t* cvg_map, int pos);

void cvg_map_set64(cvg_map_t* cvg_map, int pos, uint64_t val);

void cvg_map_set(cvg_map_t* cvg_map, int pos, uint8_t val);

void cvg_map_and_at(cvg_map_t* cvg_map, int pos, uint8_t val);

void cvg_map_and_at64(cvg_map_t* cvg_map, int pos, uint64_t val);

/* Atomically merge a virgin-map word and return its value before the merge. */
uint64_t cvg_map_fetch_and64(cvg_map_t* cvg_map, int pos, uint64_t val);

void cvg_map_or_at(cvg_map_t* cvg_map, int pos, uint8_t val);

void cvg_map_or_at64(cvg_map_t* cvg_map, int pos, uint64_t val);

bool cvg_map_dump(cvg_map_t* cvg_map, const char* fname);
bool cvg_map_dump_exclusive(cvg_map_t *cvg_map, const char *fname);

void cvg_map_dtor(cvg_map_t* cvg_map);
