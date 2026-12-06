#pragma once
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <limits.h>
#include <stdbool.h>
#include <sys/types.h>

typedef struct {
  int fd;
  size_t size;
  char *data;
  char name[NAME_MAX + 2];
  bool created;
  bool retain;
  pid_t creator;
} shm_info_t;


const char *cmss_shm_name(void);
bool shm_init(const char* name, size_t size, shm_info_t *shm_info);

bool shm_lookup(const char* name, size_t expected_size, shm_info_t *shm_info);
bool shm_lookup_shared(const char* name, shm_info_t *shm_info);
void shm_describe(const char *name);

void shm_send(shm_info_t* const shm_info, const char* data, const int len);

// data must be big enough to receive
void shm_receive(shm_info_t* const shm_info, char* data, int *len);

void shm_clear(shm_info_t* const shm_info);

bool shm_dtor(shm_info_t *shm_info);
