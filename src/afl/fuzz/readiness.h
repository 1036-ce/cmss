#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

extern bool cmss_target_ready_socket;
/* NULL disables detection; the only supported explicit mode is "socket". */
int cmss_target_ready_configure(const char *mode);
/* 1: owned service socket, 0: not ready (including vanished process), -1: error.
   Observe the target network namespace without connecting or consuming input. */
int cmss_target_socket_ready(pid_t root, bool tcp, const char *host, unsigned port,
                             char *reason, size_t capacity);
