/* Uninstrumented pre-main work, like the benchmark's target reset wrapper. */
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

unsigned long long ready_test_started_us;

extern int __real_main(int, char **);
int __wrap_main(int argc, char **argv) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  ready_test_started_us = (unsigned long long)now.tv_sec * 1000000 + now.tv_nsec / 1000;
  const char *mode = getenv("CMSS_TEST_READY_MODE");
  if (mode && !strcmp(mode, "never")) for (;;) pause();
  if (mode && !strcmp(mode, "exit")) _exit(3);
  if (mode && !strcmp(mode, "crash")) raise(SIGSEGV);
  usleep(mode && !strcmp(mode, "tcp6-slow") ? 1200000 : 150000);
  return __real_main(argc, argv);
}
