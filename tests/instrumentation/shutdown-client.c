/* Controller fault fixture, not an afl-fuzz and not an E2E substitute. */
#include "fuzz/cmss_client.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>

static volatile sig_atomic_t stopping;
static void stop(int sig) { (void)sig; stopping = 1; }

int main(void) {
  signal(SIGINT, stop);
  cmss_client_t client = {0};
  cmss_client_connect(&client);
  char name[64];
  snprintf(name, sizeof(name), "ready-%d", client.sid);
  FILE *ready = fopen(name, "w");
  if (!ready) return 2;
  fprintf(ready, "%ld\n", (long)getpid());
  if (fclose(ready)) return 2;
  while (!stopping) usleep(1000);
  const char *mode = getenv("CMSS_TEST_MODE");
  if (client.sid == 0 && mode && !strcmp(mode, "missing")) return 0;
  uint8_t trace[CVG_MAP_SIZE];
  memset(trace, 0, sizeof(trace));
  trace[0] = (uint8_t)(1u << client.sid);
  cmss_client_claim_coverage(&client, trace);
  cmss_client_finalize_coverage(&client);
  if (client.sid == 0 && mode && !strcmp(mode, "nonzero")) return 7;
  if (client.sid == 0 && mode && !strcmp(mode, "signaled")) raise(SIGKILL);
  if (client.sid == 0 && mode && !strcmp(mode, "wrong-pid"))
    shared_data_publish_finalized(client.shada, client.sid, getppid());
  return 0;
}
