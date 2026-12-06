/* Test the client finalization contract through public interfaces. */
#include "fuzz/cmss_client.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#define REQUIRE(condition) do { \
  if (!(condition)) { \
    fprintf(stderr, "finalization failure at line %d: %s\n", \
            __LINE__, #condition); \
    exit(2); \
  } \
} while (0)

int main(int argc, char **argv) {
  if ((argc == 3 || argc == 4) && !strcmp(argv[1], "--snapshot")) {
    shm_info_t mapping;
    if (argc == 4) {
      mapping.fd = atoi(argv[3]);
      struct stat st; REQUIRE(!fstat(mapping.fd, &st) && st.st_size >= (off_t)sizeof(shared_data_t));
      mapping.size = (size_t)st.st_size;
      mapping.data = mmap(NULL, mapping.size, PROT_READ, MAP_SHARED, mapping.fd, 0);
      REQUIRE(mapping.data != MAP_FAILED);
    } else REQUIRE(shm_lookup_shared(cmss_shm_name(), &mapping));
    shared_data_t *data = (shared_data_t *)mapping.data;
    pid_t first = shared_data_finalized_pid(data, 0);
    pid_t second = shared_data_finalized_pid(data, 1);
    cvg_map_dump(&data->cvg_map, argv[2]);
    printf("[%ld, %ld]\n", (long)first, (long)second);
    REQUIRE(munmap(mapping.data, mapping.size) == 0);
    REQUIRE(close(mapping.fd) == 0);
    return 0;
  }
  REQUIRE(argc == 1);
  alarm(10);
  shared_data_t *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  REQUIRE(shared != MAP_FAILED);
  memset(shared, 0xa5, sizeof(*shared));
  shared_data_init(2, shared);
  REQUIRE(shared_data_finalized_pid(shared, 0) == 0);
  REQUIRE(shared_data_finalized_pid(shared, 1) == 0);
  int start[2];
  REQUIRE(pipe(start) == 0);
  pid_t child = fork();
  REQUIRE(child >= 0);
  if (!child) {
    alarm(5);
    close(start[1]);
    char token;
    REQUIRE(read(start[0], &token, 1) == 1);
    close(start[0]);
    cmss_client_t client = {.sid = 0, .shada = shared,
                           .cvg_map = &shared->cvg_map};
    uint8_t trace[CVG_MAP_SIZE];
    memset(trace, 0, sizeof(trace));
    trace[0] = 0x01;
    trace[CVG_MAP_SIZE - 1] = 0x80;
    /* Direct atomic claim updates shared cvg_map; finalization publishes PID without messages. */
    REQUIRE(cmss_client_claim_coverage(&client, trace) == 2);
    cmss_client_finalize_coverage(&client);
    _exit(0);
  }
  close(start[0]);
  REQUIRE(shared_data_finalized_pid(shared, 0) == 0);
  REQUIRE(cvg_map_get(&shared->cvg_map, 0) == 255);
  REQUIRE(write(start[1], "x", 1) == 1);
  close(start[1]);
  /* Observe publication before waitpid: the completed record must make the
     merged coverage visible, rather than relying on child reaping. */
  pid_t completed = 0;
  for (int attempt = 0; attempt < 2000 && !completed; ++attempt) {
    completed = shared_data_finalized_pid(shared, 0);
    if (!completed) nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
  }
  REQUIRE(completed == child);
  REQUIRE(shared_data_finalized_pid(shared, 1) == 0);
  for (int pos = 0; pos < CVG_MAP_SIZE; ++pos) {
    uint8_t expected = pos == 0 ? 254 : pos == CVG_MAP_SIZE - 1 ? 127 : 255;
    REQUIRE(cvg_map_get(&shared->cvg_map, pos) == expected);
  }
  mss_message_t message;
  int length;
  REQUIRE(msg_queue_try_get_msg(&shared->msg_que, (char *)&message, sizeof(message), &length) == IPC_EMPTY);
  REQUIRE(ring_buf_try_get_msg(&shared->ring_bufs[0], (char *)&message, sizeof(message), &length) == IPC_EMPTY);
  REQUIRE(ring_buf_try_get_msg(&shared->ring_bufs[1], (char *)&message, sizeof(message), &length) == IPC_EMPTY);
  int status;
  pid_t waited;
  do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  REQUIRE(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  shared_data_dtor(2, shared);
  REQUIRE(munmap(shared, sizeof(*shared)) == 0);
  alarm(0);
  puts("PASS: finalization publishes merged coverage and owner PID without messages");
  return 0;
}
