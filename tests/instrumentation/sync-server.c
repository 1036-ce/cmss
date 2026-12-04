/* Instrumented local protocol fixture for seed transport, not a benchmark. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  if (getenv("CMSS_SPAWN_DESCENDANT")) {
    char guard[128];
    snprintf(guard, sizeof(guard), "spawned-%s", argv[2]);
    int fd = open(guard, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd >= 0) {
      close(fd);
      pid_t child = fork();
      if (child == 0) {
        setsid();
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGHUP, SIG_IGN);
        char marker[64], tmp[80];
        snprintf(marker, sizeof(marker), "descendant-%ld", (long)getpid());
        snprintf(tmp, sizeof(tmp), ".%s.tmp", marker);
        FILE *f = fopen(tmp, "w");
        if (f) { fprintf(f, "%ld\n", (long)getpid()); fclose(f); rename(tmp, marker); }
        for (;;) pause();
      }
    }
  }
  if (getenv("CMSS_TREE_HOLD")) usleep(500000);
  int server = socket(AF_INET, SOCK_STREAM, 0), one = 1;
  setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in address = {.sin_family = AF_INET,
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                               .sin_port = htons(atoi(argv[1]))};
  if (bind(server, (void *)&address, sizeof(address)) || listen(server, 1)) return 3;
  int client = accept(server, NULL, NULL);
  if (client < 0) return 4;
  unsigned char data[65536];
  size_t used = 0;
  for (;;) {
    ssize_t n = read(client, data + used, sizeof(data) - used);
    if (n <= 0) break;
    used += n;
    unsigned char *end;
    while ((end = memmem(data, used, "\r\n\r\n", 4))) {
      uint32_t size = end - data + 4;
      FILE *capture = fopen(argv[2], "ab");
      if (!capture) return 5;
      fwrite(&size, sizeof(size), 1, capture);
      fwrite(data, 1, size, capture);
      fclose(capture);
      /* The long marker creates coverage unavailable in the initial corpus. */
      const char *response = "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n";
      if (memmem(data, size, "SYNC_MAGIC_4d819b76", 19))
        response = "RTSP/1.0 201 SYNC\r\nCSeq: 1\r\n\r\n";
      if (write(client, response, strlen(response)) < 0) break;
      memmove(data, data + size, used - size);
      used -= size;
    }
    if (used == sizeof(data)) break;
  }
  close(client);
  close(server);
  return 0;
}
