/* Instrumented local protocol fixture for seed transport, not a benchmark. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 3) return 2;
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
