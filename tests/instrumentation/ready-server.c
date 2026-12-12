/* Real instrumented UDP service. No health-check datagrams are required. */
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <time.h>

extern unsigned long long ready_test_started_us;

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in local = {.sin_family = AF_INET,
      .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(atoi(argv[1]))};
  if (fd < 0 || bind(fd, (void *)&local, sizeof(local))) return 3;
  char data[65536];
  const char response[] = "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";
  int first = 1;
  for (;;) {
    struct sockaddr_in peer;
    socklen_t size = sizeof(peer);
    ssize_t count = recvfrom(fd, data, sizeof(data), 0, (void *)&peer, &size);
    if (count < 0) return 4;
    if (first) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      unsigned long long elapsed = (unsigned long long)now.tv_sec * 1000000 + now.tv_nsec / 1000 - ready_test_started_us;
      FILE *capture = fopen(argv[2], "a");
      if (!capture) return 5;
      fprintf(capture, "%llu\n", elapsed);
      fclose(capture);
      first = 0;
    }
    /* Exercise different coverage without making the service fragile. */
    if (count && data[0] == 'X') data[0] = 'O';
    sendto(fd, response, sizeof(response) - 1, 0, (void *)&peer, size);
  }
}
