/* Instrumented TCP/UDP service; an empty TCP health check is a test failure. */
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <time.h>
#include <string.h>

extern unsigned long long ready_test_started_us;

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  const char *mode = getenv("CMSS_TEST_READY_MODE");
  int tcp = mode && strstr(mode, "tcp");
  int ipv6 = mode && strchr(mode, '6');
  int fd = socket(ipv6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
  int reuse = 1;
  if (tcp && setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse))) return 3;
  struct sockaddr_storage local = {0};
  socklen_t local_size;
  if (ipv6) {
    struct sockaddr_in6 *address = (void *)&local;
    address->sin6_family = AF_INET6;
    address->sin6_port = htons(atoi(argv[1]));
    int only = strstr(mode, "only") != NULL;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only))) return 3;
    local_size = sizeof(*address);
  } else {
    struct sockaddr_in *address = (void *)&local;
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address->sin_port = htons(atoi(argv[1]));
    local_size = sizeof(*address);
  }
  if (fd < 0 || bind(fd, (void *)&local, local_size) || (tcp && listen(fd, 4))) return 3;
  char data[65536];
  const char *response = tcp ? "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"
                             : "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";
  int first = 1;
  for (;;) {
    struct sockaddr_storage peer;
    socklen_t size = sizeof(peer);
    int client = tcp ? accept(fd, NULL, NULL) : fd;
    if (client < 0) return 4;
    ssize_t count = tcp ? recv(client, data, sizeof(data), 0)
                        : recvfrom(fd, data, sizeof(data), 0, (void *)&peer, &size);
    if (count <= 0) return 4;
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
    if (tcp) {
      send(client, response, strlen(response), 0);
      close(client);
    } else sendto(fd, response, strlen(response), 0, (void *)&peer, size);
  }
}
