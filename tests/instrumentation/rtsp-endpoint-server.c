/* Instrumented local RTSP endpoint server for issue-007 semantic sync checks. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t parse_content_length(const char *hdr, size_t hdr_len) {
  for (size_t i = 0; i < hdr_len; ++i) {
    if ((i == 0 || hdr[i - 1] == '\n') && i + 15 <= hdr_len &&
        strncasecmp(hdr + i, "Content-Length:", 15) == 0) {
      size_t j = i + 15;
      while (j < hdr_len && (hdr[j] == ' ' || hdr[j] == '\t')) ++j;
      unsigned long val = 0;
      while (j < hdr_len && isdigit((unsigned char)hdr[j])) {
        val = val * 10 + (unsigned)(hdr[j] - '0');
        ++j;
      }
      return val;
    }
  }
  return 0;
}

static int record_frame(const char *capture_path, const unsigned char *buf, size_t len) {
  uint32_t size = (uint32_t)len;
  FILE *capture = fopen(capture_path, "ab");
  if (!capture) return -1;
  fwrite(&size, sizeof(size), 1, capture);
  fwrite(buf, 1, size, capture);
  fclose(capture);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 4 && argc != 5) return 2;
  const char *host = argv[1];
  int port = atoi(argv[2]);
  const char *capture_path = argv[3];
  if (port <= 0 || port > 65535) return 2;
  if (getenv("CMSS_FORCE_BIND_FAIL")) return 3;

  int server = socket(AF_INET, SOCK_STREAM, 0), one = 1;
  if (server < 0) return 3;
  setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
  if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) return 3;
  if (bind(server, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(server, 4) != 0) {
    return 3;
  }

  char own_authority[128];
  snprintf(own_authority, sizeof(own_authority), "rtsp://%s:%d/", host, port);
  size_t own_len = strlen(own_authority);

  int client = accept(server, NULL, NULL);
  if (client < 0) return 4;
  unsigned char data[65536];
  size_t used = 0;
  size_t expect_body = 0;
  for (;;) {
    ssize_t n = read(client, data + used, sizeof(data) - used);
    if (n <= 0) break;
    used += (size_t)n;

    for (;;) {
      if (expect_body > 0) {
        if (used < expect_body) break;
        if (record_frame(capture_path, data, expect_body) != 0) return 5;
        const char *response = "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n";
        if (write(client, response, strlen(response)) < 0) break;
        memmove(data, data + expect_body, used - expect_body);
        used -= expect_body;
        expect_body = 0;
        continue;
      }
      unsigned char *hdr_end = memmem(data, used, "\r\n\r\n", 4);
      if (!hdr_end) break;
      size_t size = (size_t)(hdr_end - data) + 4;
      expect_body = parse_content_length((const char *)data, size);
      if (record_frame(capture_path, data, size) != 0) return 5;

      const char *response = "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n";
      if (memmem(data, size, "SYNC_MAGIC_4d819b76", 19)) {
        if (memmem(data, size, own_authority, own_len)) {
          response = "RTSP/1.0 201 SYNC_LOCAL\r\nCSeq: 1\r\n\r\n";
        } else {
          response = "RTSP/1.0 404 WRONG_ENDPOINT\r\nCSeq: 1\r\n\r\n";
        }
      }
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
