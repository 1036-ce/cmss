#include "slave.h"
#include "fuzz/adapter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                              \
  do {                                                                        \
    if (!(c)) {                                                               \
      fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #c);         \
      exit(2);                                                                \
    }                                                                         \
  } while (0)

void test_rtsp_adapter(void) {
  shared_data_t *s = calloc(1, sizeof(*s));
  CHECK(s != NULL);
  shared_data_init(2, s);
  unsetenv(CMSS_INSTANCE_ENV);
  CHECK(get_sid(s) == 0 && get_sid(s) == 1);
  s->slots[0].owner_pid = getpid();
  s->slots[1].owner_pid = getpid();
  CHECK(shared_data_register_endpoint(s, 0, PRO_TCP, "127.0.0.1", 8554, 0));
  CHECK(shared_data_register_endpoint(s, 1, PRO_TCP, "127.0.0.1", 40123, 0));

  /* 1. Length-changing rewrite (8554 -> 40123) + binary NUL body containing literal rtsp:// untouched. */
  const char body[] = "BIN\0rtsp://127.0.0.1:8554/body-literal";
  size_t body_len = sizeof(body) - 1;
  const char *m1 = "DESCRIBE rtsp://127.0.0.1:8554/aacAudioTest RTSP/1.0\r\nCSeq: 2\r\nContent-Length: 39\r\n\r\n";
  const char *m2 = "PLAY rtsp://127.0.0.1:8554/aacAudioTest/ RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP;unicast;client_port=5000-5001\r\n\r\n";
  size_t m1_len = strlen(m1), m2_len = strlen(m2);
  size_t sample_len = m1_len + m2_len + body_len;
  uint8_t *sample = malloc(sample_len);
  CHECK(sample != NULL);
  memcpy(sample, m1, m1_len);
  memcpy(sample + m1_len, m2, m2_len);
  memcpy(sample + m1_len + m2_len, body, body_len);

  region_t regs[3];
  memset(regs, 0, sizeof(regs));
  regs[0].start_byte = 0;
  regs[0].end_byte = (int)(m1_len - 1);
  regs[1].start_byte = (int)m1_len;
  regs[1].end_byte = (int)(m1_len + m2_len - 1);
  regs[2].start_byte = (int)(m1_len + m2_len);
  regs[2].end_byte = (int)(sample_len - 1);

  cmss_adapted_seed_t adapted = {0};
  char reason[256] = {0};
  CHECK(cmss_adapt_seed_for_import(s, 1, PRO_TCP, "127.0.0.1", 40123, sample,
                                   (uint32_t)sample_len, regs, 3, CMSS_ADAPTER_LIVE555_RTSP,
                                   "RTSP", &adapted, reason, sizeof(reason)));
  CHECK(adapted.rewrites == 2);
  CHECK(adapted.source_endpoint_sid == 0);
  CHECK(adapted.region_count == 3);

  const char *exp1 = "DESCRIBE rtsp://127.0.0.1:40123/aacAudioTest RTSP/1.0\r\nCSeq: 2\r\nContent-Length: 39\r\n\r\n";
  const char *exp2 = "PLAY rtsp://127.0.0.1:40123/aacAudioTest/ RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP;unicast;client_port=5000-5001\r\n\r\n";
  size_t exp1_len = strlen(exp1), exp2_len = strlen(exp2);
  CHECK(adapted.len == exp1_len + exp2_len + body_len);
  CHECK(memcmp(adapted.bytes, exp1, exp1_len) == 0);
  CHECK(memcmp(adapted.bytes + exp1_len, exp2, exp2_len) == 0);
  CHECK(memcmp(adapted.bytes + exp1_len + exp2_len, body, body_len) == 0);
  CHECK(adapted.regions[0].start_byte == 0 && adapted.regions[0].end_byte == (int)(exp1_len - 1));
  CHECK(adapted.regions[1].start_byte == (int)exp1_len &&
        adapted.regions[1].end_byte == (int)(exp1_len + exp2_len - 1));
  CHECK(adapted.regions[2].start_byte == (int)(exp1_len + exp2_len) &&
        adapted.regions[2].end_byte == (int)(adapted.len - 1));
  cmss_adapted_seed_free(&adapted);
  free(sample);

  /* 2. Rejections: unregistered, external, scheme, malformed, headers, Transport destination. */
  const char *bad_samples[] = {
      "DESCRIBE rtsp://127.0.0.1:9999/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
      "DESCRIBE rtsp://192.0.2.1:8554/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
      "DESCRIBE http://127.0.0.1:8554/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
      "DESCRIBE rtsp://127.0.0.1:8554/test\r\nCSeq: 1\r\n\r\n",
      "DESCRIBE rtsp://127.0.0.1/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
      "DESCRIBE rtsp://user@127.0.0.1:8554/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
      "DESCRIBE /rel RTSP/1.0\r\nHost: 192.0.2.1:554\r\n\r\n",
      "DESCRIBE /rel RTSP/1.0\r\nContent-Base: rtsp://127.0.0.1:8554/x\r\n\r\n",
      "SETUP /rel RTSP/1.0\r\nTransport: RTP/AVP;unicast;destination=192.0.2.1;client_port=5000-5001\r\n\r\n",
      "DESCRIBE\trtsp://127.0.0.1:8554/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
      " DESCRIBE rtsp://127.0.0.1:8554/test RTSP/1.0\r\nCSeq: 1\r\n\r\n",
  };
  for (size_t i = 0; i < sizeof(bad_samples) / sizeof(bad_samples[0]); ++i) {
    const char *bad = bad_samples[i];
    region_t r = {.start_byte = 0, .end_byte = (int)(strlen(bad) - 1)};
    memset(reason, 0, sizeof(reason));
    CHECK(!cmss_adapt_seed_for_import(s, 1, PRO_TCP, "127.0.0.1", 40123,
                                      (const uint8_t *)bad, (uint32_t)strlen(bad), &r, 1,
                                      CMSS_ADAPTER_LIVE555_RTSP, "RTSP", &adapted, reason,
                                      sizeof(reason)));
    CHECK(reason[0] != '\0');
  }

  /* Malformed request line with embedded NUL byte after URI must also be rejected. */
  const char bad_nul[] = "DESCRIBE rtsp://127.0.0.1:8554/a\0b RTSP/1.0\r\nCSeq: 1\r\n\r\n";
  region_t rnul = {.start_byte = 0, .end_byte = (int)(sizeof(bad_nul) - 2)};
  memset(reason, 0, sizeof(reason));
  CHECK(!cmss_adapt_seed_for_import(s, 1, PRO_TCP, "127.0.0.1", 40123,
                                    (const uint8_t *)bad_nul, (uint32_t)(sizeof(bad_nul) - 1),
                                    &rnul, 1, CMSS_ADAPTER_LIVE555_RTSP, "RTSP", &adapted, reason,
                                    sizeof(reason)));
  CHECK(reason[0] != '\0');

  /* 3. CMSS_ADAPTER_NONE rejects cross-instance URI and non-RTSP, allows relative RTSP URI. */
  const char *cross = "DESCRIBE rtsp://127.0.0.1:8554/x RTSP/1.0\r\nCSeq: 1\r\n\r\n";
  region_t rc = {.start_byte = 0, .end_byte = (int)(strlen(cross) - 1)};
  CHECK(!cmss_adapt_seed_for_import(s, 1, PRO_TCP, "127.0.0.1", 40123, (const uint8_t *)cross,
                                    (uint32_t)strlen(cross), &rc, 1, CMSS_ADAPTER_NONE, "RTSP",
                                    &adapted, reason, sizeof(reason)));

  const char *rel = "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n";
  region_t rr = {.start_byte = 0, .end_byte = (int)(strlen(rel) - 1)};
  CHECK(cmss_adapt_seed_for_import(s, 1, PRO_TCP, "127.0.0.1", 40123, (const uint8_t *)rel,
                                   (uint32_t)strlen(rel), &rr, 1, CMSS_ADAPTER_NONE, "RTSP",
                                   &adapted, reason, sizeof(reason)));
  cmss_adapted_seed_free(&adapted);

  const char *ftp = "USER anonymous\r\n";
  region_t rf = {.start_byte = 0, .end_byte = (int)(strlen(ftp) - 1)};
  CHECK(!cmss_adapt_seed_for_import(s, 1, PRO_TCP, "127.0.0.1", 40123, (const uint8_t *)ftp,
                                    (uint32_t)strlen(ftp), &rf, 1, CMSS_ADAPTER_NONE, "FTP",
                                    &adapted, reason, sizeof(reason)));

  shared_data_dtor(2, s);
  free(s);
  puts("PASS: structured RTSP adapter and rejection rules");
}
