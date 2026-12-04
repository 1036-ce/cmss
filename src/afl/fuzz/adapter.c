#include "adapter.h"
#include "alloc-inl.h"
#include "config.h"
#include "debug.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

cmss_adapter_mode_t cmss_adapter_mode = CMSS_ADAPTER_UNSET;

void cmss_adapter_init(const char *adapter_env, const char *protocol_name, uint8_t net_proto) {
  if (!adapter_env || !adapter_env[0]) {
    cmss_adapter_mode = CMSS_ADAPTER_UNSET;
    return;
  }
  if (!strcmp(adapter_env, "none")) {
    cmss_adapter_mode = CMSS_ADAPTER_NONE;
    return;
  }
  if (!strcmp(adapter_env, "live555-rtsp")) {
    if (!protocol_name || strcmp(protocol_name, "RTSP") != 0 || net_proto != PRO_TCP) {
      FATAL("Adapter 'live555-rtsp' requires -P RTSP over TCP");
    }
    cmss_adapter_mode = CMSS_ADAPTER_LIVE555_RTSP;
    return;
  }
  FATAL("Unsupported %s '%s'", CMSS_ADAPTER_ENV, adapter_env);
}

const char *cmss_adapter_name(void) {
  switch (cmss_adapter_mode) {
    case CMSS_ADAPTER_LIVE555_RTSP: return "live555-rtsp";
    case CMSS_ADAPTER_NONE: return "none";
    default: return "none";
  }
}

void cmss_adapted_seed_free(cmss_adapted_seed_t *seed) {
  if (!seed) return;
  ck_free(seed->bytes);
  ck_free(seed->regions);
  seed->bytes = NULL;
  seed->regions = NULL;
  seed->len = 0;
  seed->region_count = 0;
  seed->rewrites = 0;
  seed->source_endpoint_sid = -1;
}

static bool is_token_char(unsigned char ch) {
  if (isalnum(ch)) return true;
  switch (ch) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
    case '+': case '-': case '.': case '^': case '_': case '`': case '|':
    case '~':
      return true;
    default:
      return false;
  }
}

static bool is_rtsp_version(const char *s, size_t len) {
  if (len < 6 || strncasecmp(s, "RTSP/", 5) != 0) return false;
  bool seen_digit = false;
  for (size_t i = 5; i < len; ++i) {
    unsigned char ch = (unsigned char)s[i];
    if (isdigit(ch)) {
      seen_digit = true;
    } else if (ch != '.') {
      return false;
    }
  }
  return seen_digit;
}

static bool find_bytes(const char *hay, size_t hay_len, const char *needle, size_t needle_len,
                       bool case_insensitive, size_t *pos_out) {
  if (needle_len == 0) {
    if (pos_out) *pos_out = 0;
    return true;
  }
  if (hay_len < needle_len) return false;
  for (size_t i = 0; i <= hay_len - needle_len; ++i) {
    bool match = case_insensitive ? (strncasecmp(hay + i, needle, needle_len) == 0)
                                  : (memcmp(hay + i, needle, needle_len) == 0);
    if (match) {
      if (pos_out) *pos_out = i;
      return true;
    }
  }
  return false;
}

static bool parse_line_1(const uint8_t *reg, uint32_t reg_len, size_t *line1_len_out,
                         size_t *after_line1_out) {
  for (uint32_t i = 0; i < reg_len; ++i) {
    if (reg[i] == '\n') {
      size_t len = i;
      if (len > 0 && reg[len - 1] == '\r') --len;
      *line1_len_out = len;
      *after_line1_out = i + 1;
      return true;
    }
  }
  *line1_len_out = reg_len;
  *after_line1_out = reg_len;
  return false;
}

static bool looks_like_truncated_uri_request(const char *line1, size_t len) {
  size_t i = 0;
  while (i < len && (line1[i] == ' ' || line1[i] == '\t')) ++i;
  size_t tok_start = i;
  while (i < len && is_token_char((unsigned char)line1[i])) ++i;
  if (i == tok_start || i >= len || (line1[i] != ' ' && line1[i] != '\t')) return false;
  while (i < len && (line1[i] == ' ' || line1[i] == '\t')) ++i;
  size_t scheme_pos = 0;
  if (!find_bytes(line1 + i, len - i, "://", 3, false, &scheme_pos) || scheme_pos == 0) {
    return false;
  }
  for (size_t j = 0; j < scheme_pos; ++j) {
    unsigned char ch = (unsigned char)line1[i + j];
    if (!isalnum(ch) && ch != '+' && ch != '-' && ch != '.') return false;
  }
  return true;
}

static bool parse_request_line(const char *line1, size_t len,
                               size_t *uri_start_out, size_t *uri_end_out) {
  if (len == 0 || memchr(line1, '\0', len)) return false;
  size_t sp1 = 0;
  while (sp1 < len && line1[sp1] != ' ') {
    if (!is_token_char((unsigned char)line1[sp1])) return false;
    ++sp1;
  }
  if (sp1 == 0 || sp1 >= len || line1[sp1] != ' ') return false;
  size_t uri_start = sp1 + 1;
  if (uri_start >= len) return false;
  size_t sp2 = uri_start;
  while (sp2 < len && line1[sp2] != ' ') {
    unsigned char ch = (unsigned char)line1[sp2];
    if (ch <= 0x20 || ch >= 0x7f) return false;
    ++sp2;
  }
  if (sp2 == uri_start || sp2 >= len || line1[sp2] != ' ') return false;
  size_t ver_start = sp2 + 1;
  if (ver_start >= len || !is_rtsp_version(line1 + ver_start, len - ver_start)) return false;
  *uri_start_out = uri_start;
  *uri_end_out = sp2;
  return true;
}

static bool contains_host_port_mismatch(const char *val, size_t len,
                                        const char *self_host, uint16_t self_port,
                                        bool strict_host_header) {
  size_t start = 0;
  while (start < len && (val[start] == ' ' || val[start] == '\t')) ++start;
  size_t end = len;
  while (end > start && (val[end - 1] == ' ' || val[end - 1] == '\t')) --end;
  const char *v = val + start;
  size_t vlen = end - start;
  if (vlen == 0) return false;

  if (find_bytes(v, vlen, "://", 3, false, NULL)) return true;

  char self_ep[CMSS_ENDPOINT_HOST_SIZE + 16];
  snprintf(self_ep, sizeof(self_ep), "%s:%u", self_host, (unsigned)self_port);
  size_t self_ep_len = strlen(self_ep);
  size_t self_host_len = strlen(self_host);

  if (strict_host_header) {
    if (vlen == self_ep_len && memcmp(v, self_ep, self_ep_len) == 0) return false;
    if (vlen == self_host_len && memcmp(v, self_host, self_host_len) == 0) return false;
    return true;
  }

  for (size_t i = 0; i < vlen; ++i) {
    if (v[i] == ':' && i > 0 && i + 1 < vlen && isdigit((unsigned char)v[i + 1])) {
      size_t hstart = i;
      while (hstart > 0 && (isalnum((unsigned char)v[hstart - 1]) ||
                            v[hstart - 1] == '.' || v[hstart - 1] == '-')) {
        --hstart;
      }
      size_t pend = i + 1;
      while (pend < vlen && isdigit((unsigned char)v[pend])) ++pend;
      size_t token_len = pend - hstart;
      if (token_len != self_ep_len || memcmp(v + hstart, self_ep, self_ep_len) != 0) {
        return true;
      }
    }
  }
  return false;
}

static bool scan_headers_safe(const uint8_t *reg, uint32_t reg_len, size_t offset,
                              const char *self_host, uint16_t self_port,
                              char *reason, size_t reason_cap) {
  while (offset < reg_len) {
    size_t line_start = offset;
    size_t line_end = offset;
    while (line_end < reg_len && reg[line_end] != '\n') ++line_end;
    size_t next_offset = (line_end < reg_len) ? (line_end + 1) : reg_len;
    if (line_end > line_start && reg[line_end - 1] == '\r') --line_end;
    size_t line_len = line_end - line_start;
    if (line_len == 0) break;  /* Blank line terminates RTSP header section. */

    const char *line = (const char *)(reg + line_start);
    const char *colon = memchr(line, ':', line_len);
    if (!colon) {
      offset = next_offset;
      continue;
    }
    size_t name_len = (size_t)(colon - line);
    const char *val = colon + 1;
    size_t val_len = line_len - name_len - 1;
    if ((name_len == 4 && strncasecmp(line, "Host", 4) == 0) ||
        (name_len == 8 && strncasecmp(line, "Location", 8) == 0) ||
        (name_len == 7 && strncasecmp(line, "Referer", 7) == 0) ||
        (name_len == 12 && strncasecmp(line, "Content-Base", 12) == 0)) {
      if (memchr(val, '\0', val_len) ||
          contains_host_port_mismatch(val, val_len, self_host, self_port, name_len == 4)) {
        snprintf(reason, reason_cap, "non-local or unmigratable RTSP %.*s header",
                 (int)name_len, line);
        return false;
      }
    } else if (name_len == 9 && strncasecmp(line, "Transport", 9) == 0) {
      if (find_bytes(val, val_len, "destination=", 12, true, NULL)) {
        snprintf(reason, reason_cap, "unmigratable Transport destination= parameter");
        return false;
      }
    }
    offset = next_offset;
  }
  return true;
}

static bool set_reason(char *reason, size_t cap, const char *msg) {
  if (reason && cap) snprintf(reason, cap, "%s", msg);
  return false;
}

bool cmss_adapt_seed_for_import(const shared_data_t *shada, int self_sid,
                                uint8_t self_proto, const char *self_host, uint16_t self_port,
                                const uint8_t *in_bytes, uint32_t in_len,
                                const region_t *in_regions, uint32_t region_count,
                                cmss_adapter_mode_t adapter_mode, const char *protocol_name,
                                cmss_adapted_seed_t *out, char *reason, size_t reason_cap) {
  (void)self_sid;
  if (!out) return set_reason(reason, reason_cap, "missing output seed structure");
  memset(out, 0, sizeof(*out));
  out->source_endpoint_sid = -1;

  if (!in_bytes || !in_len || in_len > MAX_FILE || !in_regions || !region_count ||
      !self_host || !self_host[0] || !self_port) {
    return set_reason(reason, reason_cap, "invalid seed input or endpoint parameters");
  }

  bool is_rtsp = (protocol_name && strcmp(protocol_name, "RTSP") == 0);
  if (adapter_mode == CMSS_ADAPTER_NONE && !is_rtsp) {
    if (reason && reason_cap) {
      snprintf(reason, reason_cap, "no protocol adapter configured for protocol %s",
               protocol_name ? protocol_name : "(unknown)");
    }
    return false;
  }

  if (!is_rtsp) {
    out->bytes = ck_memdup((void *)in_bytes, in_len);
    out->len = in_len;
    out->regions = ck_alloc(region_count * sizeof(region_t));
    out->region_count = region_count;
    memcpy(out->regions, in_regions, region_count * sizeof(region_t));
    return true;
  }

  size_t cap = (size_t)in_len + 64u * region_count + 16u;
  if (cap > MAX_FILE + 4096u) cap = MAX_FILE + 4096u;
  uint8_t *buf = ck_alloc(cap);
  region_t *regions = ck_alloc(region_count * sizeof(region_t));
  size_t used = 0;

  for (uint32_t r = 0; r < region_count; ++r) {
    if (in_regions[r].start_byte < 0 || in_regions[r].end_byte < in_regions[r].start_byte ||
        (uint32_t)in_regions[r].end_byte >= in_len) {
      ck_free(buf);
      ck_free(regions);
      return set_reason(reason, reason_cap, "invalid input seed region bounds");
    }
    uint32_t reg_start = (uint32_t)in_regions[r].start_byte;
    uint32_t reg_len = (uint32_t)in_regions[r].end_byte - reg_start + 1u;
    const uint8_t *reg = in_bytes + reg_start;

    size_t line1_len = 0, after_line1 = 0;
    parse_line_1(reg, reg_len, &line1_len, &after_line1);

    size_t uri_start = 0, uri_end = 0;
    size_t replace_start = 0, replace_end = 0;
    char replacement[CMSS_ENDPOINT_HOST_SIZE + 16];
    size_t replacement_len = 0;
    bool has_rewrite = false;

    if (!parse_request_line((const char *)reg, line1_len, &uri_start, &uri_end)) {
      if (looks_like_truncated_uri_request((const char *)reg, line1_len)) {
        ck_free(buf);
        ck_free(regions);
        return set_reason(reason, reason_cap, "malformed RTSP request line with URI");
      }
    } else {
      const char *uri = (const char *)reg + uri_start;
      size_t uri_len = uri_end - uri_start;
      size_t scheme_sep = 0;
      if ((uri_len == 1 && uri[0] == '*') || uri[0] == '/') {
        /* Relative RTSP request-URI needs no endpoint rewriting. */
      } else if (find_bytes(uri, uri_len, "://", 3, false, &scheme_sep)) {
        if (scheme_sep != 4 || strncasecmp(uri, "rtsp", 4) != 0) {
          ck_free(buf);
          ck_free(regions);
          return set_reason(reason, reason_cap, "unsupported RTSP URI scheme");
        }
        size_t auth_rel_start = scheme_sep + 3;
        size_t auth_rel_end = auth_rel_start;
        while (auth_rel_end < uri_len && uri[auth_rel_end] != '/' &&
               uri[auth_rel_end] != '?' && uri[auth_rel_end] != '#') {
          ++auth_rel_end;
        }
        const char *auth = uri + auth_rel_start;
        size_t auth_len = auth_rel_end - auth_rel_start;
        if (auth_len == 0 || memchr(auth, '@', auth_len) ||
            memchr(auth, '[', auth_len) || memchr(auth, ']', auth_len)) {
          ck_free(buf);
          ck_free(regions);
          return set_reason(reason, reason_cap, "unsupported RTSP URI authority");
        }
        const char *colon = memchr(auth, ':', auth_len);
        if (!colon || colon == auth || colon == auth + auth_len - 1) {
          ck_free(buf);
          ck_free(regions);
          return set_reason(reason, reason_cap, "RTSP URI missing explicit host:port");
        }
        size_t host_len = (size_t)(colon - auth);
        if (host_len >= CMSS_ENDPOINT_HOST_SIZE) {
          ck_free(buf);
          ck_free(regions);
          return set_reason(reason, reason_cap, "RTSP URI host exceeds maximum length");
        }
        char uri_host[CMSS_ENDPOINT_HOST_SIZE];
        memcpy(uri_host, auth, host_len);
        uri_host[host_len] = '\0';

        unsigned long uri_port = 0;
        for (size_t k = host_len + 1; k < auth_len; ++k) {
          if (!isdigit((unsigned char)auth[k])) {
            ck_free(buf);
            ck_free(regions);
            return set_reason(reason, reason_cap, "malformed RTSP URI port");
          }
          uri_port = uri_port * 10u + (unsigned)(auth[k] - '0');
          if (uri_port > 65535u) {
            ck_free(buf);
            ck_free(regions);
            return set_reason(reason, reason_cap, "out-of-range RTSP URI port");
          }
        }
        if (uri_port == 0) {
          ck_free(buf);
          ck_free(regions);
          return set_reason(reason, reason_cap, "invalid zero RTSP URI port");
        }

        if (strcmp(uri_host, self_host) != 0 || (uint16_t)uri_port != self_port) {
          if (adapter_mode != CMSS_ADAPTER_LIVE555_RTSP) {
            ck_free(buf);
            ck_free(regions);
            if (reason && reason_cap) {
              snprintf(reason, reason_cap, "no protocol adapter configured for endpoint %s:%lu",
                       uri_host, uri_port);
            }
            return false;
          }
          int peer_sid = -1;
          if (!shared_data_is_registered_endpoint(shada, self_proto, uri_host,
                                                  (uint16_t)uri_port, &peer_sid)) {
            ck_free(buf);
            ck_free(regions);
            if (reason && reason_cap) {
              snprintf(reason, reason_cap, "unregistered RTSP endpoint %s:%lu",
                       uri_host, uri_port);
            }
            return false;
          }
          snprintf(replacement, sizeof(replacement), "%s:%u", self_host, (unsigned)self_port);
          replacement_len = strlen(replacement);
          replace_start = uri_start + auth_rel_start;
          replace_end = uri_start + auth_rel_end;
          has_rewrite = true;
          out->rewrites++;
          out->source_endpoint_sid = peer_sid;
        }
      } else if (memchr(uri, ':', uri_len) != NULL) {
        ck_free(buf);
        ck_free(regions);
        return set_reason(reason, reason_cap, "malformed RTSP request-URI");
      }

      if (!scan_headers_safe(reg, reg_len, after_line1, self_host, self_port, reason, reason_cap)) {
        ck_free(buf);
        ck_free(regions);
        return false;
      }
    }

    size_t new_reg_len = has_rewrite
                             ? (reg_len - (replace_end - replace_start) + replacement_len)
                             : reg_len;
    if (used + new_reg_len > MAX_FILE) {
      ck_free(buf);
      ck_free(regions);
      return set_reason(reason, reason_cap, "adapted seed exceeds MAX_FILE limit");
    }
    if (used + new_reg_len > cap) {
      size_t new_cap = cap * 2u;
      if (new_cap < used + new_reg_len) new_cap = used + new_reg_len;
      if (new_cap > MAX_FILE) new_cap = MAX_FILE;
      buf = ck_realloc(buf, new_cap);
      cap = new_cap;
    }

    regions[r].start_byte = (int)used;
    regions[r].end_byte = (int)(used + new_reg_len - 1u);
    regions[r].state_sequence = NULL;
    regions[r].state_count = 0;

    if (has_rewrite) {
      memcpy(buf + used, reg, replace_start);
      used += replace_start;
      memcpy(buf + used, replacement, replacement_len);
      used += replacement_len;
      memcpy(buf + used, reg + replace_end, reg_len - replace_end);
      used += (reg_len - replace_end);
    } else {
      memcpy(buf + used, reg, reg_len);
      used += reg_len;
    }
  }

  out->bytes = buf;
  out->len = (uint32_t)used;
  out->regions = regions;
  out->region_count = region_count;
  return true;
}
