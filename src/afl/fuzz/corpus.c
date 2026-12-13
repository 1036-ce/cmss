/*
  Copyright 2013 Google LLC All rights reserved.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at:

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

#include "internal.h"
void mark_as_det_done(struct queue_entry* q) {
  q->passed_det = 1;
  if (client.shada && client.shada->payload_slot_size > 0) return;

  u8* fn = strrchr(q->fname, '/');
  s32 fd;

  fn = alloc_printf("%s/queue/.state/deterministic_done/%s", out_dir, fn + 1);

  fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) PFATAL("Unable to create '%s'", fn);
  close(fd);

  ck_free(fn);
}


/* Mark as variable. Create symlinks if possible to make it easier to examine
   the files. */

void mark_as_variable(struct queue_entry* q) {
  q->var_behavior = 1;
  if (client.shada && client.shada->payload_slot_size > 0) return;

  u8 *fn = strrchr(q->fname, '/') + 1, *ldest;

  ldest = alloc_printf("../../%s", fn);
  fn = alloc_printf("%s/queue/.state/variable_behavior/%s", out_dir, fn);

  if (symlink(ldest, fn)) {

    s32 fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) PFATAL("Unable to create '%s'", fn);
    close(fd);

  }

  ck_free(ldest);
  ck_free(fn);
}


/* Mark / unmark as redundant (edge-only). This is not used for restoring state,
   but may be useful for post-processing datasets. */

void mark_as_redundant(struct queue_entry* q, u8 state) {

  u8* fn;
  s32 fd;

  if (state == q->fs_redundant) {
    return;
  }

  q->fs_redundant = state;
  if (client.shada && client.shada->payload_slot_size > 0) return;

  fn = strrchr(q->fname, '/');
  fn = alloc_printf("%s/queue/.state/redundant_edges/%s", out_dir, fn + 1);

  if (state) {

    fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
      PFATAL("Unable to create '%s'", fn);
    }
    close(fd);

  } else {

    if (unlink(fn)) {
      PFATAL("Unable to remove '%s'", fn);
    }

  }

  ck_free(fn);

}


/* Append new test case to the queue. */

void add_to_queue(u8* fname, u32 len, u8 passed_det) {

  struct queue_entry* q = ck_alloc(sizeof(struct queue_entry));

  q->fname        = fname;
  q->len          = len;
  q->depth        = cur_depth + 1;
  q->passed_det   = passed_det;
  q->regions      = NULL;
  q->region_count = 0;
  q->index        = queued_paths;
  q->generating_state_id = target_state_id;
  q->is_initial_seed = 0;
  q->unique_state_count = 0;

  if (q->depth > max_depth) {
    max_depth = q->depth;
  }

  if (queue_top) {

    queue_top->next = q;
    queue_top = q;

  } else {
    q_prev100 = queue = queue_top = q;
  }

  queued_paths++;
  pending_not_fuzzed++;

  cycles_wo_finds = 0;

  if (!(queued_paths % 100)) {

    q_prev100->next_100 = q;
    q_prev100 = q;

  }

  /* AFLNet: extract regions keeping client requests if needed */
  if (corpus_read_or_sync) {
    FILE *fp;
    unsigned char *buf;

    /* opening file for reading */
    fp = fopen(fname , "rb");

    buf = (unsigned char *)ck_alloc(len);
    u32 byte_count = fread(buf, 1, len, fp);
    fclose(fp);

    if (byte_count != len) {
      PFATAL("AFLNet - Inconsistent file length '%s'", fname);
    }
    q->regions = (*extract_requests)(buf, len, &q->region_count);
    ck_free(buf);

    //Keep track the maximal number of seed regions
    //We use this for some optimization to reduce the overhead while following the server's sequence diagram
    if ((corpus_read_or_sync == 1) && (q->region_count > max_seed_region_count)) {
      max_seed_region_count = q->region_count;
    }

  } else {
    //Convert the linked list kl_messages to regions
    q->regions = convert_kl_messages_to_regions(kl_messages, &q->region_count, messages_sent);
  }

  /* save the regions' information to file for debugging purpose (legacy mode only) */
  if (!(client.shada && client.shada->payload_slot_size > 0)) {
    u8 *fn = alloc_printf("%s/regions/%s", out_dir, basename(fname));
    save_regions_to_file(q->regions, q->region_count, fn);
    ck_free(fn);
  }

  last_path_time = get_cur_time();

  //Add a new column to the was_fuzzed map
  if (fuzzed_map_states) {
    expand_was_fuzzed_map(0, 1);
  } else {
    //Also add a new row (for state 0) if needed
    expand_was_fuzzed_map(1, 1);
  }
}


/* Destroy the entire queue. */

void destroy_queue(void) {

  struct queue_entry *q = queue, *n;

  while (q) {

    n = q->next;
    ck_free(q->fname);
    ck_free(q->trace_mini);
    u32 i;
    //Free AFLNet-specific data structure
    for (i = 0; i < q->region_count; i++) {
      if (q->regions[i].state_sequence) {
        ck_free(q->regions[i].state_sequence);
      }
    }
    if (q->regions) {
      ck_free(q->regions);
    }
    ck_free(q);
    q = n;

  }

  queue = NULL;
  queue_cur = NULL;
  queue_top = NULL;
  q_prev100 = NULL;
  memset(top_rated, 0, sizeof(top_rated));

}


/* Write bitmap to file. The bitmap is useful mostly for the secret
   -B option, to focus a separate fuzzing session on a particular
   interesting input without rediscovering all the others. */

void setup_post(void) {

  void* dh;
  u8* fn = getenv("AFL_POST_LIBRARY");
  u32 tlen = 6;

  if (!fn) return;

  ACTF("Loading postprocessor from '%s'...", fn);

  dh = dlopen(fn, RTLD_NOW);
  if (!dh) FATAL("%s", dlerror());

  post_handler = dlsym(dh, "afl_postprocess");
  if (!post_handler) FATAL("Symbol 'afl_postprocess' not found.");

  /* Do a quick test. It's better to segfault now than later =) */

  post_handler("hello", &tlen);

  OKF("Postprocessor installed successfully.");

}


/* Read all testcases from the input directory, then queue them for testing.
   Called at startup. */

void read_testcases(void) {

  struct dirent **nl;
  s32 nl_cnt;
  u32 i;
  u8* fn;

  /* AFLNet: set this flag to enable request extractions while adding new seed to the queue */
  corpus_read_or_sync = 1;

  /* Auto-detect non-in-place resumption attempts. */

  fn = alloc_printf("%s/queue", in_dir);
  if (!access(fn, F_OK)) in_dir = fn; else ck_free(fn);

  ACTF("Scanning '%s'...", in_dir);

  /* We use scandir() + alphasort() rather than readdir() because otherwise,
     the ordering  of test cases would vary somewhat randomly and would be
     difficult to control. */

  nl_cnt = scandir(in_dir, &nl, NULL, alphasort);

  if (nl_cnt < 0) {

    if (errno == ENOENT || errno == ENOTDIR)

      SAYF("\n" "" "[-] " ""
           "The input directory does not seem to be valid - try again. The fuzzer needs\n"
           "    one or more test case to start with - ideally, a small file under 1 kB\n"
           "    or so. The cases must be stored as regular files directly in the input\n"
           "    directory.\n");

    PFATAL("Unable to open '%s'", in_dir);

  }

  if (shuffle_queue && nl_cnt > 1) {

    ACTF("Shuffling queue...");
    shuffle_ptrs((void**)nl, nl_cnt);

  }

  for (i = 0; i < nl_cnt; i++) {

    struct stat st;

    u8* fn = alloc_printf("%s/%s", in_dir, nl[i]->d_name);
    u8* dfn = alloc_printf("%s/.state/deterministic_done/%s", in_dir, nl[i]->d_name);

    u8  passed_det = 0;

    free(nl[i]); /* not tracked */

    if (lstat(fn, &st) || access(fn, R_OK))
      PFATAL("Unable to access '%s'", fn);

    /* This also takes care of . and .. */

    if (!S_ISREG(st.st_mode) || !st.st_size || strstr(fn, "/README.txt")) {

      ck_free(fn);
      ck_free(dfn);
      continue;

    }

    if (st.st_size > MAX_FILE)
      FATAL("Test case '%s' is too big (%s, limit is %s)", fn,
            DMS(st.st_size), DMS(MAX_FILE));

    /* Check for metadata that indicates that deterministic fuzzing
       is complete for this entry. We don't want to repeat deterministic
       fuzzing when resuming aborted scans, because it would be pointless
       and probably very time-consuming. */

    if (!access(dfn, F_OK)) passed_det = 1;
    ck_free(dfn);

    add_to_queue(fn, st.st_size, passed_det);

  }

  /* AFLNet: unset this flag to disable request extractions while adding new seed to the queue */
  corpus_read_or_sync = 0;

  free(nl); /* not tracked */

  if (!queued_paths) {

    SAYF("\n" "" "[-] " ""
         "Looks like there are no valid test cases in the input directory! The fuzzer\n"
         "    needs one or more test case to start with - ideally, a small file under\n"
         "    1 kB or so. The cases must be stored as regular files directly in the\n"
         "    input directory.\n");

    FATAL("No usable test cases in '%s'", in_dir);

  }

  last_path_time = 0;
  queued_at_start = queued_paths;

}


/* Helper function for load_extras. */

int compare_extras_len(const void* p1, const void* p2) {
  struct extra_data *e1 = (struct extra_data*)p1,
                    *e2 = (struct extra_data*)p2;

  return e1->len - e2->len;
}

int compare_extras_use_d(const void* p1, const void* p2) {
  struct extra_data *e1 = (struct extra_data*)p1,
                    *e2 = (struct extra_data*)p2;

  return e2->hit_cnt - e1->hit_cnt;
}


/* Read extras from a file, sort by size. */

void load_extras_file(u8* fname, u32* min_len, u32* max_len,
                             u32 dict_level) {

  FILE* f;
  u8  buf[MAX_LINE];
  u8  *lptr;
  u32 cur_line = 0;

  f = fopen(fname, "r");

  if (!f) PFATAL("Unable to open '%s'", fname);

  while ((lptr = fgets(buf, MAX_LINE, f))) {

    u8 *rptr, *wptr;
    u32 klen = 0;

    cur_line++;

    /* Trim on left and right. */

    while (isspace(*lptr)) lptr++;

    rptr = lptr + strlen(lptr) - 1;
    while (rptr >= lptr && isspace(*rptr)) rptr--;
    rptr++;
    *rptr = 0;

    /* Skip empty lines and comments. */

    if (!*lptr || *lptr == '#') continue;

    /* All other lines must end with '"', which we can consume. */

    rptr--;

    if (rptr < lptr || *rptr != '"')
      FATAL("Malformed name=\"value\" pair in line %u.", cur_line);

    *rptr = 0;

    /* Skip alphanumerics and dashes (label). */

    while (isalnum(*lptr) || *lptr == '_') lptr++;

    /* If @number follows, parse that. */

    if (*lptr == '@') {

      lptr++;
      if (atoi(lptr) > dict_level) continue;
      while (isdigit(*lptr)) lptr++;

    }

    /* Skip whitespace and = signs. */

    while (isspace(*lptr) || *lptr == '=') lptr++;

    /* Consume opening '"'. */

    if (*lptr != '"')
      FATAL("Malformed name=\"keyword\" pair in line %u.", cur_line);

    lptr++;

    if (!*lptr) FATAL("Empty keyword in line %u.", cur_line);

    /* Okay, let's allocate memory and copy data between "...", handling
       \xNN escaping, \\, and \". */

    extras = ck_realloc_block(extras, (extras_cnt + 1) *
               sizeof(struct extra_data));

    wptr = extras[extras_cnt].data = ck_alloc(rptr - lptr);

    while (*lptr) {

      char* hexdigits = "0123456789abcdef";

      switch (*lptr) {

        case 1 ... 31:
        case 128 ... 255:
          FATAL("Non-printable characters in line %u.", cur_line);

        case '\\':

          lptr++;

          if (*lptr == '\\' || *lptr == '"') {
            *(wptr++) = *(lptr++);
            klen++;
            break;
          }

          if (*lptr != 'x' || !isxdigit(lptr[1]) || !isxdigit(lptr[2]))
            FATAL("Invalid escaping (not \\xNN) in line %u.", cur_line);

          *(wptr++) =
            ((strchr(hexdigits, tolower(lptr[1])) - hexdigits) << 4) |
            (strchr(hexdigits, tolower(lptr[2])) - hexdigits);

          lptr += 3;
          klen++;

          break;

        default:

          *(wptr++) = *(lptr++);
          klen++;

      }

    }

    extras[extras_cnt].len = klen;

    if (extras[extras_cnt].len > MAX_DICT_FILE)
      FATAL("Keyword too big in line %u (%s, limit is %s)", cur_line,
            DMS(klen), DMS(MAX_DICT_FILE));

    if (*min_len > klen) *min_len = klen;
    if (*max_len < klen) *max_len = klen;

    extras_cnt++;

  }

  fclose(f);

}


/* Read extras from the extras directory and sort them by size. */

void load_extras(u8* dir) {

  DIR* d;
  struct dirent* de;
  u32 min_len = MAX_DICT_FILE, max_len = 0, dict_level = 0;
  u8* x;

  /* If the name ends with @, extract level and continue. */

  if ((x = strchr(dir, '@'))) {

    *x = 0;
    dict_level = atoi(x + 1);

  }

  ACTF("Loading extra dictionary from '%s' (level %u)...", dir, dict_level);

  d = opendir(dir);

  if (!d) {

    if (errno == ENOTDIR) {
      load_extras_file(dir, &min_len, &max_len, dict_level);
      goto check_and_sort;
    }

    PFATAL("Unable to open '%s'", dir);

  }

  if (x) FATAL("Dictionary levels not supported for directories.");

  while ((de = readdir(d))) {

    struct stat st;
    u8* fn = alloc_printf("%s/%s", dir, de->d_name);
    s32 fd;

    if (lstat(fn, &st) || access(fn, R_OK))
      PFATAL("Unable to access '%s'", fn);

    /* This also takes care of . and .. */
    if (!S_ISREG(st.st_mode) || !st.st_size) {

      ck_free(fn);
      continue;

    }

    if (st.st_size > MAX_DICT_FILE)
      FATAL("Extra '%s' is too big (%s, limit is %s)", fn,
            DMS(st.st_size), DMS(MAX_DICT_FILE));

    if (min_len > st.st_size) min_len = st.st_size;
    if (max_len < st.st_size) max_len = st.st_size;

    extras = ck_realloc_block(extras, (extras_cnt + 1) *
               sizeof(struct extra_data));

    extras[extras_cnt].data = ck_alloc(st.st_size);
    extras[extras_cnt].len  = st.st_size;

    fd = open(fn, O_RDONLY);

    if (fd < 0) PFATAL("Unable to open '%s'", fn);

    ck_read(fd, extras[extras_cnt].data, st.st_size, fn);

    close(fd);
    ck_free(fn);

    extras_cnt++;

  }

  closedir(d);

check_and_sort:

  if (!extras_cnt) FATAL("No usable files in '%s'", dir);

  qsort(extras, extras_cnt, sizeof(struct extra_data), compare_extras_len);

  OKF("Loaded %u extra tokens, size range %s to %s.", extras_cnt,
      DMS(min_len), DMS(max_len));

  if (max_len > 32)
    WARNF("Some tokens are relatively large (%s) - consider trimming.",
          DMS(max_len));

  if (extras_cnt > MAX_DET_EXTRAS)
    WARNF("More than %u tokens - will use them probabilistically.",
          MAX_DET_EXTRAS);

}




/* Helper function for maybe_add_auto() */

u8 memcmp_nocase(u8* m1, u8* m2, u32 len) {

  while (len--) if (tolower(*(m1++)) ^ tolower(*(m2++))) return 1;
  return 0;

}


/* Maybe add automatic extra. */

void maybe_add_auto(u8* mem, u32 len) {

  u32 i;

  /* Allow users to specify that they don't want auto dictionaries. */

  if (!MAX_AUTO_EXTRAS || !USE_AUTO_EXTRAS) return;

  /* Skip runs of identical bytes. */

  for (i = 1; i < len; i++)
    if (mem[0] ^ mem[i]) break;

  if (i == len) return;

  /* Reject builtin interesting values. */

  if (len == 2) {

    i = sizeof(interesting_16) >> 1;

    while (i--)
      if (*((u16*)mem) == interesting_16[i] ||
          *((u16*)mem) == SWAP16(interesting_16[i])) return;

  }

  if (len == 4) {

    i = sizeof(interesting_32) >> 2;

    while (i--)
      if (*((u32*)mem) == interesting_32[i] ||
          *((u32*)mem) == SWAP32(interesting_32[i])) return;

  }

  /* Reject anything that matches existing extras. Do a case-insensitive
     match. We optimize by exploiting the fact that extras[] are sorted
     by size. */

  for (i = 0; i < extras_cnt; i++)
    if (extras[i].len >= len) break;

  for (; i < extras_cnt && extras[i].len == len; i++)
    if (!memcmp_nocase(extras[i].data, mem, len)) return;

  /* Last but not least, check a_extras[] for matches. There are no
     guarantees of a particular sort order. */

  auto_changed = 1;

  for (i = 0; i < a_extras_cnt; i++) {

    if (a_extras[i].len == len && !memcmp_nocase(a_extras[i].data, mem, len)) {

      a_extras[i].hit_cnt++;
      goto sort_a_extras;

    }

  }

  /* At this point, looks like we're dealing with a new entry. So, let's
     append it if we have room. Otherwise, let's randomly evict some other
     entry from the bottom half of the list. */

  if (a_extras_cnt < MAX_AUTO_EXTRAS) {

    a_extras = ck_realloc_block(a_extras, (a_extras_cnt + 1) *
                                sizeof(struct extra_data));

    a_extras[a_extras_cnt].data = ck_memdup(mem, len);
    a_extras[a_extras_cnt].len  = len;
    a_extras_cnt++;

  } else {

    i = MAX_AUTO_EXTRAS / 2 +
        UR((MAX_AUTO_EXTRAS + 1) / 2);

    ck_free(a_extras[i].data);

    a_extras[i].data    = ck_memdup(mem, len);
    a_extras[i].len     = len;
    a_extras[i].hit_cnt = 0;

  }

sort_a_extras:

  /* First, sort all auto extras by use count, descending order. */

  qsort(a_extras, a_extras_cnt, sizeof(struct extra_data),
        compare_extras_use_d);

  /* Then, sort the top USE_AUTO_EXTRAS entries by size. */

  qsort(a_extras, MIN(USE_AUTO_EXTRAS, a_extras_cnt),
        sizeof(struct extra_data), compare_extras_len);

}


/* Save automatically generated extras. */

void save_auto(void) {

  u32 i;

  if (!auto_changed) return;
  auto_changed = 0;
  if (client.shada && client.shada->payload_slot_size > 0) return;

  for (i = 0; i < MIN(USE_AUTO_EXTRAS, a_extras_cnt); i++) {

    u8* fn = alloc_printf("%s/queue/.state/auto_extras/auto_%06u", out_dir, i);
    s32 fd;

    fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    if (fd < 0) PFATAL("Unable to create '%s'", fn);

    ck_write(fd, a_extras[i].data, a_extras[i].len, fn);

    close(fd);
    ck_free(fn);

  }

}


/* Load automatically generated extras. */

void load_auto(void) {

  u32 i;

  for (i = 0; i < USE_AUTO_EXTRAS; i++) {

    u8  tmp[MAX_AUTO_EXTRA + 1];
    u8* fn = alloc_printf("%s/.state/auto_extras/auto_%06u", in_dir, i);
    s32 fd, len;

    fd = open(fn, O_RDONLY, 0600);

    if (fd < 0) {

      if (errno != ENOENT) PFATAL("Unable to open '%s'", fn);
      ck_free(fn);
      break;

    }

    /* We read one byte more to cheaply detect tokens that are too
       long (and skip them). */

    len = read(fd, tmp, MAX_AUTO_EXTRA + 1);

    if (len < 0) PFATAL("Unable to read from '%s'", fn);

    if (len >= MIN_AUTO_EXTRA && len <= MAX_AUTO_EXTRA)
      maybe_add_auto(tmp, len);

    close(fd);
    ck_free(fn);

  }

  if (i) OKF("Loaded %u auto-discovered dictionary tokens.", i);
  else OKF("No auto-generated dictionary tokens to reuse.");

}


/* Destroy extras. */

void destroy_extras(void) {

  u32 i;

  for (i = 0; i < extras_cnt; i++)
    ck_free(extras[i].data);

  ck_free(extras);

  for (i = 0; i < a_extras_cnt; i++)
    ck_free(a_extras[i].data);

  ck_free(a_extras);

}

/* Move process to the network namespace "netns_name" */

void write_to_testcase(void* mem, u32 len) {

  //AFLNet sends data via network so it does not need this function

}

static bool publish_seed_to_master(struct queue_entry *q, const u8 *use_mem,
                                   bool is_bootstrap, uint32_t extra_flags) {
  if (!client.shada || !client.shada->payload_slot_size) return true;
  if (is_bootstrap && client.sid != 0) return true;
  if (!q || !use_mem || !q->len || !q->region_count || q->region_count > CMSS_MAX_SEED_REGIONS) {
    if (is_bootstrap) {
      log_error("slave %d: invalid bootstrap seed metadata len=%u regions=%u",
                client.sid, q ? q->len : 0u, q ? q->region_count : 0u);
      client.failed = 1;
      shared_data_fail(client.shada);
    } else {
      log_warn("slave %d: skipping runtime seed with unsupported metadata len=%u regions=%u",
               client.sid, q ? q->len : 0u, q ? q->region_count : 0u);
    }
    return false;
  }
  u32 total_states = 0;
  for (u32 i = 0; i < q->region_count; ++i) {
    if (q->regions[i].state_count > CMSS_MAX_STATE_ENTRIES - total_states) {
      if (is_bootstrap) {
        log_error("slave %d: bootstrap seed state entries overflow region=%u count=%u",
                  client.sid, i, q->regions[i].state_count);
        client.failed = 1;
        shared_data_fail(client.shada);
      } else {
        log_warn("slave %d: skipping runtime seed with state entries overflow region=%u count=%u",
                 client.sid, i, q->regions[i].state_count);
      }
      return false;
    }
    total_states += q->regions[i].state_count;
  }
  size_t need_bytes = 0, slot_cap = 0;
  shared_data_uplink_slot(client.shada, client.sid, &slot_cap);
  if (!cmss_seed_payload_total_bytes(q->len, q->region_count, total_states, &need_bytes) ||
      need_bytes > slot_cap) {
    if (is_bootstrap) {
      log_error("slave %d: bootstrap seed payload exceeds slot need=%zu cap=%zu",
                client.sid, need_bytes, slot_cap);
      client.failed = 1;
      shared_data_fail(client.shada);
    } else {
      log_warn("slave %d: skipping oversized runtime seed payload need=%zu cap=%zu",
               client.sid, need_bytes, slot_cap);
    }
    return false;
  }
  cmss_wire_region_t *wire_regs = (cmss_wire_region_t *)ck_alloc(q->region_count * sizeof(*wire_regs));
  uint32_t *wire_states = total_states ? (uint32_t *)ck_alloc(total_states * sizeof(*wire_states)) : NULL;
  u32 offset = 0;
  for (u32 i = 0; i < q->region_count; ++i) {
    wire_regs[i].start_byte = q->regions[i].start_byte;
    wire_regs[i].end_byte = q->regions[i].end_byte;
    wire_regs[i].state_offset = offset;
    wire_regs[i].state_count = q->regions[i].state_count;
    for (u32 k = 0; k < q->regions[i].state_count; ++k) {
      wire_states[offset++] = q->regions[i].state_sequence[k];
    }
    if (is_bootstrap && q->regions[i].state_count > 1) {
      cmss_state_map_mark(client.shada, q->regions[i].state_sequence, q->regions[i].state_count);
    }
  }
  cmss_seed_payload_hdr_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
  hdr.flags = (is_bootstrap ? CMSS_SEED_FLAG_INITIAL : 0u) |
              (q->has_new_cov ? CMSS_SEED_FLAG_NEW_COV : 0u) |
              (q->var_behavior ? CMSS_SEED_FLAG_VAR : 0u) |
              (q->partial_cal ? CMSS_SEED_FLAG_PARTIAL_CAL : 0u) |
              extra_flags;
  hdr.seed_len = q->len;
  hdr.region_count = q->region_count;
  hdr.total_state_entries = total_states;
  hdr.generating_state_id = q->generating_state_id;
  hdr.unique_state_count = q->unique_state_count;
  hdr.bitmap_size = q->bitmap_size;
  hdr.exec_cksum = q->exec_cksum;
  hdr.depth = (uint32_t)q->depth;
  hdr.exec_us = q->exec_us;
  if (q->trace_mini) {
    memcpy(hdr.trace_mini, q->trace_mini, sizeof(hdr.trace_mini));
  } else {
    minimize_bits(hdr.trace_mini, trace_bits);
  }
  ipc_status_t st = is_bootstrap
                        ? cmss_client_send_bootstrap_seed(&client, &hdr, use_mem, wire_regs, wire_states)
                        : cmss_client_submit_seed(&client, &hdr, use_mem, wire_regs, wire_states);
  if (st == IPC_OK) {
    st = is_bootstrap
             ? cmss_client_wait_bootstrap_ack(&client, &stop_soon)
             : cmss_client_wait_submit_ack(&client, &stop_soon);
  }
  ck_free(wire_regs);
  if (wire_states) ck_free(wire_states);
  if (st == IPC_STOPPED) { stop_soon = 1; return false; }
  return st == IPC_OK;
}

static bool publish_bootstrap_seed(struct queue_entry *q, const u8 *use_mem) {
  return publish_seed_to_master(q, use_mem, true, 0u);
}

static u8 *flatten_kl_messages_buf(klist_t(lms) *msgs, u32 max_msgs, u32 *len_out) {
  uint64_t total = 0;
  u32 sent = 0;
  for (kliter_t(lms) *it = kl_begin(msgs); it != kl_end(msgs) && sent < max_msgs; it = kl_next(it), ++sent) {
    total += kl_val(it)->msize;
    if (total > MAX_FILE) return NULL;
  }
  if (!total) return NULL;
  u8 *buf = ck_alloc_nozero((u32)total);
  u32 off = 0;
  sent = 0;
  for (kliter_t(lms) *it = kl_begin(msgs); it != kl_end(msgs) && sent < max_msgs; it = kl_next(it), ++sent) {
    memcpy(buf + off, kl_val(it)->mdata, kl_val(it)->msize);
    off += kl_val(it)->msize;
  }
  *len_out = (u32)total;
  return buf;
}

void perform_dry_run(char** argv) {

  struct queue_entry* q = queue;
  u32 cal_failures = 0;
  u32 bootstrapped = 0;
  u8* skip_crashes = getenv("AFL_SKIP_CRASHES");
  bool use_bootstrap = (client.shada && client.shada->payload_slot_size > 0);

  if (use_bootstrap && client.sid > 0 && q) {
    /* Non-zero instances perform a single local target & instrumentation probe
       without modifying shared cvg_map, then wait for sid=0 bootstrap_ready. */
    q->is_initial_seed = 1;
    u8 *fn = strrchr(q->fname, '/') + 1;
    ACTF("Slave %d probing local target with '%s'...", client.sid, fn);
    if (dumb_mode != 1 && !no_forkserver && !forksrv_pid) {
      init_forkserver(argv);
      if (stop_soon) return;
    }
    kl_messages = construct_kl_messages(q->fname, q->regions, q->region_count);
    u32 use_tmout = exec_tmout;
    if (resuming_fuzz) {
      use_tmout = MAX(exec_tmout + CAL_TMOUT_ADD, exec_tmout * CAL_TMOUT_PERC / 100);
    }
    u8 fault = run_target(argv, use_tmout);
    if (stop_soon) { delete_kl_messages(kl_messages); return; }
    if (fault == FAULT_ERROR) {
      delete_kl_messages(kl_messages);
      FATAL("Unable to execute target application ('%s')", argv[0]);
    }
    if (fault == FAULT_NONE && !dumb_mode && !count_bytes(trace_bits)) {
      delete_kl_messages(kl_messages);
      FATAL("No instrumentation detected");
    }
    if (fault == FAULT_TMOUT && !(timeout_given > 1)) {
      delete_kl_messages(kl_messages);
      FATAL("Test case '%s' results in a timeout", fn);
    }
    if (fault == FAULT_CRASH && !crash_mode && !skip_crashes) {
      delete_kl_messages(kl_messages);
      FATAL("Test case '%s' results in a crash", fn);
    }
    if (fault == FAULT_NONE) check_map_coverage();
    delete_kl_messages(kl_messages);
    if (stop_soon) return;
    ipc_status_t wst = cmss_client_wait_bootstrap_ready(&client, &stop_soon);
    if (wst == IPC_STOPPED) { stop_soon = 1; return; }
    if (wst != IPC_OK) { stop_soon = 1; return; }
    destroy_queue();
    OKF("Slave %d local probe passed and global bootstrap ready.", client.sid);
    return;
  }

  while (q) {

    u8* use_mem;
    u8  res;
    s32 fd;

    q->is_initial_seed = 1;

    u8* fn = strrchr(q->fname, '/') + 1;

    ACTF("Attempting dry run with '%s'...", fn);

    fd = open(q->fname, O_RDONLY);
    if (fd < 0) {
      PFATAL("Unable to open '%s'", q->fname);
    }

    use_mem = ck_alloc_nozero(q->len);

    if (read(fd, use_mem, q->len) != q->len) {
      FATAL("Short read from '%s'", q->fname);
    }

    close(fd);

    /* AFLNet construct the kl_messages linked list for this queue entry*/
    kl_messages = construct_kl_messages(q->fname, q->regions, q->region_count);

    res = calibrate_case(argv, q, use_mem, 0, 1);

    /* Update state-aware variables (e.g., state machine, regions and their annotations */
    if (state_aware_mode) {
      update_state_aware_variables(q, 1);
    }

    /* save the seed to file for replaying (legacy mode only) */
    if (!use_bootstrap) {
      u8 *fn_replay = alloc_printf("%s/replayable-queue/%s", out_dir, basename(q->fname));
      save_kl_messages_to_file(kl_messages, fn_replay, 1, messages_sent);
      ck_free(fn_replay);
    }

    /* AFLNet delete the kl_messages */
    delete_kl_messages(kl_messages);

    if (stop_soon) { ck_free(use_mem); return; }

    if (res == crash_mode || res == FAULT_NOBITS) {
      SAYF("" "    len = %u, map size = %u, exec speed = %llu us\n" "",
           q->len, q->bitmap_size, q->exec_us);
      if (use_bootstrap && client.sid == 0) {
        if (!publish_bootstrap_seed(q, use_mem)) {
          ck_free(use_mem);
          stop_soon = 1;
          return;
        }
        ++bootstrapped;
      }
    }
    ck_free(use_mem);

    switch (res) {

      case FAULT_NONE:

        if (q == queue) check_map_coverage();

        if (crash_mode) FATAL("Test case '%s' does *NOT* crash", fn);

        break;

      case FAULT_TMOUT:

        if (timeout_given) {

          /* The -t nn+ syntax in the command line sets timeout_given to '2' and
             instructs afl-fuzz to tolerate but skip queue entries that time
             out. */

          if (timeout_given > 1) {
            WARNF("Test case results in a timeout (skipping)");
            q->cal_failed = CAL_CHANCES;
            cal_failures++;
            break;
          }

          SAYF("\n" "" "[-] " ""
               "The program took more than %u ms to process one of the initial test cases.\n"
               "    Usually, the right thing to do is to relax the -t option - or to delete it\n"
               "    altogether and allow the fuzzer to auto-calibrate. That said, if you know\n"
               "    what you are doing and want to simply skip the unruly test cases, append\n"
               "    '+' at the end of the value passed to -t ('-t %u+').\n", exec_tmout,
               exec_tmout);

          FATAL("Test case '%s' results in a timeout", fn);

        } else {

          SAYF("\n" "" "[-] " ""
               "The program took more than %u ms to process one of the initial test cases.\n"
               "    This is bad news; raising the limit with the -t option is possible, but\n"
               "    will probably make the fuzzing process extremely slow.\n\n"

               "    If this test case is just a fluke, the other option is to just avoid it\n"
               "    altogether, and find one that is less of a CPU hog.\n", exec_tmout);

          FATAL("Test case '%s' results in a timeout", fn);

        }

      case FAULT_CRASH:

        if (crash_mode) break;

        if (skip_crashes) {
          WARNF("Test case results in a crash (skipping)");
          q->cal_failed = CAL_CHANCES;
          cal_failures++;
          break;
        }

        if (mem_limit) {

          SAYF("\n" "" "[-] " ""
               "Oops, the program crashed with one of the test cases provided. There are\n"
               "    several possible explanations:\n\n"

               "    - The test case causes known crashes under normal working conditions. If\n"
               "      so, please remove it. The fuzzer should be seeded with interesting\n"
               "      inputs - but not ones that cause an outright crash.\n\n"

               "    - The current memory limit (%s) is too low for this program, causing\n"
               "      it to die due to OOM when parsing valid files. To fix this, try\n"
               "      bumping it up with the -m setting in the command line. If in doubt,\n"
               "      try something along the lines of:\n\n"

#ifdef RLIMIT_AS
               "      ( ulimit -Sv $[%llu << 10]; /path/to/binary [...] <testcase )\n\n"
#else
               "      ( ulimit -Sd $[%llu << 10]; /path/to/binary [...] <testcase )\n\n"
#endif /* ^RLIMIT_AS */

               "      Tip: you can use http://jwilk.net/software/recidivm to quickly\n"
               "      estimate the required amount of virtual memory for the binary. Also,\n"
               "      if you are using ASAN, see %s/notes_for_asan.txt.\n\n"

#ifdef __APPLE__

               "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
               "      break afl-fuzz performance optimizations when running platform-specific\n"
               "      binaries. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

               "    - Least likely, there is a horrible bug in the fuzzer. If other options\n"
               "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n",
               DMS(mem_limit << 20), mem_limit - 1, doc_path);

        } else {

          SAYF("\n" "" "[-] " ""
               "Oops, the program crashed with one of the test cases provided. There are\n"
               "    several possible explanations:\n\n"

               "    - The test case causes known crashes under normal working conditions. If\n"
               "      so, please remove it. The fuzzer should be seeded with interesting\n"
               "      inputs - but not ones that cause an outright crash.\n\n"

#ifdef __APPLE__

               "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
               "      break afl-fuzz performance optimizations when running platform-specific\n"
               "      binaries. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

               "    - Least likely, there is a horrible bug in the fuzzer. If other options\n"
               "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n");

        }

        FATAL("Test case '%s' results in a crash", fn);

      case FAULT_ERROR:

        FATAL("Unable to execute target application ('%s')", argv[0]);

      case FAULT_NOINST:

        FATAL("No instrumentation detected");

      case FAULT_NOBITS:

        useless_at_start++;

        if (!in_bitmap && !shuffle_queue)
          WARNF("No new instrumentation output, test case may be useless.");

        break;

    }

    if (q->var_behavior) {
      WARNF("Instrumentation output varies across runs.");
    }

    q = q->next;

  }

  if (cal_failures) {

    if (cal_failures == queued_paths)
      FATAL("All test cases time out%s, giving up!",
            skip_crashes ? " or crash" : "");

    WARNF("Skipped %u test cases (%0.02f%%) due to timeouts%s.", cal_failures,
          ((double)cal_failures) * 100 / queued_paths,
          skip_crashes ? " or crashes" : "");

    if (cal_failures * 5 > queued_paths)
      WARNF("" "High percentage of rejected test cases, check settings!");

  }

  if (use_bootstrap && client.sid == 0 && !stop_soon) {
    ipc_status_t st = cmss_client_send_bootstrap_done(&client, bootstrapped,
                                                      state_aware_mode ? 1u : 0u,
                                                      state_ids_count);
    if (st == IPC_OK) st = cmss_client_wait_bootstrap_ack(&client, &stop_soon);
    if (st != IPC_OK) {
      stop_soon = 1;
      return;
    }
    destroy_queue();
  }

  OKF("All test cases processed.");

}


/* Helper function: link() if possible, copy otherwise. */

void link_or_copy(u8* old_path, u8* new_path) {

  s32 i = link(old_path, new_path);
  s32 sfd, dfd;
  u8* tmp;

  if (!i) return;

  sfd = open(old_path, O_RDONLY);
  if (sfd < 0) PFATAL("Unable to open '%s'", old_path);

  dfd = open(new_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (dfd < 0) PFATAL("Unable to create '%s'", new_path);

  tmp = ck_alloc(64 * 1024);

  while ((i = read(sfd, tmp, 64 * 1024)) > 0)
    ck_write(dfd, tmp, i, new_path);

  if (i < 0) PFATAL("read() failed");

  ck_free(tmp);
  close(sfd);
  close(dfd);

}


void nuke_resume_dir(void);

/* Create hard links for input test cases in the output directory, choosing
   good names and pivoting accordingly. */

void pivot_inputs(void) {

  struct queue_entry* q = queue;
  u32 id = 0;

  ACTF("Creating hard links for all input files...");

  while (q) {

    u8  *nfn, *rsl = strrchr(q->fname, '/');
    u32 orig_id;

    if (!rsl) rsl = q->fname; else rsl++;

    /* If the original file name conforms to the syntax and the recorded
       ID matches the one we'd assign, just use the original file name.
       This is valuable for resuming fuzzing runs. */

#ifndef SIMPLE_FILES
#  define CASE_PREFIX "id:"
#else
#  define CASE_PREFIX "id_"
#endif /* ^!SIMPLE_FILES */

    if (!strncmp(rsl, CASE_PREFIX, 3) &&
        sscanf(rsl + 3, "%06u", &orig_id) == 1 && orig_id == id) {

      u8* src_str;
      u32 src_id;

      resuming_fuzz = 1;
      nfn = alloc_printf("%s/queue/%s", out_dir, rsl);

      /* Since we're at it, let's also try to find parent and figure out the
         appropriate depth for this entry. */

      src_str = strchr(rsl + 3, ':');

      if (src_str && sscanf(src_str + 1, "%06u", &src_id) == 1) {

        struct queue_entry* s = queue;
        while (src_id-- && s) s = s->next;
        if (s) q->depth = s->depth + 1;

        if (max_depth < q->depth) max_depth = q->depth;

      }

    } else {

      /* No dice - invent a new name, capturing the original one as a
         substring. */

#ifndef SIMPLE_FILES

      u8* use_name = strstr(rsl, ",orig:");

      if (use_name) use_name += 6; else use_name = rsl;
      nfn = alloc_printf("%s/queue/id:%06u,orig:%s", out_dir, id, use_name);

#else

      nfn = alloc_printf("%s/queue/id_%06u", out_dir, id);

#endif /* ^!SIMPLE_FILES */

    }

    /* Pivot to the new queue entry. */

    link_or_copy(q->fname, nfn);
    ck_free(q->fname);
    q->fname = nfn;

    /* Make sure that the passed_det value carries over, too. */

    if (q->passed_det) mark_as_det_done(q);

    q = q->next;
    id++;

  }

  if (in_place_resume) nuke_resume_dir();

}


#ifndef SIMPLE_FILES

/* Construct a file name for a new test case, capturing the operation
   that led to its discovery. Uses a static buffer. */

u8* describe_op(u8 hnb) {

  static u8 ret[256];

  if (syncing_party) {

    sprintf(ret, "sync:%s,src:%06u", syncing_party, syncing_case);

  } else {

    sprintf(ret, "src:%06u", current_entry);

    if (splicing_with >= 0) {
      sprintf(ret + strlen(ret), "+%06u", splicing_with);
    }

    sprintf(ret + strlen(ret), ",op:%s", stage_short);

    if (stage_cur_byte >= 0) {

      sprintf(ret + strlen(ret), ",pos:%u", stage_cur_byte);

      if (stage_val_type != STAGE_VAL_NONE) {
        sprintf(ret + strlen(ret), ",val:%s%+d",
                (stage_val_type == STAGE_VAL_BE) ? "be:" : "",
                stage_cur_val);
      }

    }
    else {
      sprintf(ret + strlen(ret), ",rep:%u", stage_cur_val);
    }

  }

  if (hnb == 2) {
    strcat(ret, ",+cov");
  }

  return ret;

}

#endif /* !SIMPLE_FILES */


/* Write a message accompanying the crash directory :-) */

void write_crash_readme(void) {

  u8* fn = alloc_printf("%s/replayable-crashes/README.txt", out_dir);
  s32 fd;
  FILE* f;

  fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  ck_free(fn);

  /* Do not die on errors here - that would be impolite. */

  if (fd < 0) return;

  f = fdopen(fd, "w");

  if (!f) {
    close(fd);
    return;
  }

  fprintf(f, "Command line used to find this crash:\n\n"

             "%s\n\n"

             "If you can't reproduce a bug outside of afl-fuzz, be sure to set the same\n"
             "memory limit. The limit used for this fuzzing session was %s.\n\n"

             "Need a tool to minimize test cases before investigating the crashes or sending\n"
             "them to a vendor? Check out the afl-tmin that comes with the fuzzer!\n\n"

             "Found any cool bugs in open-source tools using afl-fuzz? If yes, please drop\n"
             "me a mail at <lcamtuf@coredump.cx> once the issues are fixed - I'd love to\n"
             "add your finds to the gallery at:\n\n"

             "  http://lcamtuf.coredump.cx/afl/\n\n"

             "Thanks :-)\n",

             orig_cmdline, DMS(mem_limit << 20)); /* ignore errors */

  fclose(f);

}


/* Check if the result of an execve() during routine fuzzing is interesting,
   save or queue the input test case for further analysis if so. Returns 1 if
   entry is saved, 0 otherwise. */
// if seed is interesting ,insert it to the top of queue,
// and variable queue_top reference this seed
u8 save_if_interesting(char** argv, void* mem, u32 len, u8 fault) {

  u8  *fn = "";
  u8  hnb;
  //s32 fd;
  u8  keeping = 0, res;

  if (fault == crash_mode) {

    /* Fast-path read-only check against shared cvg_map and (in centralized
       state-aware mode) shared state_map; calibrate locally before atomically
       claiming so aborted calibrations never pollute shared state. */

    bool centralized = (client.shada && client.shada->payload_slot_size > 0);
    u8 has_cov = cmss_client_has_new_bits(&client, trace_bits);
    u8 has_state = (centralized && state_aware_mode && last_exec_has_new_state &&
                    cmss_state_map_budget_available(client.shada)) ? 1 : 0;
    last_exec_has_new_state = 0;

    if (!has_cov && !has_state) {
      if (crash_mode) {
        total_crashes++;
      }
      return 0;
    }

    struct queue_entry cand;
    memset(&cand, 0, sizeof(cand));
    cand.len = len;
    cand.exec_cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);

    res = calibrate_case(argv, &cand, mem, queue_cycle - 1, 0);

    if (res == FAULT_ERROR) {
      FATAL("Unable to execute target application");
    }

    bool cov_claimed = (res == crash_mode);
    bool allow_state_only = (centralized && state_aware_mode && res == FAULT_NOBITS &&
                             cmss_state_map_budget_available(client.shada));

    if (stop_soon || (!cov_claimed && !allow_state_only)) {
      if (cand.trace_mini) ck_free(cand.trace_mini);
      return 0;
    }

    hnb = cov_claimed ? (cand.has_new_cov ? 2 : 1) : 0;

    if (centralized) {
      u32 full_len = 0;
      u8 *raw_buf = flatten_kl_messages_buf(kl_messages, messages_sent, &full_len);
      if (!raw_buf || !full_len) {
        if (raw_buf) ck_free(raw_buf);
        if (cand.trace_mini) ck_free(cand.trace_mini);
        return 0;
      }

      uint32_t extra_flags = 0u;
      bool state_claimed = false;
      unsigned int st_cnt = 0;
      unsigned int *st_seq = NULL;
      if (state_aware_mode && response_buf_size && response_bytes && extract_response_codes) {
        st_seq = (*extract_response_codes)(response_buf, response_buf_size, &st_cnt);
        if (st_seq && st_cnt > 1) {
          if (cov_claimed || cmss_state_map_budget_available(client.shada)) {
            state_claimed = cmss_state_map_claim(client.shada, st_seq, st_cnt);
          }
        }
      }
      if (!cov_claimed && !state_claimed) {
        if (st_seq) ck_free(st_seq);
        ck_free(raw_buf);
        if (cand.trace_mini) ck_free(cand.trace_mini);
        return 0;
      }
      if (state_claimed) extra_flags |= CMSS_SEED_FLAG_NEW_STATE;
      if (!cov_claimed && state_claimed) extra_flags |= CMSS_SEED_FLAG_STATE_ONLY;

      {
        cand.len = full_len;
        cand.depth = cur_depth + 1;
        if (cand.depth > max_depth) max_depth = cand.depth;
        cand.generating_state_id = target_state_id;
        cand.has_new_cov = (cov_claimed && hnb == 2) ? 1 : 0;
        cand.regions = convert_kl_messages_to_regions(kl_messages, &cand.region_count, messages_sent);
        if (state_aware_mode && response_buf_size && response_bytes) {
          cand.unique_state_count = st_seq ? get_unique_state_count(st_seq, st_cnt) : 0;
          update_region_annotations(&cand);
        }

        const u8 *submit_bytes = raw_buf;
        cmss_adapted_seed_t canon;
        memset(&canon, 0, sizeof(canon));
        bool used_canon = false;
        if (cmss_adapter_mode == CMSS_ADAPTER_LIVE555_RTSP && client.sid > 0 &&
            __atomic_load_n(&client.shada->slots[0].endpoint_registered, __ATOMIC_ACQUIRE)) {
          const char *proto = protocol_name ? (const char *)protocol_name
                                            : (extract_requests == &extract_requests_rtsp ? "RTSP" : NULL);
          if (cmss_adapt_seed_for_import(client.shada, 0,
                                         client.shada->slots[0].protocol,
                                         client.shada->slots[0].host,
                                         client.shada->slots[0].port,
                                         raw_buf, full_len, cand.regions, cand.region_count,
                                         cmss_adapter_mode, proto, &canon, NULL, 0)) {
            if (canon.region_count == cand.region_count) {
              for (u32 ri = 0; ri < cand.region_count; ++ri) {
                canon.regions[ri].state_sequence = cand.regions[ri].state_sequence;
                canon.regions[ri].state_count = cand.regions[ri].state_count;
              }
              region_t *orig_regs = cand.regions;
              cand.regions = canon.regions;
              cand.len = canon.len;
              submit_bytes = canon.bytes;
              used_canon = true;
              ck_free(orig_regs);
            } else {
              cmss_adapted_seed_free(&canon);
            }
          }
        }

        if (cand.region_count > 0) {
          if (publish_seed_to_master(&cand, submit_bytes, false, extra_flags)) {
            cmss_client_record_discovery(&client, 1);
            queued_paths++;
            if (cov_claimed && hnb == 2) queued_with_cov++;
            if (cand.var_behavior) queued_variable++;
            last_path_time = get_cur_time();
            keeping = 1;
          } else if (client.failed || shared_data_failed(client.shada)) {
            stop_soon = 1;
          }
        }
        if (cand.regions) {
          for (u32 ri = 0; ri < cand.region_count; ++ri) {
            if (cand.regions[ri].state_sequence) ck_free(cand.regions[ri].state_sequence);
          }
          if (used_canon) {
            canon.regions = NULL;
            ck_free(cand.regions);
            cmss_adapted_seed_free(&canon);
          } else {
            ck_free(cand.regions);
          }
        }
        ck_free(raw_buf);
      }
      if (st_seq) ck_free(st_seq);
      if (cand.trace_mini) ck_free(cand.trace_mini);
      return keeping;
    }

#ifndef SIMPLE_FILES

    fn = alloc_printf("%s/queue/id:%06u,%s", out_dir, queued_paths,
                      describe_op(hnb));

#else

    fn = alloc_printf("%s/queue/id_%06u", out_dir, queued_paths);

#endif /* ^!SIMPLE_FILES */

    u32 full_len = save_kl_messages_to_file(kl_messages, fn, 0, messages_sent);

    /* We use the actual length of all messages (full_len), not the len of the mutated message subsequence (len)*/
    add_to_queue(fn, full_len, 0);

    queue_top->exec_us      = cand.exec_us;
    queue_top->bitmap_size  = cand.bitmap_size;
    queue_top->exec_cksum   = cand.exec_cksum;
    queue_top->handicap     = cand.handicap;
    queue_top->cal_failed   = cand.cal_failed;

    if (state_aware_mode) {
      update_state_aware_variables(queue_top, 0);
    }

    /* save the seed to file for replaying */
    u8 *fn_replay = alloc_printf("%s/replayable-queue/%s", out_dir, basename(queue_top->fname));
    save_kl_messages_to_file(kl_messages, fn_replay, 1, messages_sent);
    ck_free(fn_replay);

    if (hnb == 2) {
      queue_top->has_new_cov = 1;
      queued_with_cov++;
    }

    if (cand.var_behavior) {
      mark_as_variable(queue_top);
      queued_variable++;
    }

    update_bitmap_score(queue_top);

    keeping = 1;

  }

  switch (fault) {

    case FAULT_TMOUT:

      /* Timeouts are not very interesting, but we're still obliged to keep
         a handful of samples. We use the presence of new bits in the
         hang-specific bitmap as a signal of uniqueness. In "dumb" mode, we
         just keep everything. */

      total_tmouts++;

      if (unique_hangs >= KEEP_UNIQUE_HANG) {
        return keeping;
      }

      if (!dumb_mode) {

#ifdef WORD_SIZE_64
        simplify_trace((u64*)trace_bits);
#else
        simplify_trace((u32*)trace_bits);
#endif /* ^WORD_SIZE_64 */

        if (!has_new_bits(virgin_tmout)) {
          return keeping;
        }

      }

      unique_tmouts++;

      /* Before saving, we make sure that it's a genuine hang by re-running
         the target with a more generous timeout (unless the default timeout
         is already generous). */

      if (exec_tmout < hang_tmout) {

        u8 new_fault;
        write_to_testcase(mem, len);
        new_fault = run_target(argv, hang_tmout);

        /* A corner case that one user reported bumping into: increasing the
           timeout actually uncovers a crash. Make sure we don't discard it if
           so. */

        if (!stop_soon && new_fault == FAULT_CRASH) {
          goto keep_as_crash;
        }

        if (stop_soon || new_fault != FAULT_TMOUT) {
          return keeping;
        }

      }

#ifndef SIMPLE_FILES

      fn = alloc_printf("%s/replayable-hangs/id:%06llu,%s", out_dir,
                        unique_hangs, describe_op(0));

#else

      fn = alloc_printf("%s/replayable-hangs/id_%06llu", out_dir,
                        unique_hangs);

#endif /* ^!SIMPLE_FILES */

      unique_hangs++;

      last_hang_time = get_cur_time();

      break;

    case FAULT_CRASH:

keep_as_crash:

      /* This is handled in a manner roughly similar to timeouts,
         except for slightly different limits and no need to re-run test
         cases. */

      total_crashes++;

      if (unique_crashes >= KEEP_UNIQUE_CRASH) return keeping;

      if (!dumb_mode) {

#ifdef WORD_SIZE_64
        simplify_trace((u64*)trace_bits);
#else
        simplify_trace((u32*)trace_bits);
#endif /* ^WORD_SIZE_64 */

        if (!has_new_bits(virgin_crash)) {
          return keeping;
        }

      }

      if (!unique_crashes) {
        write_crash_readme();
      }

#ifndef SIMPLE_FILES

      fn = alloc_printf("%s/replayable-crashes/id:%06llu,sig:%02u,%s", out_dir,
                        unique_crashes, kill_signal, describe_op(0));

#else

      fn = alloc_printf("%s/replayable-crashes/id_%06llu_%02u", out_dir, unique_crashes,
                        kill_signal);

#endif /* ^!SIMPLE_FILES */

      unique_crashes++;

      last_crash_time = get_cur_time();
      last_crash_execs = total_execs;

      break;

    case FAULT_ERROR: FATAL("Unable to execute target application");

    default: return keeping;

  }

  /* If we're here, we apparently want to save the crash or hang
     test case, too. */

  save_kl_messages_to_file(kl_messages, fn, 1, messages_sent);

  /*fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) PFATAL("Unable to create '%s'", fn);
  ck_write(fd, mem, len, fn);
  close(fd);*/

  ck_free(fn);

  return keeping;

}


/* When resuming, try to find the queue position to start from. This makes sense
   only when resuming, and when we can find the original fuzzer_stats. */

u32 find_start_position(void) {

  static u8 tmp[4096]; /* Ought to be enough for anybody. */

  u8  *fn, *off;
  s32 fd, i;
  u32 ret;

  if (!resuming_fuzz) return 0;

  if (in_place_resume) fn = alloc_printf("%s/fuzzer_stats", out_dir);
  else fn = alloc_printf("%s/../fuzzer_stats", in_dir);

  fd = open(fn, O_RDONLY);
  ck_free(fn);

  if (fd < 0) return 0;

  i = read(fd, tmp, sizeof(tmp) - 1); (void)i; /* Ignore errors */
  close(fd);

  off = strstr(tmp, "cur_path          : ");
  if (!off) return 0;

  ret = atoi(off + 20);
  if (ret >= queued_paths) ret = 0;
  return ret;

}


/* The same, but for timeouts. The idea is that when resuming sessions without
   -t given, we don't want to keep auto-scaling the timeout over and over
   again to prevent it from growing due to random flukes. */

void find_timeout(void) {

  static u8 tmp[4096]; /* Ought to be enough for anybody. */

  u8  *fn, *off;
  s32 fd, i;
  u32 ret;

  if (!resuming_fuzz) return;

  if (in_place_resume) fn = alloc_printf("%s/fuzzer_stats", out_dir);
  else fn = alloc_printf("%s/../fuzzer_stats", in_dir);

  fd = open(fn, O_RDONLY);
  ck_free(fn);

  if (fd < 0) return;

  i = read(fd, tmp, sizeof(tmp) - 1); (void)i; /* Ignore errors */
  close(fd);

  off = strstr(tmp, "exec_timeout      : ");
  if (!off) return;

  ret = atoi(off + 20);
  if (ret <= 4) return;

  exec_tmout = ret;
  timeout_given = 3;

}


/* Update stats file for unattended monitoring. */

u8 delete_files(u8* path, u8* prefix) {

  DIR* d;
  struct dirent* d_ent;

  d = opendir(path);

  if (!d) return 0;

  while ((d_ent = readdir(d))) {

    if (d_ent->d_name[0] != '.' && (!prefix ||
        !strncmp(d_ent->d_name, prefix, strlen(prefix)))) {

      u8* fname = alloc_printf("%s/%s", path, d_ent->d_name);
      if (unlink(fname)) PFATAL("Unable to delete '%s'", fname);
      ck_free(fname);

    }

  }

  closedir(d);

  return !!rmdir(path);

}


/* Get the number of runnable processes, with some simple smoothing. */

void nuke_resume_dir(void) {

  u8* fn;

  fn = alloc_printf("%s/_resume/.state/deterministic_done", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/auto_extras", out_dir);
  if (delete_files(fn, "auto_")) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/redundant_edges", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/variable_behavior", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state", out_dir);
  if (rmdir(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  return;

dir_cleanup_failed:

  FATAL("_resume directory cleanup failed");

}


/* Delete fuzzer output directory if we recognize it as ours, if the fuzzer
   is not currently running, and if the last run time isn't too great. */

void maybe_delete_out_dir(void) {

  FILE* f;
  u8 *fn = alloc_printf("%s/fuzzer_stats", out_dir);

  /* See if the output directory is locked. If yes, bail out. If not,
     create a lock that will persist for the lifetime of the process
     (this requires leaving the descriptor open).*/

  out_dir_fd = open(out_dir, O_RDONLY);
  if (out_dir_fd < 0) PFATAL("Unable to open '%s'", out_dir);

#ifndef __sun

  if (flock(out_dir_fd, LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK) {

    SAYF("\n" "" "[-] " ""
         "Looks like the job output directory is being actively used by another\n"
         "    instance of afl-fuzz. You will need to choose a different output location\n"
         "    or stop the other process first.\n");

    FATAL("Directory '%s' is in use", out_dir);

  }

#endif /* !__sun */

  f = fopen(fn, "r");

  if (f) {

    u64 start_time, last_update;

    if (fscanf(f, "start_time     : %llu\n"
                  "last_update    : %llu\n", &start_time, &last_update) != 2)
      FATAL("Malformed data in '%s'", fn);

    fclose(f);

    /* Let's see how much work is at stake. */

    if (!in_place_resume && last_update - start_time > OUTPUT_GRACE * 60) {

      SAYF("\n" "" "[-] " ""
           "The job output directory already exists and contains the results of more\n"
           "    than %u minutes worth of fuzzing. To avoid data loss, afl-fuzz will *NOT*\n"
           "    automatically delete this data for you.\n\n"

           "    If you wish to start a new session, remove or rename the directory manually,\n"
           "    or specify a different output location for this job. To resume the old\n"
           "    session, put '-' as the input directory in the command line ('-i -') and\n"
           "    try again.\n", OUTPUT_GRACE);

       FATAL("At-risk data found in '%s'", out_dir);

    }

  }

  ck_free(fn);

  /* The idea for in-place resume is pretty simple: we temporarily move the old
     queue/ to a new location that gets deleted once import to the new queue/
     is finished. If _resume/ already exists, the current queue/ may be
     incomplete due to an earlier abort, so we want to use the old _resume/
     dir instead, and we let rename() fail silently. */

  if (in_place_resume) {

    u8* orig_q = alloc_printf("%s/queue", out_dir);

    in_dir = alloc_printf("%s/_resume", out_dir);

    rename(orig_q, in_dir); /* Ignore errors */

    OKF("Output directory exists, will attempt session resume.");

    ck_free(orig_q);

  } else {

    OKF("Output directory exists but deemed OK to reuse.");

  }

  ACTF("Deleting old session data...");

  /* Okay, let's get the ball rolling! First, we need to get rid of the entries
     in <out_dir>/.synced/.../id:*, if any are present. */

  if (!in_place_resume) {

    fn = alloc_printf("%s/.synced", out_dir);
    if (delete_files(fn, NULL)) goto dir_cleanup_failed;
    ck_free(fn);

  }

  /* Next, we need to clean up <out_dir>/queue/.state/ subdirectories: */

  fn = alloc_printf("%s/queue/.state/deterministic_done", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue/.state/auto_extras", out_dir);
  if (delete_files(fn, "auto_")) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue/.state/redundant_edges", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue/.state/variable_behavior", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  /* Then, get rid of the .state subdirectory itself (should be empty by now)
     and everything matching <out_dir>/queue/id:*. */

  fn = alloc_printf("%s/queue/.state", out_dir);
  if (rmdir(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/queue", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  /* All right, let's do <out_dir>/replayable-crashes/id:* and <out_dir>/replayable-hangs/id:*. */

  if (!in_place_resume) {

    fn = alloc_printf("%s/replayable-crashes/README.txt", out_dir);
    unlink(fn); /* Ignore errors */
    ck_free(fn);

  }

  fn = alloc_printf("%s/replayable-crashes", out_dir);

  /* Make backup of the crashes directory if it's not empty and if we're
     doing in-place resume. */

  if (in_place_resume && rmdir(fn)) {

    time_t cur_t = time(0);
    struct tm* t = localtime(&cur_t);

#ifndef SIMPLE_FILES

    u8* nfn = alloc_printf("%s.%04u-%02u-%02u-%02u:%02u:%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#else

    u8* nfn = alloc_printf("%s_%04u%02u%02u%02u%02u%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#endif /* ^!SIMPLE_FILES */

    rename(fn, nfn); /* Ignore errors. */
    ck_free(nfn);

  }

  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/replayable-hangs", out_dir);

  /* Backup hangs, too. */

  if (in_place_resume && rmdir(fn)) {

    time_t cur_t = time(0);
    struct tm* t = localtime(&cur_t);

#ifndef SIMPLE_FILES

    u8* nfn = alloc_printf("%s.%04u-%02u-%02u-%02u:%02u:%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#else

    u8* nfn = alloc_printf("%s_%04u%02u%02u%02u%02u%02u", fn,
                           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
                           t->tm_hour, t->tm_min, t->tm_sec);

#endif /* ^!SIMPLE_FILES */

    rename(fn, nfn); /* Ignore errors. */
    ck_free(nfn);

  }

  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete regions. */

  fn = alloc_printf("%s/regions", out_dir);
  if (delete_files(fn, "")) goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete replayable-queue. */

  fn = alloc_printf("%s/replayable-queue", out_dir);
  if (delete_files(fn, "")) goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete the old ipsm.dot */
  fn = alloc_printf("%s/ipsm.dot", out_dir);
  if (unlink(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  /* Delete the old replayable-new-ipsm-paths folder */
  fn = alloc_printf("%s/replayable-new-ipsm-paths", out_dir);
  if (delete_files(fn, "")) goto dir_cleanup_failed;
  ck_free(fn);

  /* And now, for some finishing touches. */

  fn = alloc_printf("%s/.cur_input", out_dir);
  if (unlink(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/fuzz_bitmap", out_dir);
  if (unlink(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  if (!in_place_resume) {
    fn  = alloc_printf("%s/fuzzer_stats", out_dir);
    if (unlink(fn) && errno != ENOENT) goto dir_cleanup_failed;
    ck_free(fn);
  }

  fn = alloc_printf("%s/plot_data", out_dir);
  if (unlink(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  OKF("Output dir cleanup successful.");

  /* Wow... is that all? If yes, celebrate! */

  return;

dir_cleanup_failed:

  SAYF("\n" "" "[-] " ""
       "Whoops, the fuzzer tried to reuse your output directory, but bumped into\n"
       "    some files that shouldn't be there or that couldn't be removed - so it\n"
       "    decided to abort! This happened while processing this path:\n\n"

       "    %s\n\n"
       "    Please examine and manually delete the files, or specify a different\n"
       "    output location for the tool.\n", fn);

  FATAL("Output directory cleanup failed");

}


/* Handle stop signal (Ctrl-C, etc). */

void setup_dirs_fds(void) {

  u8* tmp;
  s32 fd;

  ACTF("Setting up output directories...");

  if (mkdir(out_dir, 0700)) {

    PFATAL("Refusing existing or unavailable output '%s'; choose a fresh task directory", out_dir);

  } else {

    if (in_place_resume)
      FATAL("Resume attempted but old output directory not found");

    out_dir_fd = open(out_dir, O_RDONLY);

#ifndef __sun

    if (out_dir_fd < 0 || flock(out_dir_fd, LOCK_EX | LOCK_NB))
      PFATAL("Unable to flock() output directory.");

#endif /* !__sun */

  }

  bool centralized = (client.shada && client.shada->payload_slot_size > 0);

  if (!centralized) {
    /* Queue directory for any starting & discovered paths. */

    tmp = alloc_printf("%s/queue", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* Top-level directory for queue metadata used for session
       resume and related tasks. */

    tmp = alloc_printf("%s/queue/.state/", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* Directory for flagging queue entries that went through
       deterministic fuzzing in the past. */

    tmp = alloc_printf("%s/queue/.state/deterministic_done/", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* Directory with the auto-selected dictionary entries. */

    tmp = alloc_printf("%s/queue/.state/auto_extras/", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* The set of paths currently deemed redundant. */

    tmp = alloc_printf("%s/queue/.state/redundant_edges/", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* The set of paths showing variable behavior. */

    tmp = alloc_printf("%s/queue/.state/variable_behavior/", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);
  }

  /* All recorded crashes. */

  tmp = alloc_printf("%s/replayable-crashes", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded hangs. */

  tmp = alloc_printf("%s/replayable-hangs", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  if (!centralized) {
    /* All files keeping extracted regions -- for debugging purpose. */

    tmp = alloc_printf("%s/regions", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* All recorded new paths exercising the implemented state machine. */

    tmp = alloc_printf("%s/replayable-new-ipsm-paths", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);

    /* All recorded paths in structure files. */

    tmp = alloc_printf("%s/replayable-queue", out_dir);
    if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
    ck_free(tmp);
  }

  /* Generally useful file descriptors. */

  dev_null_fd = open("/dev/null", O_RDWR);
  if (dev_null_fd < 0) PFATAL("Unable to open /dev/null");

  dev_urandom_fd = open("/dev/urandom", O_RDONLY);
  if (dev_urandom_fd < 0) PFATAL("Unable to open /dev/urandom");

  /* Gnuplot output file. */

  tmp = alloc_printf("%s/plot_data", out_dir);
  fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  stats_ctx.plot_file = fdopen(fd, "w");
  if (!stats_ctx.plot_file) PFATAL("fdopen() failed");

  fprintf(stats_ctx.plot_file, "# unix_time, cycles_done, cur_path, paths_total, "
                     "pending_total, pending_favs, map_size, unique_crashes, "
                     "unique_hangs, max_depth, execs_per_sec\n");
                     /* ignore errors */

}


/* Setup the output file for fuzzed data, if not using -f. */

void setup_stdio_file(void) {

  u8* fn = alloc_printf("%s/.cur_input", out_dir);

  unlink(fn); /* Ignore errors */

  out_fd = open(fn, O_RDWR | O_CREAT | O_EXCL, 0600);

  if (out_fd < 0) PFATAL("Unable to create '%s'", fn);

  ck_free(fn);

}


/* Make sure that core dumps don't go to a program. */
