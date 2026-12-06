#include "fuzz/internal.h"
#include <dirent.h>
#define CHECK(condition) do { if (!(condition)) { \
  fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #condition); \
  exit(2); \
} } while (0)

static const unsigned char sample[] =
  "OPTIONS /SYNC_MAGIC_4d819b76 RTSP/1.0\r\nX: a\0b\r\n\r\n"
  "PLAY /second RTSP/1.0\r\nCSeq: 2\r\n\r\n";
static const unsigned char first[] =
  "OPTIONS /SYNC_MAGIC_4d819b76 RTSP/1.0\r\nX: a\0b\r\n\r\n";
static const unsigned char second[] = "PLAY /second RTSP/1.0\r\nCSeq: 2\r\n\r\n";

static int read_fault;
ssize_t __real_read(int, void *, size_t);
ssize_t __wrap_read(int fd, void *buffer, size_t size) {
  if (read_fault) {
    char path[64], name[PATH_MAX];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(path, name, sizeof(name)-1);
    if (n > 0) {
      name[n] = 0;
      if (n >= 4 && !strcmp(name+n-4, "/raw")) {
        int fault = read_fault; read_fault = 0;
        if (fault == 1) { errno = EINTR; return -1; }
        if (fault == 2) return 0;
        errno = EIO; return -1;
      }
    }
  }
  return __real_read(fd, buffer, size);
}

static unsigned fd_count(void) {
  DIR *dir = opendir("/proc/self/fd"); CHECK(dir);
  unsigned count = 0; while (readdir(dir)) ++count;
  closedir(dir); return count;
}

static void write_file(const char *path, const void *bytes, size_t size) {
  FILE *f = fopen(path, "wb"); CHECK(f);
  CHECK(fwrite(bytes, 1, size, f) == size); CHECK(!fclose(f));
}

static void check_file(const char *path, const void *bytes, size_t size) {
  FILE *f = fopen(path, "rb"); CHECK(f);
  unsigned char data[sizeof(sample) + 32];
  CHECK(size < sizeof(data));
  CHECK(fread(data, 1, sizeof(data), f) == size);
  CHECK(!memcmp(data, bytes, size)); fclose(f);
}

static int free_port(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK(!bind(fd, (void *)&a, sizeof(a)));
  socklen_t size = sizeof(a); CHECK(!getsockname(fd, (void *)&a, &size));
  close(fd); return ntohs(a.sin_port);
}

static pid_t owner;
static void cleanup_execution(void) {
  if (getpid() != owner) return;
  if (child_pid > 0) kill(child_pid, SIGKILL);
  if (forksrv_pid > 0) {
    kill(forksrv_pid, SIGKILL);
    while (waitpid(forksrv_pid, NULL, 0) < 0 && errno == EINTR) {}
  }
}

static void setup_engine(void) {
  const char *dirs[] = {"out", "out/queue", "out/replayable-queue", "out/regions",
    "out/queue/.state", "out/queue/.state/variable_behavior",
    "out/queue/.state/redundant_edges", "out/queue/.state/auto_extras"};
  for (unsigned i = 0; i < sizeof(dirs)/sizeof(*dirs); ++i) CHECK(!mkdir(dirs[i], 0700));
  out_dir = (u8 *)"out"; out_file = (u8 *)"unused";
  orig_cmdline = (u8 *)"seed-sync-test"; use_banner = (u8 *)"seed-sync-test";
  stage_name = (u8 *)"outer"; stage_short = (u8 *)"test";
  stage_cur = 7; stage_max = 19; stage_cur_byte = -1;
  start_time = get_cur_time();
  fuzz_stats_init(&stats_ctx); stats_ctx.plot_file = tmpfile(); CHECK(stats_ctx.plot_file);
  stats_ctx.last_ms = stats_ctx.last_stats_ms = stats_ctx.last_plot_ms = start_time;
  dev_null_fd = open("/dev/null", O_RDWR); CHECK(dev_null_fd >= 0);
  out_dir_fd = open("out", O_RDONLY); CHECK(out_dir_fd >= 0);
  dev_urandom_fd = open("/dev/urandom", O_RDONLY); CHECK(dev_urandom_fd >= 0);
  mem_limit = 0; no_forkserver = 0; use_net = 1; terminate_child = 1;
  state_aware_mode = 0; net_protocol = PRO_TCP; net_ip = (u8 *)"127.0.0.1";
  net_port = free_port(); exec_tmout = 1000; fast_cal = 1;
  extract_requests = extract_requests_rtsp;
  setup_signal_handlers(); setup_shm(); init_count_class16();
  owner = getpid(); CHECK(!atexit(cleanup_execution));
  shared_data_t *shared = calloc(1, sizeof(*shared)); CHECK(shared);
  shared_data_init(2, shared);
  client = (cmss_client_t){.sid = 1, .shada = shared,
    .msg_que = &shared->msg_que, .ring_buf = &shared->ring_bufs[1], .cvg_map = &shared->cvg_map};
}

static mss_message_t notification(const char *path) {
  seed_info_t seed = {0}; seed_info_set_file_name(path, strlen(path), &seed);
  mss_message_t msg = {.cmd = SYNC_SEED, .from = -1, .to = 1, .len = sizeof(seed), .request_id = 1};
  memcpy(msg.data, &seed, sizeof(seed)); return msg;
}

static void check_wire(void) {
  FILE *f = fopen("capture", "rb"); CHECK(f);
  const unsigned char *expected[] = {first, second};
  const size_t sizes[] = {sizeof(first)-1, sizeof(second)-1};
  for (int i = 0; i < 2; ++i) {
    uint32_t length; unsigned char data[sizeof(sample)];
    CHECK(fread(&length, sizeof(length), 1, f) == 1 && length == sizes[i]);
    CHECK(fread(data, 1, length, f) == length && !memcmp(data, expected[i], length));
  }
  fclose(f);
}

int main(int argc, char **argv) {
  CHECK(argc == 4); alarm(20);
  char *server = realpath(argv[1], NULL); CHECK(server);
  char path[PATH_MAX]; snprintf(path, sizeof(path), "%s/seed-sync-XXXXXX", argv[2]);
  CHECK(mkdtemp(path)); CHECK(!chdir(path));
  FILE *identity = fopen("runner-pid", "w"); CHECK(identity);
  fprintf(identity, "%ld\n", (long)getpid()); CHECK(!fclose(identity));
  write_file("raw", sample, sizeof(sample)-1);
  u32 count = 0;
  region_t *regions = extract_requests_rtsp((u8 *)sample, sizeof(sample)-1, &count);
  CHECK(count == 2);
  kl_lms_t *messages = construct_kl_messages((u8 *)"raw", regions, count);
  CHECK(save_kl_messages_to_file(messages, (u8 *)"roundtrip", 0, 2) == sizeof(sample)-1);
  check_file("roundtrip", sample, sizeof(sample)-1);
  CHECK(save_kl_messages_to_file(messages, (u8 *)"replay", 1, 2) == sizeof(sample)-1+8);
  delete_kl_messages(messages); ck_free(regions);
  if (!strcmp(argv[3], "format")) {
    FILE *f = fopen("replay", "rb"); CHECK(f);
    uint32_t length; CHECK(fread(&length, 4, 1, f)==1 && length==sizeof(first)-1);
    fclose(f);
    puts("PASS: raw multi-request/NUL roundtrip; legacy replay adds two length prefixes");
    return 0;
  }
  setup_engine(); target_path = (u8 *)server;
  char port[16]; snprintf(port, sizeof(port), "%u", net_port);
  char *target[] = {server, port, "capture", NULL};
  init_forkserver(target);
  kl_lms_t *outer = kl_init(lms);
  message_t *sentinel = ck_alloc(sizeof(*sentinel));
  sentinel->mdata = (char *)ck_memdup("KEEP", 4); sentinel->msize = 4;
  *kl_pushp(lms, outer) = sentinel;
  kl_messages = outer; M2_prev = NULL; M2_next = kl_end(outer);
  if (!strcmp(argv[3], "claim-guard")) {
    max_seed_region_count = 2;
    /* A) Successful discovery claims shared cvg_map and never writes local fuzz_bitmap. */
    CHECK(!common_fuzz_stuff(target, (u8 *)sample, sizeof(sample) - 1));
    CHECK(queued_paths == 1);
    u32 covered_after_first = cvg_map_count_non_255(client.cvg_map);
    CHECK(covered_after_first > 0);
    stats_ctx.last_stats_ms = 0;
    show_stats();
    CHECK(access("out/fuzz_bitmap", F_OK) != 0 && errno == ENOENT);
    mss_message_t sent; int length;
    CHECK(msg_queue_try_get_msg(client.msg_que, (char *)&sent, sizeof(sent), &length) == IPC_OK);

    /* B) Re-running identical coverage when shared cvg_map already cleared suppresses upload. */
    CHECK(!common_fuzz_stuff(target, (u8 *)sample, sizeof(sample) - 1));
    CHECK(queued_paths == 1);
    CHECK(msg_queue_try_get_msg(client.msg_que, (char *)&sent, sizeof(sent), &length) == IPC_EMPTY);

    /* C) Aborted calibration must leave shared cvg_map untouched and not enqueue. */
    u32 untouched = 0;
    while (untouched < MAP_SIZE && cvg_map_get(client.cvg_map, (int)untouched) != 0xff) {
      ++untouched;
    }
    CHECK(untouched < MAP_SIZE);
    memset(trace_bits, 0, MAP_SIZE);
    trace_bits[untouched] = 1;
    messages_sent = 1;
    cleanup_script = (u8 *)"kill -INT $PPID";
    u8 kept = save_if_interesting(target, (u8 *)sample, sizeof(sample) - 1, FAULT_NONE);
    CHECK(kept == 0);
    CHECK(stop_soon != 0);
    CHECK(queued_paths == 1);
    CHECK(cvg_map_count_non_255(client.cvg_map) == covered_after_first);
    CHECK(cvg_map_get(client.cvg_map, (int)untouched) == 0xff);
    cleanup_script = NULL;
    puts("PASS: calibrate-before-claim preserves cvg_map on abort, claims on success, suppresses dupes, no fuzz_bitmap");
  } else if (!strcmp(argv[3], "outbound")) {
    max_seed_region_count = 2;
    CHECK(!common_fuzz_stuff(target, (u8 *)sample, sizeof(sample)-1));
    mss_message_t sent; int length;
    CHECK(msg_queue_try_get_msg(client.msg_que, (char *)&sent, sizeof(sent), &length) == IPC_OK);
    seed_info_t seed; memcpy(&seed, sent.data, sizeof(seed));
    CHECK(!strcmp(seed.seed_file_name, (char *)queue_top->fname));
    check_file(seed.seed_file_name, sample, sizeof(sample)-1);
    puts("PASS: discovery reports the raw queue file");
  } else {
    corpus_read_or_sync = 1; messages_sent = 77;
    char *old_response = response_buf = (char *)ck_memdup("old", 4);
    response_buf_size = 3;
    u32 *old_bytes = response_bytes = ck_alloc(sizeof(u32)); *old_bytes = 3;
    mss_message_t msg = notification("raw");
    unsigned descriptors = fd_count();
    bool invalid = !strcmp(argv[3], "invalid"), stopping = !strcmp(argv[3], "stop");
    bool dispatch = !strcmp(argv[3], "dispatch");
    if (invalid) {
      int lengths[] = {-1, 0, sizeof(seed_info_t)+1};
      for (unsigned i = 0; i < 3; ++i) {
        mss_message_t bad = msg; bad.len = lengths[i];
        slave_sync_seed_handler(&bad, target);
      }
      mss_message_t bad = msg; memset(bad.data, 'x', sizeof(seed_info_t));
      slave_sync_seed_handler(&bad, target);
      bad = msg; bad.data[0] = 0; slave_sync_seed_handler(&bad, target);
      write_file("empty", "", 0);
      int large = open("large", O_CREAT|O_WRONLY, 0600); CHECK(large>=0);
      CHECK(!ftruncate(large, MAX_FILE+1)); close(large);
      CHECK(!mkfifo("fifo", 0600));
      const char *paths[] = {"missing", ".", "empty", "large", "fifo"};
      for (unsigned i=0;i<sizeof(paths)/sizeof(*paths);++i) {
        bad = notification(paths[i]); slave_sync_seed_handler(&bad, target);
      }
      for (int fault=2;fault<=3;++fault) {
        read_fault=fault; slave_sync_seed_handler(&msg, target); CHECK(!read_fault);
      }
      stop_soon=1; slave_sync_seed_handler(&msg, target); stop_soon=0;
    } else {
      if (stopping) cleanup_script=(u8 *)"kill -INT $PPID";
      if (!strcmp(argv[3], "interrupted-read")) read_fault=1;
      if (dispatch) {
        CHECK(ring_buf_push_msg(client.ring_buf, (char *)&msg, message_real_length(&msg)) == IPC_OK);
        cmss_process_messages(target);
      } else slave_sync_seed_handler(&msg, target);
    }
    CHECK(corpus_read_or_sync == 1);
    CHECK(kl_messages == outer && messages_sent == 77);
    CHECK(response_buf == old_response && response_bytes == old_bytes);
    CHECK(!memcmp(response_buf, "old", 4) && response_buf_size == 3);
    CHECK(stage_cur == 7 && stage_max == 19);
    CHECK(M2_prev == NULL && M2_next == kl_end(outer));
    CHECK(fd_count() == descriptors);
    if (invalid || stopping) {
      CHECK(queued_imported == 0 && queued_paths == 0);
      if (stopping) { CHECK(stop_soon); cleanup_script=NULL; }
      puts("PASS: rejected/interrupted imports release resources and restore caller state");
    } else {
      CHECK(queued_imported == 1 && queued_paths == 1 && queued_discovered == 0);
      check_file((char *)queue_top->fname, sample, sizeof(sample)-1);
      check_wire();
      if (dispatch) {
        CHECK(ring_buf_push_msg(client.ring_buf, (char *)&msg, message_real_length(&msg)) == IPC_OK);
        cmss_process_messages(target);
      } else slave_sync_seed_handler(&msg, target);
      CHECK(queued_imported == 1 && queued_paths == 1);
      CHECK(fd_count() == descriptors);
      puts("PASS: import executes exact messages, restores context, and rejects duplicate coverage");
    }
  }
  delete_kl_messages(kl_messages); kl_messages = NULL;
  ck_free(response_buf); ck_free(response_bytes);
  destroy_queue();
  ipc_pending_clear(&client.pending);
  shared_data_dtor(2, client.shada); free(client.shada);
  fclose(stats_ctx.plot_file); close(dev_null_fd); close(out_dir_fd); close(dev_urandom_fd);
  free(server); alarm(0); return 0;
}
