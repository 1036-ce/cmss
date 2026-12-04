#include "fuzz/internal.h"
#include <assert.h>

static void test_stats(const char *base) {
  char path[1024];
  snprintf(path, sizeof(path), "%s/stats-XXXXXX", base);
  assert(mkdtemp(path));
  fuzz_stats_ctx_t a, b;
  fuzz_stats_init(&a);
  fuzz_stats_init(&b);
  a.started_ms = 1000;
  assert(fuzz_stats_tick(&a, 2000, 10) == 1);
  assert(a.avg_exec == 10);
  assert(!fuzz_stats_tick(&a, 2100, 11));
  assert(b.last_ms == 0);
  assert((fuzz_stats_tick(&a, 62001, 20) & 6) == 6);
  fuzz_stats_snapshot_t s = {0};
  s.out_dir = (u8*)path;
  s.use_banner = (u8*)"module-test";
  s.orig_cmdline = (u8*)"module-test";
  s.total_execs = 42;
  s.queue_cycle = 1;
  s.now_ms = 62001;
  fuzz_stats_write(&a, &s, 25, 90, 10);
  fuzz_stats_write(&a, &s, 0, 0, 0);
  assert(a.last_bcvg == 25 && b.last_bcvg == 0);
  char filename[1100], content[4096] = {0};
  snprintf(filename,sizeof(filename),"%s/fuzzer_stats",path);
  FILE *fp = fopen(filename,"r");
  assert(fp);
  assert(fread(content,1,sizeof(content)-1,fp)>0);
  fclose(fp);
  assert(strstr(content,"execs_done        : 42"));
  assert(strstr(content,"bitmap_cvg        : 25.00%"));
  assert(!strchr(content,27));
  a.plot_file = tmpfile();
  assert(a.plot_file);
  s.queued_paths = 1;
  fuzz_stats_plot(&a,&s,25,10);
  assert(ftell(a.plot_file)>0);
  fuzz_stats_close(&a);
  fuzz_stats_close(&a);
  assert(!a.plot_file);
}

static void test_maintenance(void) {
  fuzz_stats_init(&stats_ctx);
  start_time = get_cur_time() - 600001;
  /* Avoid file flushes; only exercise maintenance decisions here. */
  stats_ctx.last_stats_ms = stats_ctx.last_plot_ms = get_cur_time();
  cycles_wo_finds = 101;
  pending_not_fuzzed = 0;
  setenv("AFL_EXIT_WHEN_DONE","1",1);
  show_stats();
  assert(run_over10m && stop_soon == 2 && stats_update_freq >= 1);
  unsetenv("AFL_EXIT_WHEN_DONE");
  stop_soon = 0;
  total_crashes = 1;
  setenv("AFL_BENCH_UNTIL_CRASH","1",1);
  stats_ctx.last_ms = 0;
  show_stats();
  assert(stop_soon == 2);
  unsetenv("AFL_BENCH_UNTIL_CRASH");
}

static void test_clients(void) {
  shared_data_t *a = calloc(1,sizeof(*a)), *b = calloc(1,sizeof(*b));
  assert(a && b);
  shared_data_init(1,a);
  shared_data_init(1,b);
  cmss_client_t ca = {.sid=0,.shada=a,.msg_que=&a->msg_que,.ring_buf=&a->ring_bufs[0],.cvg_map=&a->cvg_map};
  cmss_client_t cb = {.sid=0,.shada=b,.msg_que=&b->msg_que,.ring_buf=&b->ring_bufs[0],.cvg_map=&b->cvg_map};
  seed_info_t seed = {0};
  strcpy(seed.seed_file_name,"test-seed");
  assert(cmss_client_send_seed(&ca,&seed) == IPC_OK);
  mss_message_t msg;
  int len;
  assert(msg_queue_try_get_msg(&a->msg_que,(char*)&msg,sizeof(msg),&len) == IPC_OK);
  assert(msg.cmd==SYNC_SEED);
  assert(msg_queue_try_get_msg(&b->msg_que,(char*)&msg,sizeof(msg),&len) == IPC_EMPTY);
  assert(cmss_client_try_fetch(&cb,&msg) == IPC_EMPTY);
  uint8_t bits[CVG_MAP_SIZE];
  memset(bits,255,sizeof(bits));bits[0]=254;
  assert(cmss_client_update_coverage(&ca,bits));
  assert(cvg_map_get(cb.cvg_map,0)==255);
  ipc_pending_clear(&ca.pending); ipc_pending_clear(&cb.pending);
  shared_data_dtor(1,a);shared_data_dtor(1,b);
  free(a);free(b);
}

static void test_stop_during_cleanup(void) {
  setup_signal_handlers();
  stop_soon = child_timed_out = 0;
  child_pid = forksrv_pid = 0;
  /* Deliver the only stop signal while the fuzzer waits for its cleanup.
     system() loses it; the interruptible runner must return promptly. */
  cleanup_script = (u8 *)"kill -INT $PPID; sleep 30";
  u64 started = get_cur_time();
  alarm(3);
  run_cleanup_script();
  alarm(0);
  assert(stop_soon == 1);
  assert(get_cur_time() - started < 1000);
  /* The request timeout must also interrupt a blocked cleanup. */
  stop_soon = child_timed_out = 0;
  cleanup_script = (u8 *)"sleep 30";
  child_pid = fork();
  assert(child_pid >= 0);
  if (!child_pid) { pause(); _exit(0); }
  alarm(1);
  started = get_cur_time();
  run_cleanup_script();
  alarm(0);
  assert(waitpid(child_pid, NULL, 0) == child_pid);
  child_pid = 0;
  cleanup_script = NULL;
  assert(child_timed_out && get_cur_time() - started < 2000);
  stop_soon = child_timed_out = 0;
}

int main(int argc,char **argv) {
  assert(argc==2);
  test_stats(argv[1]);
  test_maintenance();
  test_clients();
  test_stop_during_cleanup();
  puts("Fuzzer module tests passed");
  return 0;
}
