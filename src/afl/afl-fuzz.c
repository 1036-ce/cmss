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

#include "fuzz/internal.h"
#ifndef AFL_LIB
int main(int argc, char** argv) {

  u64 prev_queued = 0;
  u32 sync_interval_cnt = 0, seek_to;
  u8  *extras_dir = 0;
  u8  exit_1 = !!getenv("AFL_BENCH_JUST_ONE");
  //char** use_argv;

  struct timeval tv;
  struct timezone tz;

  SAYF("" "afl-fuzz " "" VERSION "" " by <lcamtuf@google.com>\n");

  doc_path = access(DOC_PATH, F_OK) ? "docs" : DOC_PATH;

  gettimeofday(&tv, &tz);
  srandom(tv.tv_sec ^ tv.tv_usec ^ getpid());

  fuzz_stats_init(&stats_ctx);
  slave_init();
  args_setup();
  /* exit(1); */


  fuzz_parse_options(argc,argv,&extras_dir);

  setup_signal_handlers();
  check_asan_opts();

  if (sync_id) fix_up_sync();

  if (!strcmp(in_dir, out_dir))
    FATAL("Input and output directories can't be the same");

  if (dumb_mode) {

    if (crash_mode) FATAL("-C and -n are mutually exclusive");
    if (qemu_mode)  FATAL("-Q and -n are mutually exclusive");

  }

  if (getenv("AFL_NO_FORKSRV"))    no_forkserver    = 1;
  if (getenv("AFL_NO_ARITH"))      no_arith         = 1;
  if (getenv("AFL_SHUFFLE_QUEUE")) shuffle_queue    = 1;
  if (getenv("AFL_FAST_CAL"))      fast_cal         = 1;

  if (getenv("AFL_HANG_TMOUT")) {
    hang_tmout = atoi(getenv("AFL_HANG_TMOUT"));
    if (!hang_tmout) FATAL("Invalid value of AFL_HANG_TMOUT");
  }

  if (dumb_mode == 2 && no_forkserver)
    FATAL("AFL_DUMB_FORKSRV and AFL_NO_FORKSRV are mutually exclusive");

  if (getenv("AFL_PRELOAD")) {
    setenv("LD_PRELOAD", getenv("AFL_PRELOAD"), 1);
    setenv("DYLD_INSERT_LIBRARIES", getenv("AFL_PRELOAD"), 1);
  }

  if (getenv("AFL_LD_PRELOAD"))
    FATAL("Use AFL_PRELOAD instead of AFL_LD_PRELOAD");

  save_cmdline(argc, argv);

  fix_up_banner(argv[optind]);



  get_core_count();

#ifdef HAVE_AFFINITY
  bind_to_free_cpu();
#endif /* HAVE_AFFINITY */

  check_crash_handling();
  check_cpu_governor();

  setup_post();
  setup_shm();
  init_count_class16();

  setup_ipsm();

  setup_dirs_fds();
  read_testcases();
  load_auto();

  pivot_inputs();

  if (extras_dir) load_extras(extras_dir);

  if (!timeout_given) find_timeout();

  detect_file_args(argv + optind + 1);

  if (!out_file) setup_stdio_file();

  check_binary(argv[optind]);

  start_time = get_cur_time();

  if (qemu_mode)
    use_argv = get_qemu_argv(argv[0], argv + optind, argc - optind);
  else
    use_argv = argv + optind;

  /* A stop received during setup must not start a new execution chain. */
  if (stop_soon) goto stop_fuzzing;

  perform_dry_run(use_argv);

  if (stop_soon) goto stop_fuzzing;

  cull_queue();

  show_init_stats();

  seek_to = find_start_position();

  write_stats_file(0, 0, 0);
  save_auto();

  if (stop_soon) goto stop_fuzzing;

  /* Woop woop woop */


  if (state_aware_mode) {

    if (state_ids_count == 0) {
      PFATAL("No server states have been detected. Server responses are likely empty!");
    }

    log_info("slave %d into fuzzing loop...", client.sid);
    while (1) {
      mss_message_t receive_msg;
      if (cmss_client_try_fetch(&client, &receive_msg)) {
        switch (receive_msg.cmd) {
        case SEED_ENSURE: {
          log_info("slave %d receive SEED_ENSURE from master",
                   client.sid);
          break;
        }
        case SYNC_SEED: {
          log_info("slave %d receive SYNC_SEED from master", client.sid);
          break;
        }
        default: {
          log_warn("slave %d receive wrong cmd from master",
                   client.sid);
          break;
        }
			  }
      }
      else {
        log_info("slave %d no msg", client.sid);
      }

      u8 skipped_fuzz;

      struct queue_entry *selected_seed = NULL;
      while(!selected_seed || selected_seed->region_count == 0) {
        // state selection
        target_state_id = choose_target_state(state_selection_algo);

        /* Update favorites based on the selected state */
        cull_queue();

        /* Update number of times a state has been selected for targeted fuzzing */
        khint_t k = kh_get(hms, khms_states, target_state_id);
        if (k != kh_end(khms_states)) {
          kh_val(khms_states, k)->selected_times++;
        }

        // seed selection
        selected_seed = choose_seed(target_state_id, seed_selection_algo);
      }

      /* Seek to the selected seed */
      if (selected_seed) {
        if (!queue_cur) {
            current_entry     = 0;
            cur_skipped_paths = 0;
            queue_cur         = queue;
            queue_cycle++;
        }
        while (queue_cur != selected_seed) {
          queue_cur = queue_cur->next;
          current_entry++;
          if (!queue_cur) {
            current_entry     = 0;
            cur_skipped_paths = 0;
            queue_cur         = queue;
            queue_cycle++;
          }
        }
      }

      log_info("fuzz_one start");
      skipped_fuzz = fuzz_one(use_argv);
      log_info("fuzz_one done");

      if (!stop_soon && sync_id && !skipped_fuzz) {

        if (!(sync_interval_cnt++ % SYNC_INTERVAL))
          sync_fuzzers(use_argv);

      }

      if (!stop_soon && exit_1) stop_soon = 2;

      if (stop_soon) break;
    }

  } else {
    log_info("slave %d run in dump mode", client.sid);
    while (1) {

      u8 skipped_fuzz;

      cull_queue();

      if (!queue_cur) {

        queue_cycle++;
        current_entry     = 0;
        cur_skipped_paths = 0;
        queue_cur         = queue;

        while (seek_to) {
          current_entry++;
          seek_to--;
          queue_cur = queue_cur->next;
        }

        show_stats();

        if (1) {
          ACTF("Entering queue cycle %llu.", queue_cycle);
          fflush(stdout);
        }

        /* If we had a full queue cycle with no new finds, try
           recombination strategies next. */

        if (queued_paths == prev_queued) {

          if (use_splicing) cycles_wo_finds++; else use_splicing = 1;

        } else cycles_wo_finds = 0;

        prev_queued = queued_paths;

        if (sync_id && queue_cycle == 1 && getenv("AFL_IMPORT_FIRST"))
          sync_fuzzers(use_argv);

      }

      skipped_fuzz = fuzz_one(use_argv);

      if (!stop_soon && sync_id && !skipped_fuzz) {

        if (!(sync_interval_cnt++ % SYNC_INTERVAL))
          sync_fuzzers(use_argv);

      }

      if (!stop_soon && exit_1) stop_soon = 2;

      if (stop_soon) break;

      queue_cur = queue_cur->next;
      current_entry++;

    }
  }

stop_fuzzing:

  if (queue_cur) show_stats();

  /* The handler may have run before these processes existed. Always stop the
     current execution chain before waiting, regardless of the stop source. */
  if (child_pid > 0) kill(child_pid, SIGKILL);
  if (forksrv_pid > 0) kill(forksrv_pid, SIGKILL);
  /* Now that we've killed the forkserver, we wait for it to be able to get rusage stats. */
  if (forksrv_pid > 0) {
    pid_t waited;
    do { waited = waitpid(forksrv_pid, NULL, 0); }
    while (waited < 0 && errno == EINTR);
    if (waited <= 0) WARNF("error waitpid\n");
  }

  /* A normal stop during calibration needs the same final snapshot and
     publication as a stop from either fuzzing loop. */
  bitmap_changed = 1;
  write_bitmap();
  cmss_client_finalize_coverage(&client, virgin_bits);
  write_stats_file(0, 0, 0);
  save_auto();

  SAYF("" "" "\n\n+++ Testing aborted %s +++\n" "",
       stop_soon == 2 ? "programmatically" : "by user");

  /* Running for more than 30 minutes but still doing first cycle? */

  if (queue_cycle == 1 && get_cur_time() - start_time > 30 * 60 * 1000) {

    SAYF("\n" "" "[!] " ""
           "Stopped during the first cycle, results may be incomplete.\n"
           "    (For info on resuming, see %s/README.)\n", doc_path);

  }

  fuzz_stats_close(&stats_ctx);
  destroy_queue();
  destroy_extras();
  ck_free(target_path);
  ck_free(sync_id);

  destroy_ipsm();

  fuzz_alloc_report();

  OKF("We're done here. Have a nice day!\n");

  exit(0);

}
#endif
