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
  u32 seek_to;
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
  cmss_adapter_init(getenv(CMSS_ADAPTER_ENV), (const char *)protocol_name, net_protocol);
  if (!cmss_client_register_endpoint(&client, net_protocol, (const char *)net_ip,
                                     (uint16_t)net_port, (uint16_t)local_port)) {
    FATAL("Endpoint registration conflict");
  }

  setup_signal_handlers();
  check_asan_opts();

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

  bool centralized = (client.shada && client.shada->payload_slot_size > 0);

  setup_dirs_fds();
  read_testcases();
  if (!centralized) {
    load_auto();
    pivot_inputs();
  }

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

  if (!centralized) {
    cull_queue();
    show_init_stats();
    seek_to = find_start_position();
    write_stats_file(0, 0, 0);
    save_auto();
  } else {
    write_stats_file(0, 0, 0);
  }

  if (stop_soon) goto stop_fuzzing;

  /* Woop woop woop */

  cmss_get_seed_req_t next_req;
  memset(&next_req, 0, sizeof(next_req));
  uint64_t local_stats_seq = 0;
  bool has_unflushed_stats = false;

  if (centralized) {
    log_info("slave %d into fuzzing loop...", client.sid);
    u32 consecutive_rejects = 0;
    while (!stop_soon) {
      cmss_seed_task_t task;
      ipc_status_t gst = cmss_client_get_seed(&client, &next_req, &task, &stop_soon);
      if (gst != IPC_OK) {
        stop_soon = 1;
        break;
      }
      memset(&next_req, 0, sizeof(next_req));
      has_unflushed_stats = false;

      queued_paths = task.hdr.global_pool_size;
      queue_cycle = task.hdr.global_queue_cycle;
      current_entry = task.hdr.seed_id;
      target_state_id = task.hdr.target_state_id;

      region_t *raw_regs = ck_alloc(task.hdr.region_count * sizeof(region_t));
      for (u32 ri = 0; ri < task.hdr.region_count; ++ri) {
        raw_regs[ri].start_byte = task.regions[ri].start_byte;
        raw_regs[ri].end_byte = task.regions[ri].end_byte;
        raw_regs[ri].state_sequence = NULL;
        raw_regs[ri].state_count = 0;
      }
      cmss_adapted_seed_t adapted;
      memset(&adapted, 0, sizeof(adapted));
      bool same_endpoint_passthrough =
          shared_data_all_same_endpoint(client.shada, net_protocol, (const char *)net_ip, (uint16_t)net_port) ||
          (cmss_adapter_mode != CMSS_ADAPTER_LIVE555_RTSP && task.hdr.origin_sid == client.sid);
      bool ok = false;
      char reject_reason[256] = {0};
      if (same_endpoint_passthrough) {
        adapted.bytes = ck_memdup(task.bytes, task.hdr.seed_len);
        adapted.len = task.hdr.seed_len;
        adapted.regions = raw_regs;
        adapted.region_count = task.hdr.region_count;
        adapted.rewrites = 0;
        adapted.source_endpoint_sid = task.hdr.origin_sid;
        raw_regs = NULL;
        ok = true;
      } else {
        const char *proto = protocol_name ? (const char *)protocol_name
                                          : (extract_requests == &extract_requests_rtsp ? "RTSP" : NULL);
        ok = cmss_adapt_seed_for_import(client.shada, client.sid, net_protocol,
                                        (const char *)net_ip, (uint16_t)net_port,
                                        task.bytes, task.hdr.seed_len,
                                        raw_regs, task.hdr.region_count,
                                        cmss_adapter_mode, proto,
                                        &adapted, reject_reason, sizeof(reject_reason));
        ck_free(raw_regs);
      }
      if (!ok) {
        cmss_client_record_reject(&client);
        log_warn("slave %d: reject seed_task seed_id=%u origin_sid=%d: %s",
                 client.sid, task.hdr.seed_id, task.hdr.origin_sid,
                 reject_reason[0] ? reject_reason : "unmigratable seed");
        memset(&next_req, 0, sizeof(next_req));
        next_req.prev_seed_id = task.hdr.seed_id;
        next_req.prev_target_state_id = task.hdr.target_state_id;
        next_req.prev_completed = 0;
        next_req.prev_has_seed = 0;
        cmss_seed_task_free(&task);
        if (++consecutive_rejects > 0) usleep(1000);
        continue;
      }
      consecutive_rejects = 0;
      if (adapted.rewrites > 0) {
        log_info("slave %d: adapted seed_task seed_id=%u from_sid=%d adapter=%s rewrites=%u endpoint=%s:%u",
                 client.sid, task.hdr.seed_id, task.hdr.origin_sid,
                 cmss_adapter_name(), adapted.rewrites,
                 net_ip ? (const char *)net_ip : "", net_port);
      }

      struct queue_entry ephemeral;
      memset(&ephemeral, 0, sizeof(ephemeral));
      ephemeral.len = adapted.len;
      ephemeral.depth = task.hdr.depth;
      ephemeral.exec_cksum = task.hdr.exec_cksum;
      ephemeral.regions = adapted.regions;
      ephemeral.region_count = adapted.region_count;
      bool granted_det = (task.hdr.flags & CMSS_TASK_FLAG_RUN_DET) != 0;
      ephemeral.passed_det = granted_det ? 0 : 1;

      active_task_bytes = adapted.bytes;
      active_task_len = adapted.len;
      active_task_m2_start = task.hdr.m2_start_region_id;
      active_task_m2_count = task.hdr.m2_region_count;
      active_task_perf_score = task.hdr.perf_score;
      active_task_mode = 1;
      queue_cur = &ephemeral;
      cmss_reset_local_state_fuzzs();

      log_info("fuzz_one start");
      u8 skipped_fuzz = fuzz_one(use_argv);
      log_info("fuzz_one done");
      (void)skipped_fuzz;

      queue_cur = NULL;
      active_task_bytes = NULL;
      active_task_len = 0;
      active_task_mode = 0;
      cmss_adapted_seed_free(&adapted);

      memset(&next_req, 0, sizeof(next_req));
      next_req.stats_seq = ++local_stats_seq;
      next_req.prev_seed_id = task.hdr.seed_id;
      next_req.prev_target_state_id = task.hdr.target_state_id;
      next_req.prev_completed = !stop_soon;
      next_req.prev_has_seed = 1;
      next_req.prev_det_completed = (!stop_soon && granted_det && ephemeral.passed_det) ? 1 : 0;
      cmss_export_local_state_fuzzs(&next_req);
      has_unflushed_stats = true;
      cmss_seed_task_free(&task);

      if (!stop_soon && exit_1) stop_soon = 2;
    }
  } else if (state_aware_mode) {

    if (state_ids_count == 0) {
      PFATAL("No server states have been detected. Server responses are likely empty!");
    }

    log_info("slave %d into fuzzing loop...", client.sid);
    while (1) {
      cmss_process_messages(use_argv);
      if (stop_soon) break;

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
      (void)skipped_fuzz;

      if (!stop_soon && exit_1) stop_soon = 2;

      if (stop_soon) break;
    }

  } else {
    log_info("slave %d run in dump mode", client.sid);
    while (1) {

      u8 skipped_fuzz;

      cmss_process_messages(use_argv);
      if (stop_soon) break;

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

      }

      skipped_fuzz = fuzz_one(use_argv);
      (void)skipped_fuzz;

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
  if (centralized && has_unflushed_stats && !client.failed && !shared_data_failed(client.shada)) {
    cmss_client_report_stats(&client, &next_req);
    has_unflushed_stats = false;
  }
  cmss_client_finish(&client);
  cmss_client_finalize_coverage(&client);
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

  destroy_ipsm();

  fuzz_alloc_report();

  OKF("We're done here. Have a nice day!\n");

  exit(client.failed || shared_data_failed(client.shada) ? 1 : 0);

}
#endif
