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
static fuzz_stats_snapshot_t capture_stats(void) {
  fuzz_stats_snapshot_t s = {0};
  s.now_ms = get_cur_time();
  s.out_dir = out_dir;
  s.use_banner = use_banner;
  s.orig_cmdline = orig_cmdline;
  s.exec_tmout = exec_tmout;
  s.dumb_mode = dumb_mode;
  s.no_forkserver = no_forkserver;
  s.crash_mode = crash_mode;
  s.qemu_mode = qemu_mode;
  s.persistent_mode = persistent_mode;
  s.deferred_mode = deferred_mode;
  s.queued_paths = queued_paths;
  s.queued_variable = queued_variable;
  s.queued_discovered = queued_discovered;
  s.queued_imported = queued_imported;
  s.queued_favored = queued_favored;
  s.pending_not_fuzzed = pending_not_fuzzed;
  s.pending_favored = pending_favored;
  s.max_depth = max_depth;
  s.current_entry = current_entry;
  s.unique_crashes = unique_crashes;
  s.unique_hangs = unique_hangs;
  s.total_execs = total_execs;
  s.slowest_exec_ms = slowest_exec_ms;
  s.start_time = start_time;
  s.last_path_time = last_path_time;
  s.last_crash_time = last_crash_time;
  s.last_hang_time = last_hang_time;
  s.last_crash_execs = last_crash_execs;
  s.queue_cycle = queue_cycle;
  return s;
}
void write_stats_file(double coverage, double stability, double eps) {
  fuzz_stats_snapshot_t s = capture_stats();
  fuzz_stats_write(&stats_ctx, &s, coverage, stability, eps);
}
void show_stats(void) {
  fuzz_stats_snapshot_t s = capture_stats();
  stats_ctx.started_ms = start_time;
  unsigned actions = fuzz_stats_tick(&stats_ctx, s.now_ms, total_execs);
  if (!actions)
    return;
  if (s.now_ms - start_time > 600000)
    run_over10m = 1;
  stats_update_freq = stats_ctx.avg_exec / 50;
  if (!stats_update_freq)
    stats_update_freq = 1;
  u32 bytes = client.cvg_map ? cvg_map_count_non_255(client.cvg_map) : 0;
  double coverage = (double)bytes * 100 / MAP_SIZE;
  double stability = bytes ? 100 - (double)var_byte_count * 100 / bytes : 100;
  if (actions & 2) {
    fuzz_stats_write(&stats_ctx, &s, coverage, stability, stats_ctx.avg_exec);
    save_auto();
  }
  if (actions & 4)
    fuzz_stats_plot(&stats_ctx, &s, coverage, stats_ctx.avg_exec);
  if (!dumb_mode && cycles_wo_finds > 100 && !pending_not_fuzzed &&
      getenv("AFL_EXIT_WHEN_DONE"))
    stop_soon = 2;
  if (total_crashes && getenv("AFL_BENCH_UNTIL_CRASH"))
    stop_soon = 2;
}
