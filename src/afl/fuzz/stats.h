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

#pragma once
#include "types.h"
#include <stdio.h>
typedef struct {
  u64 now_ms;
  u8 *out_dir;
  u8 *use_banner;
  u8 *orig_cmdline;
  u32 exec_tmout;
  u8 dumb_mode;
  u8 no_forkserver;
  u8 crash_mode;
  u8 qemu_mode;
  u8 persistent_mode;
  u8 deferred_mode;
  u32 queued_paths;
  u32 queued_variable;
  u32 queued_discovered;
  u32 queued_imported;
  u32 queued_favored;
  u32 pending_not_fuzzed;
  u32 pending_favored;
  u32 max_depth;
  u32 current_entry;
  u64 unique_crashes;
  u64 unique_hangs;
  u64 total_execs;
  u64 slowest_exec_ms;
  u64 start_time;
  u64 last_path_time;
  u64 last_crash_time;
  u64 last_hang_time;
  u64 last_crash_execs;
  u64 queue_cycle;
} fuzz_stats_snapshot_t;
typedef struct {
  FILE *plot_file;
  double last_bcvg, last_stab, last_eps, avg_exec;
  u64 last_stats_ms, last_plot_ms, last_ms, last_execs, started_ms;
  u32 prev_qp, prev_pf, prev_pnf, prev_ce, prev_md;
  u64 prev_qc, prev_uc, prev_uh;
} fuzz_stats_ctx_t;

void fuzz_stats_write(fuzz_stats_ctx_t *, const fuzz_stats_snapshot_t *, double,
                      double, double);
void fuzz_stats_plot(fuzz_stats_ctx_t *, const fuzz_stats_snapshot_t *, double,
                     double);
unsigned fuzz_stats_tick(fuzz_stats_ctx_t *, u64 now, u64 execs);
void fuzz_stats_close(fuzz_stats_ctx_t *);
void fuzz_stats_init(fuzz_stats_ctx_t *);
