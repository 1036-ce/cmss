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

#include "stats.h"
#include "config.h"
#undef USE_COLOR
#include "alloc-inl.h"
#include "debug.h"
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
void fuzz_stats_write(fuzz_stats_ctx_t *ctx, const fuzz_stats_snapshot_t *s,
                      double bitmap_cvg, double stability, double eps) {

  struct rusage usage;

  u8 *fn = alloc_printf("%s/fuzzer_stats", s->out_dir);
  s32 fd;
  FILE *f;

  fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);

  if (fd < 0)
    PFATAL("Unable to create '%s'", fn);

  ck_free(fn);

  f = fdopen(fd, "w");

  if (!f)
    PFATAL("fdopen() failed");

  /* Keep last values in case we're called from another context
     where exec/sec stats and such are not readily available. */

  if (!bitmap_cvg && !stability && !eps) {
    bitmap_cvg = ctx->last_bcvg;
    stability = ctx->last_stab;
    eps = ctx->last_eps;
  } else {
    ctx->last_bcvg = bitmap_cvg;
    ctx->last_stab = stability;
    ctx->last_eps = eps;
  }

  fprintf(f,
          "start_time        : %llu\n"
          "last_update       : %llu\n"
          "fuzzer_pid        : %u\n"
          "cycles_done       : %llu\n"
          "execs_done        : %llu\n"
          "execs_per_sec     : %0.02f\n"
          "paths_total       : %u\n"
          "paths_favored     : %u\n"
          "paths_found       : %u\n"
          "paths_imported    : %u\n"
          "max_depth         : %u\n"
          "cur_path          : %u\n" /* Must match find_start_position() */
          "pending_favs      : %u\n"
          "pending_total     : %u\n"
          "variable_paths    : %u\n"
          "stability         : %0.02f%%\n"
          "bitmap_cvg        : %0.02f%%\n"
          "unique_crashes    : %llu\n"
          "unique_hangs      : %llu\n"
          "last_path         : %llu\n"
          "last_crash        : %llu\n"
          "last_hang         : %llu\n"
          "execs_since_crash : %llu\n"
          "exec_timeout      : %u\n" /* Must match find_timeout() */
          "afl_banner        : %s\n"
          "afl_version       : " VERSION "\n"
          "target_mode       : %s%s%s%s%s%s%s\n"
          "command_line      : %s\n"
          "slowest_exec_ms   : %llu\n",
          s->start_time / 1000, s->now_ms / 1000, getpid(),
          s->queue_cycle ? (s->queue_cycle - 1) : 0, s->total_execs, eps,
          s->queued_paths, s->queued_favored, s->queued_discovered,
          s->queued_imported, s->max_depth, s->current_entry,
          s->pending_favored, s->pending_not_fuzzed, s->queued_variable,
          stability, bitmap_cvg, s->unique_crashes, s->unique_hangs,
          s->last_path_time / 1000, s->last_crash_time / 1000,
          s->last_hang_time / 1000, s->total_execs - s->last_crash_execs,
          s->exec_tmout, s->use_banner, s->qemu_mode ? "qemu " : "",
          s->dumb_mode ? " dumb " : "", s->no_forkserver ? "no_forksrv " : "",
          s->crash_mode ? "crash " : "",
          s->persistent_mode ? "persistent " : "",
          s->deferred_mode ? "deferred " : "",
          (s->qemu_mode || s->dumb_mode || s->no_forkserver || s->crash_mode ||
           s->persistent_mode || s->deferred_mode)
              ? ""
              : "default",
          s->orig_cmdline, s->slowest_exec_ms);
  /* ignore errors */

  /* Get rss value from the children
     We must have killed the forkserver process and called waitpid
     before calling getrusage */
  if (getrusage(RUSAGE_CHILDREN, &usage)) {
    WARNF("getrusage failed");
  } else if (usage.ru_maxrss == 0) {
    fprintf(f, "peak_rss_mb       : not available while afl is running\n");
  } else {
#ifdef __APPLE__
    fprintf(f, "peak_rss_mb       : %zu\n", usage.ru_maxrss >> 20);
#else
    fprintf(f, "peak_rss_mb       : %zu\n", usage.ru_maxrss >> 10);
#endif /* ^__APPLE__ */
  }

  fclose(f);
}

/* Update the plot file if there is a reason to. */

void fuzz_stats_plot(fuzz_stats_ctx_t *ctx, const fuzz_stats_snapshot_t *s,
                     double bitmap_cvg, double eps) {

  if (ctx->prev_qp == s->queued_paths && ctx->prev_pf == s->pending_favored &&
      ctx->prev_pnf == s->pending_not_fuzzed &&
      ctx->prev_ce == s->current_entry && ctx->prev_qc == s->queue_cycle &&
      ctx->prev_uc == s->unique_crashes && ctx->prev_uh == s->unique_hangs &&
      ctx->prev_md == s->max_depth)
    return;

  ctx->prev_qp = s->queued_paths;
  ctx->prev_pf = s->pending_favored;
  ctx->prev_pnf = s->pending_not_fuzzed;
  ctx->prev_ce = s->current_entry;
  ctx->prev_qc = s->queue_cycle;
  ctx->prev_uc = s->unique_crashes;
  ctx->prev_uh = s->unique_hangs;
  ctx->prev_md = s->max_depth;

  /* Fields in the file:

     unix_time, cycles_done, cur_path, paths_total, paths_not_fuzzed,
     favored_not_fuzzed, s->unique_crashes, s->unique_hangs, s->max_depth,
     execs_per_sec */

  fprintf(ctx->plot_file,
          "%llu, %llu, %u, %u, %u, %u, %0.02f%%, %llu, %llu, %u, %0.02f\n",
          s->now_ms / 1000, s->queue_cycle - 1, s->current_entry,
          s->queued_paths, s->pending_not_fuzzed, s->pending_favored,
          bitmap_cvg, s->unique_crashes, s->unique_hangs, s->max_depth,
          eps); /* ignore errors */

  fflush(ctx->plot_file);
}

/* A helper function for maybe_delete_out_dir(), deleting all prefixed
   files in a directory. */

/* Tick frequency intentionally matches the former background maintenance rate.
 */
unsigned fuzz_stats_tick(fuzz_stats_ctx_t *ctx, u64 now, u64 execs) {
  if (ctx->last_ms && now - ctx->last_ms < 200)
    return 0;
  double rate = ctx->last_execs
                    ? (double)(execs - ctx->last_execs) * 1000 /
                          (now - ctx->last_ms ? now - ctx->last_ms : 1)
                    : (double)execs * 1000 /
                          (now - ctx->started_ms ? now - ctx->started_ms : 1);
  if (!ctx->last_ms || rate * 5 < ctx->avg_exec || rate / 5 > ctx->avg_exec)
    ctx->avg_exec = rate;
  ctx->avg_exec =
      ctx->avg_exec * (1.0 - 1.0 / AVG_SMOOTHING) + rate / AVG_SMOOTHING;
  ctx->last_ms = now;
  ctx->last_execs = execs;
  unsigned flags = 1;
  if (now - ctx->last_stats_ms > STATS_UPDATE_SEC * 1000) {
    ctx->last_stats_ms = now;
    flags |= 2;
  }
  if (now - ctx->last_plot_ms > PLOT_UPDATE_SEC * 1000) {
    ctx->last_plot_ms = now;
    flags |= 4;
  }
  return flags;
}
void fuzz_stats_close(fuzz_stats_ctx_t *ctx) {
  if (ctx->plot_file) {
    fclose(ctx->plot_file);
    ctx->plot_file = NULL;
  }
}
void fuzz_stats_init(fuzz_stats_ctx_t *ctx) { memset(ctx, 0, sizeof(*ctx)); }
