"""Reset locking and native parent-death protection, without starting a target."""

import fcntl
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from bench.common.config import ROOT


class ResetTests(unittest.TestCase):
    def test_reset_waits_for_the_state_lock_across_processes(self):
        script = ("import sys; from pathlib import Path; from bench.common import adapter; "
                  "adapter.STATE=Path(sys.argv[1]); print('ready',flush=True); "
                  "[adapter.reset('bftpd') for _ in range(10)]")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "adapter.json").write_text(json.dumps({"target": "bftpd"}))
            with (root / ".reset.lock").open("a+b") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                workers = [subprocess.Popen([sys.executable, "-c", script, str(root)], cwd=ROOT,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                           for _ in range(2)]
                try:
                    for worker in workers:
                        self.assertEqual(worker.stdout.readline().strip(), "ready")
                        with self.assertRaises(subprocess.TimeoutExpired):
                            worker.wait(timeout=.1)
                    self.assertFalse((root / "ftpshare").exists())
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    for worker in workers:
                        _, errors = worker.communicate(timeout=5)
                        self.assertEqual(worker.returncode, 0, errors)
                finally:
                    for worker in workers:
                        if worker.poll() is None:
                            worker.kill()
                        worker.communicate(timeout=5)
            self.assertTrue((root / "ftpshare").is_dir())

    @unittest.skipUnless(shutil.which("gcc-13"), "gcc-13 required")
    def test_native_reset_child_exits_when_its_parent_dies(self):
        fixture = r"""
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
static int notice[2];
int __wrap_main(int, char **, char **);
int __real_main(int argc, char **argv, char **envp) { return 0; }
int __wrap_execl(const char *file, const char *arg, ...) {
  pid_t me = getpid();
  if (write(notice[1], &me, sizeof(me)) != sizeof(me)) _exit(90);
  for (;;) pause();
}
int main(int argc, char **argv, char **envp) {
  if (prctl(PR_SET_CHILD_SUBREAPER, 1) || pipe(notice)) return 91;
  setenv("CMSS_BENCH_TARGET", "bftpd", 1);
  pid_t parent = fork();
  if (!parent) {
    close(notice[0]);
    _exit(__wrap_main(argc, argv, envp));
  }
  if (parent < 0) return 92;
  close(notice[1]);
  pid_t child = -1;
  if (read(notice[0], &child, sizeof(child)) != sizeof(child) || child <= 1) {
    kill(parent, SIGKILL); waitpid(parent, 0, 0); return 93;
  }
  kill(parent, SIGKILL);
  waitpid(parent, 0, 0);
  int status = 0;
  for (int i = 0; i < 100; ++i) {
    pid_t done = waitpid(child, &status, WNOHANG);
    if (done == child) return WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM ? 0 : 94;
    usleep(10000);
  }
  kill(child, SIGKILL); waitpid(child, 0, 0);
  return 95;
}
"""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, executable = root / "reset.c", root / "reset"
            source.write_text(fixture)
            subprocess.run(["gcc-13", "-pthread", "-Wl,--wrap=execl", str(source),
                            str(ROOT / "bench/common/target_runtime.c"), "-o", str(executable)],
                           check=True, capture_output=True, timeout=30)
            result = subprocess.run([str(executable)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
