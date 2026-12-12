"""Configuration and ordinary process checks; no SIP server, client or AFL."""

import getopt
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from bench.common import config
from bench.tests.profuzzbench_reference import REFERENCE


class KamailioConfigTests(unittest.TestCase):
    def test_socket_readiness_replaces_fixed_delay_and_preserves_endpoint(self):
        expected = REFERENCE["targets"]["kamailio"]["fuzz"]
        options, unused = getopt.getopt(config.load("kamailio")["bench"]["afl_fuzz_args"], "i:N:P:l:D:t:m:")
        selected = dict(options)
        for option in ("-t", "-l"):
            self.assertEqual(selected[option], expected[option])
        self.assertNotIn("-D", selected)
        self.assertEqual(config.load("kamailio")["bench"]["env"]["CMSS_TARGET_READY"], "socket")
        corpus = (config.ROOT / "bench/kamailio/corpus/sip-1.raw").read_bytes()
        via = re.search(rb'Via: SIP/2.0/UDP 127\.0\.0\.1:([0-9]+)', corpus)
        self.assertEqual(selected["-l"], via[1].decode())


@unittest.skipUnless(shutil.which("gcc-13"), "gcc-13 is required for the process fixture")
class KamailioCalleeTests(unittest.TestCase):
    def test_expected_shutdown_and_unexpected_exit_are_distinguished(self):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "callee-stop"
            subprocess.run(["gcc-13", "-pthread", "-Wl,--wrap=open",
                            str(config.ROOT / "bench/tests/fixtures/callee_stop.c"), "-o", str(executable)],
                           check=True, capture_output=True)
            for mode, expected in (([], 0), (["unexpected"], 125)):
                with self.subTest(mode=mode):
                    result = subprocess.run([str(executable), *mode], capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
