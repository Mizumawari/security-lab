import os
import subprocess
import sys
import tempfile
import time
import unittest

from bounded_subprocess import OutputTooLarge, run_bounded

PY = sys.executable


def child(code: str) -> list[str]:
    return [PY, "-c", code]


@unittest.skipUnless(os.name == "posix", "process groups are POSIX-only")
class BoundedSubprocess(unittest.TestCase):
    def test_normal_output(self):
        self.assertEqual(run_bounded(child("print('hello')"), timeout=5), b"hello\n")

    def test_nonzero_exit_is_an_error(self):
        with self.assertRaises(subprocess.CalledProcessError):
            run_bounded(child("import sys; sys.exit(3)"), timeout=5)

    def test_silent_child_times_out_quickly(self):
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded(child("import time; time.sleep(60)"), timeout=0.5)
        self.assertLess(time.monotonic() - t0, 3)

    def test_trickling_output_does_not_reset_the_deadline(self):
        code = "import sys,time\nwhile True:\n sys.stdout.write('x'); sys.stdout.flush(); time.sleep(0.05)"
        t0 = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_bounded(child(code), timeout=0.6)
        self.assertLess(time.monotonic() - t0, 3)

    def test_helper_holding_stdout_is_killed_with_the_group(self):
        # The parent exits at once, but a helper inherits stdout and keeps it open.
        with tempfile.TemporaryDirectory() as d:
            pidfile = os.path.join(d, "helper.pid")
            code = ("import subprocess,sys\n"
                    "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])\n"
                    f"open({pidfile!r},'w').write(str(p.pid))\n")
            with self.assertRaises(subprocess.TimeoutExpired):
                run_bounded(child(code), timeout=0.8)
            helper = int(open(pidfile).read())
            for _ in range(50):
                try:
                    os.kill(helper, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                self.fail("helper process survived the timeout")

    def test_oversized_output_is_rejected(self):
        with self.assertRaises(OutputTooLarge):
            run_bounded(child("import sys; sys.stdout.write('a'*5000)"), timeout=5, max_bytes=1000)

    def test_rejects_shell_strings_and_bad_limits(self):
        for bad in ("echo hi", [], ["ok", 1]):
            with self.assertRaises(ValueError):
                run_bounded(bad, timeout=1)
        for t in (0, -1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                run_bounded(child("pass"), timeout=t)


if __name__ == "__main__":
    unittest.main()
