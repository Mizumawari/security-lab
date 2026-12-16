"""Defensive Lab 05: one deadline for an external command's output *and* its exit.

Calling `proc.wait(timeout=...)` after reading stdout does not bound the read:
a child that stops writing without closing stdout blocks `read()` forever. A
helper process that inherits stdout keeps the pipe open even after the parent
exits. This example reads with `selectors` against a single monotonic
deadline, caps the output size, and kills the whole process group on timeout,
oversize output or cancellation. POSIX only. Standard library only; the tests
use short synthetic Python children and no network.
"""

from __future__ import annotations

import math
import os
import selectors
import signal
import subprocess
import time
from contextlib import suppress


class OutputTooLarge(RuntimeError):
    pass


def run_bounded(cmd: list[str], timeout: float, max_bytes: int = 1 << 20) -> bytes:
    """Return stdout of `cmd` if it exits 0 within `timeout` seconds overall.

    Raises subprocess.TimeoutExpired, OutputTooLarge or CalledProcessError. In
    every failure path the child's process group is killed and reaped.
    """
    if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
        raise ValueError("cmd must be a non-empty list of strings (no shell)")
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be finite and positive")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive int")

    deadline = time.monotonic() + timeout

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return left

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                            bufsize=0, start_new_session=True)
    out = bytearray()
    try:
        with selectors.DefaultSelector() as sel:
            fd = proc.stdout.fileno()
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ)
            while True:
                if not sel.select(remaining()):
                    raise subprocess.TimeoutExpired(cmd, timeout)
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:  # EOF: every writer closed stdout
                    break
                out += chunk
                if len(out) > max_bytes:
                    raise OutputTooLarge(f"output exceeded {max_bytes} bytes")
        status = proc.wait(timeout=remaining())
    except BaseException:
        # Timeouts, oversize output, I/O errors and KeyboardInterrupt alike.
        # The child runs in its own session, so this never signals our group.
        if proc.returncode is None or _group_alive(proc.pid):
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        raise
    finally:
        proc.stdout.close()
    if status != 0:
        raise subprocess.CalledProcessError(status, cmd)
    return bytes(out)


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    return True


if __name__ == "__main__":
    import sys
    print(run_bounded([sys.executable, "-c", "print('ok')"], timeout=5).decode().strip())
