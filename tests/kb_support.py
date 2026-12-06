"""Helpers for the knowledge-base tests: a hard timeout and (below) a deterministic bundle builder."""

from __future__ import annotations

import signal
from contextlib import contextmanager
from typing import Iterator


@contextmanager
def hard_timeout(seconds: float = 20.0) -> Iterator[None]:
    """Fail the test with ``TimeoutError`` instead of hanging when the body blocks (a FIFO open, for example).

    A blocked system call is interrupted by the timer signal, and the handler raises in the main thread.
    """

    def on_alarm(signum, frame):  # noqa: ARG001
        raise TimeoutError("the operation did not return in time")

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
