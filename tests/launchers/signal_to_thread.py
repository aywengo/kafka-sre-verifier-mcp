"""Test launcher: the real transport, with its termination signal delivered to a NON-main thread.

Usage: ``signal_to_thread.py {stdio,http} {SIGTERM,SIGINT}``. A helper thread sends the signal to itself with
``pthread_kill``: the kernel hands it to that thread, as it may hand a process-directed signal to the SDK's
stdin reader thread. The server must still exit with code 0. Not a product entry point.

The signal is sent only once the transport is ready, never after a fixed delay from process start:

* ready = the process's disposition for that signal is no longer the default one: ``signal.getsignal`` returns
  a callable that is not ``signal.default_int_handler`` (SIGINT's initial, already callable, handler; SIG_DFL,
  SIG_IGN and None are not callable), so ``Verifier()`` has been built and the transport has installed its own
  handler. For ``stdio`` the launcher then also
  waits (at most ``LOOP_HANDLER_GRACE_SECONDS``) for the event loop's own handler to replace the module-level
  fallback handler; if only the fallback handler is ever present it delivers anyway, so a build without the
  loop-level handlers still hangs here and the test fails.
* after readiness the launcher waits ``MARGIN_SECONDS`` so the main thread is inside its serve loop.
* if readiness is not reached within ``READY_DEADLINE_SECONDS`` the process exits with ``NEVER_READY_EXIT``.
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ksre_verifier.core import Verifier  # noqa: E402
from ksre_verifier.http_loopback import serve_http  # noqa: E402
from ksre_verifier.logging_setup import silence_dependency_output  # noqa: E402
from ksre_verifier.mcp_stdio import serve_stdio  # noqa: E402

READY_DEADLINE_SECONDS = 30.0
LOOP_HANDLER_GRACE_SECONDS = 10.0
MARGIN_SECONDS = 1.0
POLL_SECONDS = 0.02
NEVER_READY_EXIT = 97


def _installed(number: int) -> bool:
    handler = signal.getsignal(number)
    return callable(handler) and handler is not signal.default_int_handler


def _loop_handler_installed(number: int) -> bool:
    handler = signal.getsignal(number)
    return callable(handler) and getattr(handler, "__module__", "").startswith("asyncio")


def _wait_until(predicate, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(POLL_SECONDS)
    return predicate()


def deliver(transport: str, number: int) -> None:
    if not _wait_until(lambda: _installed(number), READY_DEADLINE_SECONDS):
        os._exit(NEVER_READY_EXIT)
    if transport == "stdio":
        _wait_until(lambda: _loop_handler_installed(number), LOOP_HANDLER_GRACE_SECONDS)
    time.sleep(MARGIN_SECONDS)
    signal.pthread_kill(threading.get_ident(), number)


def main() -> int:
    transport, name = sys.argv[1], sys.argv[2]
    threading.Thread(target=deliver, args=(transport, getattr(signal, name)), daemon=True).start()
    silence_dependency_output()
    verifier = Verifier()
    if transport == "stdio":
        return serve_stdio(verifier)
    return serve_http(verifier, "127.0.0.1", 0)


if __name__ == "__main__":
    raise SystemExit(main())
