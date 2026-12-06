"""Test launcher: the real transport, with its termination signal delivered to a NON-main thread.

Usage: ``signal_to_thread.py {stdio,http} {SIGTERM,SIGINT}``. A helper thread, a moment after start, sends
the signal to itself with ``pthread_kill``: the kernel hands it to that thread, as it may hand a
process-directed signal to the SDK's stdin reader thread. The server must still exit with code 0.
Not a product entry point.
"""

from __future__ import annotations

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

DELAY_SECONDS = 0.7  # after the transport is serving


def deliver(number: int) -> None:
    time.sleep(DELAY_SECONDS)
    signal.pthread_kill(threading.get_ident(), number)


def main() -> int:
    transport, name = sys.argv[1], sys.argv[2]
    threading.Thread(target=deliver, args=(getattr(signal, name),), daemon=True).start()
    silence_dependency_output()
    verifier = Verifier()
    if transport == "stdio":
        return serve_stdio(verifier)
    return serve_http(verifier, "127.0.0.1", 0)


if __name__ == "__main__":
    raise SystemExit(main())
