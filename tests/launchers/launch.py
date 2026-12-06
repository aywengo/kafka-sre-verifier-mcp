"""Test launcher: the real transports with a ``Verifier`` that has one injected evaluator.

Usage: ``launch.py {stdio,http} {slow,raise,escalate}``. Not a product entry point; it exists so the
tests can exercise fail-closed paths over the real ``serve_stdio`` / ``serve_http``.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fixture_support import MARKERS  # noqa: E402
from support_verifier import BROKER, ISR, action_result  # noqa: E402

from ksre_verifier.core import Verifier  # noqa: E402
from ksre_verifier.http_loopback import serve_http  # noqa: E402
from ksre_verifier.logging_setup import silence_dependency_output  # noqa: E402
from ksre_verifier.mcp_stdio import serve_stdio  # noqa: E402

DEADLINE_SECONDS = 0.25


def slow(*args, **kwargs):
    threading.Event().wait(30)  # abandoned by the deadline; the thread is a daemon


def raising(*args, **kwargs):
    raise RuntimeError(f"boom {MARKERS[0]} {MARKERS[0].lower()}")


def requires_approval(*args, **kwargs):
    return action_result("requires_approval", evidence_present=[BROKER, ISR])


EVALUATORS = {"slow": slow, "raise": raising, "escalate": requires_approval}


def main() -> int:
    transport, mode = sys.argv[1], sys.argv[2]
    silence_dependency_output()
    verifier = Verifier(deadline_seconds=DEADLINE_SECONDS, evaluate_action_preconditions=EVALUATORS[mode])
    if transport == "stdio":
        return serve_stdio(verifier)
    return serve_http(verifier, "127.0.0.1", 0)


if __name__ == "__main__":
    raise SystemExit(main())
