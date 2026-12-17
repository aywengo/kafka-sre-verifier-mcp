"""Test launcher: the real transports with a ``Verifier`` that has one injected evaluator.

Usage: ``launch.py {stdio,http} {slow,raise,escalate,approval-unmet}``. The two approval modes also inject an
ownership resolver that clears the target, so a ``delete-broker-pvc`` request reaches the precondition stage. Not a product entry point; it exists so the
tests can exercise fail-closed paths over the real ``serve_stdio`` / ``serve_http``.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fixture_support import MARKERS  # noqa: E402
from support_verifier import pvc_result, resolved_ok  # noqa: E402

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
    """Every deterministic precondition holds and a person must approve (delete-broker-pvc)."""
    return pvc_result("requires_approval", verified_preconditions=["p"])


def approval_with_an_unverified_check(*args, **kwargs):
    """The same status with one check that could not be made: never an approval."""
    return pvc_result("requires_approval", unverified_checks=["u"])


def cleared(*args, **kwargs):
    return resolved_ok()


EVALUATORS = {
    "slow": slow, "raise": raising, "escalate": requires_approval, "approval-unmet": approval_with_an_unverified_check,
}
RESOLVERS = {"escalate": cleared, "approval-unmet": cleared}


def main() -> int:
    transport, mode = sys.argv[1], sys.argv[2]
    silence_dependency_output()
    verifier = Verifier(
        deadline_seconds=DEADLINE_SECONDS,
        evaluate_action_preconditions=EVALUATORS[mode],
        resolve_ownership=RESOLVERS.get(mode),
    )
    if transport == "stdio":
        return serve_stdio(verifier)
    return serve_http(verifier, "127.0.0.1", 0)


if __name__ == "__main__":
    raise SystemExit(main())
