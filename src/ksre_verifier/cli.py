"""Command line entry point: ``kafka-sre-verifier-mcp --transport {stdio,http}``.

No flag disables the loopback restriction, fixes the clock or injects faults. Every startup failure
prints one static line (a JSON log line for a failed self-check or internal error, plain text for
usage and bind errors); no argument value is ever echoed.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any, Callable, NoReturn, Sequence

from . import __version__
from .logging_setup import log_event, silence_dependency_output

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_DEADLINE_MS = 2000
DEADLINE_RANGE = (50, 30000)

EXIT_USAGE = 2
EXIT_SELF_CHECK = 3
EXIT_BIND = 4
EXIT_INTERNAL = 1


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # argparse messages echo the offending value
        sys.stderr.write("usage error: see --help\n")
        raise SystemExit(EXIT_USAGE)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kafka-sre-verifier-mcp",
        description="Deterministic, read-only verification service for Kafka SRE actions.",
        allow_abbrev=False,
    )
    parser.add_argument("--transport", required=True, choices=("stdio", "http"), help="stdio MCP server or loopback HTTP server")
    parser.add_argument("--host", default=None, help=f"http only; a loopback address (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=None, help=f"http only; 0 picks an ephemeral port (default {DEFAULT_PORT})")
    parser.add_argument("--deadline-ms", type=int, default=DEFAULT_DEADLINE_MS,
                        help=f"evaluation deadline, {DEADLINE_RANGE[0]}..{DEADLINE_RANGE[1]} (default {DEFAULT_DEADLINE_MS})")
    parser.add_argument("--bundle-dir", default=None, help="a directory holding one public knowledge-base bundle (verified at startup)")
    parser.add_argument("--overlay-dir", default=None, help="a directory of private Markdown and YAML notes (read at startup)")
    parser.add_argument("--version", action="version", version=f"kafka-sre-verifier-mcp {__version__}")
    return parser


def main(argv: Sequence[str] | None = None, *, self_check: Callable[[], Any] | None = None) -> int:
    args = _parser().parse_args(argv)
    lo, hi = DEADLINE_RANGE
    if not lo <= args.deadline_ms <= hi:
        _parser().error("")
    if args.bundle_dir == "" or args.overlay_dir == "":
        _parser().error("")
    if args.transport == "stdio":
        if args.host is not None or args.port is not None:
            _parser().error("")
    elif args.port is not None and not 0 <= args.port <= 65535:
        _parser().error("")

    from .http_loopback import NonLoopbackHostError, resolve_loopback_host

    host = args.host if args.host is not None else DEFAULT_HOST
    port = args.port if args.port is not None else DEFAULT_PORT
    if args.transport == "http":
        try:
            resolve_loopback_host(host)
        except NonLoopbackHostError:
            sys.stderr.write("refusing to start: only loopback addresses are allowed\n")
            return EXIT_USAGE

    silence_dependency_output()
    try:
        from .ontology import self_check as default_self_check
        from .ontology import verify_installed_commit

        (self_check or default_self_check)()
        commit_verified = verify_installed_commit()
        from .core import Verifier

        kb = None
        if args.bundle_dir is not None or args.overlay_dir is not None:
            from .kb import KbLoadError, load_knowledge_base

            try:
                kb = load_knowledge_base(args.bundle_dir, args.overlay_dir)
            except KbLoadError as failure:
                log_event("startup-error", level="error", transport=args.transport, reason=failure.reason)
                return EXIT_SELF_CHECK
        verifier = Verifier(deadline_seconds=args.deadline_ms / 1000.0, kb=kb)
        if kb is not None:
            log_event("kb-loaded", transport=args.transport, **kb.log_counts())
    except Exception:
        log_event("startup-error", level="error", transport=args.transport)
        return EXIT_SELF_CHECK

    try:
        if args.transport == "stdio":
            from .mcp_stdio import serve_stdio

            return serve_stdio(verifier)
        from .http_loopback import serve_http

        try:
            return serve_http(verifier, host, port, commit_verified=commit_verified)
        except NonLoopbackHostError:
            sys.stderr.write("refusing to start: only loopback addresses are allowed\n")
            return EXIT_USAGE
        except OSError:
            sys.stderr.write("cannot bind the listen address\n")
            return EXIT_BIND
    except KeyboardInterrupt:
        return 0
    except Exception:
        log_event("startup-error", level="error", transport=args.transport)
        return EXIT_INTERNAL


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
