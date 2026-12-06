"""Command line entry point: ``kafka-sre-verifier-mcp --transport {stdio,http}``.

HTTP binds loopback by default. The only way to another address is the explicit ``--bind-non-loopback``
(with ``--allowed-host`` for the ``Host`` names a client may use); no flag fixes the clock or injects faults. Every startup failure
prints one static line (a JSON log line for a failed self-check or internal error, plain text for
usage and bind errors); no argument value is ever echoed.

The optional audit record (``--audit-log``, ``docs/audit-v1.md``) is off unless the flag is given: one JSON line per verification
call on stderr, with no request text; without the flag the audit module is not imported.

The optional risk judge (the ``evaluate_risk`` tool) is off unless ``--enable-risk-judge`` is given with a loopback
``--judge-url`` and a ``--judge-model``. Only then is the judge client module imported; no connection is opened at
startup, and without the flag the process has no code that could open one.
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
    parser.add_argument("--bind-non-loopback", action="store_true",
                        help="http only; allow --host to be any literal IP address (default host stays loopback)")
    parser.add_argument("--allowed-host", action="append", default=None,
                        help="http only, with --bind-non-loopback; a lower-case DNS name accepted in the Host header (repeatable, at most 8)")
    parser.add_argument("--deadline-ms", type=int, default=DEFAULT_DEADLINE_MS,
                        help=f"evaluation deadline, {DEADLINE_RANGE[0]}..{DEADLINE_RANGE[1]} (default {DEFAULT_DEADLINE_MS})")
    parser.add_argument("--bundle-dir", default=None, help="a directory holding one public knowledge-base bundle (verified at startup)")
    parser.add_argument("--overlay-dir", default=None, help="a directory of private Markdown and YAML notes (read at startup)")
    parser.add_argument("--enable-risk-judge", action="store_true",
                        help="enable the optional evaluate_risk judge (needs --judge-url and --judge-model)")
    parser.add_argument("--judge-url", default=None, help="base URL of an OpenAI-compatible judge on this machine (http, loopback only)")
    parser.add_argument("--judge-model", default=None, help="model name sent to the judge")
    parser.add_argument("--judge-timeout-ms", type=int, default=None,
                        help="total time allowed for one judge call, 50..30000 (default 2000)")
    parser.add_argument("--audit-log", action="store_true",
                        help="write one structured audit record per verification call to stderr (hash and closed words only; see docs/audit-v1.md)")
    parser.add_argument("--version", action="version", version=f"kafka-sre-verifier-mcp {__version__}")
    return parser


def main(argv: Sequence[str] | None = None, *, self_check: Callable[[], Any] | None = None) -> int:
    args = _parser().parse_args(argv)
    lo, hi = DEADLINE_RANGE
    if not lo <= args.deadline_ms <= hi:
        _parser().error("")
    if args.bundle_dir == "" or args.overlay_dir == "":
        _parser().error("")
    from .http_loopback import (
        MAX_ALLOWED_HOSTS, BindHostError, NonLoopbackHostError, resolve_bind_host, resolve_loopback_host, valid_allowed_host,
    )

    allowed_hosts = tuple(args.allowed_host or ())
    if args.transport == "stdio":
        if args.host is not None or args.port is not None or args.bind_non_loopback or allowed_hosts:
            _parser().error("")
    elif allowed_hosts and not args.bind_non_loopback:
        _parser().error("")
    elif len(allowed_hosts) > MAX_ALLOWED_HOSTS or not all(valid_allowed_host(name) for name in allowed_hosts):
        _parser().error("")
    elif args.port is not None and not 0 <= args.port <= 65535:
        _parser().error("")

    judge_options = (args.judge_url, args.judge_model, args.judge_timeout_ms)
    if not args.enable_risk_judge and any(value is not None for value in judge_options):
        _parser().error("")
    if args.enable_risk_judge and (args.judge_url is None or args.judge_model is None):
        _parser().error("")

    host = args.host if args.host is not None else DEFAULT_HOST
    port = args.port if args.port is not None else DEFAULT_PORT
    if args.transport == "http":
        try:
            (resolve_bind_host if args.bind_non_loopback else resolve_loopback_host)(host)
        except NonLoopbackHostError:
            sys.stderr.write("refusing to start: only loopback addresses are allowed\n")
            return EXIT_USAGE
        except BindHostError:
            sys.stderr.write("refusing to start: the listen address must be a literal IP address\n")
            return EXIT_USAGE

    judge = None
    if args.enable_risk_judge:
        from .judge_loopback import DEFAULT_TIMEOUT_MS, TIMEOUT_RANGE_MS, JudgeClient, JudgeUrlError, parse_judge_url

        timeout_ms = DEFAULT_TIMEOUT_MS if args.judge_timeout_ms is None else args.judge_timeout_ms
        if not TIMEOUT_RANGE_MS[0] <= timeout_ms <= TIMEOUT_RANGE_MS[1]:
            _parser().error("")
        try:
            parse_judge_url(args.judge_url)
        except JudgeUrlError:
            sys.stderr.write("refusing to start: the judge URL must be a plain http loopback URL\n")
            return EXIT_USAGE
        try:
            judge = JudgeClient(args.judge_url, args.judge_model, timeout_ms)  # validates the model name; opens no connection
        except ValueError:
            _parser().error("")

    silence_dependency_output()
    try:
        from .ontology import self_check as default_self_check
        from .ontology import verify_installed_commit

        (self_check or default_self_check)()
        commit_verified = verify_installed_commit()
        from .core import Verifier

        audit_opt: dict[str, Any] = {}
        if args.audit_log:
            from .audit import Audit

            audit_opt = {"audit": Audit()}  # passed only with the flag, so the default calls below are unchanged
        kb = None
        if args.bundle_dir is not None or args.overlay_dir is not None:
            from .kb import KbLoadError, load_knowledge_base

            try:
                kb = load_knowledge_base(args.bundle_dir, args.overlay_dir)
            except KbLoadError as failure:
                log_event("startup-error", level="error", transport=args.transport, reason=failure.reason)
                return EXIT_SELF_CHECK
        verifier = Verifier(deadline_seconds=args.deadline_ms / 1000.0, kb=kb, judge=judge)
        if kb is not None:
            log_event("kb-loaded", transport=args.transport, **kb.log_counts())
    except Exception:
        log_event("startup-error", level="error", transport=args.transport)
        return EXIT_SELF_CHECK

    try:
        if args.transport == "stdio":
            from .mcp_stdio import serve_stdio

            return serve_stdio(verifier, **audit_opt)
        from .http_loopback import serve_http

        try:
            opt_in = {"allow_non_loopback": True, "allowed_hosts": allowed_hosts} if args.bind_non_loopback else {}  # the default call is unchanged
            return serve_http(verifier, host, port, commit_verified=commit_verified, **opt_in, **audit_opt)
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
