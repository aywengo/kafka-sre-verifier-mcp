"""The only place the service writes log lines, and process-wide silencing of dependency output.

Contract section 8: one compact JSON object per line on stderr, closed key set. No value is ever
taken from a request: ``tool``, ``verdict`` and ``codes`` are re-derived from a finished envelope and
checked against closed vocabularies, ``host`` must be an IP literal and the rest are numbers.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import sys
import threading
import time
import warnings
from datetime import datetime, timezone
from typing import Any

from ksre import verdicts as ksre_verdicts

from .envelope import TOOLS, TOOL_UNKNOWN, VERDICTS
from .pin import PIN_STATUSES as _PIN_STATUSES

LOG_KEYS = frozenset(
    {
        "ts", "level", "event", "transport", "tool", "verdict", "codes", "request_bytes",
        "duration_ms", "ontology_version", "pin_status", "ontology_commit_verified", "host", "port",
        "reason", "kb_frames", "kb_frames_refused", "kb_overlay_files", "kb_overlay_records",
        "kb_overlay_refused_secret", "kb_overlay_refused_malformed", "kb_overlay_refused_entry",
    }
)
EVENTS = frozenset({"request", "rejected", "listening", "startup-error", "kb-loaded"})
#: Integer members of the ``kb-loaded`` line.
KB_COUNT_KEYS = (
    "kb_frames", "kb_frames_refused", "kb_overlay_files", "kb_overlay_records",
    "kb_overlay_refused_secret", "kb_overlay_refused_malformed", "kb_overlay_refused_entry",
)
#: The only values of ``reason`` (a failed knowledge-base load at startup).
REASONS = frozenset({"kb-bundle-rejected", "kb-overlay-rejected"})
TRANSPORTS = frozenset({"stdio", "http"})
LEVELS = frozenset({"info", "warning", "error"})
PIN_STATUSES = frozenset(_PIN_STATUSES)

#: Short names of the ontology violation categories (the part after the last ``/``): the only values ``codes`` may hold.
CATEGORY_NAMES = frozenset(
    c.rsplit("/", 1)[1] for c in ksre_verdicts.known_violation_codes() if c.startswith(ksre_verdicts.CATEGORY_PREFIX)
)

_lock = threading.Lock()


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _version(value: Any) -> str | None:
    if isinstance(value, str) and 0 < len(value) <= 32 and all(c.isdigit() or c == "." for c in value):
        return value
    return None


def _host(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def log_event(
    event: str,
    *,
    level: str = "info",
    transport: str | None = None,
    tool: str | None = None,
    verdict: str | None = None,
    codes: list[str] | None = None,
    request_bytes: int | None = None,
    duration_ms: int | None = None,
    ontology_version: str | None = None,
    pin_status: str | None = None,
    ontology_commit_verified: bool | None = None,
    host: str | None = None,
    port: int | None = None,
    reason: str | None = None,
    kb_frames: int | None = None,
    kb_frames_refused: int | None = None,
    kb_overlay_files: int | None = None,
    kb_overlay_records: int | None = None,
    kb_overlay_refused_secret: int | None = None,
    kb_overlay_refused_malformed: int | None = None,
    kb_overlay_refused_entry: int | None = None,
) -> None:
    """Write one log line. Unknown or unsafe values are dropped, never echoed. Never raises."""
    try:
        if event not in EVENTS:
            return
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "level": level if level in LEVELS else "info",
            "event": event,
        }
        if transport in TRANSPORTS:
            record["transport"] = transport
        if tool is not None:
            record["tool"] = tool if tool in TOOLS else TOOL_UNKNOWN
        if verdict in VERDICTS:
            record["verdict"] = verdict
        if codes is not None:
            record["codes"] = [c for c in codes if isinstance(c, str) and c in CATEGORY_NAMES]
        for key, value in (("request_bytes", _int(request_bytes)), ("duration_ms", _int(duration_ms)), ("port", _int(port))):
            if value is not None:
                record[key] = value
        counts = (
            ("kb_frames", kb_frames), ("kb_frames_refused", kb_frames_refused),
            ("kb_overlay_files", kb_overlay_files), ("kb_overlay_records", kb_overlay_records),
            ("kb_overlay_refused_secret", kb_overlay_refused_secret),
            ("kb_overlay_refused_malformed", kb_overlay_refused_malformed),
            ("kb_overlay_refused_entry", kb_overlay_refused_entry),
        )
        for key, value in counts:
            if _int(value) is not None:
                record[key] = value
        if isinstance(reason, str) and reason in REASONS:
            record["reason"] = reason
        if _version(ontology_version):
            record["ontology_version"] = ontology_version
        if pin_status in PIN_STATUSES:
            record["pin_status"] = pin_status
        if isinstance(ontology_commit_verified, bool):
            record["ontology_commit_verified"] = ontology_commit_verified
        if _host(host) is not None:
            record["host"] = _host(host)
        line = json.dumps(record, separators=(",", ":"), sort_keys=True, ensure_ascii=True)
        with _lock:
            sys.stderr.write(line + "\n")
            sys.stderr.flush()
    except Exception:
        return


def write_audit_line(line: str) -> None:
    """Write one audit line (the closed shape of ``audit``, never a log line) on the same stream and under the same lock. Never raises."""
    try:
        if isinstance(line, str) and "\n" not in line and "\r" not in line:
            with _lock:
                sys.stderr.write(line + "\n")
                sys.stderr.flush()
    except Exception:
        return


def log_call(
    event: str,
    transport: str,
    envelope: dict[str, Any],
    request_bytes: int | None,
    started: float,
) -> None:
    """Log the outcome of one call from its finished (schema-valid) envelope. ``started`` is a ``perf_counter`` value."""
    try:
        result = envelope.get("result", {})
        ontology = envelope.get("ontology", {})
        log_event(
            event,
            transport=transport,
            tool=envelope.get("tool"),
            verdict=result.get("verdict"),
            codes=[str(v.get("category", "")).rsplit("/", 1)[-1] for v in result.get("violations", [])],
            request_bytes=request_bytes,
            duration_ms=max(0, int((time.perf_counter() - started) * 1000)),
            ontology_version=ontology.get("version"),
            pin_status=ontology.get("pin_status"),
        )
    except Exception:
        return


def silence_dependency_output() -> None:
    """Disable stdlib logging and warnings process-wide and mute hooks that print exception text.

    Called before any transport starts. Our own lines go through ``log_event`` only.
    """
    logging.disable(logging.CRITICAL)
    logging.getLogger().handlers[:] = [logging.NullHandler()]
    logging.lastResort = None
    warnings.simplefilter("ignore")
    warnings.showwarning = lambda *args, **kwargs: None  # type: ignore[assignment]
    threading.excepthook = lambda args: None
    sys.unraisablehook = lambda unraisable: None
