"""In-process metrics of the HTTP transport, rendered in the Prometheus text exposition format (contract section 8.3).

One ``Metrics`` registry belongs to one HTTP server; the stdio transport records nothing. Every label value is
re-derived from a finished envelope and mapped through a closed set, and a value outside the set becomes ``other``:
nothing taken from a request (and nothing of an ``evaluate_risk`` pass-through result, which is caller text) can reach a
label. Recording never raises and takes nothing but its own lock.
"""

from __future__ import annotations

import math
import re
import threading
from typing import Any

from ksre import verdicts as ksre_verdicts

from . import __version__, results
from .envelope import PROPOSAL, TOOL_EXECUTION, TOOL_UNKNOWN, TOOLS, VERDICTS
from .logging_setup import CATEGORY_NAMES
from .pin import load_pin

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
OTHER = "other"

#: The closed vocabularies. Every label value is a member of one of these (``OTHER`` aside).
TOOL_VALUES = frozenset({*TOOLS, TOOL_UNKNOWN})
GATE_VALUES = frozenset({TOOL_EXECUTION, PROPOSAL})
VERDICT_VALUES = frozenset(VERDICTS)
VIOLATION_CODES = frozenset(CATEGORY_NAMES)
REJECTION_CODES = frozenset({"malformed-payload", "payload-too-large", "unknown-tool"})
FAILURE_MODES = frozenset({*ksre_verdicts.UNREADABLE_FAILURES, results.UNKNOWN_SCHEMA})
BUCKET_LABELS = ("0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "+Inf")
_BUCKET_BOUNDS = tuple(float(label) for label in BUCKET_LABELS[:-1])

_CATEGORY_PREFIX = ksre_verdicts.CATEGORY_PREFIX
_RULE_PREFIX = "verifier:rule/"
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,63}")

BUILD_INFO = "ksre_verifier_build_info"
VERIFICATIONS = "ksre_verifier_verifications_total"
VIOLATIONS = "ksre_verifier_violations_total"
FAILURES = "ksre_verifier_failures_total"
REJECTIONS = "ksre_verifier_transport_rejections_total"
DURATION = "ksre_verifier_request_duration_seconds"


def _closed(value: Any, allowed: frozenset[str]) -> str:
    return value if isinstance(value, str) and value in allowed else OTHER


def _version(value: Any) -> str:
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else "unknown"


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _number(value: float) -> str:
    return repr(float(value))


class Metrics:
    """A thread-safe registry. ``record_*`` never raise; ``render`` returns the exposition text."""

    def __init__(self, version: str | None = None, ontology_version: str | None = None) -> None:
        if ontology_version is None:
            try:
                ontology_version = load_pin()["version"]
            except Exception:
                ontology_version = None
        self._build = (_version(__version__ if version is None else version), _version(ontology_version))
        self._lock = threading.Lock()
        self._verifications: dict[tuple[str, str, str], int] = {}
        self._violations: dict[tuple[str, str, str], int] = {}
        self._failures: dict[tuple[str, str], int] = {}
        self._rejections: dict[tuple[str], int] = {}
        self._buckets: dict[str, list[int]] = {}  # tool -> per-bucket (not cumulative) counts, one per label
        self._sums: dict[str, float] = {}

    # ------------------------------------------------------------------ recording

    def record_verification(self, envelope: Any, seconds: float) -> None:
        """Count one verification call from its finished envelope; ``seconds`` is its duration."""
        try:
            doc = _dict(envelope)
            result = _dict(doc.get("result"))
            tool = _closed(doc.get("tool"), TOOL_VALUES)
            gate = _closed(result.get("gate_context"), GATE_VALUES)
            verdict = _closed(result.get("verdict"), VERDICT_VALUES)
            codes: dict[str, int] = {}
            violations = result.get("violations")
            for violation in violations if isinstance(violations, list) else ():
                category = _dict(violation).get("category")
                short = category[len(_CATEGORY_PREFIX):] if isinstance(category, str) and category.startswith(_CATEGORY_PREFIX) else None
                code = _closed(short, VIOLATION_CODES)
                codes[code] = codes.get(code, 0) + 1
            mode = _closed(result.get("failure_mode"), FAILURE_MODES) if result.get("failure_mode") is not None else None
            elapsed = float(seconds)
            elapsed = elapsed if math.isfinite(elapsed) and elapsed > 0 else 0.0
            index = next((i for i, bound in enumerate(_BUCKET_BOUNDS) if elapsed <= bound), len(_BUCKET_BOUNDS))
            with self._lock:
                key = (tool, gate, verdict)
                self._verifications[key] = self._verifications.get(key, 0) + 1
                for code, count in codes.items():
                    self._violations[(tool, gate, code)] = self._violations.get((tool, gate, code), 0) + count
                if mode is not None:
                    self._failures[(tool, mode)] = self._failures.get((tool, mode), 0) + 1
                buckets = self._buckets.setdefault(tool, [0] * len(BUCKET_LABELS))
                buckets[index] += 1
                self._sums[tool] = self._sums.get(tool, 0.0) + elapsed
        except Exception:
            return

    def record_transport_rejection(self, envelope: Any) -> None:
        """Count one request the transport rejected before a decoded body existed; the code comes from the envelope's rule."""
        try:
            violations = _dict(_dict(envelope).get("result")).get("violations")
            rule = _dict(violations[0]).get("rule") if isinstance(violations, list) and violations else None
            short = rule[len(_RULE_PREFIX):] if isinstance(rule, str) and rule.startswith(_RULE_PREFIX) else None
            code = _closed(short, REJECTION_CODES)
            with self._lock:
                self._rejections[(code,)] = self._rejections.get((code,), 0) + 1
        except Exception:
            return

    # ------------------------------------------------------------------ exposition

    def render(self) -> str:
        """The exposition text: families in a fixed order, each with ``# HELP`` and ``# TYPE``, series sorted."""
        with self._lock:
            verifications, violations = dict(self._verifications), dict(self._violations)
            failures, rejections = dict(self._failures), dict(self._rejections)
            buckets, sums = {tool: list(counts) for tool, counts in self._buckets.items()}, dict(self._sums)
        lines: list[str] = []

        def family(name: str, kind: str, text: str) -> None:
            lines.append(f"# HELP {name} {text}")
            lines.append(f"# TYPE {name} {kind}")

        def counter(name: str, labels: tuple[str, ...], series: dict[Any, int]) -> None:
            for key in sorted(series):
                pairs = ",".join(f'{label}="{value}"' for label, value in zip(labels, key))
                lines.append(f"{name}{{{pairs}}} {series[key]}")

        family(BUILD_INFO, "gauge", "Build information; the value is always 1.")
        lines.append(f'{BUILD_INFO}{{version="{self._build[0]}",ontology_version="{self._build[1]}"}} 1')
        family(VERIFICATIONS, "counter", "Verification calls by tool, gate context and verdict.")
        counter(VERIFICATIONS, ("tool", "gate", "verdict"), verifications)
        family(VIOLATIONS, "counter", "Violations of verification calls by tool, gate context and ontology category.")
        counter(VIOLATIONS, ("tool", "gate", "code"), violations)
        family(FAILURES, "counter", "Verification calls whose result carries a failure mode.")
        counter(FAILURES, ("tool", "failure_mode"), failures)
        family(REJECTIONS, "counter", "Requests the transport rejected before a decoded body existed.")
        counter(REJECTIONS, ("code",), rejections)
        family(DURATION, "histogram", "Duration of verification calls in seconds.")
        for tool in sorted(buckets):
            running = 0
            for label, count in zip(BUCKET_LABELS, buckets[tool]):
                running += count
                lines.append(f'{DURATION}_bucket{{tool="{tool}",le="{label}"}} {running}')
            lines.append(f'{DURATION}_sum{{tool="{tool}"}} {_number(sums[tool])}')
            lines.append(f'{DURATION}_count{{tool="{tool}"}} {running}')
        return "\n".join(lines) + "\n"
