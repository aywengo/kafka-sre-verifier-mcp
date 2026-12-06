"""Timestamp parsing and freshness ceilings (contract section 5.4)."""

from __future__ import annotations

import copy
import re
from datetime import datetime, timedelta, timezone
from typing import Any

DEFAULT_MAX_AGE = 300
CEILINGS = {
    "ksre:collector/inspect-resource-ownership": 3600,
    "ksre:collector/inspect-argocd-sync-drift": 3600,
}
DEFAULT_CEILING = 300

_TS = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})$"
)


def parse_timestamp(value: object) -> datetime | None:
    """Parse an RFC 3339 timestamp with a mandatory offset into UTC; ``None`` when invalid."""
    if not isinstance(value, str):
        return None
    match = _TS.match(value)
    if match is None or value.endswith("\n"):
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    micro = int((match.group(7) or "0").ljust(9, "0")[:6])
    zone = match.group(8)
    try:
        if second == 60:  # leap second: not representable; reject rather than guess
            return None
        if zone == "Z":
            tz = timezone.utc
        else:
            sign = 1 if zone[0] == "+" else -1
            oh, om = int(zone[1:3]), int(zone[4:6])
            if oh > 23 or om > 59:
                return None
            tz = timezone(sign * timedelta(hours=oh, minutes=om))
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=tz).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def effective_max_age(collector_id: str, caller_value: object) -> int:
    """``min(caller value or 300, ceiling)`` for ``collector_id``."""
    ceiling = CEILINGS.get(collector_id, DEFAULT_CEILING)
    base = DEFAULT_MAX_AGE if caller_value is None else int(caller_value)
    return min(base, ceiling)


def prepare_fact(fact: dict[str, Any]) -> dict[str, Any]:
    """Copy of ``fact`` with a clamped ``max_age_seconds`` and a canonical UTC ``observed_at``."""
    prepared = copy.deepcopy(fact)
    collector = prepared["evidence_ref"]["collector_id"]
    prepared["max_age_seconds"] = effective_max_age(collector, prepared.get("max_age_seconds"))
    observed = parse_timestamp(prepared["observed_at"])
    if observed is not None:
        prepared["observed_at"] = observed.isoformat()
    return prepared


def is_fresh(prepared_fact: dict[str, Any], now: datetime) -> bool:
    """True when a fact from ``prepare_fact`` is not stale at ``now``: parsable and ``0 <= age <= max_age_seconds``.

    The same test the pinned evaluator applies to every fact, on the clamped ``max_age_seconds``.
    """
    observed = parse_timestamp(prepared_fact.get("observed_at"))
    max_age = prepared_fact.get("max_age_seconds", DEFAULT_MAX_AGE)
    if observed is None or isinstance(max_age, bool) or not isinstance(max_age, (int, float)):
        return False
    return 0 <= (now - observed).total_seconds() <= max_age
