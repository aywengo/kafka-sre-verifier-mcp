"""Deterministic, read-only verification service for Kafka SRE actions.

Public names are bound on first use. Importing this package does not import ``ksre``:
an unpacked wheel is read for its packaged files with no ontology installed.
"""

from __future__ import annotations

from typing import Any

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "DEFAULT_DEADLINE_SECONDS",
    "Verifier",
    "canonical_json",
    "floor_envelope",
    "gate_of_call",
    "get_ontology",
    "http_route_for",
    "load_pin",
    "tool_for_route",
    "transport_failure_envelope",
    "verify_provenance",
]

_CORE = frozenset({
    "DEFAULT_DEADLINE_SECONDS",
    "Verifier",
    "canonical_json",
    "floor_envelope",
    "gate_of_call",
    "http_route_for",
    "tool_for_route",
    "transport_failure_envelope",
})


def __getattr__(name: str) -> Any:
    if name in _CORE:
        from . import core

        value = getattr(core, name)
    elif name == "get_ontology":
        from .ontology import get_ontology as value
    elif name == "load_pin":
        from .pin import load_pin as value
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


def verify_provenance() -> dict[str, Any]:
    """Load the pinned ontology and catalogues and return their identity.

    Calls ``get_ontology()``, ``load_pin()``, ``verify_installed_commit(pin=pin)`` and
    ``pinned_data.catalogue_pin()``, then checks the installed bundle again so a later mismatch still
    fails closed. Returns the verifier version, the pinned ontology version and the bundle digest.
    Raises ``RuntimeError`` when the pin, the installed bundle, the installed commit or a pinned
    catalogue does not match. An installed commit that cannot be known is not a failure.
    """
    from .ontology import get_ontology, self_check, verify_installed_commit
    from .pin import load_pin
    from .pinned_data import CATALOGUE_COMMIT, catalogue_pin

    try:
        pin = load_pin()
        get_ontology()
        self_check(pin=pin)
        verify_installed_commit(pin=pin)
        catalogues = catalogue_pin()
    except Exception as exc:
        raise RuntimeError("pinned ontology or catalogues failed verification") from exc
    version = pin.get("version") if isinstance(pin, dict) else None
    digest = pin.get("bundle_digest") if isinstance(pin, dict) else None
    commit = catalogues.get("git_commit") if isinstance(catalogues, dict) else None
    if (
        not isinstance(version, str)
        or not version
        or not isinstance(digest, str)
        or not digest.startswith("sha256:")
        or commit != CATALOGUE_COMMIT
    ):
        raise RuntimeError("pinned ontology or catalogues failed verification")
    return {"version": __version__, "ontology_version": version, "bundle_digest": digest}
