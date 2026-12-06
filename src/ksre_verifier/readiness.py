"""The ``/readyz`` check of the HTTP transport (contract section 8.3). Closed words only; never raises.

``ontology`` re-runs the pinned self-check, at most once per ``ONTOLOGY_CACHE_SECONDS`` (behind a lock, so concurrent probes
make one run). ``kb_bundle`` and ``kb_overlay`` check the integrity of what was loaded: the knowledge base object must still
report the identity it had when this object was built. No file of a knowledge-base directory is read (P9).
"""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, Callable

from jsonschema import Draft202012Validator

from .schemas import load_schema

#: How long the outcome of the ontology self-check is reused.
ONTOLOGY_CACHE_SECONDS = 5.0

OK = "ok"
FAILED = "failed"
NOT_CONFIGURED = "not-configured"
READY = "ready"
NOT_READY = "not-ready"

#: The answer when the readiness code itself fails: static, and not ready.
NOT_READY_DOCUMENT: dict[str, Any] = {"status": NOT_READY, "checks": {"ontology": FAILED, "kb_bundle": FAILED, "kb_overlay": FAILED}}

_SHA256 = re.compile(r"[0-9a-f]{64}")


def _ontology_check() -> bool:
    from .ontology import self_check, verify_installed_commit

    self_check()
    verify_installed_commit()  # False means "cannot be known", which is not a failure; a different commit raises
    return True


class Readiness:
    """Built once per server from the verifier. ``clock`` and ``ontology_check`` are injectable for tests."""

    def __init__(
        self,
        verifier: Any,
        *,
        clock: Callable[[], float] = time.monotonic,
        ontology_check: Callable[[], Any] = _ontology_check,
        cache_seconds: float = ONTOLOGY_CACHE_SECONDS,
    ) -> None:
        self._clock = clock
        self._ontology_check = ontology_check
        self._cache_seconds = cache_seconds
        self._lock = threading.Lock()
        self._cached: tuple[float, bool] | None = None
        # The loaded knowledge base and its identity at construction. ``_snapshot`` is ``None`` when the knowledge base could not be read.
        self._kb: Any = None
        self._snapshot: tuple[str, str | None] | None = None
        self._validator: Draft202012Validator | None = None
        try:
            self._kb = getattr(verifier, "knowledge_base", None)
            if self._kb is not None:
                identity_json = self._kb.identity_json
                if isinstance(identity_json, str):
                    manifest = self._kb.manifest_sha256
                    self._snapshot = (identity_json, manifest if isinstance(manifest, str) else None)
                definition = load_schema("lookup_kb", "output")["$defs"]["kb_identity"]
                self._validator = Draft202012Validator(definition)
        except Exception:
            self._snapshot = None
            self._validator = None

    # ------------------------------------------------------------------ the checks

    def _ontology_ok(self) -> bool:
        with self._lock:
            now = self._clock()
            if self._cached is not None and 0 <= now - self._cached[0] < self._cache_seconds:
                return self._cached[1]
            try:
                self._ontology_check()
                ok = True
            except Exception:
                ok = False
            self._cached = (now, ok)
            return ok

    def _kb_parts(self) -> tuple[str, str]:
        """``(kb_bundle, kb_overlay)``; no knowledge base at all is two ``not-configured``."""
        kb = self._kb
        if kb is None:
            return NOT_CONFIGURED, NOT_CONFIGURED
        try:
            if self._snapshot is None or self._validator is None:
                return FAILED, FAILED
            snapshot_json, snapshot_manifest = self._snapshot
            if kb.identity_json != snapshot_json or kb.manifest_sha256 != snapshot_manifest:
                return FAILED, FAILED
            identity = json.loads(snapshot_json)
            if next(iter(self._validator.iter_errors(identity)), None) is not None:
                return FAILED, FAILED
            bundle, overlay = identity["bundle"], identity["overlay"]
            if bundle is None:
                bundle_state = NOT_CONFIGURED if snapshot_manifest is None else FAILED
            else:
                digest = bundle["manifest_sha256"]
                bundle_state = OK if isinstance(digest, str) and _SHA256.fullmatch(digest) and digest == snapshot_manifest else FAILED
            if overlay is None:
                overlay_state = NOT_CONFIGURED
            else:
                digest = overlay["digest"]
                overlay_state = OK if isinstance(digest, str) and _SHA256.fullmatch(digest) else FAILED
            return bundle_state, overlay_state
        except Exception:
            return FAILED, FAILED

    def check(self) -> tuple[bool, dict[str, Any]]:
        """``(ready, document)``; the document holds closed words only. A failure of this code is the static not-ready document."""
        try:
            bundle, overlay = self._kb_parts()
            ontology = OK if self._ontology_ok() else FAILED
            ready = FAILED not in (ontology, bundle, overlay)
            return ready, {"status": READY if ready else NOT_READY, "checks": {"ontology": ontology, "kb_bundle": bundle, "kb_overlay": overlay}}
        except Exception:
            return False, {"status": NOT_READY, "checks": dict(NOT_READY_DOCUMENT["checks"])}
