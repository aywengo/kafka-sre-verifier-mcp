"""Per-call evaluation context and the internal error used to force ``evaluation-error``."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Callable

from .ontology import Ontology

if TYPE_CHECKING:
    from .kb import KnowledgeBase


class EvaluationError(Exception):
    """Raised for an unusable ontology result. Carries no data; maps to ``evaluation-error``."""


@dataclass(frozen=True)
class Context:
    tool: str
    args: dict[str, Any]
    gate: str
    now: datetime
    ontology: Ontology
    resolve_ownership: Callable[..., Any]
    evaluate_action_preconditions: Callable[..., Any]
    plan_diagnostic_investigation: Callable[..., Any]
    kb: "KnowledgeBase | None" = None
    judge: Any = None  # an object with ``post_json(payload) -> object``, ``model`` and ``timeout_ms``; ``None`` = off
