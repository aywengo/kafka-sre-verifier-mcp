"""Offline catalogues and schemas vendored from the pinned kafka-sre-llm commit.

The service reads only these files. It never fetches them and never imports ``kafka_sre_rag``.
"""

from __future__ import annotations

import hashlib
import json
from functools import cache
from importlib import resources
from typing import Any

CATALOGUE_COMMIT = "0a8c27cc5e292b90518cb3205701a85a44b2944c"
KAFKA_VERSION = "4.3.2"
KAFKA_LINES = ("4.1", "4.2", "4.3")


class CatalogueError(Exception):
    """The vendored catalogues do not match the pin. The message is static."""


def _root():
    return resources.files("ksre_verifier") / "data"


def _read(relative: str) -> bytes:
    node = _root()
    for part in relative.split("/"):
        node = node / part
    return node.read_bytes()


@cache
def catalogue_pin() -> dict[str, Any]:
    """The catalogue pin document. Raises ``CatalogueError`` when a file digest differs."""
    try:
        document = json.loads(_read("catalogue_pin.json"))
    except Exception as exc:
        raise CatalogueError("pinned catalogues cannot be read") from exc
    if document.get("git_commit") != CATALOGUE_COMMIT or document.get("kafka") != KAFKA_VERSION:
        raise CatalogueError("pinned catalogues do not match the pin")
    files = document.get("files")
    if not isinstance(files, dict) or not files:
        raise CatalogueError("pinned catalogues do not match the pin")
    for relative, digest in files.items():
        if not isinstance(relative, str) or not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise CatalogueError("pinned catalogues do not match the pin")
        try:
            actual = "sha256:" + hashlib.sha256(_read(relative)).hexdigest()
        except Exception as exc:
            raise CatalogueError("pinned catalogues cannot be read") from exc
        if actual != digest:
            raise CatalogueError("pinned catalogues do not match the pin")
    return document


def verify_catalogues() -> None:
    """Startup check. Raises ``CatalogueError`` with static text."""
    catalogue_pin()


@cache
def _json(relative: str) -> Any:
    catalogue_pin()
    return json.loads(_read(relative))


def kafka_config() -> dict[str, Any]:
    return _json("catalogues/kafka_config.json")


def kafka_history() -> dict[str, Any]:
    return _json("catalogues/kafka_config_history.json")


def kafka_cli() -> dict[str, Any]:
    return _json("catalogues/kafka_cli.json")


def strimzi_forbidden() -> dict[str, Any]:
    return _json("catalogues/strimzi_forbidden.json")


def kubectl_grammar() -> dict[str, Any]:
    return _json("commands/kubectl.json")


def helm_grammar() -> dict[str, Any]:
    return _json("commands/helm.json")


def schema_document(name: str) -> dict[str, Any]:
    if "/" in name or not name.endswith(".json"):
        raise CatalogueError("pinned catalogues do not match the pin")
    return _json("schemas/" + name)
