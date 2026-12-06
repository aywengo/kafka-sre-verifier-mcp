"""Strict YAML loading shared by ``check_manifest`` and the knowledge-base overlay.

One document, unique string mapping keys, a hard nesting bound, no timestamps (a date stays text), and
a result that holds only JSON-like values (no loader state, no non-finite float). Two options differ
by caller:

* ``allow_list``: the top level may also be a list (a mapping is always accepted).
* ``allow_anchors``: when false, any anchor, any alias and any merge key is refused while the document
  is composed, so an alias bomb is never expanded. ``check_manifest`` keeps accepting aliases, as it
  always did; the overlay refuses them.
"""

from __future__ import annotations

from typing import Any

import yaml

YAML_DEPTH = 32


class _Loader(yaml.SafeLoader):
    """One YAML document, unique string keys, and a hard depth bound. Cyclic aliases become errors."""

    allow_anchors = True

    def __init__(self, stream):
        super().__init__(stream)
        self._compose_depth = 0
        self._construct_depth = 0

    def compose_node(self, parent, index):  # type: ignore[override]
        if not self.allow_anchors:
            event = self.peek_event()
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
                raise yaml.YAMLError("anchors and aliases are not accepted")
        self._compose_depth += 1
        if self._compose_depth > YAML_DEPTH:
            raise yaml.YAMLError("manifest yaml exceeds the depth bound")
        try:
            return super().compose_node(parent, index)
        finally:
            self._compose_depth -= 1

    def construct_object(self, node, deep=False):  # type: ignore[override]
        self._construct_depth += 1
        if self._construct_depth > YAML_DEPTH:
            raise yaml.YAMLError("manifest yaml exceeds the depth bound")
        try:
            return super().construct_object(node, deep)
        finally:
            self._construct_depth -= 1

    def construct_mapping(self, node, deep=False):  # type: ignore[override]
        seen: set[str] = set()
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                if not self.allow_anchors:
                    raise yaml.YAMLError("merge keys are not accepted")
                continue
            key = self.construct_object(key_node, deep=True)
            # A non-string key is refused first, so only hashable strings reach the membership test.
            if not isinstance(key, str) or key in seen:
                raise yaml.YAMLError("duplicate or non-string mapping key")
            seen.add(key)
        return super().construct_mapping(node, deep)


class _NoAnchorLoader(_Loader):
    allow_anchors = False


for _cls in (_Loader, _NoAnchorLoader):
    _cls.yaml_implicit_resolvers = {
        key: [item for item in value if item[0] != "tag:yaml.org,2002:timestamp"]
        for key, value in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


def _jsonish(value: Any, depth: int = 0) -> bool:
    if depth > YAML_DEPTH:
        return False
    if value is None or isinstance(value, (str, bool, int)):
        return True
    if isinstance(value, float):
        return value == value and value not in (float("inf"), float("-inf"))
    if isinstance(value, list):
        return all(_jsonish(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and _jsonish(item, depth + 1) for key, item in value.items())
    return False


def load_strict(text: str, *, allow_list: bool = False, allow_anchors: bool = True) -> dict[str, Any] | list[Any] | None:
    """The single JSON-like document in ``text``, or ``None`` when it is not safe to evaluate.

    Duplicate keys, a second document, a cyclic alias, and nesting past the depth bound are rejected.
    The top level must be a mapping, or a list when ``allow_list`` is set. With ``allow_anchors`` false,
    an anchor, an alias or a merge key is rejected as well. The returned value contains no loader state.
    """
    loader = _Loader if allow_anchors else _NoAnchorLoader
    try:
        documents = [item for item in yaml.load_all(text, loader) if item is not None]
    except (yaml.YAMLError, RecursionError):
        return None
    if len(documents) != 1:
        return None
    document = documents[0]
    if not (isinstance(document, dict) or (allow_list and isinstance(document, list))) or not _jsonish(document):
        return None
    return document
