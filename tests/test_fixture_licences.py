"""Repository guard: no committed fixture declares a licence other than Apache-2.0 (contract section 6).

A declaration is a JSON or YAML member named ``licence``, ``licences``, ``license`` or ``licenses``
(a string or a list of strings), the front matter of a Markdown file, or an ``SPDX-License-Identifier``
line. The fixtures are synthetic and self-written; none of them may carry a third-party licence label.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import yaml

from ksre_verifier.strict_yaml import load_strict

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIRECTORIES = (ROOT / "tests" / "fixtures", ROOT / "fixtures")
ALLOWED = {"Apache-2.0"}
KEYS = {"licence", "licences", "license", "licenses"}
SPDX = "SPDX-License-Identifier:"


def values_under_licence_keys(node: Any) -> Iterator[Any]:
    if isinstance(node, dict):
        for key, child in node.items():
            if isinstance(key, str) and key.lower() in KEYS:
                yield from (child if isinstance(child, list) else [child])
            else:
                yield from values_under_licence_keys(child)
    elif isinstance(node, list):
        for child in node:
            yield from values_under_licence_keys(child)


def declarations(path: Path) -> list[Any]:
    """Every licence value that ``path`` declares (an unreadable or foreign file declares none)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return []
    found: list[Any] = [line.split(SPDX, 1)[1].strip() for line in text.splitlines() if SPDX in line]
    suffix = path.suffix.lower()
    if suffix == ".json":
        found += list(values_under_licence_keys(json.loads(text)))
    elif suffix == ".jsonl":
        for line in text.splitlines():
            if line.strip():
                found += list(values_under_licence_keys(json.loads(line)))
    elif suffix in (".yaml", ".yml"):
        found += list(values_under_licence_keys(list(yaml.safe_load_all(text))))
    elif suffix == ".md":
        lines = text.split("\n")
        if lines and lines[0] == "---" and "---" in lines[1:]:
            front = load_strict("\n".join(lines[1:lines.index("---", 1)]))
            found += list(values_under_licence_keys(front))
    return found


def offenders(directories: tuple[Path, ...]) -> list[tuple[str, Any]]:
    bad = []
    for directory in directories:
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                bad += [(path.relative_to(directory).as_posix(), value) for value in declarations(path) if value not in ALLOWED]
    return bad


def test_no_committed_fixture_declares_another_licence():
    assert offenders(FIXTURE_DIRECTORIES) == []


def test_the_guard_is_not_vacuous():
    manifest = ROOT / "tests" / "fixtures" / "kb" / "bundle" / "manifest.json"
    found = declarations(manifest)
    assert found and set(found) == ALLOWED
    artifacts = json.loads(manifest.read_text(encoding="utf-8"))["artifacts"]
    assert len(found) >= len(artifacts)  # every artifact's ``licences`` list, plus the content sources


def test_the_bundle_fixture_names_apache_2_0_for_every_artifact_and_source():
    manifest = json.loads((ROOT / "tests" / "fixtures" / "kb" / "bundle" / "manifest.json").read_text(encoding="utf-8"))
    assert all(entry["licences"] == ["Apache-2.0"] for entry in manifest["artifacts"])
    assert all(source["licence"] == "Apache-2.0" for source in manifest["content_sources"].values())
    assert all(source["licence"] == "Apache-2.0" for source in manifest["facts"]["sources"].values())


def test_the_guard_detects_other_licences(tmp_path):
    cases = {
        "a.json": json.dumps({"x": {"licences": ["Apache-2.0", "CC-BY-4.0"]}}),
        "b.json": json.dumps([{"licence": "MIT"}]),
        "c.jsonl": json.dumps({"license": "GPL-3.0-only"}) + "\n",
        "d.yaml": "item:\n  licenses:\n    - BSD-3-Clause\n",
        "e.md": "---\ntitle: T\nlicence: CC0-1.0\n---\ntext\n",
        "f.txt": "SPDX-License-Identifier: MIT\n",
        "g.json": json.dumps({"deep": [[{"LICENCE": "Proprietary"}]]}),
    }
    for name, content in cases.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    found = {name: [v for _, v in offenders((tmp_path,)) if _ == name] for name in cases}
    assert found == {
        "a.json": ["CC-BY-4.0"], "b.json": ["MIT"], "c.jsonl": ["GPL-3.0-only"], "d.yaml": ["BSD-3-Clause"], "e.md": ["CC0-1.0"],
        "f.txt": ["MIT"], "g.json": ["Proprietary"],
    }


def test_the_guard_accepts_apache_2_0_only(tmp_path):
    (tmp_path / "ok.json").write_text(json.dumps({"licences": ["Apache-2.0"], "licence": "Apache-2.0"}), encoding="utf-8")
    (tmp_path / "ok.txt").write_text("SPDX-License-Identifier: Apache-2.0\n", encoding="utf-8")
    assert offenders((tmp_path,)) == []
