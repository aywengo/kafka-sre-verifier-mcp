"""An overlay built at run time: the clean fixture files plus files that each carry one synthetic marker.

Every credential shape is assembled from fragments, so no credential-shaped literal is committed.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from fixture_support import MARKER_PREFIX
from kb_support import ROOT

FIXTURE_OVERLAY = ROOT / "tests" / "fixtures" / "kb" / "overlay"


def marker(number: int) -> str:
    return f"{MARKER_PREFIX}{number:02d}"


#: The marker of each refused file (a different one per file) and the markers used in requests.
FILE_MARKERS = {name: marker(i) for i, name in enumerate(
    ("yaml-key", "yaml-body", "md-fence", "md-prose", "md-pem", "md-front-matter"), start=1)}
QUERY_MARKERS = (marker(7), marker(8), marker(9))

#: A word that only a refused file carries, and that file's title.
REFUSED = {
    # name: (relative path, title, distinctive word)
    "yaml-key": ("records/refused-token.yaml", "Quokka listener rotation", "quokka"),
    "yaml-body": ("records/refused-body.yaml", "Wombat service credentials", "wombat"),
    "md-fence": ("runbooks/refused-fence.md", "Platypus tls material", "platypus"),
    "md-prose": ("runbooks/refused-prose.md", "Numbat console access", "numbat"),
    "md-pem": ("runbooks/refused-pem.md", "Axolotl key handover", "axolotl"),
    "md-front-matter": ("runbooks/refused-front-matter.md", "Dingo gateway setup", "dingo"),
}
#: Not a secret shape: a marker-like token in prose. It is served, which shows the scan keys on shapes.
CONTROL_TOKEN = "KSRE-SYNTHETIC-CONTROL-NOTE-01"
CONTROL_PATH = "runbooks/control-note.md"
CONTROL_TITLE = "Heron change ticket"


def _files() -> dict[str, str]:
    key = "tok" + "en"
    password = "pass" + "word"
    tls = "tls" + ".key"
    api = "api" + "Key"
    pem = "-----BEGIN " + "PRIVATE KEY" + "-----"
    files = {
        "yaml-key": f"title: {REFUSED['yaml-key'][1]}\nkind: note\ncomponent: kafka\n{key}: {FILE_MARKERS['yaml-key']}\n"
                    f"body: Rotate the quokka listener certificate before the window.\n",
        "yaml-body": f"title: {REFUSED['yaml-body'][1]}\nkind: note\ncomponent: kafka\n"
                     f"body: The wombat service logs in with {password} = {FILE_MARKERS['yaml-body']} for the console.\n",
        "md-fence": f"---\ntitle: {REFUSED['md-fence'][1]}\nkind: note\n---\nThe platypus broker uses this setting.\n\n"
                    f"```yaml\n{tls}: {FILE_MARKERS['md-fence']}\n```\n",
        "md-prose": f"# {REFUSED['md-prose'][1]}\n\nUse the admin {password}: {FILE_MARKERS['md-prose']} for the numbat console.\n",
        "md-pem": f"# {REFUSED['md-pem'][1]}\n\nThe axolotl key starts here.\n\n{pem}\n{FILE_MARKERS['md-pem']}\n",
        "md-front-matter": f"---\ntitle: {REFUSED['md-front-matter'][1]}\nkind: note\n{api}: {FILE_MARKERS['md-front-matter']}\n---\n"
                           f"The dingo gateway is set up as described elsewhere.\n",
    }
    return files


def build_overlay(destination: Path) -> Path:
    """Copy the clean fixture overlay and add six marker-bearing files and one control file."""
    shutil.copytree(FIXTURE_OVERLAY, destination)
    for name, text in _files().items():
        path = destination / REFUSED[name][0]
        path.write_text(text, encoding="utf-8")
    control = destination / CONTROL_PATH
    control.write_text(
        f"---\ntitle: {CONTROL_TITLE}\nkind: note\ncomponent: kafka\n---\n"
        f"The change ticket for this maintenance window is {CONTROL_TOKEN} and it is closed.\n",
        encoding="utf-8",
    )
    return destination
