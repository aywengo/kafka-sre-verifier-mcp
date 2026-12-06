"""Helpers for the knowledge-base tests: a hard timeout and (below) a deterministic bundle builder."""

from __future__ import annotations

import signal
from contextlib import contextmanager
from typing import Iterator


@contextmanager
def hard_timeout(seconds: float = 20.0) -> Iterator[None]:
    """Fail the test with ``TimeoutError`` instead of hanging when the body blocks (a FIFO open, for example).

    A blocked system call is interrupted by the timer signal, and the handler raises in the main thread.
    """

    def on_alarm(signum, frame):  # noqa: ARG001
        raise TimeoutError("the operation did not return in time")

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


# ---------------------------------------------------------------------------------------------
# A deterministic builder of a complete, valid public bundle.
#
# It follows the format rules and shares no code with the product loader: the tests build a valid
# bundle, change one thing at one layer (frames, index, files, manifest, sums) and seal everything
# below that layer again, so that exactly one rule is broken.

import copy  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
from dataclasses import dataclass, field, replace  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_BUNDLE = ROOT / "tests" / "fixtures" / "kb" / "bundle"

KAFKA_REPO = "https://github.com/apache/kafka.git"
STRIMZI_REPO = "https://github.com/strimzi/strimzi-kafka-operator.git"
ARGOCD_REPO = "https://github.com/argoproj/argo-cd.git"
KUBERNETES_REPO = "https://github.com/kubernetes/kubernetes.git"
SITE_REPO = "https://github.com/apache/kafka-site.git"
WEBSITE_REPO = "https://github.com/kubernetes/website.git"
ONTOLOGY_REPO = "https://github.com/aywengo/kafka-sre-ontology"

KAFKA_COMMIT = "1" * 40
STRIMZI_COMMIT = "2" * 40
ARGOCD_COMMIT = "3" * 40
KUBERNETES_COMMIT = "4" * 40
SITE_COMMIT = "5" * 40
ONTOLOGY_COMMIT = "6" * 40
DATASET_REVISION = "7" * 40
WEBSITE_COMMIT = "8" * 40

KAFKA_FRAMES = "facts/fact_frames.kafka.jsonl"
STRIMZI_FRAMES = "facts/fact_frames.strimzi.jsonl"
INDEX_PATH = "facts/kb_index.json"
FRAME_SCHEMA_PATH = "facts/fact-frame.schema.json"
CONFIG_PATH = "catalogues/kafka_config.json"
SLICE_PATH = "schemas/strimzi/kafkas.kafka.strimzi.io.json"
KUBERNETES_CATALOGUE = "catalogues/kubernetes.json"

ISR = "ksre:collector/inspect-isr-status"
OWNERSHIP = "ksre:collector/inspect-resource-ownership"
STORAGE = "ksre:collector/inspect-storage-status"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> bytes:
    """The canonical serialization of the bundle's JSON files."""
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def frame_line(frame: dict[str, Any]) -> bytes:
    text = json.dumps(frame, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return (text + "\n").encode("utf-8")


def sums_text(entries: list[tuple[str, str]]) -> str:
    """``entries`` are ``(sha256, path)``; the text is the lines ``<sha256>  <path>`` in path order."""
    return "".join(f"{sha}  {path}\n" for sha, path in sorted(entries, key=lambda item: item[1]))


@dataclass(frozen=True)
class Frame:
    id: str
    kind: str
    component: str
    title: str
    claim: str
    condition: str | None = None
    required_collector: str | None = None
    collector_rule: str | None = None
    sources: tuple[tuple[str, str], ...] | None = None  # (source name, path); default: one source of the component


DEFAULT_FRAMES: tuple[Frame, ...] = (
    Frame("synth-kafka-0001", "fact", "kafka", "Minimum in-sync replicas and producer acknowledgements",
          "With min.insync.replicas set, a producer that asks for acks=all gets an error when fewer replicas than that number are in sync."),
    Frame("synth-kafka-0002", "warning", "kafka", "Unclean leader election trades durability for availability",
          "Setting unclean.leader.election.enable to true lets an out-of-sync replica become leader, which can lose acknowledged records.",
          "No in-sync replica is available to take on leadership", ISR, "isr-status"),
    Frame("synth-kafka-0003", "value", "kafka", "Default retention period of log segments",
          "A broker deletes old log segments after the time that log.retention.ms sets, counted in milliseconds."),
    Frame("synth-kafka-0004", "fact", "kafka", "Deletion of old segments happens per segment",
          "Deletion of old segments is controlled by log.retention.ms.", "Brokers run in KRaft mode"),
    Frame("synth-kafka-0005", "fact", "kafka", "Names that are not the retention setting",
          "Names such as xlog.retention.ms, log.retention.ms2, log.retention.ms.extra and log.retention.ms-x are not the retention setting."),
    Frame("synth-kafka-0006", "procedure", "kafka", "Check the log directory before a retention change",
          "Look at the free space of every log directory before a shorter retention is applied.",
          "Log directories are kept on persistent storage", STORAGE, "storage-status"),
    Frame("synth-kafka-0007", "cross", "kafka", "Operator-managed brokers and manual changes",
          "A change made by hand to a managed broker can be reverted by the operator.",
          "Kafka pods were deployed by an operator", OWNERSHIP, "resource-ownership"),
    Frame("synth-kafka-0008", "fact", "kafka", "Durability settings work together",
          "Both min.insync.replicas and unclean.leader.election.enable decide whether an acknowledged write can be lost."),
    Frame("synth-strimzi-0001", "fact", "strimzi", "Broker settings in the custom resource",
          "Broker settings such as min.insync.replicas belong under spec.kafka.config in the Kafka resource."),
    Frame("synth-strimzi-0002", "warning", "strimzi", "Managed pods are reconciled",
          "A manual edit of a managed pod is reverted when the operator reconciles the cluster.",
          "Kafka pods were deployed by the Cluster Operator", OWNERSHIP, "resource-ownership"),
    Frame("synth-strimzi-0003", "procedure", "strimzi", "Growing a volume of a node pool",
          "Growing a volume needs a storage class that allows expansion.",
          "A node pool uses persistent-claim storage", STORAGE, "storage-status"),
    Frame("synth-strimzi-0004", "value", "strimzi", "Reconciliation interval",
          "The operator checks each cluster at a fixed interval and after every change of its resource."),
)

DEFAULT_CONFIG_KEYS = (
    "min.insync.replicas", "unclean.leader.election.enable", "log.retention.ms", "log.retention.hours", "acks", "retention",
)


@dataclass(frozen=True)
class Spec:
    name: str = "synthetic-kafka-bundle"
    bundle_version: str = "0.0.1"
    frames: tuple[Frame, ...] = DEFAULT_FRAMES
    config_keys: tuple[str, ...] = DEFAULT_CONFIG_KEYS
    versions: tuple[tuple[str, str], ...] = (("kafka", "4.3.2"), ("strimzi", "1.3.1"), ("argocd", "v3.6.1"), ("kubernetes", "v1.37.2"))
    ontology_version: str = "0.2.0"
    extra_sources: bool = True
    two_licence_artifact: bool = False
    licence_text: bytes | None = None  # default: the LICENSE of this repository

    def version(self, component: str) -> str:
        return dict(self.versions)[component]


def mirror_spec() -> Spec:
    """A variant that mirrors the real 0.1.0 shape: a two-licence artifact, extra sources, ``v`` versions, ontology 0.2.0."""
    return replace(Spec(), two_licence_artifact=True, extra_sources=True)


def _licence_text(spec: Spec) -> bytes:
    return spec.licence_text if spec.licence_text is not None else (ROOT / "LICENSE").read_bytes()


def _plain(text: str) -> bytes:
    return text.encode("utf-8")


def frame_object(frame: Frame, spec: Spec) -> dict[str, Any]:
    default = {
        "kafka": (("apache-kafka", "docs/operations/replication.md"),),
        "strimzi": (("strimzi", "documentation/modules/configuring/ref-kafka-config.adoc"),),
    }[frame.component]
    repos = {"apache-kafka": (KAFKA_REPO, KAFKA_COMMIT), "strimzi": (STRIMZI_REPO, STRIMZI_COMMIT)}
    sources = []
    for name, path in frame.sources if frame.sources is not None else default:
        repo, commit = repos[name]
        sources.append({"source": name, "path": path, "commit": commit, "repo": repo})
    return {
        "id": frame.id,
        "kind": frame.kind,
        "component": frame.component,
        "version": spec.version(frame.component),
        "condition": frame.condition,
        "title": frame.title,
        "claim": frame.claim,
        "sources": sources,
        "required_collector": frame.required_collector,
        "collector_rule": frame.collector_rule,
    }


_TOKEN = re.compile(r"[\w.\-]+")


def config_key_index(frames: list[dict[str, Any]], keys: list[str]) -> dict[str, list[str]]:
    dotted = {k for k in keys if "." in k}
    found: dict[str, set[str]] = {}
    for frame in frames:
        for text in (frame["title"], frame["condition"], frame["claim"]):
            for match in _TOKEN.finditer(text or ""):
                token = match.group(0)
                if token in dotted:
                    found.setdefault(token, set()).add(frame["id"])
                elif token.endswith(".") and token[:-1] in dotted:
                    found.setdefault(token[:-1], set()).add(frame["id"])
    return {k: sorted(v) for k, v in sorted(found.items())}


def build_index(frames_by_file: dict[str, list[dict[str, Any]]], spec: Spec) -> dict[str, Any]:
    everything = [f for path in sorted(frames_by_file) for f in frames_by_file[path]]
    by_kind: dict[str, list[str]] = {}
    by_collector: dict[str, list[str]] = {}
    for frame in everything:
        by_kind.setdefault(frame["kind"], []).append(frame["id"])
        if frame["required_collector"] is not None:
            by_collector.setdefault(frame["required_collector"], []).append(frame["id"])
    components = {
        component: {
            "version": spec.version(component),
            "file": path,
            "frames": len(frames_by_file[path]),
            "conditional": sum(1 for f in frames_by_file[path] if f["condition"] is not None),
        }
        for component, path in (("kafka", KAFKA_FRAMES), ("strimzi", STRIMZI_FRAMES))
    }
    return {
        "format": "kafka-sre-public-bundle/kb-index/1",
        "frames": len(everything),
        "components": components,
        "by_kind": {k: sorted(v) for k, v in sorted(by_kind.items())},
        "conditional": sorted(f["id"] for f in everything if f["condition"] is not None),
        "by_collector": {k: sorted(v) for k, v in sorted(by_collector.items())},
        "by_config_key": config_key_index(everything, list(spec.config_keys)),
    }


FRAME_SCHEMA = {
    "title": "Fact frame of the synthetic test bundle",
    "type": "object",
    "additionalProperties": False,
    "required": ["id", "kind", "component", "version", "condition", "title", "claim", "sources", "required_collector", "collector_rule"],
    "properties": {
        "id": {"type": "string", "minLength": 1},
        "kind": {"type": "string", "minLength": 1},
        "component": {"enum": ["kafka", "strimzi"]},
        "version": {"type": "string", "minLength": 1},
        "condition": {"type": ["string", "null"], "minLength": 1},
        "title": {"type": "string", "minLength": 1},
        "claim": {"type": "string", "minLength": 1},
        "sources": {"type": "array", "minItems": 1, "items": {"type": "object"}},
        "required_collector": {"type": ["string", "null"], "minLength": 1},
        "collector_rule": {"type": ["string", "null"], "minLength": 1},
    },
}


def make_files(spec: Spec, frames_by_file: dict[str, list[dict[str, Any]]], index: dict[str, Any]) -> dict[str, bytes]:
    files: dict[str, bytes] = {
        "LICENSE": _licence_text(spec),
        "NOTICE": _plain(
            "NOTICE of a synthetic test bundle\n\nThis bundle is invented for tests. Its facts are not documentation.\n"
            "It is licensed under the Apache License, Version 2.0.\n"
        ),
        "notices/apache-kafka/NOTICE": _plain("This is a synthetic test placeholder. It stands in for an upstream NOTICE file.\n"),
        CONFIG_PATH: canonical_json({"entries": [{"key": key} for key in spec.config_keys]}),
        SLICE_PATH: canonical_json(
            {"format": "kafka-sre-public-bundle/schema-slice/1", "kind": "Kafka",
             "schema": {"type": "object", "properties": {"spec": {"type": "object"}}}}
        ),
        FRAME_SCHEMA_PATH: canonical_json(FRAME_SCHEMA),
        KAFKA_FRAMES: b"".join(frame_line(f) for f in frames_by_file[KAFKA_FRAMES]),
        STRIMZI_FRAMES: b"".join(frame_line(f) for f in frames_by_file[STRIMZI_FRAMES]),
        INDEX_PATH: canonical_json(index),
    }
    if spec.two_licence_artifact:
        files[KUBERNETES_CATALOGUE] = canonical_json({"entries": [{"key": "synthetic.kind"}], "note": "synthetic"})
    return files


def roles_of(spec: Spec) -> dict[str, str]:
    roles = {
        "LICENSE": "licence", "NOTICE": "notice", "notices/apache-kafka/NOTICE": "upstream_notice", CONFIG_PATH: "catalogue",
        SLICE_PATH: "schema_slice", FRAME_SCHEMA_PATH: "frame_schema", KAFKA_FRAMES: "fact_frames", STRIMZI_FRAMES: "fact_frames",
        INDEX_PATH: "kb_index",
    }
    if spec.two_licence_artifact:
        roles[KUBERNETES_CATALOGUE] = "catalogue"
    return roles


def content_sources(spec: Spec) -> dict[str, dict[str, Any]]:
    kafka_files = [CONFIG_PATH, KAFKA_FRAMES, "notices/apache-kafka/NOTICE"]
    if spec.two_licence_artifact:
        kafka_files.append(KUBERNETES_CATALOGUE)
    sources: dict[str, dict[str, Any]] = {
        "apache-kafka": {"artifacts": sorted(kafka_files), "commit": KAFKA_COMMIT, "licence": "Apache-2.0",
                         "ref": spec.version("kafka"), "repo": KAFKA_REPO},
        "strimzi": {"artifacts": [STRIMZI_FRAMES, SLICE_PATH], "commit": STRIMZI_COMMIT, "licence": "Apache-2.0",
                    "ref": spec.version("strimzi"), "repo": STRIMZI_REPO},
    }
    sources["strimzi"]["artifacts"] = sorted(sources["strimzi"]["artifacts"])
    if spec.two_licence_artifact:
        sources["kubernetes"] = {"artifacts": [KUBERNETES_CATALOGUE], "commit": WEBSITE_COMMIT, "licence": "CC-BY-4.0",
                                 "ref": "main", "repo": WEBSITE_REPO}
    return sources


def licences_of(spec: Spec) -> dict[str, list[str]]:
    own = {p for p, r in roles_of(spec).items() if r in ("licence", "notice", "frame_schema", "kb_index")}
    drawn: dict[str, set[str]] = {}
    for item in content_sources(spec).values():
        for path in item["artifacts"]:
            drawn.setdefault(path, set()).add(item["licence"])
    return {path: (["Apache-2.0"] if path in own else sorted(drawn[path])) for path in roles_of(spec)}


def make_manifest(spec: Spec, files: dict[str, bytes], frames_by_file: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    roles, licences = roles_of(spec), licences_of(spec)
    artifacts = [
        {"bytes": len(files[p]), "licences": licences[p], "path": p, "role": roles[p], "sha256": sha256_hex(files[p])}
        for p in sorted(files)
    ]
    everything = [f for path in sorted(frames_by_file) for f in frames_by_file[path]]
    conditional = sum(1 for f in everything if f["condition"] is not None)
    with_collector = sum(1 for f in everything if f["required_collector"] is not None)
    sources = content_sources(spec)
    upstream_repos = {"kafka": (KAFKA_REPO, KAFKA_COMMIT), "strimzi": (STRIMZI_REPO, STRIMZI_COMMIT),
                      "argocd": (ARGOCD_REPO, ARGOCD_COMMIT), "kubernetes": (KUBERNETES_REPO, KUBERNETES_COMMIT)}
    manifest: dict[str, Any] = {
        "format": "kafka-sre-public-bundle/1",
        "name": spec.name,
        "bundle_version": spec.bundle_version,
        "upstream": {
            c: {"commit": upstream_repos[c][1], "repo": upstream_repos[c][0], "version": spec.version(c)} for c in upstream_repos
        },
        "extra_sources": (
            {"kafka-config-pages": {"commit": SITE_COMMIT, "repo": SITE_REPO, "version": SITE_COMMIT}} if spec.extra_sources else {}
        ),
        "content_sources": sources,
        "ontology": {"slice": "Slice 2", "source_commit": ONTOLOGY_COMMIT, "source_repository": ONTOLOGY_REPO,
                     "version": spec.ontology_version},
        "inputs": {"catalogue_a3_files": {}, "catalogue_hash": sha256_hex(b"synthetic catalogue pins")},
        "artifacts": artifacts,
        "counts": {
            "argocd_crds": 0, "artifacts": len(artifacts), "catalogues": sum(1 for r in roles.values() if r == "catalogue"),
            "conditional_frames": conditional, "fact_frames": len(everything), "frames_with_collector": with_collector,
            "kubernetes_definitions": 0, "kubernetes_roots": 0, "schema_slices": 1, "strimzi_crds": 1,
        },
        "facts": {
            "audit": {
                "bar_after_result_percent": 80, "bar_fixed_beforehand": 8, "bar_met": True,
                "entries_checked_by": "a synthetic checker", "entries_written_by": "a synthetic writer",
                "interval_90_percent": [60.0, 99.0], "ok_share_percent": 90.0, "rated_ok": 9, "rated_partial": 1,
                "rated_wrong": 0, "sample_size": 10, "second_rater_agreed": 5, "second_rater_rerated": 5,
            },
            "collector_rules_sha256": sha256_hex(b"synthetic collector rules"),
            "conditional_frames": conditional,
            "dataset": {"repo": "synthetic-org/synthetic-fact-entries", "revision": DATASET_REVISION},
            "entries_sha256": sha256_hex(b"synthetic entries"),
            "frames": len(everything),
            "frames_with_collector": with_collector,
            "ontology_collectors_sha256": sha256_hex(b"synthetic collectors"),
            "sources": {name: {k: sources[name][k] for k in ("commit", "licence", "repo")} for name in ("apache-kafka", "strimzi")},
        },
    }
    manifest["bundle_sha256"] = bundle_sha256(manifest)
    return manifest


def bundle_sha256(manifest: dict[str, Any]) -> str:
    return sha256_hex(sums_text([(a["sha256"], a["path"]) for a in manifest["artifacts"]]).encode("utf-8"))


def write_bundle(directory: Path, files: dict[str, bytes], manifest_bytes: bytes, sums: bytes | None = None) -> None:
    """Write the artifacts, ``manifest.json`` and ``SHA256SUMS`` (computed from the manifest unless given)."""
    directory.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        target = directory / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (directory / "manifest.json").write_bytes(manifest_bytes)
    if sums is None:
        try:
            manifest = json.loads(manifest_bytes)
            entries = [(a["sha256"], a["path"]) for a in manifest["artifacts"]] + [(sha256_hex(manifest_bytes), "manifest.json")]
            sums = sums_text(entries).encode("utf-8")
        except (KeyError, TypeError, ValueError):
            sums = b""  # a manifest broken on purpose: the loader rejects it before it reads SHA256SUMS
    (directory / "SHA256SUMS").write_bytes(sums)


Mutator = Callable[[Any], None]


def build_bundle(
    directory: Path,
    spec: Spec | None = None,
    *,
    mutate_frames: Callable[[dict[str, list[dict[str, Any]]]], None] | None = None,
    mutate_frames_late: Callable[[dict[str, list[dict[str, Any]]]], None] | None = None,
    mutate_index: Mutator | None = None,
    mutate_files: Mutator | None = None,
    mutate_manifest: Mutator | None = None,
    mutate_manifest_late: Mutator | None = None,
    sums: bytes | None = None,
) -> dict[str, Any]:
    """Write a valid bundle to ``directory`` and return its manifest.

    The ``mutate_*`` hooks break one layer and everything below it is sealed again: ``mutate_frames`` changes
    the parsed frames (the index, the counts and the checksums follow), ``mutate_frames_late`` changes them
    after the index and the counts were made (so the frame files disagree with both), ``mutate_index`` the index dict, then
    ``mutate_files`` the artifact bytes (the manifest hashes follow), ``mutate_manifest`` the manifest (the
    ``bundle_sha256`` follows). ``mutate_manifest_late`` runs after ``bundle_sha256`` is computed, and
    ``sums`` replaces ``SHA256SUMS``. ``manifest.json`` is always written canonically and ``SHA256SUMS`` is
    computed from the final manifest bytes unless given.
    """
    spec = spec or Spec()
    frames_by_file: dict[str, list[dict[str, Any]]] = {KAFKA_FRAMES: [], STRIMZI_FRAMES: []}
    for frame in sorted(spec.frames, key=lambda f: f.id):
        frames_by_file[f"facts/fact_frames.{frame.component}.jsonl"].append(frame_object(frame, spec))
    if mutate_frames:
        mutate_frames(frames_by_file)
    index = build_index(frames_by_file, spec)
    if mutate_index:
        mutate_index(index)
    pristine = copy.deepcopy(frames_by_file)
    if mutate_frames_late:
        mutate_frames_late(frames_by_file)
    files = make_files(spec, frames_by_file, index)
    if mutate_files:
        mutate_files(files)
    manifest = make_manifest(spec, files, pristine)
    if mutate_manifest:
        mutate_manifest(manifest)
        manifest["bundle_sha256"] = bundle_sha256(manifest)
    if mutate_manifest_late:
        mutate_manifest_late(manifest)
    write_bundle(directory, files, canonical_json(manifest), sums)
    return manifest


def bundle_files(directory: Path) -> dict[str, bytes]:
    """Every file below ``directory`` by relative path (the bundle on disk)."""
    return {p.relative_to(directory).as_posix(): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


if __name__ == "__main__":  # regenerate the committed fixture: python tests/kb_support.py
    import shutil

    shutil.rmtree(FIXTURE_BUNDLE, ignore_errors=True)
    build_bundle(FIXTURE_BUNDLE)
    print(f"wrote {sum(1 for _ in FIXTURE_BUNDLE.rglob('*') if _.is_file())} files")
