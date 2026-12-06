"""Export the pinned offline catalogues, schemas and command grammars.

Maintainer script. The service never runs it and never shells out. ``KSRE_LLM_CHECKOUT`` must
point at a local kafka-sre-llm checkout at the commit recorded below. It also reads
``kubectl --help`` and ``helm --help`` with a throwaway kubeconfig so the user's context is not
read or changed. It writes only under ``src/ksre_verifier/data/``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

LLM = Path(os.environ["KSRE_LLM_CHECKOUT"])
LLM_COMMIT = "0a8c27cc5e292b90518cb3205701a85a44b2944c"
ROOT = Path(__file__).resolve().parents[1] / "src" / "ksre_verifier" / "data"
CATALOGUES = {
    "kafka_config.json": LLM / "work/m4/catalogues/kafka_config.json",
    "kafka_config_history.json": LLM / "work/m4/catalogues/kafka_config_history.json",
    "kafka_cli.json": LLM / "work/m4/catalogues/kafka_cli.json",
    "strimzi_forbidden.json": LLM / "work/m4/catalogues_a3/strimzi_forbidden.json",
}
CRDS = [
    ("kafka", LLM / "raw_catalogue/strimzi-install/packaging/install/cluster-operator/040-Crd-kafka.yaml"),
    ("kafkaconnect", LLM / "raw_catalogue/strimzi-install/packaging/install/cluster-operator/041-Crd-kafkaconnect.yaml"),
    ("kafkatopic", LLM / "raw_catalogue/strimzi-install/packaging/install/cluster-operator/043-Crd-kafkatopic.yaml"),
    ("kafkauser", LLM / "raw_catalogue/strimzi-install/packaging/install/cluster-operator/044-Crd-kafkauser.yaml"),
    ("kafkanodepool", LLM / "raw_catalogue/strimzi-install/packaging/install/cluster-operator/045-Crd-kafkanodepool.yaml"),
    ("kafkaconnector", LLM / "raw_catalogue/strimzi-install/packaging/install/cluster-operator/047-Crd-kafkaconnector.yaml"),
    ("application", LLM / "raw_catalogue/argocd-crds/manifests/crds/application-crd.yaml"),
]
K8S_SWAGGER = LLM / "raw_catalogue/kubernetes-api/api/openapi-spec/swagger.json"
K8S_ROOTS = {
    "v1/Pod": "io.k8s.api.core.v1.Pod",
    "v1/Secret": "io.k8s.api.core.v1.Secret",
    "v1/ConfigMap": "io.k8s.api.core.v1.ConfigMap",
    "v1/PersistentVolumeClaim": "io.k8s.api.core.v1.PersistentVolumeClaim",
    "v1/Service": "io.k8s.api.core.v1.Service",
    "v1/Namespace": "io.k8s.api.core.v1.Namespace",
    "apps/v1/Deployment": "io.k8s.api.apps.v1.Deployment",
    "apps/v1/StatefulSet": "io.k8s.api.apps.v1.StatefulSet",
}
DROP = {
    "description",
    "example",
    "examples",
    "externalDocs",
    "x-kubernetes-validations",
    "x-kubernetes-list-map-keys",
    "x-kubernetes-list-type",
    "x-kubernetes-map-type",
    "x-kubernetes-patch-strategy",
    "x-kubernetes-patch-merge-key",
}
HELP_ENV = {
    **os.environ,
    "KUBECONFIG": "/dev/null",
    "HELM_CONFIG_HOME": "/tmp/ksre-helm-cfg",
    "HELM_CACHE_HOME": "/tmp/ksre-helm-cache",
    "HELM_DATA_HOME": "/tmp/ksre-helm-data",
    "HELM_NO_PLUGINS": "1",
}


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _strip(node):
    if isinstance(node, dict):
        return {k: _strip(v) for k, v in node.items() if k not in DROP}
    if isinstance(node, list):
        return [_strip(v) for v in node]
    return node


def _dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def _expected_llm_commit() -> None:
    commit = subprocess.check_output(["git", "-C", str(LLM), "rev-parse", "HEAD"], text=True).strip()
    recorded = subprocess.check_output(["git", "-C", str(LLM), "rev-parse", LLM_COMMIT], text=True).strip()
    if recorded != LLM_COMMIT:
        raise SystemExit("llm commit does not resolve")
    # The catalogues are gitignored build products pinned by hash in the commit's bundle spec.
    # HEAD may have moved; the files are checked against the bundle spec at LLM_COMMIT.
    del commit


def export_catalogues() -> dict[str, str]:
    spec = subprocess.check_output(["git", "-C", str(LLM), "show", f"{LLM_COMMIT}:configs/public_bundle/bundle.yaml"], text=True)
    wanted = {}
    for name in CATALOGUES:
        stem = name[: -len(".json")]
        match = re.search(rf"name: {stem}, set: \w+, path: [^,]+, sha256: ([0-9a-f]{{64}})", spec)
        if match is None:
            raise SystemExit(f"bundle spec has no pin for {stem}")
        wanted[name] = match.group(1)
    out = {}
    dest = ROOT / "catalogues"
    dest.mkdir(parents=True, exist_ok=True)
    for name, src in CATALOGUES.items():
        data = src.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != wanted[name]:
            raise SystemExit(f"{name} hash {digest} != bundle pin {wanted[name]}")
        target = dest / name
        target.write_bytes(data if data.endswith(b"\n") else data + b"\n")
        out[f"catalogues/{name}"] = _sha256(target)
    return out


def export_crds() -> dict[str, str]:
    import yaml

    out = {}
    dest = ROOT / "schemas"
    for _name, path in CRDS:
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]
        crd = next(d for d in docs if d.get("kind") == "CustomResourceDefinition")
        spec = crd["spec"]
        versions = {}
        for version in spec["versions"]:
            if version.get("served") and "schema" in version:
                versions[version["name"]] = _strip(version["schema"]["openAPIV3Schema"])
        if not versions:
            raise SystemExit(f"no served schema in {path}")
        body = {"group": spec["group"], "kind": spec["names"]["kind"], "versions": versions}
        target = dest / f"{spec['names']['kind']}.{spec['group']}.json"
        _dump(target, body)
        out[f"schemas/{target.name}"] = _sha256(target)
    return out


def export_openapi() -> dict[str, str]:
    swagger = json.loads(K8S_SWAGGER.read_text(encoding="utf-8"))
    definitions = swagger["definitions"]
    ref = re.compile(r"#/definitions/([^\"\s]+)")
    seen: set[str] = set()
    stack = list(K8S_ROOTS.values())
    while stack:
        name = stack.pop()
        if name in seen or name not in definitions:
            continue
        seen.add(name)
        for match in ref.findall(json.dumps(definitions[name])):
            if match not in seen:
                stack.append(match)
    body = {
        "roots": K8S_ROOTS,
        "definitions": {name: _strip(definitions[name]) for name in sorted(seen)},
    }
    target = ROOT / "schemas" / "kubernetes-openapi.json"
    _dump(target, body)
    return {"schemas/kubernetes-openapi.json": _sha256(target)}


def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, env=HELP_ENV, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode != 0 and not result.stdout:
        raise SystemExit(f"{argv} failed: {result.stderr[-200:]}")
    return result.stdout or result.stderr


def _kubectl_commands(text: str) -> list[str]:
    names = []
    section = ""
    for line in text.splitlines():
        if line and not line.startswith(" ") and line.endswith(":"):
            section = line
            continue
        if "plugin" in section.lower():
            continue
        match = re.match(r"  ([a-z0-9-]+)\s{2,}\S", line)
        if match and section:
            names.append(match.group(1))
    return names


def _helm_commands(text: str) -> list[str]:
    names = []
    section = False
    for line in text.splitlines():
        if line.startswith("Available Commands:"):
            section = True
            continue
        if section and (not line.strip() or line.startswith("Flags:") or line.startswith("Usage:")):
            if line.startswith("Flags:") or line.startswith("Usage:"):
                break
            continue
        if section:
            match = re.match(r"  ([a-z0-9-]+)\s{2,}\S", line)
            if match and match.group(1) != "help":
                names.append(match.group(1))
    return names


_KUBECTL_FLAG = re.compile(r"^\s+(?:(-\w),\s+)?(--[a-z0-9-]+)(?:=(.*))?:$")
_HELM_HEAD = re.compile(r"^(?:(-\w),\s+)?(--[a-z0-9-]+)(?:\s+(\S+))?$")


def _kubectl_flags(text: str, *, force: bool = False) -> dict[str, bool]:
    flags: dict[str, bool] = {}
    section = force
    for line in text.splitlines():
        if line.startswith("Options:") or line.startswith("Flags:"):
            section = True
            continue
        if section and not force and line and not line.startswith((" ", "\t")):
            section = False
        if not section:
            continue
        match = _KUBECTL_FLAG.match(line)
        if not match:
            continue
        short, long, default = match.group(1), match.group(2), match.group(3)
        takes = default is not None and default not in ("true", "false")
        flags[long] = takes
        if short:
            flags[short] = takes
    return flags


def _helm_flags(text: str) -> dict[str, bool]:
    flags: dict[str, bool] = {}
    section = False
    for line in text.splitlines():
        if line.startswith("Flags:") or line.startswith("Global Flags:"):
            section = True
            continue
        if section and line and not line.startswith(" "):
            break
        if not section or not line.startswith(" "):
            continue
        head = re.split(r"\s{2,}", line.strip(), maxsplit=1)[0]
        match = _HELM_HEAD.match(head)
        if not match:
            continue
        short, long, typed = match.group(1), match.group(2), match.group(3)
        takes = typed is not None and not typed.startswith("bool")
        flags[long] = takes
        if short:
            flags[short] = takes
    return flags


def _usage_takes_args(text: str) -> bool:
    for line in text.splitlines():
        if line.startswith("Usage:"):
            return bool(re.search(r"\b(TYPE|NAME|RESOURCE|FILE|CHART|RELEASE)\b", line))
    return False


def _walk(binary: str, prefix: list[str], commands_of, flags_of, depth: int = 0) -> dict:
    text = _run([binary, *prefix, "--help"])
    node = {
        "flags": flags_of(text),
        "args": _usage_takes_args(text),
        "commands": {},
    }
    if depth >= 3:
        return node
    for name in commands_of(text):
        if name in ("help", "options"):
            continue
        node["commands"][name] = _walk(binary, prefix + [name], commands_of, flags_of, depth + 1)
    return node


def export_commands() -> dict[str, str]:
    kubectl_version = _run(["kubectl", "version", "--client"]).strip().splitlines()[0]
    match = re.search(r"v\d+\.\d+\.\d+", kubectl_version)
    if match is None:
        raise SystemExit("kubectl version not recognised")
    helm_version = _run(["helm", "version", "--short"]).strip()
    helm_match = re.search(r"v\d+\.\d+\.\d+", helm_version)
    if helm_match is None:
        raise SystemExit("helm version not recognised")
    kubectl = {
        "program": "kubectl",
        "version": match.group(0),
        "global_flags": _kubectl_flags(_run(["kubectl", "options"]), force=True),
        "commands": {},
    }
    root = _run(["kubectl", "--help"])
    for name in _kubectl_commands(root):
        kubectl["commands"][name] = _walk("kubectl", [name], _kubectl_commands, _kubectl_flags)
    helm = {
        "program": "helm",
        "version": helm_match.group(0),
        "global_flags": _helm_flags(_run(["helm", "--help"])),
        "commands": {},
    }
    helm_root = _run(["helm", "--help"])
    for name in _helm_commands(helm_root):
        helm["commands"][name] = _walk("helm", [name], _helm_commands, _helm_flags)
    dest = ROOT / "commands"
    _dump(dest / "kubectl.json", kubectl)
    _dump(dest / "helm.json", helm)
    return {
        "commands/kubectl.json": _sha256(dest / "kubectl.json"),
        "commands/helm.json": _sha256(dest / "helm.json"),
        "_kubectl_version": match.group(0),
        "_helm_version": helm_match.group(0),
    }


def main() -> None:
    _expected_llm_commit()
    files = {}
    files.update(export_catalogues())
    files.update(export_crds())
    files.update(export_openapi())
    commands = export_commands()
    kubectl_version = commands.pop("_kubectl_version")
    helm_version = commands.pop("_helm_version")
    files.update(commands)
    pin = {
        "repository": "https://github.com/aywengo/kafka-sre-llm",
        "git_commit": LLM_COMMIT,
        "kafka": "4.3.2",
        "kafka_lines": ["4.1", "4.2", "4.3"],
        "strimzi": "1.3.1",
        "kubernetes": "v1.37.2",
        "argocd": "v3.6.1",
        "kubectl": kubectl_version,
        "helm": helm_version,
        "files": {name: files[name] for name in sorted(files)},
    }
    target = ROOT / "catalogue_pin.json"
    _dump(target, pin)
    print(f"wrote {target} ({len(pin['files'])} files)")


if __name__ == "__main__":
    main()
