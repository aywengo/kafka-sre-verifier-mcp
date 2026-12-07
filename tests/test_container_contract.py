"""Static checks of the container files, the reference manifests and the CI job. No container runtime is used.

The runtime proof is scripts/container_proof.sh, run by its own CI job.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"
DOCKERIGNORE = ROOT / ".dockerignore"
DEPLOYMENT_DOC = ROOT / "docs" / "cloud-deployment.md"
INTEGRATION_DOC = ROOT / "docs" / "cloud-integration.md"
PROOF_SCRIPT = ROOT / "scripts" / "container_proof.sh"
SMOKE_SCRIPT = ROOT / "scripts" / "container_smoke.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release-image.yml"
RELEASE_TAGS_SCRIPT = ROOT / "scripts" / "release_image_tags.sh"
README = ROOT / "README.md"

PORT = 8765
REGISTRY_PREFIXES = ("docker.io/", "ghcr.io/")
CHECKOUT = "actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5"


def _instructions(text: str) -> list[tuple[str, str]]:
    """Dockerfile instructions as (KEYWORD, rest), with continuation lines joined and comments dropped."""
    out: list[tuple[str, str]] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not pending and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            pending += line[:-1].rstrip() + " "
            continue
        full = (pending + line).strip()
        pending = ""
        keyword, _, rest = full.partition(" ")
        out.append((keyword.upper(), rest.strip()))
    return out


def _stages() -> list[list[tuple[str, str]]]:
    stages: list[list[tuple[str, str]]] = []
    for item in _instructions(DOCKERFILE.read_text()):
        if item[0] == "FROM":
            stages.append([])
        if stages:
            stages[-1].append(item)
    return stages


def _exec_form(rest: str) -> list[str]:
    assert rest.startswith("[") and rest.endswith("]"), f"not exec form: {rest!r}"
    value = yaml.safe_load(rest)
    assert isinstance(value, list) and all(isinstance(v, str) for v in value)
    return value


def _doc_blocks(path: Path) -> list[object]:
    text = path.read_text()
    blocks = re.findall(r"^```yaml\n(.*?)^```", text, flags=re.S | re.M)
    docs: list[object] = []
    for block in blocks:
        docs.extend(d for d in yaml.safe_load_all(block) if d is not None)
    return docs


def _of_kind(kind: str) -> list[dict]:
    return [d for d in _doc_blocks(DEPLOYMENT_DOC) if isinstance(d, dict) and d.get("kind") == kind]


def _walk(value):
    yield value
    if isinstance(value, dict):
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)


def _deployment() -> dict:
    found = _of_kind("Deployment")
    assert len(found) == 1
    return found[0]


def _pod_spec() -> dict:
    return _deployment()["spec"]["template"]["spec"]


def _container() -> dict:
    containers = _pod_spec()["containers"]
    assert len(containers) == 1
    return containers[0]


# ---------------------------------------------------------------- Dockerfile


def test_every_from_is_a_public_image_pinned_by_digest() -> None:
    froms = [rest for kw, rest in _instructions(DOCKERFILE.read_text()) if kw == "FROM"]
    assert len(froms) >= 2
    for rest in froms:
        reference = rest.split()[0]
        assert reference.startswith(REGISTRY_PREFIXES), reference
        assert re.search(r"@sha256:[0-9a-f]{64}$", reference), reference


def test_final_stage_runs_as_a_numeric_non_root_user_with_no_bytecode() -> None:
    final = _stages()[-1]
    users = [rest for kw, rest in final if kw == "USER"]
    assert users, "no USER in the final stage"
    user = users[-1]
    assert re.fullmatch(r"[0-9]+(:[0-9]+)?", user), user
    assert int(user.split(":")[0]) > 0
    env_text = " ".join(rest for kw, rest in final if kw == "ENV")
    assert re.search(r"\bPYTHONDONTWRITEBYTECODE=1\b", env_text)


def test_no_add_no_broad_copy_and_nothing_copies_git() -> None:
    for kw, rest in _instructions(DOCKERFILE.read_text()):
        assert kw != "ADD"
        if kw == "COPY":
            args = [a for a in rest.split() if not a.startswith("--")]
            sources = args[:-1]
            for source in sources:
                assert source not in (".", "./", "*"), rest
                assert ".git" not in source.split("/"), rest
            assert not re.match(r"\.\s", rest), rest
    assert not re.search(r"^#\s*syntax\s*=", DOCKERFILE.read_text(), re.M | re.I)  # no frontend directive: it would pull an unpinned image
    assert not re.search(r"\bapt(-get)?\b", DOCKERFILE.read_text().replace("\n#", "\n"))  # no package installs


def test_entrypoint_and_cmd_are_exec_form_and_default_binds_loopback() -> None:
    final = _stages()[-1]
    entry = [rest for kw, rest in final if kw == "ENTRYPOINT"]
    cmd = [rest for kw, rest in final if kw == "CMD"]
    assert len(entry) == 1 and len(cmd) == 1
    assert _exec_form(entry[0]) == ["kafka-sre-verifier-mcp"]
    args = _exec_form(cmd[0])
    assert "--host" not in args
    assert "--bind-non-loopback" not in args
    assert "--audit-log" in args
    assert args[:2] == ["--transport", "http"]
    assert any(kw == "EXPOSE" and rest == str(PORT) for kw, rest in final)


# ------------------------------------------------------------- .dockerignore


def test_dockerignore_denies_everything_by_default() -> None:
    lines = [ln.strip() for ln in DOCKERIGNORE.read_text().splitlines()]
    rules = [ln for ln in lines if ln and not ln.startswith("#")]
    assert rules[0] == "*"
    for rule in rules:
        if rule.startswith("!"):
            parts = rule[1:].strip("/").split("/")
            assert parts[0] not in {".git", "tests", ".venv", "docs", ".github"}, rule
            assert ".git" not in parts and ".venv" not in parts, rule
    includes = {r[1:] for r in rules if r.startswith("!")}
    assert {"pyproject.toml", "uv.lock", "README.md", "LICENSE", "fixtures/v1/cases.json"} <= includes


# ---------------------------------------------------------------- manifests


def test_exactly_one_deployment_service_and_network_policy() -> None:
    kinds = [d.get("kind") for d in _doc_blocks(DEPLOYMENT_DOC) if isinstance(d, dict) and "kind" in d]
    assert sorted(kinds) == ["Deployment", "NetworkPolicy", "Service"]


def test_deployment_security_settings() -> None:
    deployment = _deployment()
    assert deployment["metadata"]["labels"] == {"app": "verifier"}
    assert deployment["metadata"]["name"] == "verifier"
    assert deployment["spec"]["template"]["metadata"]["labels"] == {"app": "verifier"}
    pod = _pod_spec()
    assert pod["automountServiceAccountToken"] is False
    ctx = pod["securityContext"]
    assert ctx["runAsNonRoot"] is True
    assert ctx["runAsUser"] == 10001
    assert ctx["runAsGroup"] == 10001
    assert ctx["seccompProfile"]["type"] == "RuntimeDefault"
    cctx = _container()["securityContext"]
    assert cctx["allowPrivilegeEscalation"] is False
    assert cctx["readOnlyRootFilesystem"] is True
    assert cctx["privileged"] is False
    assert cctx["capabilities"]["drop"] == ["ALL"]
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        assert not pod.get(key)


def test_deployment_container_shape() -> None:
    container = _container()
    assert container["image"] == "<registry>/verifier@sha256:<digest>"
    args = container["args"]
    for flag in ("--bind-non-loopback", "--audit-log", "--allowed-host"):
        assert flag in args
    assert args[args.index("--host") + 1] == "$(POD_IP)"
    assert args[args.index("--allowed-host") + 1] == "verifier"
    env = {e["name"]: e for e in container["env"]}
    assert env["POD_IP"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
    assert [p["containerPort"] for p in container["ports"]] == [PORT]
    for kind in ("requests", "limits"):
        assert {"cpu", "memory"} <= set(container["resources"][kind])


def test_probes_hit_the_health_and_ready_paths_on_the_service_port() -> None:
    container = _container()
    expect = {"livenessProbe": "/healthz", "readinessProbe": "/readyz", "startupProbe": "/readyz"}
    for name, path in expect.items():
        probe = container[name]["httpGet"]
        assert probe["path"] == path
        assert probe["port"] == PORT
        assert "host" not in probe


def test_no_writable_volume_anywhere_in_the_manifests() -> None:
    docs = _doc_blocks(DEPLOYMENT_DOC)
    for doc in docs:
        for node in _walk(doc):
            if isinstance(node, dict):
                assert "emptyDir" not in node
                assert "hostPath" not in node
                assert "volumeMounts" not in node or all(m.get("readOnly") is True for m in node["volumeMounts"])
                for volume in node.get("volumes", []) if isinstance(node.get("volumes"), list) else []:
                    claim = volume.get("persistentVolumeClaim")
                    assert claim is None or claim.get("readOnly") is True
    assert "volumes" not in _pod_spec()
    assert "volumeMounts" not in _container()


def test_optional_fragment_mounts_read_only_and_passes_the_directory_flags() -> None:
    fragments = [d for d in _doc_blocks(DEPLOYMENT_DOC) if isinstance(d, dict) and "containers" in d]
    assert len(fragments) == 1
    fragment = fragments[0]
    args = fragment["containers"][0]["args"]
    assert "--bundle-dir" in args and "--overlay-dir" in args
    mounts = fragment["containers"][0]["volumeMounts"]
    assert len(mounts) == 2 and all(m["readOnly"] is True for m in mounts)
    assert {m["mountPath"] for m in mounts} == {args[args.index("--bundle-dir") + 1], args[args.index("--overlay-dir") + 1]}


def test_service_ports_are_equal() -> None:
    (service,) = _of_kind("Service")
    assert service["metadata"]["name"] == "verifier"
    assert service["spec"]["selector"] == {"app": "verifier"}
    (port,) = service["spec"]["ports"]
    assert port["port"] == PORT and port["targetPort"] == PORT


def test_network_policy_denies_egress_and_admits_only_the_gateway() -> None:
    (policy,) = _of_kind("NetworkPolicy")
    spec = policy["spec"]
    assert spec["podSelector"] == {"matchLabels": {"app": "verifier"}}
    assert set(spec["policyTypes"]) == {"Ingress", "Egress"}
    assert spec["egress"] == []
    (rule,) = spec["ingress"]
    (peer,) = rule["from"]
    assert peer == {"podSelector": {"matchLabels": {"app": "gateway"}}}
    assert rule["ports"] == [{"protocol": "TCP", "port": PORT}]
    assert not any(isinstance(n, dict) and "ipBlock" in n for n in _walk(policy))


def test_manifest_names_are_the_placeholders() -> None:
    allowed = {"verifier", "gateway"}
    for doc in _doc_blocks(DEPLOYMENT_DOC):
        if not isinstance(doc, dict) or "kind" not in doc:
            continue
        assert "namespace" not in doc["metadata"]
        name = doc["metadata"]["name"]
        assert name in allowed, name


# ------------------------------------------------------------------ hygiene

HYGIENE_FILES = [DEPLOYMENT_DOC, INTEGRATION_DOC, DOCKERFILE, DOCKERIGNORE, PROOF_SCRIPT, SMOKE_SCRIPT, RELEASE_WORKFLOW, RELEASE_TAGS_SCRIPT]
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
CIDR = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){0,3}/\d{1,2}\b")
TLDS = "com|org|net|io|dev|local|internal|cluster|svc|example|test|invalid|localdomain|co|ai|cloud|app"
DOMAIN = re.compile(rf"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:{TLDS})\b", re.I)
ALLOWED_DOMAINS = {"docker.io", "ghcr.io", "github.com", "networking.k8s.io"}
HOME_PATH = re.compile("(?:/Us" + "ers/|/ho" + "me/|~/|C:\\\\Us" + "ers\\\\)")
KUBECTL_APPLY = re.compile(r"kubectl\s+(?:apply|create|replace|patch|delete|config|--context)", re.I)


def _readme_section() -> str:
    text = README.read_text()
    match = re.search(r"^## Cloud readiness\n(.*?)(?=^## )", text, flags=re.S | re.M)
    assert match, "README has no Cloud readiness section"
    return match.group(0)


def _hygiene_texts() -> list[tuple[str, str]]:
    return [(p.name, p.read_text()) for p in HYGIENE_FILES] + [("README cloud section", _readme_section())]


@pytest.mark.parametrize("name,text", _hygiene_texts(), ids=lambda v: v if len(v) < 40 else "text")
def test_public_hygiene(name: str, text: str) -> None:
    for match in IPV4.findall(text):
        assert match in {"127.0.0.1", "0.0.0.0"}, (name, match)
    assert not CIDR.findall(text), name
    assert not KUBECTL_APPLY.search(text), name
    assert not HOME_PATH.search(text), name
    for domain in DOMAIN.findall(text):
        assert domain.lower() in ALLOWED_DOMAINS, (name, domain)


def test_hygiene_scan_actually_detects() -> None:
    # the detector self-test inputs are assembled at run time, so the file holds none of the shapes it looks for
    other_ip = ".".join(("10", "1", "2", "3"))
    cidr = ".".join(("10", "0", "0", "0")) + "/" + "8"
    domain = ".".join(("registry", "example", "com"))
    home_path = "/" + "Users" + "/" + "someone" + "/x"
    assert IPV4.findall(f"host {other_ip} and 127.0.0.1") == [other_ip, "127.0.0.1"]
    assert CIDR.findall(f"range {cidr}") == [cidr]
    assert DOMAIN.findall(f"see {domain} now") == [domain]
    assert KUBECTL_APPLY.search("run kubectl apply -f x")
    assert HOME_PATH.search(home_path)


def test_documents_do_not_overclaim_authority() -> None:
    text = INTEGRATION_DOC.read_text()
    assert "no authentication" in text
    assert "grants_write_authority: false" in text
    assert "deterministic" in text


# ----------------------------------------------------------------------- CI


def test_ci_container_job_is_hard_and_secret_free_and_other_jobs_are_unchanged() -> None:
    text = CI.read_text()
    workflow = yaml.safe_load(text)
    jobs = workflow["jobs"]
    assert set(jobs) == {"test", "ontology-pin", "container"}
    assert workflow["permissions"] == {"contents": "read"}

    test_job = jobs["test"]
    assert test_job["if"] == "github.event_name != 'schedule'"
    assert test_job["runs-on"] == "ubuntu-latest"
    assert test_job["strategy"]["matrix"]["python-version"] == ["3.11", "3.12", "3.13"]
    assert test_job["steps"][0]["uses"].startswith(CHECKOUT)
    assert "uv sync --locked" in test_job["steps"][2]["run"]
    assert "uv run pytest -ra" in test_job["steps"][3]["run"]

    pin = jobs["ontology-pin"]
    assert pin["runs-on"] == "ubuntu-latest"
    assert pin["steps"][0]["uses"].startswith(CHECKOUT)
    assert "python3 scripts/check_ontology_pin.py" in pin["steps"][2]["run"]

    container = jobs["container"]
    assert container["if"] == "github.event_name != 'schedule'"
    assert container["runs-on"] == "ubuntu-latest"
    assert "permissions" not in container
    assert "continue-on-error" not in container
    assert container["steps"][0]["uses"].startswith(CHECKOUT)
    assert [s["run"] for s in container["steps"][1:]] == ["bash scripts/container_proof.sh"]
    block = text[text.index("\n  container:"):]
    assert "secrets." not in block
    assert "continue-on-error" not in block
    assert "login" not in block and "push" not in block and "cache" not in block


def test_scripts_have_no_registry_login_and_no_push() -> None:
    for path in (PROOF_SCRIPT, SMOKE_SCRIPT):
        text = path.read_text()
        assert not re.search(r"\b(login|push)\b", text), path.name
    assert "kubectl" not in PROOF_SCRIPT.read_text()
    script = PROOF_SCRIPT.read_text()
    for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--network none"):
        assert flag in script
    assert "--tmpfs" not in script
    assert "trap cleanup EXIT" in script
