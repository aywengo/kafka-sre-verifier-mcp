# Container image and Kubernetes reference contract

This document describes how to run `kafka-sre-verifier-mcp` as a container in a cluster. The manifests below are a **reference contract and documentation only**. This repository deploys nothing. No cluster is needed to build the image or to test the service, and no test or script in this repository contacts one.

Wire behaviour is defined in [`contract-v1.md`](contract-v1.md). The operational endpoints and the opt-in bind are in its section 8. The audit record is in [`audit-v1.md`](audit-v1.md). Where an authentication, tenancy or access-control question comes up, see [`cloud-integration.md`](cloud-integration.md).

Names are placeholders: `verifier` is the service, `gateway` is the one caller that may reach it. The manifests name no namespace, registry or cluster. Section 1 names the one registry path this repository publishes to. Replace the placeholders with your own.

## 1. The image

The `Dockerfile` at the repository root builds a two-stage image.

- **Builder.** A public Python image that ships `git`, because the ontology dependency `ksre` is a pinned git reference. `uv sync --locked --no-dev --no-editable` installs into `/opt/venv` from `uv.lock`, so the ontology is installed from the exact commit in the lock file and keeps its `direct_url.json`. The service uses that file to check the pinned commit at start (contract section 9). Bytecode is compiled at build time.
- **Runtime.** A public slim Python image. It receives `/opt/venv` and nothing else: no `git`, no `uv`, no build tools, no source tree, no tests, no `.git`. The build context is deny-all (`.dockerignore`) and admits only `pyproject.toml`, `uv.lock`, `README.md`, `LICENSE`, `src/` and `fixtures/v1/cases.json`.
- **Pinned bases.** Every `FROM` names a public image by tag and by the digest of its multi-architecture index, so an amd64 CI build and an arm64 local build use the same base release. A tag alone is never enough: the digest is what is pinned.
- **User.** `USER 10001:10001`, numeric, not root.
- **Environment.** `PYTHONDONTWRITEBYTECODE=1` and `PYTHONUNBUFFERED=1`.
- **Entry.** `ENTRYPOINT ["kafka-sre-verifier-mcp"]` and `CMD ["--transport", "http", "--audit-log"]`, both in exec form. The default command binds `127.0.0.1:8765` (the service default) and turns the audit stream on. In that form the port is reachable only from inside the container. A cluster deployment must pass the arguments in section 3.
- **Labels.** `org.opencontainers.image.title`, `.licenses`, `.source` and `.revision`. `.revision` comes from the build argument `REVISION` (empty by default). The service does not read it.

Build it with any OCI builder:

```sh
docker build --tag ksre-verifier:proof .
docker build --build-arg REVISION=<commit> --tag ksre-verifier:proof .
```

Reference the result in a manifest by digest, never by tag. The manifests below use the placeholder `<registry>/verifier@sha256:<digest>`. Publishing a GitHub release of this repository runs `.github/workflows/release-image.yml`. It builds the image at the tagged commit with `REVISION` set to that commit, runs the container proof on it, and publishes that same image to `ghcr.io/aywengo/kafka-sre-verifier-mcp` with three tags: the release tag (for example `v0.1.0`), the same tag without the leading `v` (`0.1.0`), and `sha-<first seven characters of the commit>`. It never publishes the tag `latest`. The release tag must be a version (`v1.2.3` or `1.2.3`, with an optional pre-release suffix); any other tag fails the job before anything is published, and a release marked as a pre-release publishes too, under its own tag. The workflow file that runs is the one at the tagged commit, so the tag must be on a commit that contains `.github/workflows/release-image.yml`; a release whose tag is on an older commit publishes nothing. The registry creates a new container package as private; until the owner of the package changes its visibility, pulling the image needs a login with read access to it. A manual run of the workflow is a dry run that builds and proves and publishes nothing. No pull request publishes an image. Tags can move, so manifests still reference the image by digest (the workflow prints the digest in its run summary), and the manifests below keep the placeholder `<registry>/verifier@sha256:<digest>`.

## 2. Runtime invariants the manifests rely on

Each row is a property of the service that the manifests below assume. The contract property is named.

| Invariant | Contract | What the manifests do with it |
|---|---|---|
| The service writes no file. | P1 | `readOnlyRootFilesystem: true`, no writable volume, no `emptyDir`. |
| The service opens no outbound connection by default. | P1 | `egress: []` in the network policy. The optional risk judge is the one exception (section 5) and is not enabled. |
| The service makes no DNS lookup. `Host` is compared as text. | section 8 | DNS egress is denied with everything else. |
| The service holds no state between requests, and the loaded knowledge base is immutable after startup. | P9 | Replicas are interchangeable. A new bundle is rolled out by restarting pods. |
| Logs and audit records go to stderr only. | section 8, `audit-v1.md` | A log collector reads the container stream. Nothing is written to disk. |
| The service reads no credential and no environment variable of its own. | P1, P4 | No `Secret`, no credential mount, no service account token. |

What is not an invariant: the service has no TLS, no authentication and no rate limit. Those belong to the gateway (`cloud-integration.md`).

## 3. Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: verifier
  labels:
    app: verifier
spec:
  replicas: 2
  selector:
    matchLabels:
      app: verifier
  template:
    metadata:
      labels:
        app: verifier
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: verifier
          image: "<registry>/verifier@sha256:<digest>"
          args:
            - --transport
            - http
            - --bind-non-loopback
            - --host
            - $(POD_IP)
            - --allowed-host
            - verifier
            - --audit-log
          env:
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
          ports:
            - name: http
              containerPort: 8765
              protocol: TCP
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            privileged: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
          startupProbe:
            httpGet:
              path: /readyz
              port: 8765
            periodSeconds: 2
            failureThreshold: 30
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8765
            periodSeconds: 5
            timeoutSeconds: 2
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8765
            periodSeconds: 10
            timeoutSeconds: 2
```

Notes on this manifest:

- **Arguments.** `--bind-non-loopback` is the explicit opt-in to a non-loopback bind (contract P7 and section 8). `--allowed-host verifier` adds the Service name to the accepted `Host` names. `--audit-log` writes one audit record per verification call to stderr.
- **Bind address.** `POD_IP` comes from the downward API (`status.podIP`), and Kubernetes expands `$(POD_IP)` in `args`. The server then binds the Pod address only. The literal bound address is always an accepted `Host` name, and the kubelet's probes use the Pod address as `Host`, so the probes pass the `Host` check without any extra header.
- **The alternative, `--host 0.0.0.0`.** The wildcard address is accepted by `--bind-non-loopback`, but it is not itself an accepted `Host` name. The kubelet's probes would then be refused with 421 unless each probe sets `httpHeaders` with `name: Host` and `value: localhost`. It also listens on every interface of the Pod. The Pod address is the reference choice: no probe header to maintain, and no listener on an interface the Pod was not meant to serve on.
- **Resources.** The requests and limits are starting values, not measurements. Size them from your own load.
- **Probes.** `/healthz` answers while the server is serving and checks nothing else, so it is the liveness probe. `/readyz` re-runs the ontology self-check (cached for a short fixed time) and checks that the loaded knowledge-base identity still matches the one taken at startup (a report of the verification made at startup, not a re-verification of the directories), so it is the readiness and startup probe. A successful probe writes no log line and no audit record.
- **No writable volume.** The manifest has no `volumes` entry. The proof script runs the image with no tmpfs.
- **Replicas.** The service is stateless, so replicas need no coordination.

### Optional: a knowledge bundle and an overlay

The two knowledge-base directories (contract section 12) are read once at startup. They are mounted read-only and passed with `--bundle-dir` and `--overlay-dir`. This is a fragment of the pod spec, not a complete manifest. The claim names are placeholders.

```yaml
containers:
  - name: verifier
    args:
      - --transport
      - http
      - --bind-non-loopback
      - --host
      - $(POD_IP)
      - --allowed-host
      - verifier
      - --audit-log
      - --bundle-dir
      - /kb/bundle
      - --overlay-dir
      - /kb/overlay
    volumeMounts:
      - name: knowledge-bundle
        mountPath: /kb/bundle
        readOnly: true
      - name: knowledge-overlay
        mountPath: /kb/overlay
        readOnly: true
volumes:
  - name: knowledge-bundle
    persistentVolumeClaim:
      claimName: verifier-knowledge-bundle
      readOnly: true
  - name: knowledge-overlay
    persistentVolumeClaim:
      claimName: verifier-knowledge-overlay
      readOnly: true
```

A rejected bundle or overlay ends the process with exit code 3 (contract section 8.1), so the container never listens and the pod never becomes ready. How the volumes are populated is outside this repository (`cloud-integration.md`, section 4).

## 4. Service

```yaml
apiVersion: v1
kind: Service
metadata:
  name: verifier
  labels:
    app: verifier
spec:
  selector:
    app: verifier
  ports:
    - name: http
      port: 8765
      targetPort: 8765
      protocol: TCP
```

The Service port and the target port are both `8765` on purpose. The `Host` check requires that a port, when the `Host` header carries one, equals the port the server is bound to (contract section 8). A caller that uses `http://verifier:<port>` sends `Host: verifier:<port>`. If the Service port differed from the bound port, that header would be refused with 421. A `Host` header with no port is accepted.

## 5. NetworkPolicy

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: verifier
spec:
  podSelector:
    matchLabels:
      app: verifier
  policyTypes:
    - Ingress
    - Egress
  egress: []
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: gateway
      ports:
        - protocol: TCP
          port: 8765
```

- **Egress.** `egress: []` with `Egress` in `policyTypes` denies all egress from the Pod, DNS included. The service resolves no name and opens no connection (P1), so nothing is lost.
- **Ingress.** One rule: Pods labelled `app: gateway`, TCP `8765`. The selector is a label selector only. There is no address block, so the policy names no address and works unchanged in any cluster.
- **Namespaces.** A bare `podSelector` in `from` selects Pods in the policy's own namespace. If the gateway runs in another namespace, add a `namespaceSelector` of your own. That is a choice of the operator and is not part of the reference.

What this policy does not cover:

- **Kubelet probes.** The probes come from the node. Whether a network policy applies to them depends on the network plugin. Many plugins always admit them, some do not. Test the probes with your plugin. If yours applies the policy to them, the operator must admit the node in their own policy. The reference policy does not.
- **Metrics.** A metrics scraper is not admitted by the reference policy. `/metrics` is reached through the gateway, or the operator adds a peer for the scraper in their own policy. `/metrics` carries no request text (contract section 8), but it is still not public.
- **The risk judge.** The optional judge (`--enable-risk-judge`) connects only to a loopback address, by design. Under this policy it can therefore only be a container in the same Pod. The reference deployment does not enable it, and this document does not define a judge sidecar.
- **Enforcement.** A `NetworkPolicy` object does nothing without a network plugin that enforces it. This repository does not test that.

## 6. The SecurityContext contract

| Setting | Value | Why |
|---|---|---|
| `automountServiceAccountToken` | `false` | The service never calls the Kubernetes API (P1). No token is mounted. |
| pod `runAsNonRoot` | `true` | The kubelet refuses a container that would start as root. |
| pod `runAsUser`, `runAsGroup` | `10001` | Matches the numeric `USER` of the image. |
| pod `seccompProfile.type` | `RuntimeDefault` | Restricts system calls to the runtime default. |
| container `allowPrivilegeEscalation` | `false` | No setuid gain. The service needs none. |
| container `readOnlyRootFilesystem` | `true` | The service writes no file (P1). |
| container `privileged` | `false` | The service needs no device or kernel access. |
| container `capabilities.drop` | `["ALL"]` | The service needs no capability. |
| volumes | none writable | No `emptyDir`. Knowledge-base mounts are `readOnly: true`. |

These settings fit the Pod Security Standard `restricted`: it requires non-root, no privilege escalation, all capabilities dropped and a seccomp profile. `readOnlyRootFilesystem` and `automountServiceAccountToken: false` are not required by that standard. The reference sets them because the service does not need what they remove. The reference sets no `hostNetwork`, `hostPID`, `hostPath` or host port.

## 7. The proof script

`scripts/container_proof.sh [tag]` builds the image and checks the properties above. CI runs the same script in its `container` job. Run it locally with `bash scripts/container_proof.sh`. An optional `REVISION` environment variable is forwarded to the build as `--build-arg REVISION=...` and checked against the image's revision label; the release workflow sets it. It uses `docker`, or the runtime named in `CONTAINER_RUNTIME` (`podman` is accepted and has not been exercised).

It starts the image with its own default user and default command, with `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--network none` and no tmpfs, and then shows:

1. the `listening` line on stderr, with the bound host `127.0.0.1`;
2. the user id is `10001`;
3. a write to `/` and a write under `/opt/venv` both fail;
4. `PYTHONDONTWRITEBYTECODE` is `1`, no `.git` directory exists in the image, and `git` and `uv` are not on the `PATH`;
5. from inside the container, against `127.0.0.1` only: `/healthz`, `/readyz` (ready, ontology `ok`), `/metrics`, `/v1/tools` and one tool call answer as documented, and the metrics show that call;
6. stderr holds exactly one audit record for that one call.

It removes the container on exit, also on failure, and it can be run twice in a row.

What the proof does not show: it does not run a cluster, apply a manifest or test a network policy, and it does not test the non-loopback bind (`--bind-non-loopback`), which is tested in the unit tests of the service. It builds for the architecture of the machine that runs it. It does not scan or sign the image. The published image is a single-architecture image built on the workflow runner (linux/amd64 on `ubuntu-latest`), and it is not signed and not scanned. `tests/test_container_contract.py` checks the Dockerfile, `.dockerignore` and the manifests in this document as text, without a container runtime.
