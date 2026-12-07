#!/usr/bin/env bash
# Build the image and prove its runtime properties. CI and a developer run the same commands.
#
#   bash scripts/container_proof.sh [image-tag]
#
# CONTAINER_RUNTIME selects the runtime (default: docker; CONTAINER_RUNTIME=podman is accepted and has not been exercised).
# REVISION, when set and non-empty, is passed to the build as --build-arg REVISION=... and the built image's
# org.opencontainers.image.revision label is checked against it. When it is unset or empty the build is unchanged.
# The container runs with a read-only root, no capabilities, no new privileges, no network and no tmpfs.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="${1:-ksre-verifier:proof}"
RT="${CONTAINER_RUNTIME:-docker}"
WAIT_SECONDS=30
cid=""

fail() {
  echo "container proof: FAILED: $*" >&2
  exit 1
}

cleanup() {
  if [ -n "$cid" ]; then
    "$RT" stop --time 2 "$cid" >/dev/null 2>&1 || true
    "$RT" rm -f "$cid" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "== 1. build $TAG"
if [ -n "${REVISION:-}" ]; then
  "$RT" build --build-arg "REVISION=$REVISION" --tag "$TAG" .
  label="$("$RT" image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$TAG")"
  [ "$label" = "$REVISION" ] || fail "the revision label is '$label', expected '$REVISION'"
  echo "revision label: $label"
else
  "$RT" build --tag "$TAG" .
fi

echo "== 2. start (read-only root, all capabilities dropped, no new privileges, no network)"
cid="$("$RT" run --detach --read-only --cap-drop ALL --security-opt no-new-privileges --network none "$TAG")"

echo "== 3. wait for the listening line (at most ${WAIT_SECONDS}s)"
listening=""
i=0
while [ "$i" -lt "$((WAIT_SECONDS * 2))" ]; do
  listening="$("$RT" logs "$cid" 2>&1 >/dev/null | grep -m1 '"event":"listening"' || true)"
  [ -n "$listening" ] && break
  [ "$("$RT" inspect --format '{{.State.Running}}' "$cid")" = "true" ] || fail "the container exited before it listened"
  sleep 0.5
  i=$((i + 1))
done
[ -n "$listening" ] || fail "no listening line within ${WAIT_SECONDS}s"
echo "$listening"

echo "== 4. runtime properties"
uid="$("$RT" exec "$cid" id -u)"
[ "$uid" = "10001" ] || fail "user id is $uid, expected 10001"
echo "user id: $uid"

case "$listening" in
  *'"host":"127.0.0.1"'*) echo "bound host: 127.0.0.1" ;;
  *) fail "the listening line does not show host 127.0.0.1" ;;
esac

if "$RT" exec "$cid" touch /proof-write-test 2>/dev/null; then fail "wrote to the root filesystem"; fi
echo "write to / fails"
if "$RT" exec "$cid" touch /opt/venv/proof-write-test 2>/dev/null; then fail "wrote to the virtual environment"; fi
echo "write under /opt/venv fails"

"$RT" exec "$cid" sh -c 'test "${PYTHONDONTWRITEBYTECODE:-}" = 1' || fail "PYTHONDONTWRITEBYTECODE is not 1"
echo "PYTHONDONTWRITEBYTECODE=1"

gits="$("$RT" exec "$cid" find / -xdev -name .git 2>/dev/null || true)"
[ -z "$gits" ] || fail "a .git path exists in the image"
echo "no .git in the image"

"$RT" exec "$cid" sh -c 'command -v git >/dev/null 2>&1 || command -v uv >/dev/null 2>&1' && fail "git or uv is on the PATH"
echo "git and uv are not on the PATH"

echo "== 5. smoke test inside the container (127.0.0.1 only)"
"$RT" exec -i "$cid" python - < scripts/container_smoke.py

echo "== 6. audit stream"
records="$("$RT" logs "$cid" 2>&1 >/dev/null | grep '"schema_version":1' || true)"
count="$(printf '%s' "$records" | grep -c . || true)"
[ "$count" = "1" ] || fail "expected exactly one audit record on stderr, found $count"
case "$records" in
  *'"request_hash":"sha256:'*) ;;
  *) fail "the audit record has no request_hash" ;;
esac
echo "$records"

echo "container proof: ok"
