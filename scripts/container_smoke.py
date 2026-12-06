"""Smoke test of the running service, from inside its container.

Standard library only. It talks to 127.0.0.1 and nothing else, makes exactly one tool call, prints one
short line per check and exits non-zero on the first failure.

    docker exec -i <container> python - < scripts/container_smoke.py
"""

import http.client
import json
import sys

HOST = "127.0.0.1"
PORT = 8765
TOOLS = (
    "check_action",
    "plan_diagnostics",
    "check_config",
    "check_manifest",
    "check_command",
    "lookup_fact_frames",
    "lookup_kb",
    "evaluate_risk",
)
VERDICTS = ("pass", "repair", "block", "escalate")
# A request that passes: it is case KSV1-CM-001 of fixtures/v1/cases.json.
CALL_PATH = "/v1/check-command"
CALL_TOOL = "check_command"
CALL_BODY = {"api_version": "1", "command": "kubectl get pods -n kafka"}


def fail(message):
    print("FAIL " + message)
    sys.exit(1)


def ok(message):
    print("ok   " + message)


def request(method, path, body=None):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    try:
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        return response.status, response.getheader("Content-Type") or "", response.read()
    finally:
        conn.close()


def main():
    status, _, body = request("GET", "/healthz")
    if status != 200 or body != b'{"status":"ok"}':
        fail("GET /healthz")
    ok("GET /healthz 200 {\"status\":\"ok\"}")

    status, _, body = request("GET", "/readyz")
    ready = json.loads(body) if status == 200 else {}
    if status != 200 or ready.get("status") != "ready" or ready.get("checks", {}).get("ontology") != "ok":
        fail("GET /readyz")
    ok("GET /readyz 200 ready, ontology ok")

    status, ctype, body = request("GET", "/metrics")
    if status != 200 or not ctype.startswith("text/plain") or b"ksre_verifier_build_info" not in body:
        fail("GET /metrics")
    ok("GET /metrics 200 text/plain, ksre_verifier_build_info present")

    status, _, body = request("GET", "/v1/tools")
    text = body.decode("utf-8", "replace")
    if status != 200 or [name for name in TOOLS if name not in text]:
        fail("GET /v1/tools")
    ok("GET /v1/tools 200, %d tools listed" % len(TOOLS))

    status, _, body = request("POST", CALL_PATH, CALL_BODY)
    envelope = json.loads(body) if status == 200 else {}
    verdict = envelope.get("result", {}).get("verdict") if isinstance(envelope, dict) else None
    if status != 200 or envelope.get("tool") != CALL_TOOL or verdict not in VERDICTS:
        fail("POST " + CALL_PATH)
    ok("POST %s 200 verdict %s" % (CALL_PATH, verdict))

    status, _, body = request("GET", "/metrics")
    lines = body.decode("utf-8", "replace").splitlines()
    wanted = [
        line for line in lines
        if line.startswith("ksre_verifier_verifications_total{") and 'tool="%s"' % CALL_TOOL in line
    ]
    if status != 200 or not wanted:
        fail("GET /metrics after the call")
    ok("GET /metrics shows ksre_verifier_verifications_total for " + CALL_TOOL)


main()
