"""Helpers of the operational-endpoint tests: an in-process HTTP server on loopback and a strict exposition parser."""

from __future__ import annotations

import re
import socket
import threading
from typing import Any

from ksre_verifier.core import Verifier
from ksre_verifier.http_loopback import make_server
from transport_harness import parse_response

MARKER = "OPS-HOSTILE-MARKER-4f1d"
LOCAL = "127.0.0.1"


class InProcessServer:
    """``make_server`` on an ephemeral port in a thread; every connection goes to 127.0.0.1."""

    def __init__(self, verifier: Any = None, host: str = LOCAL, **kwargs: Any) -> None:
        self.verifier = verifier if verifier is not None else Verifier()
        self.server = make_server(self.verifier, host, 0, **kwargs)
        self.port = int(self.server.server_address[1])
        self.bound_host = str(self.server.server_address[0])
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(10)

    def __enter__(self) -> "InProcessServer":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def raw(self, data: bytes, timeout: float = 30.0) -> tuple[int, dict[str, str], bytes]:
        with socket.create_connection((LOCAL, self.port), timeout=timeout) as sock:
            sock.sendall(data)
            chunks = []
            try:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except ConnectionResetError:
                pass
        status, headers, body = parse_response(b"".join(chunks))
        assert len(body) == int(headers["content-length"])
        return status, headers, body

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None,
                host: str | None = "default") -> tuple[int, dict[str, str], bytes]:
        lines = [f"{method} {path} HTTP/1.1"]
        sent = dict(headers or {})
        if host == "default":
            lines.append(f"Host: {LOCAL}:{self.port}")
        elif host is not None:
            lines.append(f"Host: {host}")
        if body is not None:
            sent.setdefault("Content-Length", str(len(body)))
        lines += [f"{k}: {v}" for k, v in sent.items()]
        return self.raw(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + (body or b""))


_NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
_SAMPLE = re.compile(rf'({_NAME})(?:\{{((?:[a-z_]+="[^"\\\n]*")(?:,[a-z_]+="[^"\\\n]*")*)\}})? (-?[0-9]+(?:\.[0-9]+)?(?:e[-+]?[0-9]+)?|\+Inf)')
_LABEL = re.compile(r'([a-z_]+)="([^"\\\n]*)"')


def parse_exposition(text: str) -> tuple[dict[str, str], list[tuple[str, dict[str, str], float]]]:
    """A strict parser: returns ``({family: type}, [(name, labels, value)])``. Anything off the format fails an assertion."""
    assert text.endswith("\n") and "\r" not in text
    types: dict[str, str] = {}
    helps: set[str] = set()
    samples: list[tuple[str, dict[str, str], float]] = []
    for line in text[:-1].split("\n"):
        if line.startswith("# HELP "):
            helps.add(line.split(" ", 3)[2])
        elif line.startswith("# TYPE "):
            _, _, name, kind = line.split(" ")
            assert kind in ("counter", "gauge", "histogram") and name not in types
            types[name] = kind
        else:
            match = _SAMPLE.fullmatch(line)
            assert match is not None, line
            labels = dict(_LABEL.findall(match.group(2) or ""))
            assert len(labels) == (match.group(2) or "").count('="'), line
            samples.append((match.group(1), labels, float(match.group(3).replace("+Inf", "inf"))))
    assert helps == set(types)
    return types, samples


def sample_value(samples: list[tuple[str, dict[str, str], float]], name: str, **labels: str) -> float:
    found = [value for sample, got, value in samples if sample == name and got == labels]
    return found[0] if found else 0.0
