# syntax=docker/dockerfile:1
#
# kafka-sre-verifier-mcp: minimal two-stage image.
# Every base image is a public image pinned by the digest of its multi-architecture index.

FROM ghcr.io/astral-sh/uv:0.9.11@sha256:5aa820129de0a600924f166aec9cb51613b15b68f1dcd2a02f31a500d2ede568 AS uv

# Builder: the full image ships git, which the pinned git dependency (ksre) needs.
FROM docker.io/library/python:3.12-bookworm@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7 AS builder

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1

WORKDIR /build
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src/ src/
COPY fixtures/v1/cases.json fixtures/v1/cases.json

# The ontology is installed from the exact commit in uv.lock, so the installed
# distribution keeps its direct_url.json and the service can verify the pin.
RUN uv sync --locked --no-dev --no-editable

# Runtime: the virtual environment only. No git, no uv, no build tools, no source tree.
FROM docker.io/library/python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime

ARG REVISION=""
LABEL org.opencontainers.image.title="kafka-sre-verifier-mcp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/aywengo/kafka-sre-verifier-mcp" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=builder /opt/venv /opt/venv

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001
EXPOSE 8765
ENTRYPOINT ["kafka-sre-verifier-mcp"]
CMD ["--transport", "http", "--audit-log"]
