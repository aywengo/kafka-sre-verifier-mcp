#!/usr/bin/env python3
"""Resolve a pushed image reference to one linux platform manifest digest.

``docker manifest create`` rejects an OCI image index. A GitHub-hosted build
pushes that index: the linux platform manifest plus an ``unknown/unknown``
provenance attestation. This reads ``docker manifest inspect`` JSON on stdin
and prints ``<image>@sha256:<child>`` for the single ``linux/<architecture>``
entry. A single-platform image manifest is printed unchanged.

Standard library only. Nothing is fetched.

  python3 scripts/resolve_platform_digest.py --image IMAGE --architecture amd64 --digest IMAGE@sha256:...
"""

from __future__ import annotations

import argparse
import json
import re
import sys

IMAGE = "ghcr.io/aywengo/kafka-sre-verifier-mcp"
DIGEST_RE = re.compile(r"^ghcr\.io/aywengo/kafka-sre-verifier-mcp@sha256:[0-9a-f]{64}$")
CHILD_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ARCHITECTURES = {"amd64", "arm64"}
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


class ResolveError(Exception):
    """The inspect document cannot be reduced to one platform manifest."""


def resolve_platform_digest(document: dict, *, image: str, architecture: str, digest: str) -> str:
    if image != IMAGE:
        raise ResolveError("the image must be ghcr.io/aywengo/kafka-sre-verifier-mcp")
    if architecture not in ARCHITECTURES:
        raise ResolveError("the architecture must be amd64 or arm64")
    if DIGEST_RE.fullmatch(digest) is None or not digest.startswith(image + "@"):
        raise ResolveError("the pushed digest is not an immutable image digest")
    if not isinstance(document, dict):
        raise ResolveError("the manifest inspect document is not an object")

    media_type = document.get("mediaType")
    if media_type in MANIFEST_TYPES:
        return digest
    if media_type not in INDEX_TYPES:
        raise ResolveError("the manifest media type is not an image manifest or an index")

    entries = document.get("manifests")
    if not isinstance(entries, list):
        raise ResolveError("the image index has no manifest list")
    matches: list[object] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        platform = entry.get("platform")
        if not isinstance(platform, dict):
            continue
        if platform.get("os") == "linux" and platform.get("architecture") == architecture:
            matches.append(entry.get("digest"))
    if len(matches) != 1:
        raise ResolveError(f"expected one linux/{architecture} manifest, found {len(matches)}")
    child = matches[0]
    if not isinstance(child, str) or CHILD_RE.fullmatch(child) is None:
        raise ResolveError("the platform manifest digest is not an immutable image digest")
    resolved = f"{image}@{child}"
    if DIGEST_RE.fullmatch(resolved) is None:
        raise ResolveError("the platform manifest digest is not an immutable image digest")
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve a pushed digest to one linux platform manifest.")
    parser.add_argument("--image", required=True)
    parser.add_argument("--architecture", required=True)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args(argv)
    try:
        document = json.load(sys.stdin)
    except json.JSONDecodeError:
        print("the manifest inspect document is not JSON", file=sys.stderr)
        return 1
    try:
        resolved = resolve_platform_digest(
            document, image=args.image, architecture=args.architecture, digest=args.digest
        )
    except ResolveError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(resolved)
    return 0


if __name__ == "__main__":
    sys.exit(main())
