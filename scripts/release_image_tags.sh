#!/usr/bin/env bash
# Print the image tags to publish for a release, one per line, without duplicates (a tag already listed is skipped).
#
#   bash scripts/release_image_tags.sh <release-tag> <commit-sha>
#
# The release tag must be a version: an optional single leading "v", then MAJOR.MINOR.PATCH as decimal numbers, then an
# optional pre-release or build suffix of image-tag-safe characters (v0.1.0, 0.1.0 and v1.0.0-rc.1 pass; main, sha-b5cd800,
# v1.0, v1.0.0+build and vv1.0.0 do not). A derived tag therefore never starts with "sha-".
# Order: the release tag, the release tag without one leading "v", then "sha-" and the first 7 characters of the commit.
# The commit must be 40 lowercase hex characters. Every tag must be a valid image tag of at most 128 characters and none
# may be "latest" in any letter case. On any violation nothing is printed to stdout, one line goes to stderr and the exit
# status is 1.
set -euo pipefail

die() {
  echo "release image tags: $*" >&2
  exit 1
}

[ "$#" -eq 2 ] || die "usage: release_image_tags.sh <release-tag> <commit-sha>"

release="$1"
commit="$2"

sha_re='^[0-9a-f]{40}$'
version_re='^v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z][0-9A-Za-z.-]*)?$'
tag_re='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'

[[ "$commit" =~ $sha_re ]] || die "the commit must be 40 lowercase hex characters"

case "$release" in
  *$'\n'*) die "a tag must not contain a newline" ;;
esac
[[ "$release" =~ $version_re ]] || die "the release tag must be a version such as v1.2.3 or 1.2.3"

bare="${release#v}"
short="sha-${commit:0:7}"

tags=()

add_tag() {
  local candidate="$1" existing
  for existing in ${tags[@]+"${tags[@]}"}; do
    if [ "$existing" = "$candidate" ]; then
      return 0
    fi
  done
  tags+=("$candidate")
}

add_tag "$release"
add_tag "$bare"
add_tag "$short"

lower_all() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

for tag in "${tags[@]}"; do
  case "$tag" in
    *$'\n'*) die "a tag must not contain a newline" ;;
  esac
  [[ "$tag" =~ $tag_re ]] || die "a derived tag is not a valid image tag"
  [ "$(lower_all "$tag")" != "latest" ] || die "the tag latest is never published"
done

printf '%s\n' "${tags[@]}"
