#!/usr/bin/env bash
# Compare the complete set, including nested policy folders, with each release.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
snapshot() {
  [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
  git archive "$2:policies" | tar -x -C "$tmp" --exclude=README.md
  dest=testdata/policy-compat/$1
}
if [[ ${1:-} == --check ]]; then
  if [[ $(git rev-parse --is-shallow-repository) == true ]]; then
    echo "shallow repository: fetch full history and tags before running --check" >&2
    exit 2
  fi
  pending=
  if (( $# != 1 )); then
    version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' crates/tg-cli/Cargo.toml)
    [[ $# == 3 && $2 == --pending && $3 == "v$version" ]] || exit 2
    pending=$3
  fi
  tags=$(git tag --merged HEAD -l 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^v0\.1\.') || {
    echo "no merged release tags to check" >&2
    exit 2
  }
  for dir in testdata/policy-compat/v*; do
    [[ -d $dir ]] || continue
    tag=${dir##*/}
    if [[ $tag == "$pending" ]] && ! git show-ref --verify --quiet "refs/tags/$tag"; then
      continue
    fi
    if ! grep -Fxq "$tag" <<<"$tags"; then
      echo "missing merged release tag for $dir" >&2
      exit 2
    fi
  done
  for tag in $tags; do
    snapshot "$tag" "$tag"
    diff -ru "$dest" "$tmp"
    rm -rf "$tmp"/*
  done
else
  snapshot "${1:?expected --check or vX.Y.Z [ref]}" "${2:-$1}"
  rm -rf "$dest"
  mkdir -p "$dest"
  cp -R "$tmp/." "$dest"
fi
