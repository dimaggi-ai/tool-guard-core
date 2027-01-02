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
    version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' crates/tg-cli/Cargo.toml | head -n 1)
    if [[ $# != 3 || $2 != --pending || $3 != "v$version" ]]; then
      echo "expected --check [--pending v$version]" >&2
      exit 2
    fi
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
      # A partial fetch can hide a published tag, even for the current version.
      if GIT_TERMINAL_PROMPT=0 git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null; then
        echo "$tag exists on origin but is missing locally" >&2
        exit 2
      else
        status=$?
        [[ $status == 2 ]] && continue
        echo "cannot confirm whether $tag exists on origin" >&2
        exit "$status"
      fi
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
