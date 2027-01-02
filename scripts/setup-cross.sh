#!/usr/bin/env bash
# Linux release runner. Keep the host compiler and cross tools the same in both jobs.
set -euo pipefail
version=1.101.0
if [[ ${1:-} == --native ]]; then
  if [[ ${RUNNER_OS:-} == Windows ]]; then version+=-x86_64-pc-windows-gnu; fi
  rustup default "$version"
  if [[ ${RUNNER_OS:-} == Linux ]]; then rustup component add rustfmt clippy; fi
  exit 0
fi
rustup toolchain install "$version" --profile minimal
rustup default "$version"
cargo install --locked cargo-zigbuild --version 0.25.1
cd "$RUNNER_TEMP"
curl --fail --location --retry 3 --max-time 180 \
  https://ziglang.org/download/0.15.2/zig-x86_64-linux-0.15.2.tar.xz -o zig.tar.xz
echo '02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239  zig.tar.xz' | sha256sum -c -
tar -xf zig.tar.xz
echo "$PWD/zig-x86_64-linux-0.15.2" >> "$GITHUB_PATH"
