#!/bin/sh
# Release .deb and .rpm, with the binary built on Ubuntu 22.04 (glibc 2.35) so it also runs on
# Ubuntu 22.04+, Debian 12+, Mint 21+ and current Fedora. A binary built on a newer host needs
# that host's glibc (Mint 22: 2.39). Uses the host's rustup toolchain, which runs on old glibc;
# cargo-deb and cargo-generate-rpm run on the host, as they were built against its glibc.
# ponytail: one-off container each time (apt fetches gcc); bake an image if it gets slow
set -eu
cd "$(dirname "$0")/.."
podman run --rm \
    -v "$PWD":/src -v "$PWD/../hearth":/hearth:ro -v "$HOME/.cargo":/cargo -v "$HOME/.rustup":/rustup:ro \
    -e CARGO_HOME=/cargo -e RUSTUP_HOME=/rustup -e PATH=/cargo/bin:/usr/bin:/bin \
    -w /src docker.io/library/ubuntu:22.04 sh -c '
        apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev >/dev/null
        cargo build --release --locked --target-dir target/jammy'
install -Dm755 target/jammy/release/trimtab target/release/trimtab
cargo deb --no-build
cargo generate-rpm
echo "needs glibc: $(objdump -T target/release/trimtab | grep -o 'GLIBC_2\.[0-9]*' | sort -t. -k2 -n -u | tail -1)"
