# Trimtab

Read-only security checkup for family Linux machines. Plan, design rules and review:
`~/Projects/thinktank/Privacy/02-security-checkup.md`.

Status: **M4 started**: the agent pairs with the admin's app and sends end-to-end encrypted
reports. The Flutter app (`app/`, Android + Linux) lists devices, shows findings and fix hints,
makes pairing codes and checks hourly in the background on Android. Unpaired, the agent still
pushes plain notifications to your own ntfy server (M2).

```bash
cargo run -- report          # table, with fix hints for warnings
cargo run -- report --json   # what the agent knows about this machine
cargo run -- run --dry-run   # the message the agent would push now
cargo test
cargo run --example admin -- admin.json new https://ntfy.sh   # admin stand-in: new | offer | poll | list
```

Runs unprivileged. Sources: fwupd (`fwupdmgr`), efivars, `/sys/class/tpm`, `lsblk`, `/proc/swaps`,
PackageKit (`pkcon`) or `checkupdates`, `flatpak`, ufw/firewalld/nftables, `/etc/os-release`.
A check that can't run reports `?` (unknown), never `ok`.

## Agent

`trimtab run` compares the checks with its saved state and pushes at most one message:
a weekly summary (also on the first run), or, in between, an alert when something got worse.
Fixes are silent until the summary; unknown results never alert. Update warnings turn into
failures after 30 days (7 for security updates).

Install from source:

```bash
cargo build --release
sudo install -m755 target/release/trimtab /usr/bin/trimtab
sudo install -Dm600 data/etc/agent.env.example /etc/trimtab/agent.env      # then edit it
sudo install -m600 /dev/null /etc/trimtab/ntfy-token                       # then put the token in
sudo install -m644 data/systemd/trimtab.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now trimtab.timer
sudo systemctl start trimtab.service && journalctl -u trimtab.service -n 20
```

**Paired (end-to-end encrypted).** `examples/admin.rs … offer` prints a one-time
`TRIMTAB_PAIR_CODE=…` line (valid 2 days, one device). Put it in the device's
`/etc/trimtab/agent.env` and start the service: the agent pairs, then sends its full report
every run, plus the summary or alert title for the admin's notification. The relay (any ntfy
server, ntfy.sh included) sees only public keys, the device name once at pairing, and
ciphertext. Pairing and encryption come from Hearth's `hearth-core`.

**Unpaired (plain).** Public ntfy.sh is refused; the server must be HTTPS with a token (plain
HTTP and no token are allowed only for localhost, for testing).

## App

```bash
cd app && flutter run -d linux                      # or an Android device
flutter_rust_bridge_codegen generate                # after changing app/rust/src/api.rs
cargo build -p trimtab -p trimtab_bridge            # then, with a relay running:
TRIMTAB_E2E_RELAY=http://127.0.0.1:8080 flutter test test/e2e_test.dart
```

`app/rust` wraps `trimtab::admin`; its state (admin key, pairings, last reports) is one file
encrypted with a key from the platform keystore.

## Packages (M3)

```bash
packaging/build.sh   # .deb + .rpm, binary built on Ubuntu 22.04 so it runs on 22.04+ / Debian 12+ / Mint 21+
```

Output: `target/debian/*.deb`, `target/generate-rpm/*.rpm`. AUR: `packaging/aur/PKGBUILD` (builds
from the `v<version>` tag). Packages install the units under `/usr/lib/systemd/system` but don't
enable the timer: the install message lists the three setup steps. Removing stops the timer;
purging (deb) also deletes `/etc/trimtab` and the agent's state.

A plain `cargo deb` on a newer host makes a package that needs that host's glibc.
