# Trimtab

Read-only security checkup for family Linux machines. Plan, design rules and review:
`~/Projects/thinktank/Privacy/02-security-checkup.md`.

Status: **M1**, local report only. Nothing is sent anywhere yet.

```bash
cargo run -- report          # table, with fix hints for warnings
cargo run -- report --json   # exactly what the agent will send (M2)
cargo test
```

Runs unprivileged. Sources: fwupd (`fwupdmgr`), efivars, `/sys/class/tpm`, `lsblk`, `/proc/swaps`,
PackageKit (`pkcon`) or `checkupdates`, `flatpak`, ufw/firewalld/nftables, `/etc/os-release`.
A check that can't run reports `?` (unknown), never `ok`.
