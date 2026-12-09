# TODO

Raised 2026-11-29 after reviewing ID-Spoofer on the dev laptop (Kali, systemd 262). None of this is proven to cause that laptop's freezes; they are product defects, fixed on their own merits.

## Built in 2.0.9

| # | Item | How |
|---|---|---|
| 1 | New identity at every boot | `internal/identity`, `internal/boot`, `cmd/idspoof/boot.go`. Default on Linux, a boot profile is an override. One journal line says what was applied |
| 2 | Own the fingerprint sysctls, drop the 2025 files | `idspoof takeover`, with backup and `--undo`. It is a command, not part of the installation, so nothing is removed unasked |
| 3 | One owner for the MAC | Set through NetworkManager's own policy; saved Wi-Fi profiles with a random MAC are part of `takeover`; `status` says who set it |
| 4 | DHCP host name per boot | Generated with the persona, in `/run`, equal to the host name |
| 5 | Visible and safe packet path | `status` lists owned rules, queue and modules; `test/cases/10-persona.sh` checks that nothing stays |
| 6 | Observability | Identity changes are logged at INFO; `status --json` |
| 7 | Housekeeping | Root `idspoof.desktop` deleted, `packaging/idspoof.desktop` is the one in use |

Dropped: the check for duplicate MAC addresses. A clash is too unlikely to justify probing the network.

## Still to confirm on the laptop

- Two reboots: host name, wlan0 MAC and DHCP name differ and belong together (`journalctl -u idspoof -b`). Passes in a virtual machine (`test/boot.sh`).
- `takeover` against the real `/etc`. Tested against copies and in a virtual machine only.

## Open on macOS

- A VPN server that has only an IPv6 address: the tunnel's own way out is set up for IPv4.
- Changing networks while connected is built but not tested on a real Mac.

## Later

- A persona through a rooted Android phone (`--kernel` there). No rooted phone to test on.
- `idspoof browser` tested on macOS, Windows and with Firefox from a snap. So far only Linux with Firefox ESR 153. Chromium browsers are left out on purpose.
- WireGuard inside TLS through a TCP-only link (`--through tor`) reached about 10 KB/s on GitHub's macOS machines in tests, where Linux needs under a second for a megabyte. The data arrives intact; the cause is not found.
- Wrapped WireGuard to a provider: only exits of ID-Spoofer offer QUIC and TLS. Providers would need MASQUE or their own obfuscation.
- URnetwork. `urnet-client` v4.0.6 was tried and left out: its SOCKS mode and its modes without a TUN device send traffic directly instead of through the network. Its Go library could be linked instead.
- AmneziaWG, to hide WireGuard from network filters.
- Psiphon ([psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core), GPL-3.0 like ID-Spoofer). Checked 2026-12-09, not built. The open-source client reaches the public Psiphon network only with a config that Psiphon Inc. gives its own apps and partners (`PropagationChannelId`, `SponsorId`, server list keys); the repository has placeholders. Values copied out of their apps are not an option. The plan when it is built:
  - Run `psiphon-tunnel-core` as a separate program, as with Tor, not linked in: it is not in Debian, so the user installs it.
  - A profile takes a Psiphon config file: one from Psiphon, or one for the user's own `psiphond` server (`TargetServerEntry`).
  - `exit deploy --psiphon` sets up `psiphond` on the user's server over SSH, which gives Psiphon's obfuscation (OSSH, meek, TLS, QUIC) without Psiphon's network.
  - Full mode passes the local relay as `UpstreamProxyURL`, so Psiphon's own traffic does not loop into the tunnel.
- The mesh of #31: libp2p, Sentinel, Nym, Mysterium.
- A phone exit does not start by itself after the phone restarts, and WireGuard to it gets no answer while a VPN app runs there (SSH does).
- Wi-Fi MAC changes on macOS and Windows: no test machine with Wi-Fi.
