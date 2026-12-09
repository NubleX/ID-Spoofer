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

- A chain of two connections, such as your phone first and a WireGuard provider after it: a new address, your persona, and a provider that does not see yours.
- A persona through a rooted Android phone (`--kernel` there). No rooted phone to test on.
- `idspoof browser` for Chromium browsers, and tested on macOS, Windows and with Firefox from a snap. So far only Linux with Firefox ESR 153.
- URnetwork. `urnet-client` v4.0.6 was tried and left out: its SOCKS mode and its modes without a TUN device send traffic directly instead of through the network. Its Go library could be linked instead.
- AmneziaWG, to hide WireGuard from network filters.
- The mesh of #31: libp2p, Sentinel, Nym, Mysterium.
- A phone exit does not start by itself after the phone restarts, and WireGuard to it gets no answer while a VPN app runs there (SSH does).
- Wi-Fi MAC changes on macOS and Windows: no test machine with Wi-Fi.
