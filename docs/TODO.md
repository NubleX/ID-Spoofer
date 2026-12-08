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

## Watch on macOS

- In two of the first CI runs the link went silent while the tunnel was up: the router did not answer ARP. Later runs do not show it. Cause unknown; `test/full-os.sh` records the packets if it happens again.
- After a crash of the VPN the direct connection needs about 10 seconds to come back.

## Later

- URnetwork. `urnet-client` v4.0.6 was tried and left out: its SOCKS mode and its modes without a TUN device send traffic directly instead of through the network. Its Go library could be linked instead.
- AmneziaWG, to hide WireGuard from network filters.
- The mesh of #31: libp2p, Sentinel, Nym, Mysterium.
- An exit on a real phone with Termux: built, never run there.
- Wi-Fi MAC changes on macOS and Windows: no test machine with Wi-Fi.
