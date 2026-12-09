# Changelog

All notable changes to the ID-Spoofer project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.10] - Unreleased

### Fixed

- The chain test failed 9 times in 10 on GitHub's macOS machines. Measured: the race detector slows that path about a thousand times there; without it the test takes 0.3 s. It now runs on macOS without the race detector. The TODO note about slow WireGuard inside TLS on macOS was this effect and is removed

## [2.0.9] - 2026-12-09

### Added

- `docs/MANUAL.md`: every command and screen; new screenshots and demo, recorded on a made-up machine
- `V` in the TUI: the connection log, live
- **Tor bridges**: `vpn up tor-snowflake` and `tor-obfs4`, with the built-in bridges of Tor Browser, presets in the TUI, and the transport program found by itself
- The local SOCKS5 port carries UDP too (UDP ASSOCIATE)
- **Chains** (`vpn up --through`): one connection inside another, such as a WireGuard server through a phone or Tor. The persona survives, because only the last server unpacks the packets
- **Wrapped WireGuard**: exits also take it inside QUIC and TLS on the next port; the client falls back from plain to QUIC to TLS by itself (`--wrap` to choose). Uses quic-go (MIT)
- `idspoof browser`, and `O` in the TUI: a throwaway Firefox whose user agent, platform, graphics and fonts match the persona; `--uniform` for Mullvad Browser or Tor Browser
- **VPN client** (`idspoof vpn`) for Linux, macOS and Windows: WireGuard (built in), Tor, I2P, SSH, Shadowsocks, SOCKS5, HTTP, Hysteria2 and Tor over VPN, with `import`, `list`, `check` and failover between profiles. First part of #31
- **Full mode** - all traffic through one device. DNS is encrypted and goes through the tunnel, IPv6 is blocked when the tunnel has none, `/etc/resolv.conf` is never edited, and a helper puts routes and DNS back if the program crashes
- **Proxy mode** - a local SOCKS5 port that needs no root
- **Tor and I2P next to a connection** (`--with tor,i2p`) - `.onion` and `.i2p` names go there, everything else to the chosen exit
- **Own exits** (`idspoof exit`) - `exit deploy user@host` turns another machine into a WireGuard exit over SSH, without root there. There is a build for Android, tested in Termux on Android 15, also behind InviZible Pro
- **Exits by name** - `exit list`, `start`, `move`, `remove` and `adopt`, all in the TUI behind `e`
- **Persona through the VPN** - TCP packets inside WireGuard carry the persona on all three systems. `exit deploy --kernel` passes them on unchanged
- **Kill switch** (`--kill-switch`) - off by default, goes away after 30 seconds unless confirmed
- **New identity at every boot** - host name, MAC, DHCP name and persona that belong together, set before the network starts. On by default on Linux, `idspoof boot on` on macOS and Windows
- **`idspoof takeover`** (Linux) - finds other components that set the MAC, host name or TCP fingerprint, backs them up and switches them off; `--undo` puts them back. An APT hook warns when an update brings one back, and `macchanger` is held
- **`idspoof status --json`** - current identity and who set it, tunnel, owned firewall rules, packet queue, competing components
- All of it in the TUI: kill switch, side networks, failover and exit form on the Tunnel tab, takeover on the Status tab
- Tests on Linux, macOS and Windows for every push, network tests in virtual machines (`make test-integration`, `make test-boot`)

### Changed

- **Installing the Linux package gives the machine a new identity from the next start on.** Switch it off with `sudo idspoof boot off`
- Installing or updating no longer starts or restarts the service in a running session
- MAC addresses are set through NetworkManager where it runs, so the two no longer fight over it
- `apply --tunnel` uses the new VPN client, and the session survives the command that started it
- Windows archives contain WireGuard's signed `wintun.dll`

### Removed

- **VPN over Tor** - could not work: WireGuard needs UDP and Tor carries only TCP
- **LWO** - needs a modified WireGuard server that only Mullvad runs

### Fixed

- A bridge program in a Windows short path (with `~`) was refused
- The README named `--mac-only` and `--netident-only`; the flags are `--mac` and `--netident`
- Through Tor, names are resolved by Tor itself. Many DNS servers refuse Tor exits, and the encrypted fallback timed out until the connection was restarted
- Selecting None on the Tunnel tab left a running tunnel on; it now stops it
- `restore --mac` and `restore --netident` switched the VPN off too
- A persona applied or restored while connected did not reach the running tunnel
- `vpn status` without sudo said "Not connected" while a tunnel started with sudo was running
- An installed but disconnected Mullvad was reported as an active VPN, and any WireGuard server on port 51820 as Mullvad
- Pages that do not fit the terminal were cut off; they scroll now, and the tabs and keys stay visible. Columns line up
- The DHCP host name of a persona was written with a key NetworkManager does not know, so the real host name was sent
- WireGuard failed without `resolvconf` or with IPv6 switched off; Tor, Hysteria and Shadowsocks looped or used the wrong port in transparent mode
- `restore` stops a tunnel that another command started, also after a failover
- Packet rewriter fixes that were merged into `dev.2.0.6` only (#25)
- The Mullvad ufw dispatcher example (`packaging/networkmanager/99-mullvad-ufw`)

## [2.0.8] - 2026-11-06

### Added

- **tun2socks tunnel** (`internal/tunnel/tun2socks.go`) — embeds the [tun2socks](https://github.com/xjasonlyu/tun2socks) Go engine directly instead of shelling out to an external binary. Bridges a TUN device to a SOCKS5/HTTP/Shadowsocks/SSH proxy so raw-socket tools (`nmap -O`, custom frame crafting) get through a proxy without the kernel's normal socket-layer restrictions in the way. Addresses #28 and #30
- Hidden `idspoof __tun2socks-run` helper command: the engine's own detached process, re-exec'd from `apply` so it survives the CLI invocation that started it — tracked by a pidfile so `restore` works from a separate later invocation, not just within the same process
- **Boot daemon** (`idspoof daemon`, `idspoof.service`) - starts before `network-pre.target` as a `Type=notify` unit, applies the boot profile (MAC, persona, tunnel), supervises the tunnel with exponential-backoff restarts, and restores everything when stopped. Idles with no boot profile. `idspoof.disable=1` on the kernel command line is the recovery switch
- **TUI-native control** - preview and confirm before every apply, non-blocking apply with a full result log, scoped restore (all, MAC, persona, tunnel), a 30 s auto-revert guard, persona "None", and a live tunnel panel with log tail
- **Tunnel profiles** - create, test, switch and delete profiles from the Tunnel tab; a catalog of presets (SOCKS5, Mullvad, Tor, SSH, I2P, HTTP, Shadowsocks, WireGuard, sslocal, Hysteria2) with validated forms; paste box for raw configs
- **Key and password generators** - WireGuard key pairs, Shadowsocks 2022 keys, passwords and throwaway profile names (Ctrl+G, Ctrl+R in forms, `g` on the Tunnel tab)
- **Boot overlay** (`B`) - save the current selection as the boot profile, restart the service, see its state
- **Packaging** - `.deb` and `.rpm` packages (daemon, menu entry, icon), release tarball with `install.sh`, `make install` / `make uninstall`
- `packaging/` - example YAML config for the tun2socks tunnel and an optional NetworkManager dispatcher for Mullvad + `ufw default deny outgoing`

### Changed

- `--tunnel` flag now accepts `tun2socks` alongside the existing eight protocols; wired into the TUI tunnel picker
- `make` derives the version from `v*` release tags only (older `idspoof/v*` tags gave a wrong version)
- The release workflow reads its Go version from `go.mod`

### Fixed

- README screenshots replaced with the current TUI (dashboard, tunnel profiles, status)
- `idspoof restore` run from a separate invocation now stops a running tun2socks helper (it reported "no active tunnel")
- `tun-post-up` is exec'd without a shell by the engine; the example now uses `sh -c` and brings the device up
- Dashboard listening-ports panel showed the peer column instead of the local address
- "VPN routed" detection now sees VPNs that route through policy rules (Mullvad), not only the main table
- `apply --dry-run` no longer overwrites the saved original MAC addresses, and re-applying while already spoofed keeps the true originals

## [2.0.6] - 2026-10-16

### Fixed

- **TCP stalls after handshake** - the NFQUEUE rewriter now preserves the kernel's real MSS and window scale from the original SYN instead of substituting persona defaults. Only the option order (what passive fingerprinters key on) is rewritten; persona values are used only when the SYN carries no such option
- **Mullvad / VPN breakage** - the persona no longer rewrites `net.core.{r,w}mem_*` or `net.ipv4.tcp_{r,w}mem`; changing these global buffer defaults caused Mullvad's firewall policy upload to fail with EMSGSIZE. The window scale is injected directly into SYN packets instead
- **iOS persona** - buffer sysctl values no longer exceed INT32_MAX, which the Linux kernel rejects
- **Persona switching** - a running rewriter is stopped before a new one starts, so queue 42 never has two readers
- **CPU pinning** - the NFQUEUE socket sets `NETLINK_NO_ENOBUFS`, uses a 4 MB receive buffer, retries on EINTR and backs off 10 ms on persistent socket errors

### Changed

- iptables MSS rule uses `--clamp-mss-to-pmtu` instead of `--set-mss`, so SYNs on WireGuard/OpenVPN interfaces are not oversized
- NFQUEUE rule uses `--queue-bypass`, so SYNs pass through unmodified rather than being dropped when no rewriter is attached (avoids VPN kill-switch leak alerts)
- Sysctl set reduced to TTL, tcp_timestamps, tcp_window_scaling, tcp_sack, tcp_ecn and tcp_rfc1337

---

## [2.0.5] - 2026-02-28

### Added

- Go module badge on README for `pkg.go.dev` registration
- `CHANGELOG.md` linked from goreleaser release notes

### Fixed

- **TUI interface flickering** on Dashboard and Traffic tabs — spinner tick messages were broadcast to all tabs at ~10Hz causing rapid re-renders; now routed only to the active tab
- Interface display order sorted alphabetically for stable rendering across refreshes

### Changed

- Go module path updated to `github.com/NubleX/ID-Spoofer/idspoof` for proper `pkg.go.dev` registration
- CI Go version bumped from 1.22 to 1.24 to match `go.mod`
- Installation URLs in README fixed to match actual repo name (`ID-Spoofer`)
- Phase 7 (GitHub Actions CI + goreleaser) marked complete in roadmap

### Infrastructure

- Dual tag scheme: `v2.0.5` (goreleaser) + `idspoof/v2.0.5` (Go module subdirectory convention)
- goreleaser builds Linux (amd64/arm64), macOS (amd64/arm64), and Windows (amd64) binaries

---

## [2.0.4] - 2026-02-27

### Added

- **Android network persona** — Projects an Android 12+ phone/tablet identity at the wire level
  - TTL=64, ECN=0, WScale=8, mobile-tuned buffers (87380/6291456), Linux kernel TCP options order
  - DHCP hostnames in Android style: `android-a3f9kl2d7b8e1c4f`, `samsung-...`, `pixel-...`, `oneplus-...`, `xiaomi-...`
  - p0f signature: `*:64:0:*:65535,8:mss,sackOK,ts,nop,ws:df,id+:0`
  - `--persona android` CLI flag; radio button in TUI Identity tab
- **macOS native platform support** (Phase 5)
  - MAC spoofing via `ifconfig <iface> ether <mac>` — no macchanger required
  - TTL control via `sysctl -w net.inet.ip.ttl=<val>`
  - DHCP hostname via `networksetup -setcomputername` + `scutil --set LocalHostName`
  - Platform wiring: `mac_darwin.go`, `netident_darwin.go`, `platform_darwin.go`
- **Windows native platform support** (Phase 6)
  - MAC spoofing via registry `NetworkAddress` key under adapter class GUID + adapter bounce
  - TTL and TCP options via `Tcpip\Parameters` registry (`DefaultTTL`, `Tcp1323Opts` bitmask)
  - Platform wiring: `mac_windows.go`, `netident_windows.go`, `platform_windows.go`
- **Traffic tab** — Live network traffic monitoring in the TUI (inspired by [pythops/oryx](https://github.com/pythops/oryx))
  - Per-interface bandwidth: RX/s, TX/s, total RX, total TX with human-readable sizes
  - Connection summary by TCP state (ESTABLISHED, TIME_WAIT, CLOSE_WAIT, etc.)
  - Active connections table (protocol, local, remote, state) with 2-second auto-refresh
  - Pure Go implementation: `/proc/net/dev` + `/proc/net/tcp` on Linux, `netstat -ib` on macOS, `netsh` on Windows
  - Tab navigation: Tab 4 (Traffic), Tab 5 (Status)

### Changed

- TUI tabs: Dashboard | Identity | Tunnel | **Traffic** | Status (5 tabs, up from 4)
- `platform_other.go` build tag narrowed to `!darwin && !windows` — real implementations for macOS and Windows
- `DetectPlatform()` now calls native factory functions on Darwin and Windows instead of returning errors

---

## [2.0.2] - 2026-02-27

### Added

- **Multi-OS network personas** — Windows 10/11, macOS (Sonoma+), Linux (Ubuntu/Arch/Fedora), iOS 17+
  - `--persona windows|macos|linux|ios` CLI flag; persona radio selector in TUI
  - Each persona projects the correct TTL, TCP timestamps, TCP options order, DHCP hostname style, and mDNS behaviour
  - Linux persona: TTL=64, timestamps=1, TCP options in kernel order (`MSS,SACK,TS,NOP,WScale`), WScale=7, distro-style DHCP hostnames
  - macOS persona: TTL=64, timestamps=1, TCP options `MSS,NOP,WS,NOP,NOP,TS,SOK`, no DHCP vendor class, Avahi left running
  - iOS persona: same as macOS with WScale=16
- **Protocol encapsulation** — 8 tunnel protocols managed via `--tunnel` flag or TUI
  - `tor` — onion routing, transparent or SOCKS5 mode; torrc generated on the fly; bootstrap polling
  - `wireguard` — wg-quick wrapper, transparent routing via WireGuard interface
  - `lwo` — WireGuard with Lightweight Obfuscation (ObfuscateKey config option, Mullvad-compatible)
  - `i2p` — i2pd garlic routing, SOCKS5 :4447 / HTTP :4444 / transparent via outproxy
  - `shadowsocks` — sslocal/ss-local AEAD proxy, redir mode or SOCKS5 :1080
  - `quic` — Hysteria2 UDP tunnel, transparent tproxy or SOCKS5 :1080
  - `tor-over-vpn` — WireGuard up first, Tor routed through VPN
  - `vpn-over-tor` — Tor up first (SOCKS), WireGuard routed through Tor
  - `--tunnel-mode transparent|socks`, `--tunnel-config PATH`
- **Granular apply flags** — `--mac`, `--netident`, `--sysinfo` (combinable); no-flag default runs all three
- **TUI sections** — Network Persona radio group + Traffic Encapsulation radio group with per-item descriptions
- **Tor distro portability** — auto-detects tor daemon user (`debian-tor` / `tor` / `_tor`) from `/etc/passwd` to prevent routing loops on non-Debian systems; polls SOCKS port for bootstrap readiness (up to 90s) instead of blind sleep

### Changed

- iptables chain renamed `IDSPOOF_WINEMU` → `IDSPOOF_NETEMU` (generic, backward-compat cleanup on restore)
- DHCP dropin renamed `90-idspoof-windows.conf` → `90-idspoof-persona.conf`; vendor class (Option 60) only injected for Windows persona
- Avahi suppression is now conditional: stopped for Windows, left running for macOS/Linux/iOS
- `apply --mac-only` / `--netident-only` replaced with composable `--mac`, `--netident`, `--sysinfo` flags matching `restore` syntax
- NFQUEUE rewriter now persona-aware via `activePersona atomic.Value`; wscale extracted from persona (7/8/16) rather than hardcoded

---

## [2.0.0] - 2026-02-27

### Changed

- **Full Go rewrite** — replaced ~890-line Bash toolkit with a structured Go binary (`github.com/NubleX/idspoof`)
- **System hostname never modified** — Windows identity is now projected at the wire level only; internal hostname and config files are untouched
- **Network persona layer** replaces naive hostname/fingerprint spoofing:
  - sysctl tuning: TTL=128, tcp_timestamps=0, tcp_sack=1, tcp_ecn=0, window buffers for wscale=8
  - iptables `IDSPOOF_WINEMU` mangle chain: TTL-set + MSS=1460 clamp on SYN packets
  - NFQUEUE (queue 42): pure-Go packet rewriter — rewrites IP ID (0→incrementing) and TCP options to Windows order (`MSS,NOP,WScale,NOP,NOP,SACKPermitted`)
  - DHCP Option 12 (hostname) + Option 60 (`MSFT 5.0` vendor class) via NetworkManager dropin or dhclient.conf
  - mDNS: Avahi daemon stopped to suppress real hostname broadcast
- **Cross-platform architecture** — Go build tags (`//go:build linux`) with macOS and Windows stubs ready for Phase 4–5
- **Cobra CLI** with subcommands: `apply`, `restore`, `status`, `menu`, `version`
- **Atomic state file** at `/var/log/idspoof/state.env` — backward-compatible with Bash v1 format
- Legacy Bash scripts preserved in `idspoof/legacy/` for reference

### Added

- `idspoof apply --netident-only` — apply Windows network persona without touching MACs
- `idspoof apply --dry-run` — preview changes without applying
- `idspoof restore --netident` — roll back only network persona
- `--debug` and `--log FILE` global flags
- Screenshots in `assets/images/`

### Removed

- `emergency-uninstall.sh` — superseded by `idspoof restore`
- `CODE_REVIEW.md` — all issues resolved by the Go rewrite
- GUI/zenity support — CLI-only in v2 (TUI menu via `idspoof menu`)

---

## [1.0.0] - 2025-06-06

### Added

- **Initial stable release** of ID-Spoofer
- **Complete MAC address spoofing** functionality with support for all network interfaces
- **Hostname randomization** with Windows-like naming patterns
- **OS fingerprint obfuscation** by modifying TCP/IP stack parameters
- **GUI support** with zenity integration for user-friendly operation
- **Desktop notifications** using libnotify for status updates
- **Interactive menu system** (`idspoof-menu.sh`) for easy operation
- **Comprehensive logging** capabilities with timestamps
- **Quiet mode** for automated/scripted operations
- **Progress indicators** for long-running operations
- **Modular operation modes** (full, MAC-only, hostname-only)
- **Enhanced command-line interface** with multiple options
- **Desktop integration** with application menu entries
- **Smart installer** with multi-distribution support
- **Uninstaller utility** for clean removal
- **Systemd service** for MAC address restoration (optional)
- **System information spoofing** with realistic hardware profiles
- **Multi-distribution support** (Ubuntu, Debian, Kali, Fedora, RHEL, Arch, openSUSE)

### Technical Improvements

- **Enhanced error handling** with proper exit codes and error messages
- **Automatic cleanup** of temporary files using trap handlers
- **Dependency verification** before execution
- **Temporary directory management** for secure file operations
- **Modular code structure** with separate functions for each operation
- **Input validation** for command-line arguments
- **Smart interface detection** using modern ip commands
- **Original settings backup** for potential restoration
- **Privilege checking** with informative error messages
- **Comprehensive help system** with examples and usage information

### Security Features

- **Locally administered MAC addresses** to avoid vendor conflicts
- **Root privilege verification** for security operations
- **Windows-like TCP/IP fingerprinting** to evade detection
- **Safe interface management** with proper up/down sequencing
- **Audit logging** for security compliance
- **Non-destructive operations** with backup capabilities

### User Experience

- **Modern CLI interface** with colored output and progress bars
- **Interactive confirmations** with clear explanations
- **GUI mode** with dialog boxes and notifications
- **Desktop integration** for easy access
- **Menu-driven interface** for beginners
- **Comprehensive documentation** with examples
- **Version information** and help commands
- **Multiple execution modes** for different use cases

### Installation & Distribution

- **Smart installer script** with distribution detection
- **Automatic dependency installation** for major Linux distributions
- **Clean uninstaller** with complete removal
- **Symbolic link creation** for easy command access
- **Desktop file installation** with application menu integration
- **Multi-distribution packaging** support
- **Proper file permissions** and directory structure

### Documentation

- **Comprehensive README** with badges, features, and usage examples
- **Project logo** in SVG format
- **Detailed installation instructions** for multiple distributions
- **Use case documentation** with legal disclaimers
- **Troubleshooting guide** for common issues
- **Command examples** and technical details
- **License information** (GPL v3.0)
- **Version badges** and project metadata

### Known Issues

- ⚠️ Network connectivity may be temporarily disrupted during MAC address changes
- ⚠️ Some network managers may interfere with MAC address spoofing
- ⚠️ GUI components require X11/Wayland display server
- ⚠️ Some enterprise networks may detect spoofed identifiers

### Dependencies

- **Required**: macchanger, net-tools, iproute2, bash
- **Optional**: zenity (GUI), libnotify-bin (notifications)
- **System**: Linux kernel 3.0+, systemd (optional)

---

## Release Notes

### Version 1.0.0 Highlights

This is the first stable release of ID-Spoofer, representing a complete rewrite and enhancement of the original concept. The tool now provides enterprise-grade functionality with comprehensive error handling, multi-distribution support, and both CLI and GUI interfaces.

Key achievements in this release:

- **Production Ready**: Extensive testing and error handling
- **User Friendly**: Both technical and non-technical user support
- **Secure**: Proper privilege handling and safe operations
- **Portable**: Support for major Linux distributions
- **Maintainable**: Clean, documented, and modular code structure

### Upgrade Path

This is the initial release, so no upgrade path is necessary. Future versions will include migration scripts if needed.

### Breaking Changes

N/A - Initial release

### Deprecations

N/A - Initial release

---

**For support, bug reports, or feature requests, please visit our [GitHub repository](https://github.com/NubleX/ID-Spoofer).**
