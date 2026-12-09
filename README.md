<div align="center">
  <img src="assets/images/logo.png" alt="ID-Spoofer Logo" width="400"/>

# ID-Spoofer v2.0.9

[![Tests](https://github.com/NubleX/ID-Spoofer/actions/workflows/test.yml/badge.svg?branch=master)](https://github.com/NubleX/ID-Spoofer/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/NubleX/ID-Spoofer?sort=semver)](https://github.com/NubleX/ID-Spoofer/releases)
![License](https://img.shields.io/badge/license-GPL%20v3-blue.svg)
![Version](https://img.shields.io/badge/version-2.0.9-green.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)
![Go](https://img.shields.io/github/go-mod/go-version/NubleX/ID-Spoofer?filename=idspoof%2Fgo.mod)
![VPN](https://img.shields.io/badge/VPN-WireGuard%20%7C%20Tor%20%7C%20I2P%20%7C%20SSH-6f42c1.svg)
![Status](https://img.shields.io/badge/status-active-brightgreen.svg)
[![Go Reference](https://pkg.go.dev/badge/github.com/NubleX/ID-Spoofer/idspoof.svg)](https://pkg.go.dev/github.com/NubleX/ID-Spoofer/idspoof)

</div>

ID-Spoofer gives your machine another identity on the network and sends its traffic out through a connection you choose. It sets the host name, MAC addresses and the TCP/IP behaviour of Windows, macOS, Linux, iOS or Android, and it is a VPN client: WireGuard, Tor, I2P, SSH, Shadowsocks and other proxies, or your own server as the exit. One Go program for Linux, macOS and Windows, with a terminal interface and a command line. Made for penetration testing and security assessments.

**[Read the manual](docs/MANUAL.md)** for every command and screen, step by step.

## Quick start

```bash
sudo idspoof menu                     # everything, in a terminal interface

sudo idspoof vpn up tor               # all traffic through Tor (needs tor)
sudo idspoof vpn import home.conf     # or a WireGuard config from any provider
sudo idspoof vpn up home
sudo idspoof vpn down

sudo idspoof exit deploy me@server    # or turn a server of yours into the exit
```

## Demo

<div align="center">
  <img src="assets/images/idspoof_final.gif" width="800" alt="ID-Spoofer interactive TUI demo"/>
  <br/>
  <sub><b>ID-Spoofer 2.0.9</b>: dashboard, persona, a WireGuard connection, the live log, a new exit and the apply preview &nbsp;·&nbsp; <a href="https://www.idarti.com">idarti.com</a></sub>
</div>

## Screenshots

<div align="center">

**Dashboard**
<img src="assets/images/screenshot0_dashboard.png" alt="Dashboard: interfaces with MAC addresses, detected VPNs, default route and listening ports" width="800"/>

*Interfaces and their MAC addresses, detected VPNs, the default route and the ports that listen, with the program that owns each.*

---

**Identity**
<img src="assets/images/screenshot3_identity.png" alt="Identity tab: MAC spoofing, network persona list and the auto-revert guard" width="800"/>

*Choose new MAC addresses and the system your packets look like. The box explains what each persona changes.*

---

**Tunnel**
<img src="assets/images/screenshot2_tunnel.png" alt="Tunnel tab: connection types, the profile, how it runs and the live connection" width="800"/>

*Pick a way to connect, make or paste a profile, choose full or proxy mode, a chain or a kill switch, and watch the connection.*

---

**Connection log**
<img src="assets/images/screenshot4_log.png" alt="Connection log window following vpn.log" width="800"/>

*`V` follows the connection log live: the first place to look when something fails.*

---

**Your own exit**
<img src="assets/images/screenshot5_exit.png" alt="Form to install an exit on a server or phone over SSH" width="800"/>

*Turn a server or a phone with Termux into your exit, over SSH.*

---

**Apply preview**
<img src="assets/images/screenshot6_apply.png" alt="Apply preview listing every change and its warnings" width="800"/>

*Every change is listed before it happens; a 30 second auto-revert guard follows.*

---

**Status**
<img src="assets/images/screenshot1_status.png" alt="Status tab: competing tools, host name, MAC addresses, TCP/IP values, rules and the tunnel" width="800"/>

*Who else sets your identity, each MAC and whether it is the original, the TCP/IP values, the rules ID-Spoofer owns, and the tunnel.*

<sub>Recorded on a made-up machine in a separate network namespace: the names, addresses and MACs are not real.</sub>

</div>

## How it works

ID-Spoofer manipulates the network stack so that passive observers (p0f, Nmap, Wireshark) see a different operating system. `apply` leaves the host name of a running session alone; a new one is set only at boot, before anyone logs in. Nothing of it is written to the real `/etc/hostname`.

### Network personas

Five personas are available, each projecting a different OS identity at the wire level:

| Persona | TTL | TCP Timestamps | Window Scale | TCP Options Order | DHCP Vendor Class | mDNS |
|---------|-----|----------------|--------------|-------------------|-------------------|------|
| **Windows** (default) | 128 | Disabled | 8 | MSS, NOP, WS, NOP, NOP, SOK | `MSFT 5.0` | Avahi stopped |
| **macOS** | 64 | Enabled | 8 | MSS, NOP, WS, NOP, NOP, TS, SOK | None | Avahi left running |
| **Linux** | 64 | Enabled | 7 | MSS, SACK, TS, NOP, WS | None | Avahi left running |
| **iOS** | 64 | Enabled | 16 | MSS, NOP, WS, NOP, NOP, TS, SOK | None | Avahi left running |
| **Android** | 64 | Enabled | 8 | MSS, SACK, TS, NOP, WS | None | Avahi left running |

### Network persona layers

When you run `idspoof apply`, five layers activate simultaneously:

| Layer | What changes | Effect |
|-------|-------------|--------|
| **sysctl** | TTL, tcp_timestamps, tcp_window_scaling, tcp_sack, tcp_ecn, tcp_rfc1337 | Kernel-level TCP/IP parameters matching the selected OS |
| **iptables** | `IDSPOOF_NETEMU` mangle chain | Forces correct TTL on outgoing packets, clamps MSS to path MTU on SYN |
| **NFQUEUE** (queue 42) | Intercepts outgoing SYN packets | Rewrites IP ID (Linux=0 → incrementing) and reorders TCP options to match OS layout |
| **DHCP** | Option 12 (hostname) + Option 60 (vendor class, Windows only) | Router sees appropriate hostname (e.g., `DESKTOP-A1B2C3D` or `Admins-MacBook-Pro`) |
| **mDNS** | Stops Avahi (Windows) or leaves it running (macOS/iOS) | Controls hostname visibility on local network |

The NFQUEUE rewriter is pure Go with no CGo and no external C libraries. It builds TCP options in the exact order the target OS uses, including Timestamps for macOS/iOS personas.

**p0f signatures after apply:**
- Windows: `*:128:0:*:65535,8:mss,nop,ws,nop,nop,sok:df,id+:0`
- macOS: `*:64:0:*:65535,8:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0`
- Linux: `*:64:0:*:29200,7:mss,sackOK,ts,nop,ws:df,id+:0`
- iOS: `*:64:0:*:65535,16:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0`
- Android: `*:64:0:*:65535,8:mss,sackOK,ts,nop,ws:df,id+:0`

## VPN

### Ways to connect

| Type | Needs | Carries | Good to know |
|---|---|---|---|
| **WireGuard** | a `.conf` from a provider, or your own exit | TCP, UDP | Built in, no `wg-quick`. Commands in the file (`PostUp`) are never run |
| **Tor** | `tor` | TCP | Free, no account. Slow, and some sites block it |
| **SSH** | `ssh` and a server you can log in to | TCP | Works where UDP is blocked. Unknown host keys are refused |
| **I2P** | `i2pd` | TCP | For `.i2p` sites. The normal web only through a volunteer outproxy |
| **Shadowsocks** | a server | TCP, UDP | Built in |
| **SOCKS5, HTTP** | a proxy | TCP, and UDP where the proxy allows it | Built in |
| **Hysteria2** | `hysteria` and a server | TCP, UDP | QUIC, for bad lines |
| **Tor over VPN** | `tor` and a WireGuard `.conf` | TCP | Your provider sees the VPN, the VPN sees Tor |

`vpn up a b` uses the first profile that works and moves on when it fails; `vpn up auto` does that with all saved profiles.

Two modes:

- **full** (default as root): all traffic of the machine. DNS goes encrypted through the tunnel (Quad9 unless you pass `--dns`; Mullvad's public DNS if Quad9 refuses the exit; through Tor, Tor resolves names itself), IPv6 is blocked when the tunnel has none, and `/etc/resolv.conf` is never edited. A reboot undoes everything.
- **proxy** (default without root): a SOCKS5 port on `127.0.0.1:11080` for the programs you point at it. Nothing else changes.

`--with tor,i2p` runs both next to the connection: `.onion` goes to Tor, `.i2p` to I2P, the rest to the exit you picked.

### Your own exit

```bash
idspoof exit deploy me@server              # a Linux server
idspoof exit deploy -p 8022 phone \
  --binary ./idspoof-android               # a phone with Termux and sshd
idspoof exit remove me@server
```

`deploy` copies the program over SSH, starts it and saves a WireGuard profile plus an SSH fallback. It needs no root on the other machine; open its UDP port (51820) in the firewall. A phone on the same Wi-Fi has the same public address as your laptop, so it only helps on another network. Tested with Termux on Android 15.

With InviZible Pro running Tor in VPN mode on the phone, your laptop's traffic leaves through Tor. WireGuard to the phone gets no answer then; the SSH profile does, and `vpn up phone phone-ssh` finds that out by itself.

```bash
idspoof exit list                    # your exits, and whether they run
idspoof exit start phone             # after the phone restarted
idspoof exit move phone 192.168.1.50 # its address changed
sudo idspoof exit adopt              # bring over what you set up without sudo
```

In the interface all of this is behind `e`. A build for another kind of machine is downloaded from the release of the same version and checked against its checksum, or given once with `--binary`.

### Kill switch

`--kill-switch` blocks everything that does not use the tunnel, except the local network, even when the VPN crashes. It goes away after 30 seconds unless you confirm it.

- macOS: programs running as root are not blocked.
- Windows: the block ends if ID-Spoofer itself crashes.

### What a website sees

Three things identify you separately: your address, the shape of your packets (TCP fingerprint), and what your browser says about itself. No single setting covers all three.

| Connection | Address | TCP fingerprint | Browser |
|---|---|---|---|
| None, persona applied | yours | your persona | `idspoof browser` |
| WireGuard server or provider | the server's | your persona, if the server passes packets on unchanged, as ordinary ones do | `idspoof browser` |
| Own Linux server, `exit deploy --kernel` | the server's | your persona | `idspoof browser` |
| Own machine or phone without root | that machine's; on your own network that is the same as yours | that machine's | `idspoof browser` |
| A WireGuard server `--through` a phone, Tor or SSH | the server's; it sees the phone's or Tor's address, not yours | your persona | `idspoof browser` |
| Tor, I2P, SSH, SOCKS5, HTTP, Shadowsocks, Hysteria | the exit's | the exit's | `idspoof browser`, or `--uniform` |

For a new address and a persona at once, use a WireGuard server or `exit deploy --kernel`. A persona applied or restored while connected reaches the running tunnel.

### Tor bridges

Bridges hide from your network that you use Tor. Snowflake looks like a video call through volunteers' browsers; obfs4 looks like random bytes.

```bash
sudo apt install snowflake-client lyrebird
idspoof vpn up tor-snowflake
idspoof vpn up tor-obfs4
```

Both use the public bridges that come with Tor Browser, which a censor may block. Private ones come from bridges.torproject.org: in the TUI choose Tor, then `n` and "Tor with options", and paste a bridge line. The TUI also has presets for both. In full mode Snowflake's UDP goes through ID-Spoofer's own relay, so it never loops into the tunnel.

### Chains and wrapped WireGuard

```bash
idspoof vpn up server --through phone     # the server sees the phone's address
idspoof vpn up server --through tor       # WireGuard inside TLS, through Tor
idspoof vpn up server --wrap quic         # hide WireGuard where it is blocked
```

`--through` opens one connection inside another. The phone, Tor or SSH only carries the sealed WireGuard connection, and the server at the end unpacks it, so your persona reaches websites even when the first hop is a phone without root.

An exit of this version also takes WireGuard inside QUIC (UDP) and inside TLS (TCP), on the port after its own: 51821 next to 51820. Open both on the server's firewall. The client tries plain WireGuard, then QUIC, then TLS, and remembers what worked; through a TCP-only connection such as Tor it uses TLS. The wrapping only hides and carries; WireGuard still does the encryption, and the client accepts only the exit's own key. Client configs of older exits lack the `# idspoof-wrap` line: deploy again to get it. Other WireGuard programs skip that line. In the TUI: `v` chooses what the connection runs through, `c` how WireGuard travels.

### Browser

Packets can look like Windows while the browser says Linux in plain text. Canvas, fonts and graphics can even single out one machine, also through Tor.

```bash
idspoof browser                      # Firefox that matches the active persona
idspoof browser --persona macos --timezone Europe/Paris
idspoof browser --uniform            # Mullvad Browser or Tor Browser
```

`browser` opens Firefox with a new profile that is deleted when you close it. User agent, platform, graphics name and fonts match the persona, and the canvas changes every time. Your own profile is not touched, and the browser never runs as root. In the TUI it is `O`.

Limits: only Firefox, and your other browsers still say what they are. Only windows, macos and linux are possible, because a desktop cannot pass for a phone. Fonts the persona has and you lack stay missing, emoji and Asian text may look different, and screen size, number of processor cores and the TLS handshake are Firefox's and yours. A website that looks closely can notice that something is pretended. `--uniform` takes the other way: a browser in which all users look the same.

## What works where

| | Linux | macOS | Windows |
|---|---|---|---|
| VPN, proxy and full mode | yes | yes | yes |
| Kill switch | yes | yes, not for root's programs | yes, until a crash |
| Exit (`exit run`) | yes | yes | yes |
| `exit deploy --kernel` | yes | no | no |
| New identity at every boot | on by default | opt-in | opt-in, the name counts after one more restart |
| MAC address | yes | depends on the hardware | depends on the driver |
| TCP/IP persona without VPN | complete | TTL only | TTL and timestamps |
| `takeover` | yes | not needed | not needed |
| tun2socks pivot | yes | yes | no |

Linux is tested in virtual machines, including reboots. macOS and Windows are tested on GitHub's machines, which have no Wi-Fi: changing a Wi-Fi MAC there is untested.

## New identity at every boot

On Linux the service sets a new host name, MAC addresses, DHCP name and persona at every start, before the network comes up. They all belong together, for example `DESKTOP-4K2M9QX` with a Windows fingerprint. Installing the package changes nothing until the next start.

```bash
sudo idspoof boot                   # what happens at the next start
sudo idspoof boot on --persona macos
sudo idspoof boot off               # and restart: the machine is itself again
```

The old name stays in `/etc/hosts`, so `sudo` and local services keep working. If a start ever goes wrong, add `idspoof.disable=1` to the kernel command line in the boot menu. Settings are in `/etc/idspoof/boot.yaml`; a tunnel and the kill switch can be part of them (`B` in the interface).

## One owner for your identity (Linux)

Old scripts, `macspoof.service`, `macchanger` hooks, sysctl files and NetworkManager's own random MAC can all fight over the same settings.

```bash
sudo idspoof takeover --check       # who else sets the MAC, name or fingerprint
sudo idspoof takeover               # back them up and switch them off
sudo idspoof takeover --undo        # put everything back
```

`macchanger` is held, so an update does not bring its hook back, and after every `apt` run ID-Spoofer warns if something returned.

## Requirements

- Root or administrator rights. Proxy mode, `vpn` profiles and exits also work without.
- Linux: `iproute2`, `iptables`, `nftables` (full mode and kill switch). NetworkManager is supported, not required.
- Windows: `wintun.dll` next to `idspoof.exe`. It is in the zip.
- `tor`, `i2pd`, `ssh` or `hysteria` only for the connection types that use them.

## Installation

### Debian, Ubuntu, Kali (recommended)

Download `idspoof_<version>_linux_amd64.deb` (or `_arm64`) from the
[Releases](https://github.com/NubleX/ID-Spoofer/releases) page, then:

```bash
sudo apt install ./idspoof_*_linux_amd64.deb
```

This installs the binary, the **boot daemon** (a systemd service that starts
before the network, like the Mullvad daemon), an **ID-Spoofer entry in the
application menu** with its icon, and an example config directory. Open it from
the menu, or run `sudo idspoof menu`. From the next start on the machine gets a
new identity; `sudo idspoof boot off` switches that off. An `.rpm` is published as well.

### Other Linux, from the tarball

```bash
tar xzf idspoof_<version>_linux_amd64.tar.gz
cd idspoof_<version>_linux_amd64
sudo ./install.sh              # remove again with: sudo ./install.sh uninstall
```

Installs to `/usr/local` (set `PREFIX=/usr` to change), enables the daemon and
adds the menu entry and icon. Check downloads against `checksums.txt`.

### macOS and Windows

Download the archive for your platform from Releases and run the program
(`sudo ./idspoof menu`, or an elevated terminal on Windows). Keep `wintun.dll` in
the same folder as `idspoof.exe`. `idspoof boot on` registers the service.

### Build from source

```bash
git clone https://github.com/NubleX/ID-Spoofer.git
cd ID-Spoofer/idspoof
make build        # binary in bin/idspoof
sudo make install # binary + boot daemon + menu entry + icon
```

Go 1.26+ required (the exact version is in `idspoof/go.mod`). Install Go from
<https://go.dev/dl/>.

## Usage

```bash
# Full identity spoof: MAC + Windows network persona + sysinfo
sudo idspoof apply

# Choose a different persona
sudo idspoof apply --persona macos
sudo idspoof apply --persona linux
sudo idspoof apply --persona ios

# MAC addresses only
sudo idspoof apply --mac

# Network persona only (TCP/IP + DHCP + NFQUEUE)
sudo idspoof apply --netident

# Identity and VPN in one step
sudo idspoof apply --tunnel tor
sudo idspoof apply --tunnel wireguard --tunnel-config /etc/wireguard/wg0.conf

# Preview changes without applying
sudo idspoof apply --dry-run

# Show current state, who set it, and the rules ID-Spoofer owns
sudo idspoof status
sudo idspoof status --json

# Roll back everything (persona + MAC + tunnel)
sudo idspoof restore

# Roll back only MAC addresses
sudo idspoof restore --mac

# Roll back only network persona
sudo idspoof restore --netident

# Foreground managed mode: apply the persona, keep it alive while you
# test, and roll everything back on stop (SIGTERM/SIGINT), intended
# for systemd units or a supervised session
sudo idspoof serve --persona macos --netident

# Scope the mangle chain to one user's traffic (Linux)
sudo idspoof serve --persona macos --netident --owner obscura

# Interactive TUI (everything below is also available here)
sudo idspoof menu

# What the service did at this start
journalctl -u idspoof -b

# Version info
idspoof version
```

### TUI keys

The [manual](docs/MANUAL.md#3-the-interface) describes every screen.

| Key | Action |
|---|---|
| `1`-`5`, `Tab` | Dashboard, Identity, Tunnel, Traffic, Status |
| `A` | Apply the selection (shows a preview first; a 30 s auto-revert guard follows) |
| `R` | Restore: everything, MAC only, persona only, or the tunnel only |
| `B` | New identity at every start: save the selection, host name yes or no, switch off |
| `E` | Your exits: connect (`Enter`), check, start again, new address, remove, new |
| `j` `k`, arrows, `PgUp` `PgDn` | Scroll the Dashboard and Status tabs; `PgUp` and `PgDn` work everywhere |
| `O` | Open a browser that matches the persona |
| `V` | The connection log, live, to see what a connection is doing |
| `L` | Reopen the last result |
| `S` | Scan the network again |
| Tunnel tab: `n` `p` `g` `t` `m` `d` | New profile from a preset, paste a config, generate keys, test, toggle mode, delete |
| Tunnel tab: `u` `f` `x` | Connect, connect with failover over all profiles, stop |
| Tunnel tab: `s` `w` | Kill switch, Tor and I2P next to the connection |
| Tunnel tab: `v` `c` | What the connection runs through, how WireGuard travels |
| Status tab: `t` `z` | Take over from competing components, undo it |
| Forms: `Ctrl+G` `Ctrl+R` `Ctrl+T` `Ctrl+S` | Generate field, generate all, show secrets, save |

### Apply flags

```
--persona windows|macos|linux|ios|android   Network persona to project (default: windows)
--tunnel PROTOCOL             Tunnel protocol: tor, wireguard, ssh, i2p, shadowsocks, quic,
                              tor-over-vpn, tun2socks
--tunnel-mode MODE            transparent (default) or socks
--tunnel-config PATH          Config file for the tunnel (WireGuard .conf, Shadowsocks .json, etc.)
```

### Global flags

```
--quiet        Suppress output, skip confirmations
--debug        Verbose logging
--log FILE     Log to file
--state-dir    State directory (default: /var/log/idspoof)
```

### Verifying the persona

Use tcpdump or Wireshark to capture a SYN packet and inspect:
- **Windows:** TTL=128, no timestamps, options: MSS → NOP → WScale → NOP → NOP → SACKPermitted
- **macOS:** TTL=64, timestamps present, options: MSS → NOP → WScale → NOP → NOP → Timestamps → SACKPermitted
- **Linux:** TTL=64, timestamps present, options: MSS → SACK → Timestamps → NOP → WScale (kernel default order)
- **iOS:** Same as macOS but window scale factor 16 instead of 8

```bash
sudo tcpdump -i any -nn 'tcp[tcpflags] & tcp-syn != 0' -X
```

## State management

State is stored in `/var/log/idspoof/state.env`, an atomic key=value file backward-compatible with the v1 Bash format. Keys include `ORIG_MACS`, `ORIG_TTL`, `ORIG_TCP_TIMESTAMPS`, and related sysctl originals. `restore` uses these to fully roll back. The sysctl baseline (`ORIG_TTL` & co.) is captured on the **first** apply only. Re-applying without a restore in between keeps the saved baseline instead of recording the persona's own values as the "originals", and it is cleared again on a successful `restore`, so each apply cycle starts from a fresh capture. The NFQUEUE rewriter additionally writes `rewriter.pid` (live PID + persona) and `rewriter.log` (helper output/kernel errors, fresh per daemon) into the same directory. In `serve` mode the rewriter runs in the foreground process instead of the detached helper: `rewriter.pid` is still written (marker `serve`) and the engine stops on SIGTERM/SIGINT, but no `rewriter.log` is produced. `idspoof status` reports the rewriter's real liveness (PID + process check); if the iptables rule is present but no process is draining queue 42, `status` flags it as STALE: that is the "new TCP connections time out" state, and `apply --netident` or `restore --netident` clears it.

## Architecture

The Go rewrite (`idspoof/`) replaces the original Bash scripts with a structured, cross-platform binary:

```
cmd/idspoof/          CLI commands (cobra) and the TUI
internal/
  vpn/                VPN client: connections, full tunnel, DNS, kill switch, failover
  exitnode/           Your own exits: keys, deployment over SSH
  takeover/           Finds and switches off competing components (Linux)
  identity/           Host name per boot
  daemon/             Boot-time supervisor behind `idspoof daemon`
  boot/               Boot profile (/etc/idspoof/boot.yaml)
  profile/            Tunnel profiles, preset catalog, key and password generators
  mac/                MAC generation and Linux interface manipulation
  netident/           Multi-OS network persona: sysctl, iptables, NFQUEUE, DHCP, mDNS
  tunnel/             Bridge between `apply` and the vpn package; the tun2socks pivot
  spoofer/            Orchestrator: runs selected operations, collects results
  state/              Atomic key=value state file (bash v1 compatible)
  platform/           Platform abstraction + privilege checks
  ui/                 Banner, colors, confirm prompt, progress
  sysinfo/            Fake hardware profile generation (display-only)
```

The original Bash toolkit is in the git history.

## Roadmap

- [x] Phase 1–2: Go core + Linux MAC/netident/sysinfo
- [x] Phase 3: CLI commands (apply, restore, status, menu)
- [x] Phase 4: Multi-OS personas (Windows, macOS, iOS, Android) + protocol encapsulation (8 tunnel protocols)
- [x] Phase 5: macOS native (ifconfig, scutil, sysctl net.inet.ip.ttl)
- [x] Phase 6: Windows native (registry MAC, WMI hostname, Tcpip\Parameters)
- [x] Phase 7: GitHub Actions CI + goreleaser multi-platform releases
- [x] Phase 8: TUI-native control (profiles, presets, preview and revert guard), boot daemon, .deb/.rpm packages
- [x] Phase 9: VPN client on Linux, macOS and Windows, own exits, kill switch, identity per boot, takeover
- [x] 2.0.9: chains, WireGuard inside QUIC or TLS, Tor bridges (Snowflake, obfs4), a browser that matches the persona, the live connection log
- [ ] Later: Psiphon, AmneziaWG, the mesh of [#31](https://github.com/NubleX/ID-Spoofer/issues/31). Details in [docs/TODO.md](docs/TODO.md)

## Acknowledgements

Thanks to the people and teams whose open-source work makes this possible.

**Libraries in the program**

- **[WireGuard](https://www.wireguard.com/)**: [wireguard-go](https://git.zx2c4.com/wireguard-go) by Jason A. Donenfeld, the WireGuard client and exits, and the signed `wintun.dll` for Windows.
- **[gVisor](https://gvisor.dev/)**: its network stack carries the packets of full mode and the exits.
- **[xjasonlyu/tun2socks](https://github.com/xjasonlyu/tun2socks)**: proxy connections, SOCKS5 and Shadowsocks.
- **[quic-go](https://github.com/quic-go/quic-go)**: WireGuard inside QUIC.
- **[tailscale/wf](https://github.com/tailscale/wf)**: the Windows Filtering Platform behind the kill switch on Windows.
- **[Charm](https://github.com/charmbracelet)**: [Bubble Tea](https://github.com/charmbracelet/bubbletea), [Bubbles](https://github.com/charmbracelet/bubbles) and [Lip Gloss](https://github.com/charmbracelet/lipgloss) power the interface, and [VHS](https://github.com/charmbracelet/vhs) recorded the demo above.
- **[spf13/cobra](https://github.com/spf13/cobra)**: the command line.
- **[Go](https://go.dev/)** and its `x/net` and `x/sys` packages, and **[go-yaml](https://github.com/go-yaml/yaml)**.

**Programs and networks it works with**

- **[The Tor Project](https://www.torproject.org/)**: Tor, [Snowflake](https://snowflake.torproject.org/), [lyrebird and obfs4](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird), and the volunteers who run relays, bridges and Snowflake proxies.
- **[PurpleI2P](https://github.com/PurpleI2P/i2pd)**: i2pd, and the I2P volunteers who run the reseed servers and outproxies.
- **[Quad9](https://quad9.net/)** and **[Mullvad](https://mullvad.net/)**: public encrypted DNS.
- **[OpenSSH](https://www.openssh.com/)**, **[Hysteria](https://github.com/apernet/hysteria)** and **[Termux](https://termux.dev/)**.
- **[Mullvad Browser](https://mullvad.net/browser)**, **[Tor Browser](https://www.torproject.org/download/)** and **[Firefox](https://www.mozilla.org/firefox/)**.

**Ideas and help**

- **[pythops/oryx](https://github.com/pythops/oryx)**: its design inspired the Traffic tab.
- **[InviZible Pro](https://github.com/Gedsh/InviZible)**: the idea of running Tor, I2P and encrypted DNS side by side.
- **[anthonyalayo](https://github.com/anthonyalayo)**: helping improve the project.

## Legal disclaimer

For penetration testing on systems you own or have explicit written permission to test, security research, and authorized red team assessments only. Users are responsible for compliance with applicable laws.

---

Visit https://www.idarti.com
