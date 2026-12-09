# ID-Spoofer manual

Version 2.0.9. This manual covers every command and every screen of the interface. The [README](../README.md) is the short overview; the [CHANGELOG](CHANGELOG.md) lists what changed in each version.

ID-Spoofer is for penetration testing and security assessments on systems and networks you own or are allowed to test.

## Contents

1. [What ID-Spoofer changes](#1-what-id-spoofer-changes)
2. [Installing and removing](#2-installing-and-removing)
3. [The interface](#3-the-interface)
4. [Identity: MAC, persona, host name](#4-identity-mac-persona-host-name)
5. [VPN: connecting](#5-vpn-connecting)
6. [The ways to connect, one by one](#6-the-ways-to-connect-one-by-one)
7. [Your own exit](#7-your-own-exit)
8. [The browser](#8-the-browser)
9. [New identity at every boot](#9-new-identity-at-every-boot)
10. [Taking over from other tools (Linux)](#10-taking-over-from-other-tools-linux)
11. [Files and folders](#11-files-and-folders)
12. [Troubleshooting](#12-troubleshooting)
13. [Undoing everything](#13-undoing-everything)
14. [Command reference](#14-command-reference)

---

## 1. What ID-Spoofer changes

ID-Spoofer works on three things that identify a machine on a network, and on the way its traffic leaves.

| What | Who sees it | How ID-Spoofer changes it |
|---|---|---|
| **MAC address** | everyone on your local network, the router, the Wi-Fi access point | A random, locally administered address per interface |
| **Host name** | the router (through DHCP), other machines (through mDNS) | A name that fits the persona, such as `DESKTOP-4K2M9QX`; at boot only, never in a running session |
| **TCP/IP fingerprint** | every server you connect to, and anyone watching the line (p0f, Nmap, Wireshark) | Kernel settings, firewall rules and a packet rewriter that make packets look like Windows, macOS, Linux, iOS or Android |
| **Your address** | every server you connect to | A VPN: WireGuard, Tor, I2P, SSH, proxies, or a machine of yours as the exit |
| **What your browser says** | every website | A Firefox profile that matches the persona |

No single setting covers everything. Section [5.6](#56-what-a-website-sees) shows which combination hides what.

**What stays untouched.** `apply` never edits `/etc/hostname` or `/etc/resolv.conf`. Full mode keeps routes and DNS in memory, so a reboot always gives the machine its own network back. Everything `apply` changes is recorded first, and `restore` puts it back.

## 2. Installing and removing

### Debian, Ubuntu, Kali

Download `idspoof_<version>_linux_amd64.deb` (or `_arm64`) from the [releases](https://github.com/NubleX/ID-Spoofer/releases), then:

```bash
sudo apt install ./idspoof_2.0.9_linux_amd64.deb
```

The package installs:

- `/usr/bin/idspoof`
- the `idspoof` systemd service, which gives the machine a new identity at every start (section [9](#9-new-identity-at-every-boot))
- an entry in the application menu
- `/etc/idspoof/`, for the boot profile

Installing changes nothing until the next start. To replace a build of the same version number, add `--reinstall`.

Optional programs, only for the connection types that use them:

```bash
sudo apt install tor                       # Tor
sudo apt install snowflake-client          # Tor through Snowflake
sudo apt install obfs4proxy                # Tor through obfs4 bridges (or lyrebird)
sudo apt install i2pd                      # I2P
```

### Other Linux

```bash
tar xzf idspoof_2.0.9_linux_amd64.tar.gz
cd idspoof_2.0.9_linux_amd64
sudo ./install.sh                # PREFIX=/usr to install elsewhere than /usr/local
sudo ./install.sh uninstall      # to remove it again
```

### macOS

Unpack the archive and run `sudo ./idspoof menu`. The boot service is off; `sudo ./idspoof boot on` registers it with launchd.

### Windows

Unpack the zip and keep `wintun.dll` next to `idspoof.exe`: full mode needs it. Run `idspoof.exe menu` from an administrator terminal.

### From source

```bash
git clone https://github.com/NubleX/ID-Spoofer.git
cd ID-Spoofer/idspoof
make build              # bin/idspoof
sudo make install       # program, service, menu entry
```

The Go version is in `idspoof/go.mod`.

### Checking downloads

Every release has `checksums.txt`:

```bash
sha256sum --ignore-missing -c checksums.txt
```

### Rights

Most commands need root (Linux, macOS) or an administrator (Windows). Without them, these still work:

- `vpn up` in proxy mode
- `vpn import`, `vpn list`, `vpn remove`
- `exit deploy` and the other `exit` commands

The profiles you make that way are kept in your own folder; `sudo idspoof exit adopt` brings them over to root later.

## 3. The interface

```bash
sudo idspoof menu
```

Everything in this manual can be done from the interface. It has five tabs; `1` to `5` or `Tab` switch between them.

### 3.1 Keys on every tab

| Key | Action |
|---|---|
| `1`-`5`, `Tab` | Dashboard, Identity, Tunnel, Traffic, Status |
| `A` | Apply what is selected on the Identity and Tunnel tabs. A preview comes first |
| `R` | Restore: everything, MAC only, persona only, or the tunnel only |
| `S` | Scan the network again |
| `L` | Show the last result again |
| `B` | New identity at every boot |
| `E` | Your exits |
| `O` | Open a browser that matches the persona |
| `V` | The connection log, live |
| `j` `k`, arrows, `PgUp` `PgDn` | Move and scroll |
| `Space` | Select |
| `Q` | Quit. A running VPN keeps running |

### 3.2 Dashboard

<img src="../assets/images/screenshot0_dashboard.png" alt="Dashboard" width="800"/>

What the machine looks like now: interfaces with their state, addresses and MAC addresses, VPNs it detects, the default route and whether it goes through a VPN, and the ports that listen, with the program that owns each.

### 3.3 Identity

<img src="../assets/images/screenshot3_identity.png" alt="Identity tab" width="800"/>

Choose what `A` changes:

- **MAC Address Spoofing**: new MAC addresses
- **System Info Display**: a made-up hardware profile, for display only
- **Network Persona**: None, Windows, macOS, Linux, iOS or Android. The box on the right explains what each one changes
- **Auto-revert guard**: after applying, everything goes back after 30 seconds unless you confirm. Leave it on when you work over a remote connection

### 3.4 Tunnel

<img src="../assets/images/screenshot2_tunnel.png" alt="Tunnel tab" width="800"/>

The list on the left shows each way to connect. A tick means that its program is installed; a cross means that it is missing. Below the list are the profiles of the selected type, how the connection runs, and the live state.

| Key | Action |
|---|---|
| `←` `→` | Switch between the profiles of this type |
| `n` | New profile from a preset (section [5.2](#52-profiles)) |
| `p` | Paste a config or an address |
| `g` | Generate a WireGuard key pair |
| `t` | Test the profile without changing anything |
| `m` | Mode: full (all traffic) or proxy (a local SOCKS5 port) |
| `s` | Kill switch on or off |
| `w` | Run Tor and I2P next to the connection, for `.onion` and `.i2p` |
| `v` | What the connection runs through: nothing, a phone, Tor, SSH (section [6.10](#610-chains)) |
| `c` | How WireGuard travels: what works, UDP, QUIC or TLS (section [6.11](#611-wrapped-wireguard)) |
| `d` | Delete the profile |
| `u` | Connect |
| `f` | Connect with failover over all profiles |
| `x` | Disconnect |
| `e` | Your exits |

Selecting **None** while a tunnel runs disconnects it.

### 3.5 Traffic

Bandwidth per interface, connection states, the remote ports used most, and the open connections. It refreshes every two seconds; `j` and `k` scroll the connections.

### 3.6 Status

<img src="../assets/images/screenshot1_status.png" alt="Status tab" width="800"/>

- **Who else sets your identity**: other services and files that change the MAC, host name or fingerprint. `t` takes over from them, `z` undoes that (section [10](#10-taking-over-from-other-tools-linux))
- **System identity**: host name and the active persona
- **Interfaces**: each MAC address, and whether it is the original
- **TCP/IP fingerprint**: TTL, timestamps, window scaling, SACK, ECN
- **iptables**: the rules ID-Spoofer owns, and whether the packet rewriter runs
- **Tunnel**: the running connection

### 3.7 Apply preview

<img src="../assets/images/screenshot6_apply.png" alt="Apply preview" width="800"/>

`A` lists every change before anything happens, with warnings, for example that a Wi-Fi link drops for a moment when its MAC changes. `Y` applies, `N` or `Esc` cancels.

### 3.8 Connection log

<img src="../assets/images/screenshot4_log.png" alt="Connection log" width="800"/>

`V` shows the log of the connection and follows new lines as they come. This is the first place to look when a connection fails or is slow. Lines with errors are red, connections green.

| Key | Action |
|---|---|
| `↑` `↓`, `j` `k` | Scroll one line; scrolling back stops following |
| `PgUp` `PgDn` | Scroll a page |
| `g` `G` | Top, end; `G` follows again |
| `Esc`, `q` | Close |

The same log is in `vpn.log` in the state folder (section [11](#11-files-and-folders)).

### 3.9 Exits

<img src="../assets/images/screenshot5_exit.png" alt="New exit form" width="800"/>

`E` lists the exits you installed, and checks each one. `Enter` connects through the selected exit, other keys check it, start it again, give it a new address or remove it, and `n` installs a new one with the form above. Section [7](#7-your-own-exit) explains exits.

### 3.10 Forms

| Key | Action |
|---|---|
| `Tab`, `Enter` | Next field; `Enter` on the last one saves |
| `Ctrl+G` | Generate this field (keys, passwords, ports) |
| `Ctrl+R` | Generate every field that can be generated |
| `Ctrl+T` | Show or hide secrets |
| `Ctrl+U` | Clear the field |
| `Ctrl+S` | Save |
| `Esc` | Cancel |

## 4. Identity: MAC, persona, host name

### 4.1 Applying and restoring

```bash
sudo idspoof apply                         # MAC, Windows persona, hardware profile
sudo idspoof apply --persona macos         # another persona
sudo idspoof apply --mac                   # only the MAC addresses
sudo idspoof apply --netident --persona linux   # only the persona
sudo idspoof apply --dry-run               # show what would change
sudo idspoof status                        # what is set now, and by whom
sudo idspoof restore                       # put everything back
sudo idspoof restore --mac                 # only the MAC addresses
sudo idspoof restore --netident            # only the persona
```

With no operation flags, `apply` runs all three: `--mac --netident --sysinfo`. Naming one or more runs only those.

The first `apply` records the original values. Applying again without a restore keeps those originals, so `restore` always goes back to the machine's own state.

### 4.2 Personas

| Persona | TTL | Timestamps | Window scale | Order of TCP options | DHCP vendor class |
|---|---|---|---|---|---|
| windows (default) | 128 | off | 8 | MSS, NOP, WS, NOP, NOP, SACK | `MSFT 5.0` |
| macos | 64 | on | 8 | MSS, NOP, WS, NOP, NOP, TS, SACK | none |
| linux | 64 | on | 7 | MSS, SACK, TS, NOP, WS | none |
| ios | 64 | on | 16 | MSS, NOP, WS, NOP, NOP, TS, SACK | none |
| android | 64 | on | 8 | MSS, SACK, TS, NOP, WS | none |

On Linux a persona works in five layers:

1. **sysctl**: TTL, timestamps, window scaling, SACK, ECN
2. **iptables**: the `IDSPOOF_NETEMU` chain fixes the TTL and clamps the MSS on SYN packets
3. **NFQUEUE 42**: a rewriter in Go reorders TCP options and sets the IP ID as the target system does
4. **DHCP**: a host name that fits the persona (option 12) and, for Windows, the vendor class (option 60)
5. **mDNS**: Avahi is stopped for Windows and left running for the others

On macOS only the TTL changes, and on Windows the TTL and timestamps. To carry a complete persona from macOS or Windows, connect through a WireGuard server (section [5.6](#56-what-a-website-sees)): the VPN then shapes the packets itself.

### 4.3 Checking the persona

Capture the SYN packets your machine sends:

```bash
sudo tcpdump -i any -nn 'tcp[tcpflags] & tcp-syn != 0' -v
```

A Windows persona shows TTL 128, no timestamps, and the options MSS, NOP, WS, NOP, NOP, SACK. A p0f signature such as `*:128:0:*:65535,8:mss,nop,ws,nop,nop,sok:df,id+:0` matches it.

### 4.4 Keeping it running: serve

```bash
sudo idspoof serve --persona macos --netident
sudo idspoof serve --persona macos --netident --owner obscura   # only one user's traffic
```

`serve` applies, keeps the packet rewriter in the foreground, and restores everything when it stops (`Ctrl+C`, `systemctl stop`). Use it in a systemd unit or another supervisor. `--owner` limits the persona to the traffic of the named users.

### 4.5 Status

```bash
sudo idspoof status
sudo idspoof status --json
```

Shows the host name, each MAC and who set it, the persona, the TCP values, the rules ID-Spoofer owns, the packet rewriter and the tunnel. If the iptables rule exists but no rewriter runs, status marks it as STALE: new TCP connections then time out. `apply --netident` or `restore --netident` fixes that.

## 5. VPN: connecting

### 5.1 Two modes

| | full | proxy |
|---|---|---|
| What goes through it | all traffic of the machine | programs you point at `socks5h://127.0.0.1:11080` |
| Needs | root or administrator | nothing |
| Default | as root | without root |
| DNS | encrypted, through the tunnel | the program asks through the proxy |
| IPv6 | blocked when the tunnel has none | unchanged |
| Changes to the system | routes and DNS, in memory only | none |

```bash
sudo idspoof vpn up home                       # full mode
idspoof vpn up home --mode proxy               # proxy mode
idspoof vpn up home --mode proxy --listen 127.0.0.1:9050
sudo idspoof vpn status
sudo idspoof vpn check                         # which address a public service sees
sudo idspoof vpn down
```

In full mode `/etc/resolv.conf` is never edited. If the machine freezes or loses power, a reboot gives back its own routes and DNS.

### 5.2 Profiles

A profile is a saved connection. Make one in any of these ways:

- **Import a file or an address:**

  ```bash
  sudo idspoof vpn import ~/Downloads/provider-de.conf          # WireGuard
  sudo idspoof vpn import socks5://user:pass@proxy.example:1080
  sudo idspoof vpn import ss://... --name office
  sudo idspoof vpn list
  sudo idspoof vpn remove office
  ```

- **From a preset in the interface:** Tunnel tab, select the type, `n`. The presets ask only what that kind of connection needs and can generate keys and passwords.
- **Paste:** Tunnel tab, `p`, then paste a config.
- **Install an exit:** `exit deploy` saves a profile for it (section [7](#7-your-own-exit)).

Some names work without a profile: `tor`, `tor-snowflake`, `tor-obfs4` and `i2p`.

### 5.3 Failover

```bash
sudo idspoof vpn up phone phone-ssh tor     # the first that works
sudo idspoof vpn up auto                    # all saved profiles, in order
```

If the running connection fails, the next one takes over. In the interface this is `f`.

### 5.4 DNS

In full mode ID-Spoofer answers the system's DNS questions itself and sends them encrypted through the tunnel:

- **Default:** Quad9 over HTTPS. If Quad9 refuses the exit, Mullvad's public DNS is used.
- **Through Tor:** Tor resolves names itself, at its exit. Many DNS servers refuse Tor exits, and this needs none.
- **Your own server:** `--dns https://dns.example/dns-query` or `--dns 192.0.2.53`. It is asked as given, also through Tor.
- `.onion` and `.i2p` names go to Tor and I2P when `--with` runs them.

### 5.5 Kill switch

```bash
sudo idspoof vpn up home --kill-switch
```

Blocks everything that does not go through the tunnel, except the local network, even if the VPN crashes. The block goes away after 30 seconds unless you confirm it, so a mistake cannot lock you out; `--yes` confirms at once.

- **Linux:** its own nftables table; ufw and other rules are left alone.
- **macOS:** a pf anchor. Programs running as root are not blocked.
- **Windows:** filters that end when ID-Spoofer ends, including a crash.

If you are cut off, `sudo idspoof vpn down` or a reboot removes it.

### 5.6 What a website sees

| Connection | Address | TCP fingerprint |
|---|---|---|
| none, persona applied | yours | your persona |
| WireGuard server or provider | the server's | your persona, if the server passes packets on unchanged, as ordinary ones do |
| own Linux server, `exit deploy --kernel` | the server's | your persona |
| own machine or phone without root | that machine's | that machine's |
| WireGuard server `--through` a phone, Tor or SSH | the server's | your persona |
| Tor, I2P, SSH, SOCKS5, HTTP, Shadowsocks, Hysteria | the exit's | the exit's |

For a new address together with your persona, use a WireGuard server or `exit deploy --kernel`. A persona applied or restored while connected reaches the running tunnel.

The browser tells websites more than the packets do; section [8](#8-the-browser) covers it.

## 6. The ways to connect, one by one

### 6.1 WireGuard

```bash
sudo idspoof vpn import provider.conf --name de
sudo idspoof vpn up de
```

Built in; `wg-quick` and `wg` are not needed. Any provider's `.conf` works. Lines that run commands (`PreUp`, `PostUp`, `PreDown`, `PostDown`) are never run. In full mode with WireGuard, `--persona` shapes the packets: `sudo idspoof vpn up de --persona macos`.

### 6.2 Tor

```bash
sudo idspoof vpn up tor
```

Needs `tor`. Free, no account, TCP only. Slow, and some sites block Tor exits. To choose an exit country, make a profile with the preset "Tor with options" and enter, for example, `de`.

### 6.3 Tor bridges: Snowflake and obfs4

Bridges hide from your network that you use Tor.

```bash
sudo apt install snowflake-client obfs4proxy
sudo idspoof vpn up tor-snowflake
sudo idspoof vpn up tor-obfs4
```

- **Snowflake** looks like a video call, carried by volunteers' browsers.
- **obfs4** looks like random bytes.

Both use the public bridges that come with Tor Browser. A censor may know and block them; private bridges come from [bridges.torproject.org](https://bridges.torproject.org). Use them with the preset "Tor with options": paste the bridge line, and give the program's full path if it is not found by itself. The program is found by itself: `snowflake-client` for Snowflake, `lyrebird` or `obfs4proxy` for obfs4.

In full mode, Snowflake's UDP goes through ID-Spoofer's own relay, so it does not loop into its own tunnel.

### 6.4 I2P

```bash
sudo idspoof vpn up i2p
```

Needs `i2pd`. Reaches `.i2p` sites. The normal web only through a volunteer outproxy, who can see where you go: use the preset "I2P with an outproxy". The first connection can take several minutes. If the server that gives i2pd its first addresses does not answer, ID-Spoofer restarts i2pd with the next one of eight.

### 6.5 Tor and I2P next to another connection

```bash
sudo idspoof vpn up de --with tor,i2p
```

`.onion` goes to Tor, `.i2p` to I2P, everything else to the main connection. In the interface: `w`.

### 6.6 SSH

```bash
sudo idspoof vpn import ssh://me@server.example:22 --name box
sudo idspoof vpn up box
```

Uses the system's `ssh`. Works where UDP is blocked. Host keys that `ssh` does not know are refused; connect once with `ssh` first. TCP only.

### 6.7 Shadowsocks, SOCKS5, HTTP

Built in. Import the address (`ss://`, `socks5://`, `http://`) or use a preset. UDP goes through where the server allows it.

### 6.8 Hysteria2

Needs the `hysteria` program and a server. QUIC-based, for lossy lines.

### 6.9 Tor over VPN

Your provider sees the VPN, the VPN sees Tor, and websites see a Tor exit. Needs `tor` and a WireGuard config.

### 6.10 Chains

```bash
sudo idspoof vpn up server --through phone
sudo idspoof vpn up server --through tor
sudo idspoof vpn up server --through phone,tor
```

`--through` runs a connection inside others, first one first. The hops in between only carry the sealed WireGuard connection; the server at the end unpacks it. The server sees the address of the last hop, not yours, and your persona still reaches websites, even when the first hop is a phone without root. In the interface: `v` chooses the hops.

### 6.11 Wrapped WireGuard

```bash
sudo idspoof vpn up server --wrap quic
sudo idspoof vpn up server --wrap tls
```

Where WireGuard is blocked, an exit of this version also takes it inside QUIC (UDP) and inside TLS (TCP), on the port after its own: 51821 next to 51820. Open both on the server's firewall.

Without `--wrap` the client tries plain WireGuard, then QUIC, then TLS, about nine seconds each, and remembers what worked. Through a TCP-only hop such as Tor it uses TLS. WireGuard still does the encryption; the wrapping only hides it, and the client accepts only the exit's own key. In the interface: `c`.

Client configs of older exits lack the `# idspoof-wrap` line; deploy the exit again to get it.

## 7. Your own exit

An exit is a machine of yours, such as a server or a phone, through which your traffic leaves. Its address is the one websites see.

### 7.1 Installing one over SSH

```bash
sudo idspoof exit deploy me@server.example
sudo idspoof vpn up server.example
```

`deploy` copies the program over SSH, starts it as a service and saves two profiles: WireGuard, and SSH as the fallback. It needs no root on the other machine. Open its UDP ports 51820 and 51821 and TCP port 51821 in its firewall. Private keys stay on your machine.

| Option | Meaning |
|---|---|
| `--name` | Name of the profile (default: the host) |
| `-p`, `--ssh-port` | SSH port |
| `--port` | UDP port of the exit (default 51820) |
| `--endpoint` | Address clients use, if it differs from the SSH host |
| `--binary` | The program for another system; otherwise downloaded from the release of the same version and checked against its checksum |
| `--kernel` | Linux server with root: packets pass unchanged, so your persona reaches websites |
| `--client` | Name of this machine on the exit |
| `--no-ssh-fallback` | No SSH profile |

### 7.2 A phone as exit

Android with Termux and its SSH server (port 8022):

```bash
sudo idspoof exit deploy -p 8022 phone --binary ./idspoof-android-arm64
sudo idspoof vpn up phone phone-ssh
```

Tested with Termux on Android 15. Limits:

- On the same Wi-Fi, the phone has the same public address as your laptop; it helps only on another network, such as mobile data.
- Without root, a phone sends traffic as itself, so websites see the phone's fingerprint. A WireGuard server `--through phone` keeps your persona.
- While a VPN app runs on the phone, WireGuard to it gets no answer; the SSH profile does, and `vpn up phone phone-ssh` switches by itself.
- The exit does not start again by itself after the phone restarts: `exit start phone`.

### 7.3 Looking after exits

```bash
sudo idspoof exit list                     # your exits, and whether they run
sudo idspoof exit start phone              # start it again
sudo idspoof exit move phone 192.168.1.50  # it has a new address
sudo idspoof exit remove me@server.example # uninstall it
sudo idspoof exit adopt                    # bring over what you made without sudo
```

In the interface all of this is behind `E`.

### 7.4 An exit by hand

On the machine that becomes the exit:

```bash
idspoof exit init --endpoint server.example:51820
idspoof exit add-peer laptop > laptop.conf     # a WireGuard config for the client
idspoof exit run                               # serve until stopped
idspoof exit peers
idspoof exit remove-peer laptop
```

Copy `laptop.conf` to the client and `vpn import` it. Other WireGuard programs can use it too.

## 8. The browser

```bash
idspoof browser                                   # matches the active persona
idspoof browser --persona macos --timezone Europe/Paris
idspoof browser https://example.org
idspoof browser --uniform                         # Mullvad Browser or Tor Browser
```

Opens Firefox with a new profile that is deleted when you close it. User agent, platform, graphics name and fonts match the persona, and the canvas changes every time. Your own Firefox profile is untouched, and the browser never runs as root. In proxy mode it uses the running VPN by itself (`--proxy` to choose another). Through Tor or I2P the time zone is UTC. In the interface: `O`.

Limits:

- Firefox only; other browsers still say what they are.
- Personas windows, macos and linux only: a desktop cannot pass for a phone.
- Fonts you lack stay missing; screen size, processor cores and the TLS handshake are Firefox's and yours.
- A website that looks closely can notice the pretence. `--uniform` takes the other way: a browser in which all users look alike.

## 9. New identity at every boot

```bash
sudo idspoof boot                      # what happens at the next start
sudo idspoof boot on --persona macos
sudo idspoof boot off
journalctl -u idspoof -b               # what happened at this start
```

At every start, before the network comes up, the service sets a new host name, new MAC addresses, a DHCP name and a persona that belong together.

- **Linux:** on by default after installing. `boot off` and a restart give the machine its own identity back. The old host name stays in `/etc/hosts`, so `sudo` keeps working.
- **macOS, Windows:** off by default. On Windows a new computer name counts only after one more restart.

The settings are in `/etc/idspoof/boot.yaml`. A tunnel and the kill switch can be part of them; in the interface: `B`.

If a start ever goes wrong, add `idspoof.disable=1` to the kernel command line in the boot menu: the service then does nothing.

## 10. Taking over from other tools (Linux)

Old scripts, `macspoof.service`, `macchanger` hooks, sysctl files and NetworkManager's own random MAC can fight over the same settings.

```bash
sudo idspoof takeover --check     # list them, change nothing
sudo idspoof takeover             # back them up and switch them off
sudo idspoof takeover --undo      # put everything back
```

`macchanger` is held, so an update does not bring its hook back. After every `apt` run, ID-Spoofer warns if something came back. The current connection stays up; a changed Wi-Fi profile counts from its next connection. In the interface: Status tab, `t` and `z`.

## 11. Files and folders

| | Linux, macOS | Windows |
|---|---|---|
| State, as root | `/var/log/idspoof/` | `C:\ProgramData\idspoof\` |
| State, without root | `~/.config/idspoof/` | your config folder |
| Boot profile | `/etc/idspoof/boot.yaml` | `C:\ProgramData\idspoof\boot.yaml` |

In the state folder:

| File | Contents |
|---|---|
| `state.env` | The original values that `restore` puts back |
| `profiles/` | Saved connections |
| `vpn.log` | The connection log (`V` in the interface) |
| `vpn.sock` | The control socket of the running connection |
| `exits.yaml`, `keys/` | Your exits and their keys |
| `rewriter.pid`, `rewriter.log` | The packet rewriter |

`--state-dir` uses another folder, for example for tests.

## 12. Troubleshooting

**Start with the log.** Press `V` in the interface, or:

```bash
sudo tail -f /var/log/idspoof/vpn.log
sudo idspoof vpn status
```

| Problem | What to do |
|---|---|
| Wi-Fi drops after `apply` | A new MAC makes the link reconnect, and some routers steer a "new" device away for a moment. Wait a few seconds. If it keeps dropping, check for a saved Wi-Fi profile with its own random MAC: `sudo idspoof takeover --check` |
| New TCP connections time out after `apply` | The packet rewriter stopped. `sudo idspoof status` shows STALE; run `sudo idspoof restore --netident` |
| "already connected" | `sudo idspoof vpn down` first, or check `vpn status` |
| Tor does not start | Check that `tor` is installed. Where Tor is blocked, use `tor-snowflake` or `tor-obfs4` |
| "snowflake bridges need snowflake-client" | Install it: `sudo apt install snowflake-client` |
| Pages load slowly through Tor | Normal for Tor; Snowflake is slower still |
| WireGuard to an exit gets no answer | Its firewall: UDP 51820 and 51821, TCP 51821. Or a VPN app on a phone; use the SSH profile |
| The exit has a new address | `sudo idspoof exit move <name> <address>` |
| Locked out by the kill switch | Wait 30 seconds if you did not confirm, or `sudo idspoof vpn down`, or reboot |
| A start with a new identity fails | `idspoof.disable=1` on the kernel command line, then `sudo idspoof boot off` |
| A running tunnel does not show without sudo | It belongs to root: `sudo idspoof vpn status` |

When reporting a bug, include `idspoof version`, the system, and the end of `vpn.log`. Look through the log for addresses you do not want to share first.

## 13. Undoing everything

```bash
sudo idspoof vpn down             # the connection
sudo idspoof restore              # MAC, persona, hardware profile
sudo idspoof takeover --undo      # if you took over
sudo idspoof boot off             # no new identity at the next start
sudo apt remove idspoof           # the program
```

Then restart. Exits on other machines stay until `exit remove`.

## 14. Command reference

Global flags work with every command:

| Flag | Meaning |
|---|---|
| `--state-dir` | Another state folder |
| `--boot-config` | Another boot profile |
| `-q`, `--quiet` | Errors only, and no questions |
| `--debug` | More detail |
| `--log` | Also write a log file |

| Command | What it does | Flags |
|---|---|---|
| `menu` | The interface | |
| `apply` | MAC, persona, hardware profile, tunnel | `--mac` `--netident` `--sysinfo` `--persona` `--dry-run` `--tunnel` `--tunnel-config` `--tunnel-mode` |
| `restore` | Put back what `apply` changed | `--mac` `--netident` |
| `status` | What is set now | `--json` |
| `scan` | Interfaces, VPNs, routes, ports | |
| `serve` | Apply, keep running, restore on stop | `--mac` `--netident` `--sysinfo` `--persona` `--owner` |
| `takeover` | Switch off competing tools (Linux) | `--check` `--undo` |
| `boot` | New identity at every start | `on` `off` `--persona` |
| `browser` | Firefox that matches the persona | `--persona` `--proxy` `--timezone` `--uniform` |
| `vpn up` | Connect | `--mode` `--listen` `--dns` `--kill-switch` `--yes` `--with` `--through` `--wrap` `--persona` |
| `vpn down` | Disconnect | |
| `vpn status` | The connection | `--json` |
| `vpn check` | The address a public service sees | |
| `vpn import` | Save a file or address as a profile | `--name` |
| `vpn list` | Saved profiles | |
| `vpn remove` | Delete a profile | |
| `exit deploy` | Install an exit over SSH | `--name` `-p` `--port` `--endpoint` `--binary` `--kernel` `--client` `--no-ssh-fallback` |
| `exit list` | Your exits | |
| `exit start` | Start an exit again | `-p` |
| `exit move` | An exit's new address | `-p` |
| `exit remove` | Uninstall an exit | `--name` `-p` |
| `exit adopt` | Bring over what you made without sudo | |
| `exit init` | Make this machine an exit | `--endpoint` `--kernel` |
| `exit run` | Serve clients | |
| `exit add-peer` | Allow a client, print its config | `--public-key` `--replace` |
| `exit peers` | List clients | |
| `exit remove-peer` | Shut a client out | |
| `daemon` | The boot service itself | |
| `version` | Version and build | |

`idspoof <command> --help` shows the details of each.
