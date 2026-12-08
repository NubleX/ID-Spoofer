# Full mode over SSH: the ssh program reaches its server through the relay,
# not by an exemption for its account, and UDP is refused instead of leaking.
need_root
command -v sshd >/dev/null || skip "no sshd"
vpn() { cl idspoof --state-dir "$STATE" vpn "$@"; }
d="$WORK/ssh31"; mkdir -p "$d" /run/sshd; chmod 755 "$WORK"
ssh-keygen -q -t ed25519 -N '' -f "$d/host"; ssh-keygen -q -t ed25519 -N '' -f "$d/user"
cp "$d/user.pub" "$d/authorized"; chmod 600 "$d/authorized"
getent passwd sshd >/dev/null || echo 'sshd:x:74:65534::/run/sshd:/usr/sbin/nologin' >>/etc/passwd
in_ns ex "$(command -v sshd)" -f /dev/null -h "$d/host" -p 22 -o AuthorizedKeysFile="$d/authorized" -o StrictModes=no -o UsePAM=no -o PidFile=none -E "$WORK/log/sshd"
cl netprobe wait 203.0.113.10:22 5s
in_ns web netprobe echo 203.0.113.80:7 >"$WORK/log/web-udp" 2>&1 &
echo "203.0.113.10 $(cut -d' ' -f1,2 "$d/host.pub")" >"$d/known"
printf 'host: 203.0.113.10\nuser: root\nidentity: %s\nknown_hosts: %s\n' "$d/user" "$d/known" >"$d/srv.yaml"
vpn import "$d/srv.yaml"
before="$(footprint)"
vpn up srv --mode full --dns 198.51.100.53 || fail "up: $(cat "$STATE/vpn.log" "$WORK/log/sshd")"
: >"$WORK/log/router-dns"
eq "web by name" "$(cl netprobe get http://www.example.test/)" 203.0.113.10
[[ ! -s "$WORK/log/router-dns" ]] || fail "the router saw DNS: $(cat "$WORK/log/router-dns")"
uid="$(ps -o uid= -p "$(pgrep -f 'ssh -N')" | tr -d ' ')"
[[ "$uid" -ne 0 ]] || fail "ssh runs as root"
# Another program of the same account still uses the tunnel.
eq "same account" "$(cl setpriv --reuid "$uid" --clear-groups netprobe get http://203.0.113.80/)" 203.0.113.10
if cl netprobe ping-udp 203.0.113.80:7 2>/dev/null; then fail "UDP got through a TCP-only connection"; fi
[[ ! -s "$WORK/log/web-udp" ]] || fail "UDP leak: $(cat "$WORK/log/web-udp")"
vpn down
eq "footprint after down" "$(footprint)" "$before"
