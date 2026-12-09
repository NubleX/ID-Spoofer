# SSH as the way out, with a pinned host key. An unknown key must be refused.
need_root
command -v sshd >/dev/null || skip "no sshd"
d="$WORK/ssh"; mkdir -p "$d" /run/sshd; chmod 755 "$WORK"
ssh-keygen -q -t ed25519 -N '' -f "$d/host"; ssh-keygen -q -t ed25519 -N '' -f "$d/user"; ssh-keygen -q -t ed25519 -N '' -f "$d/other"
cp "$d/user.pub" "$d/authorized"; chmod 600 "$d/authorized"
getent passwd sshd >/dev/null || echo 'sshd:x:74:65534::/run/sshd:/usr/sbin/nologin' >>/etc/passwd
in_ns ex "$(command -v sshd)" -f /dev/null -h "$d/host" -p 22 -o AuthorizedKeysFile="$d/authorized" -o StrictModes=no -o UsePAM=no -o PidFile=none -E "$WORK/log/sshd"
cl netprobe wait 203.0.113.10:22 5s
prof() { printf 'host: 203.0.113.10\nuser: root\nidentity: %s\nknown_hosts: %s\n' "$d/user" "$d/known" >"$d/$1.yaml"; cl idspoof --state-dir "$STATE" vpn import "$d/$1.yaml"; }
echo "203.0.113.10 $(cut -d' ' -f1,2 "$d/other.pub")" >"$d/known"
prof wrongkey
if cl idspoof --state-dir "$STATE" vpn up wrongkey --mode proxy; then fail "connected to a server with the wrong host key"; fi
echo "203.0.113.10 $(cut -d' ' -f1,2 "$d/host.pub")" >"$d/known"
cl idspoof --state-dir "$STATE" vpn up wrongkey --mode proxy || fail "up: $(cat "$STATE/vpn.log" "$WORK/log/sshd")"
eq "through ssh" "$(cl netprobe get http://203.0.113.80/ 127.0.0.1:11080)" 203.0.113.10
[[ "$(ps -o uid= -p "$(pgrep -f 'ssh -N')")" -ne 0 ]] || fail "ssh runs as root"
# Even kill -9 of the helper must not leave ssh behind.
pkill -KILL -f __vpn-run; sleep 1
if pgrep -f 'ssh -N'; then fail "ssh outlived the helper"; fi
