# exit deploy over a real SSH login: the profile works, the SSH fallback works,
# its key cannot open a shell, and remove leaves nothing behind.
need_root
command -v sshd >/dev/null || skip "no sshd"
d="$WORK/dep"; export HOME="$WORK/home"; rm -rf "$d" "$HOME"; mkdir -p "$d" "$HOME/.ssh" /run/sshd; chmod 755 "$WORK"; chmod 700 "$HOME" "$HOME/.ssh"
sed -i "s#^root:.*#root:x:0:0:root:$HOME:/bin/bash#" /etc/passwd
getent passwd sshd >/dev/null || echo 'sshd:x:74:65534::/run/sshd:/usr/sbin/nologin' >>/etc/passwd
ssh-keygen -q -t ed25519 -N '' -f "$d/host"; ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/id_ed25519"
cp "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/authorized_keys"; printf 'ssh-ed25519 AAAAkeep other@key' >>"$HOME/.ssh/authorized_keys"
echo "203.0.113.10 $(cut -d' ' -f1,2 "$d/host.pub")" >"$HOME/.ssh/known_hosts"
keys="$(cat "$HOME/.ssh/authorized_keys")"
in_ns ex "$(command -v sshd)" -f /dev/null -h "$d/host" -p 22 -o StrictModes=no -o UsePAM=no -o PermitRootLogin=yes -o PidFile=none -E "$WORK/log/sshd"
cl netprobe wait 203.0.113.10:22 5s

cl idspoof --state-dir "$STATE" exit deploy root@203.0.113.10 --name srv | tee "$WORK/log/deploy"
grep -q 'The exit answers' "$WORK/log/deploy" || fail "exit does not answer: $(cat /var/lib/idspoof-exit/exit.log)"
cl idspoof --state-dir "$STATE" vpn up srv --mode proxy
eq "through the exit" "$(cl netprobe get http://203.0.113.80/ 127.0.0.1:11080)" 203.0.113.10
cl idspoof --state-dir "$STATE" vpn down
cl idspoof --state-dir "$STATE" vpn up srv-ssh --mode proxy || fail "fallback: $(cat "$STATE/vpn.log" "$WORK/log/sshd")"
eq "through the SSH fallback" "$(cl netprobe get http://203.0.113.80/ 127.0.0.1:11080)" 203.0.113.10
cl idspoof --state-dir "$STATE" vpn down
if cl ssh -o BatchMode=yes -o IdentitiesOnly=yes -i "$STATE/keys/srv-ssh" root@203.0.113.10 id 2>/dev/null | grep uid; then fail "the fallback key opens a shell"; fi

# UDP blocked: WireGuard goes inside TLS by itself.
in_ns rt nft add table ip blk; in_ns rt nft 'add chain ip blk f { type filter hook forward priority 0; }'
in_ns rt nft add rule ip blk f meta l4proto udp drop
cl idspoof --state-dir "$STATE" vpn up srv srv-ssh --mode proxy || fail "UDP blocked: $(cat "$STATE/vpn.log")"
st="$(cl idspoof --state-dir "$STATE" vpn status --json)"
[[ "$st" == *'"profile":"srv"'* && "$st" == *'"wrap":"tls"'* ]] || fail "not inside TLS: $st"
eq "inside TLS" "$(cl netprobe get http://203.0.113.80/ 127.0.0.1:11080)" 203.0.113.10
cl idspoof --state-dir "$STATE" vpn down
# Its port blocked too: up with both profiles must fall back to SSH by itself.
in_ns rt nft add rule ip blk f tcp dport 51821 drop
cl idspoof --state-dir "$STATE" vpn up srv srv-ssh --mode proxy || fail "no failover: $(cat "$STATE/vpn.log")"
cl idspoof --state-dir "$STATE" vpn status | has srv-ssh || fail "$(cl idspoof --state-dir "$STATE" vpn status)"
eq "after failover" "$(cl netprobe get http://203.0.113.80/ 127.0.0.1:11080)" 203.0.113.10
cl idspoof --state-dir "$STATE" vpn down

cl idspoof --state-dir "$STATE" exit remove root@203.0.113.10 --name srv
[[ ! -e /var/lib/idspoof-exit && ! -e /usr/local/bin/idspoof-exit ]] || fail "files left on the server"
if pgrep -f 'exit run'; then fail "exit still running"; fi
eq "authorized_keys" "$(cat "$HOME/.ssh/authorized_keys")" "$keys"
[[ -z "$(cl idspoof --state-dir "$STATE" vpn list | grep srv)" ]] || fail "profiles left behind"
