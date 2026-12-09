#!/bin/bash
# Full and proxy mode against the real Tor and I2P networks, for the online
# test machines. Runs in its own network namespace, so the machine keeps its
# own connection. Needs root, tor, i2pd, snowflake-client, obfs4proxy or lyrebird, nft, curl and python3.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[[ $EUID -eq 0 ]] || { echo "needs root"; exit 1; }
W="$(mktemp -d)"; chmod 755 "$W"; NS=idspoof-live
CGO_ENABLED=0 go build -o "$W/idspoof" ./cmd/idspoof
cleanup() {
	in_ns "$W/idspoof" --state-dir "$W/state" vpn down || true
	ip netns del $NS 2>/dev/null || true
	nft delete table ip $NS 2>/dev/null || true
	rm -rf "$W" /etc/netns/$NS
}
in_ns() { ip netns exec $NS "$@"; }
vpn() { in_ns "$W/idspoof" --state-dir "$W/state" vpn "$@"; }
log() {
	echo "--- log"; grep -v 'i2pd: \|trace: ' "$W/state/vpn.log"
	echo "--- i2pd, start"; grep 'i2pd: ' "$W/state/vpn.log" | grep -v 'RouterInfo added\|No profile' | awk 'NR<=60 {print}' 
	echo "--- i2pd, about names and pages"; grep -i "i2pd: .*\(addressbook\|socks\|leaseset\|tunnel.*creat\)" "$W/state/vpn.log" | awk "NR<=60 {print}"
	echo "--- i2pd, most frequent"; grep 'i2pd: ' "$W/state/vpn.log" | sed -E 's/^[^ ]+ [^ ]+ i2pd: [^ ]+ //; s/[A-Za-z0-9~=-]{20,}/ID/g; s/[0-9]+/N/g' | sort | uniq -c | sort -rn | awk 'NR<=60 {print}'
}
trap cleanup EXIT

ip netns add $NS
mkdir -p /etc/netns/$NS && echo 'nameserver 9.9.9.9' >/etc/netns/$NS/resolv.conf
ip link add live0 type veth peer name eth0 netns $NS
ip addr add 10.99.0.1/24 dev live0 && ip link set live0 up
ip -n $NS addr add 10.99.0.2/24 dev eth0 && ip -n $NS link set eth0 up && ip -n $NS link set lo up
ip -n $NS route add default via 10.99.0.1
sysctl -qw net.ipv4.ip_forward=1
nft add table ip $NS
nft "add chain ip $NS post { type nat hook postrouting priority 100; }"
nft add rule ip $NS post ip saddr 10.99.0.0/24 masquerade
iptables -I FORWARD -i live0 -j ACCEPT 2>/dev/null || true
iptables -I FORWARD -o live0 -j ACCEPT 2>/dev/null || true
in_ns curl -sS --max-time 20 --retry 5 --retry-all-errors -o /dev/null https://check.torproject.org/ || { echo "no internet in the namespace"; exit 1; }

istor() { curl_out="$(in_ns curl -sS --max-time 60 --retry 4 --retry-all-errors "$@" https://check.torproject.org/api/ip)"; echo "$curl_out"; grep -q '"IsTor":true' <<<"$curl_out"; }
# curl and Go refuse .onion names before asking DNS; ordinary programs do not.
page() { in_ns timeout 90 python3 -c 'import sys,urllib.request as u; r=u.urlopen(sys.argv[1],timeout=80); print(r.status, sys.argv[1])' "$1"; }

echo "== Tor, proxy mode"
vpn up tor --mode proxy || { log; exit 1; }
istor -x socks5h://127.0.0.1:11080
vpn down

echo "== Tor through obfs4 bridges, proxy mode"
vpn up tor-obfs4 --mode proxy || { log; exit 1; }
istor -x socks5h://127.0.0.1:11080 || { log; exit 1; }
vpn down

# Snowflake needs UDP for WebRTC; in full mode that goes through the relay.
echo "== Tor through Snowflake, full mode"
vpn up tor-snowflake --mode full || { log; exit 1; }
istor || { log; exit 1; }
vpn down

echo "== Tor with I2P next to it, full mode"
IDSPOOF_TRACE=1 vpn up tor --with i2p --mode full || { log; exit 1; }
istor || { log; exit 1; }
ok=; for _ in 1 2 3 4; do page http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/ && ok=1 && break; done
[[ -n "$ok" ]] || { echo "the .onion site did not load"; log; exit 1; }
# Volunteers run these sites; any one of them shows that I2P works.
# The first page can take minutes, and a refusal comes at once.
ok=; end=$((SECONDS + 600)); while ((SECONDS < end)); do
	for site in i2p-projekt.i2p reg.i2p stats.i2p; do page "http://$site/" 2>"$W/why" && ok=1 && break 2; done
	echo "$SECONDS s: $(tail -1 "$W/why")"; sleep 15
done
[[ -n "$ok" ]] || { echo "no .i2p site loaded"; log; exit 1; }
vpn down
echo "all good"
