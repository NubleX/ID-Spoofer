#!/bin/bash
# Temporary: how to take over DNS on macOS without becoming the primary service.
#   test/mac-arp.sh path/to/idspoof     as root, with tor on the PATH
set -uo pipefail
BIN="$1"; STATE="$(mktemp -d)"
vpn() { "$BIN" --state-dir "$STATE" vpn "$@"; }
read -r gw card < <(route -n get default | awk '/gateway:/{g=$2} /interface:/{print g, $2}')
(sleep 420; vpn down) >/dev/null 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null' EXIT
cat >"$STATE/bound.py" <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(3)
s.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(sys.argv[1]))  # IP_BOUND_IF
s.connect(("1.1.1.1", 80))
PY
KEY=State:/Network/Service/idspoof
probe() {
	dscacheutil -flushcache; killall -HUP mDNSResponder; sleep 3
	tcpdump -elni "$card" 'arp or port 53' >"$STATE/wire" 2>/dev/null & local t=$!
	sleep 1
	local ok=0 names=0
	for i in 1 2 3 4 5; do
		arp -n -d "$gw" ifscope "$card" >/dev/null 2>&1; arp -n -d "$gw" >/dev/null 2>&1
		python3 "$STATE/bound.py" "$card" 2>/dev/null && ok=$((ok + 1))
		[[ "$(curl -s --max-time 15 "https://check.torproject.org/api/ip?$i")" == *true* ]] && names=$((names + 1))
	done
	dscacheutil -q host -a name "n$RANDOM.example.com" >/dev/null
	sleep 1; kill $t
	echo "== $1: around the tunnel $ok of 5, through it by name $names of 5, ARP $(grep -c Request "$STATE/wire") asked $(grep -c 'Reply' "$STATE/wire") answered, DNS beside the tunnel $(grep -c '\.53[: ]' "$STATE/wire")"
	scutil --dns | sed -n 3,9p
}
probe "no VPN"
vpn up tor --mode full || exit 1
probe "as now"
printf 'remove %s/IPv4\nremove %s/DNS\nquit\n' $KEY $KEY | scutil; sleep 1
printf 'd.init\nd.add ServerAddresses * 198.18.0.2\nd.add SupplementalMatchDomains * ""\nd.add SupplementalMatchOrders * # 1\nset %s/DNS\nquit\n' $KEY | scutil
probe "A: DNS for every name, no addresses"
printf 'd.init\nd.add Addresses * 198.18.0.1\nd.add SubnetMasks * 255.255.255.255\nd.add InterfaceName utun4\nset %s/IPv4\nquit\n' $KEY | scutil
probe "B: A with addresses, not primary"
printf 'remove %s/IPv4\nremove %s/DNS\nquit\n' $KEY $KEY | scutil
id="$(printf 'show State:/Network/Global/IPv4\nquit\n' | scutil | awk '/PrimaryService/{print $3}')"
printf 'show State:/Network/Service/%s/DNS\nshow Setup:/Network/Service/%s/DNS\nquit\n' "$id" "$id" | scutil
printf 'get State:/Network/Service/%s/DNS\nset State:/Network/Service/idspoof/saved\nd.init\nd.add ServerAddresses * 198.18.0.2\nset State:/Network/Service/%s/DNS\nquit\n' "$id" "$id" | scutil
probe "C: the DNS of the real service replaced"
printf 'get State:/Network/Service/idspoof/saved\nset State:/Network/Service/%s/DNS\nremove State:/Network/Service/idspoof/saved\nquit\n' "$id" | scutil
vpn down
probe "no VPN again"
