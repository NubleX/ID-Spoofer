#!/bin/bash
# Temporary: which part of full mode stops the router's ARP answers on macOS?
#   test/mac-arp.sh path/to/idspoof     as root, with tor on the PATH
set -uo pipefail
BIN="$1"; STATE="$(mktemp -d)"
vpn() { "$BIN" --state-dir "$STATE" vpn "$@"; }
read -r gw card < <(route -n get default | awk '/gateway:/{g=$2} /interface:/{print g, $2}')
(sleep 420; vpn down) >/dev/null 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null' EXIT
probe() {
	tcpdump -elni "$card" arp >"$STATE/arp" 2>/dev/null & local t=$!
	sleep 1
	local ok=0
	for _ in 1 2 3 4 5; do
		arp -n -d "$gw" ifscope "$card" >/dev/null 2>&1; arp -n -d "$gw" >/dev/null 2>&1
		curl -s --max-time 3 --interface "$card" -o /dev/null http://1.1.1.1/ && ok=$((ok + 1))
	done
	sleep 1; kill $t
	echo "== $1: connected $ok of 5, asked $(grep -c Request "$STATE/arp"), answered $(grep -c Reply "$STATE/arp")"
}
probe "no VPN"
vpn up tor --mode full || exit 1
dev="$(netstat -rn -f inet | awk '$1=="0/1"{print $NF}')"; [[ "$dev" == utun* ]] || dev="$(netstat -rn -f inet | awk '$1=="0/1"{print $2}')"
echo "device $dev"
probe "full mode"
route -q -n delete -inet 0.0.0.0/1 -interface "$dev"; probe "without 0/1"
route -q -n add -inet 0.0.0.0/1 -interface "$dev"; route -q -n delete -inet 128.0.0.0/1 -interface "$dev"; probe "without 128/1"
route -q -n add -inet 128.0.0.0/1 -interface "$dev"
printf 'get State:/Network/Service/idspoof/IPv4\nset State:/Network/Service/idspoof/saved\nremove State:/Network/Service/idspoof/IPv4\nquit\n' | scutil
sleep 2; probe "with the routes, without the primary service"
route -q -n delete -inet 0.0.0.0/1 -interface "$dev"; route -q -n delete -inet 128.0.0.0/1 -interface "$dev"
probe "without both"
printf 'get State:/Network/Service/idspoof/saved\nset State:/Network/Service/idspoof/IPv4\nremove State:/Network/Service/idspoof/saved\nquit\n' | scutil
sleep 2; probe "only the primary service"
netstat -rn -f inet | head -12
vpn down
probe "no VPN again"
