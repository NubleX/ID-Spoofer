#!/bin/bash
# Full mode on a real macOS or Windows test machine, through the Tor network:
# the only exit that needs no second machine. Changes this machine's routes
# and DNS for a few minutes, so do not run it on a computer you are using.
#
#   test/full-os.sh path/to/idspoof        as root or administrator, with tor on the PATH
set -uo pipefail
export IDSPOOF_TRACE=1
BIN="$1"
STATE="$(mktemp -d)"
command -v cygpath >/dev/null && STATE="$(cygpath -m "$STATE")"
vpn() { "$BIN" --state-dir "$STATE" vpn "$@"; }
tor() { # is the traffic of this machine seen as coming from Tor?
	local out
	out="$(curl -sS --max-time 60 --retry 4 --retry-all-errors https://check.torproject.org/api/ip)"
	echo "$out"
	[[ "$out" == *"\"IsTor\":$1"* ]]
}
diagnose() {
	echo "--- session log"; cat "$STATE/vpn.log"
	case "$(uname -s)" in
	Darwin)
		gw="$(netstat -rn -f inet | awk '$1=="default" {for(i=3;i<=NF;i++) if ($i ~ /^en/) {print $2; exit}}')"
		look() { echo "--- $1"; netstat -rn -f inet | grep -E '^(default|0/1|128.0/1|192.168.64.1 )'; curl -sS --max-time 5 --interface en0 -o /dev/null -w 'direct over en0: %{http_code}\n' http://1.1.1.1/; }
		look "as it is"
		echo "--- ARP on the wire"; tail -40 "$STATE/arp.log"
		arp -n -d "$gw" ifscope en0; arp -n -d "$gw"; sleep 2; look "router's entry deleted"
		tail -8 "$STATE/arp.log"
		printf 'remove State:/Network/Service/idspoof/IPv4\nquit\n' | scutil; sleep 22; look "without our primary service"
		route -q -n delete -inet 0.0.0.0/1 -interface utun4; route -q -n delete -inet 128.0.0.0/1 -interface utun4; sleep 22; look "without our routes"
		tail -20 "$STATE/arp.log"
		sysctl net.link.ether.inet | grep -E 'maxtries|llreach|prune|max_age|host_down'
		ifconfig | grep -A4 utun; netstat -rn -f inet | head -30; scutil --dns | head -30; scutil --nwi ;;
	*)
		curl --version | head -2
		echo "--- git curl"; curl -sSv --max-time 20 -o /dev/null https://check.torproject.org/api/ip 2>&1 | head -12
		echo "--- windows curl"; /c/Windows/System32/curl.exe -sSv --max-time 20 https://check.torproject.org/api/ip 2>&1 | head -12
		echo "--- by address"; /c/Windows/System32/curl.exe -sSv --max-time 20 http://1.1.1.1/ 2>&1 | head -12
		echo "--- .NET"; powershell -NoProfile -Command "[System.Net.Dns]::GetHostAddresses('check.torproject.org')|% ToString"
		echo "--- nslookup"; nslookup check.torproject.org
		echo "--- DNS client"; powershell -NoProfile -Command "Resolve-DnsName check.torproject.org -Type A_AAAA; Get-NetIPAddress -InterfaceAlias idspoof | ft IPAddress,AddressState; Get-NetConnectionProfile"
		echo "--- session log again"; tail -20 "$STATE/vpn.log"
		route print -4 | head -30 ;;
	esac
}
crash() {
	local pid
	pid="$(vpn status --json | sed 's/.*"pid":\([0-9]*\).*/\1/')"
	if command -v taskkill >/dev/null; then taskkill //F //PID "$pid"; else kill -9 "$pid"; fi
	sleep 5
}
die() { echo "FAIL: $*"; diagnose; vpn down; exit 1; }
# Whatever happens, the machine gets its connection back.
(sleep 400; vpn down) >/dev/null 2>&1 &
GUARD=$!

if [[ "$(uname -s)" == Darwin ]]; then
	# GitHub's macOS hosts often do not answer when the virtual machine asks for
	# the router's hardware address, with or without a VPN. Show that, then pin
	# the address so that this test is about idspoof.
	read -r gw card < <(route -n get default | awk '/gateway:/{g=$2} /interface:/{print g, $2}')
	mac="$(arp -n "$gw" | awk '{print $4}')"
	tcpdump -elni "$card" arp >"$STATE/arp.log" 2>&1 &
	trap 'kill $(jobs -p) 2>/dev/null' EXIT
	sleep 2
	for _ in 1 2 3 4 5 6; do arp -n -d "$gw" >/dev/null; curl -s --max-time 4 -o /dev/null http://1.1.1.1/; sleep 1; done
	echo "router asked $(grep -c Request "$STATE/arp.log") times without a VPN, $(grep -c Reply "$STATE/arp.log") answers"
	arp -n -d "$gw" >/dev/null
	arp -s "$gw" "$mac" ifscope "$card" || arp -s "$gw" "$mac"
	arp -an | grep "($gw)"
fi

echo "== before"
tor false || { echo "no direct connection to start with"; exit 1; }

echo "== full mode"
vpn up tor --mode full || die "up"
tor true || die "traffic does not go through Tor"
sleep 15
tor true || die "it stopped working after a while"
vpn status

echo "== down"
vpn down || die "down"
tor false || die "the direct connection did not come back"

echo "== crash"
vpn up tor --mode full || die "second up"
tor true || die "second time"
crash
tor false || die "a crash leaves the machine without a connection"

echo "== kill switch"
vpn up tor --mode full --kill-switch --yes || die "up with the kill switch"
tor true || die "the kill switch blocks the tunnel itself"
crash
if [[ "$(uname -s)" == Darwin ]]; then
	if curl -sS --max-time 10 -o /dev/null http://1.1.1.1/ --interface "$(route -n get default | awk '/interface:/{print $2}')" 2>/dev/null; then
		echo "note: root's own programs are not blocked on macOS"
	fi
	if sudo -u nobody curl -sS --max-time 10 -o /dev/null http://1.1.1.1/ 2>/dev/null; then die "traffic left after a crash"; fi
	vpn status
	vpn down || die "lifting the block"
fi
tor false || die "the direct connection did not come back"
kill $GUARD 2>/dev/null
echo "all good"
