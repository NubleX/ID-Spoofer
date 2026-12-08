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
		echo "--- gateway over time"; cat "$STATE/gateway.log"
		gw="$(netstat -rn -f inet | awk '$1=="default" && $NF ~ /^en/ || $1=="default" && $4 ~ /^en/ {print $2; exit}')"
		echo "--- gateway $gw now"; arp -an; ping -c 2 -t 4 -b en0 "$gw"
		echo "--- without our primary service"
		printf 'remove State:/Network/Service/idspoof/IPv4\nquit\n' | scutil; sleep 25
		arp -an; ping -c 2 -t 4 -b en0 "$gw"; netstat -rn -f inet | head -12
		curl -sS --max-time 10 --interface en0 -o /dev/null -w 'direct over en0: %{http_code}\n' http://1.1.1.1/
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

if [[ "$(uname -s)" == Darwin ]]; then # what happens to the way to the router
	(while :; do echo "$(date +%T) $(arp -an | grep en0 | tr '\n' ';') $(netstat -rn -f inet | grep -c '^default') default routes"; sleep 2; done >"$STATE/gateway.log" 2>&1) &
	SAMPLER=$!
	tcpdump -lni en0 arp >>"$STATE/gateway.log" 2>&1 &
	trap 'kill $SAMPLER $(jobs -p) 2>/dev/null' EXIT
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
