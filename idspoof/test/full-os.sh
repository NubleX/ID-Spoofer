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
		cat "$STATE/wire.err"
		echo "--- packets per second: time, out, in, out with a foreign sender"
		awk -v own="$own" '{t=substr($2,1,8); if(!(t in seen)){seen[t]=1; order[++n]=t}
			if ($3=="IP") { if (index($4, own ".")==1) o[t]++; else if (index($6, own)==1) i[t]++; else if ($6 !~ /^(224|239|255)/) f[t]++ } }
			END {for(k=1;k<=n;k++){t=order[k]; print t, o[t]+0, i[t]+0, f[t]+0}}' "$STATE/wire.log" | tail -150
		echo "--- packets with a foreign sender"
		grep ' IP ' "$STATE/wire.log" | grep -v -F "$own" | head -40
		echo "--- anything that is not IPv4"; grep -v ' IP ' "$STATE/wire.log" | cut -c1-150 | head -40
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
	# A record of the link, shown when something fails.
	card="$(route -n get default | awk '/interface:/{print $2}')"
	own="$(ipconfig getifaddr "$card")"
	tcpdump -ttttlni "$card" -s 100 >"$STATE/wire.log" 2>"$STATE/wire.err" &
	trap 'kill $(jobs -p) 2>/dev/null' EXIT
	sleep 2
fi

servers() { if [[ "$(uname -s)" == Darwin ]]; then scutil --dns | sed '/^DNS configuration (for scoped/,$d' | awk '/nameserver/{print $3}' | tr '\n' ' '; netstat -rn -f inet | grep -c '^default'; fi; }
before="$(servers)"
echo "== before"
tor false || { echo "no direct connection to start with"; exit 1; }

echo "== full mode"
vpn up tor --mode full || die "up"
tor true || die "traffic does not go through Tor"
sleep 15
tor true || die "it stopped working after a while"
if [[ "$(uname -s)" == Darwin ]]; then
	# The way to the router must survive a new look for its address, and no
	# name may be asked for beside the tunnel.
	from="$(wc -l <"$STATE/wire.log")"
	gw="$(route -n get -ifscope "$card" default | awk '/gateway:/{print $2}')"
	for _ in 1 2 3; do
		arp -n -d "$gw" ifscope "$card" >/dev/null 2>&1; arp -n -d "$gw" >/dev/null 2>&1
		tor true || die "lost the way to the router"
	done
	dig +time=5 +tries=1 +short check.torproject.org | grep -q . || die "programs that read resolv.conf have no DNS"
	tail -n "+$from" "$STATE/wire.log" | grep -E '\.53( >|:)' && die "DNS beside the tunnel"
fi
vpn status

echo "== down"
vpn down || die "down"
tor false || die "the direct connection did not come back"
[[ "$(servers)" == "$before" ]] || die "DNS was $before and is now $(servers)"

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
