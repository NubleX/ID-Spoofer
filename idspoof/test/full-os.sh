#!/bin/bash
# Full mode on a real macOS or Windows test machine, through the Tor network:
# the only exit that needs no second machine. Changes this machine's routes
# and DNS for a few minutes, so do not run it on a computer you are using.
#
#   test/full-os.sh path/to/idspoof        as root or administrator, with tor on the PATH
set -uo pipefail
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
	Darwin) ifconfig | grep -A4 utun; netstat -rn -f inet | head -30; scutil --dns | head -30; scutil --nwi ;;
	*) ipconfig //all; route print -4; netsh interface ipv4 show interfaces; powershell -NoProfile -Command "Get-DnsClientNrptRule; Resolve-DnsName check.torproject.org" ;;
	esac
}
die() { echo "FAIL: $*"; diagnose; vpn down; exit 1; }
# Whatever happens, the machine gets its connection back.
(sleep 400; vpn down) >/dev/null 2>&1 &
GUARD=$!

echo "== before"
tor false || { echo "no direct connection to start with"; exit 1; }

echo "== full mode"
vpn up tor --mode full || die "up"
tor true || die "traffic does not go through Tor"
vpn status

echo "== down"
vpn down || die "down"
tor false || die "the direct connection did not come back"

echo "== crash"
vpn up tor --mode full || die "second up"
tor true || die "second time"
pid="$(vpn status --json | sed 's/.*"pid":\([0-9]*\).*/\1/')"
if command -v taskkill >/dev/null; then taskkill //F //PID "$pid"; else kill -9 "$pid"; fi
sleep 5
tor false || die "a crash leaves the machine without a connection"
kill $GUARD 2>/dev/null
echo "all good"
