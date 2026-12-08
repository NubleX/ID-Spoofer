#!/bin/bash
# The boot identity on a real macOS or Windows test machine: the service is
# registered, gives the machine a new name, and restore puts the old one back.
# The MAC address is left alone, because the test machine needs its network.
#
#   test/boot-os.sh path/to/idspoof        as root or administrator
set -euo pipefail
BIN="$1"
fail() { echo "FAIL: $*"; exit 1; }
if [[ "$(uname -s)" == Darwin ]]; then
	conf=/etc/idspoof/boot.yaml
	name() { scutil --get ComputerName; }
else
	conf="$(cygpath "$ProgramData")/idspoof/boot.yaml"
	name() { powershell -NoProfile -Command "(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName').ComputerName" | tr -d '\r'; }
fi
own="$(name)"; echo "own name: $own"
"$BIN" boot
"$BIN" boot on --persona windows
[[ "$(name)" == "$own" ]] || fail "switching it on changed the name at once"
echo "settings: $conf"; cat "$conf"
sed -i.bak -e 's/^mac: true/mac: false/' "$conf"
if [[ "$(uname -s)" == Darwin ]]; then
	plutil -lint /Library/LaunchDaemons/com.idarti.idspoof.plist
	launchctl bootstrap system /Library/LaunchDaemons/com.idarti.idspoof.plist
else
	sc.exe qc idspoof
	sc.exe start idspoof
fi
for _ in $(seq 30); do [[ "$(name)" != "$own" ]] && break; sleep 1; done
new="$(name)"; echo "new name: $new"
[[ "$new" =~ ^(DESKTOP|LAPTOP)-[A-Z0-9]+$ ]] || { cat /var/log/idspoof-daemon.log 2>/dev/null; fail "no new name"; }
if [[ "$(uname -s)" == Darwin ]]; then launchctl bootout system/com.idarti.idspoof; else sc.exe stop idspoof; fi
sleep 2
"$BIN" boot off
"$BIN" -q restore || true
back="$(name)" # Windows may keep the same name in capitals
[[ "$(tr A-Z a-z <<<"$back")" == "$(tr A-Z a-z <<<"$own")" ]] || fail "the name is $back, not $own"
if [[ "$(uname -s)" == Darwin ]]; then [[ ! -e /Library/LaunchDaemons/com.idarti.idspoof.plist ]] || fail "launchd file left"; else sc.exe query idspoof && fail "service left" || true; fi
echo "all good"
