# The kill switch: nothing leaves outside the tunnel, not even when a program
# asks for the network card or when ID-Spoofer is killed.
vpn() { cl idspoof --state-dir "$STATE" vpn "$@"; }
url=http://203.0.113.80/
start_exit
in_ns rt netprobe http 10.1.0.1:80 >"$WORK/log/rt-http" 2>&1 &
before="$(footprint)"
vpn import "$WORK/client.conf" --name mine >/dev/null
if vpn up mine --mode full --dns 198.51.100.53 --kill-switch </dev/null 2>/dev/null; then fail "nobody could confirm, and it was accepted"; fi
vpn up mine --mode full --dns 198.51.100.53 >/dev/null
eq "a program tied to the card, without the kill switch" "$(cl netprobe get $url eth0)" 203.0.113.1
vpn down >/dev/null

vpn up mine --mode full --dns 198.51.100.53 --kill-switch --yes || fail "up: $(cat "$STATE/vpn.log")"
eq "through the exit" "$(cl netprobe get http://www.example.test/)" 203.0.113.10
: >"$WORK/log/web-http"
if cl netprobe get $url eth0 2>/dev/null; then fail "a program tied to the card got out"; fi
eq "local network" "$(cl netprobe get http://10.1.0.1/)" 10.1.0.2
[[ ! -s "$WORK/log/web-http" ]] || fail "leak: $(cat "$WORK/log/web-http")"

pkill -KILL -f __vpn-run; sleep 1
if cl netprobe get $url 2>/dev/null; then fail "traffic left after a crash"; fi
if cl netprobe lookup 10.1.0.1:53 x.example.test 2>/dev/null; then fail "DNS left after a crash"; fi
vpn status | has 'kill switch blocks' || fail "status: $(vpn status)"
vpn up mine --mode full --dns 198.51.100.53 --kill-switch --yes >/dev/null || fail "reconnecting while blocked: $(cat "$STATE/vpn.log")"
eq "after reconnecting" "$(cl netprobe get $url)" 203.0.113.10
pkill -KILL -f __vpn-run; sleep 1
vpn down
eq "footprint" "$(footprint)" "$before"
eq "direct again" "$(cl netprobe get $url)" 203.0.113.1
