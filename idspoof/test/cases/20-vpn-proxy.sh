# Proxy mode: only traffic sent to the SOCKS port uses the exit. The system's
# routes, firewall and DNS stay exactly as they were.
start_exit
before="$(footprint)"
cl idspoof --state-dir "$STATE" vpn import "$WORK/client.conf" --name mine
cl idspoof --state-dir "$STATE" vpn up mine --mode proxy || fail "up: $(cat "$STATE/vpn.log")"
eq "direct traffic" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.1
eq "through the exit" "$(cl netprobe get http://203.0.113.80/ 127.0.0.1:11080)" 203.0.113.10
eq "footprint" "$(footprint)" "$before"
cl idspoof --state-dir "$STATE" vpn status | has 'up.*mine' || fail "status"
if cl idspoof --state-dir "$STATE" vpn up mine --mode proxy 2>/dev/null; then fail "a second session started"; fi

# The exit disappears: the port must refuse, never fall back to the direct way.
pkill -KILL -f 'exit run' ; sleep 1
if cl timeout 8 netprobe get http://203.0.113.80/ 127.0.0.1:11080 2>/dev/null; then fail "traffic left without the exit"; fi

cl idspoof --state-dir "$STATE" vpn down
if pgrep -f __vpn-run; then fail "helper still running"; fi
eq "footprint after down" "$(footprint)" "$before"
# restore from a separate command stops a session too.
