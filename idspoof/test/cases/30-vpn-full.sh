# Full mode: everything leaves through the exit, DNS never reaches the router,
# a lost tunnel leaks nothing, and stopping or crashing leaves no trace.
vpn() { cl idspoof --state-dir "$STATE" vpn "$@"; }
web() { cl netprobe get http://203.0.113.80/; }
direct=203.0.113.1 exit=203.0.113.10
start_exit
in_ns web netprobe echo 203.0.113.80:7 >"$WORK/log/web-udp" 2>&1 &
in_ns rt netprobe http 10.1.0.1:80 >"$WORK/log/rt-http" 2>&1 &
cl sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth0.rp_filter=1
six=
if [[ -e /proc/net/if_inet6 ]]; then
	# The local network has IPv6, the exit has not.
	six=http://[2001:db8:2::80]:8080/
	ip -n cl addr add 2001:db8:1::2/64 dev eth0 nodad; ip -n rt addr add 2001:db8:1::1/64 dev lan0 nodad
	ip -n rt addr add 2001:db8:2::1/64 dev wan0 nodad; ip -n web addr add 2001:db8:2::80/64 dev eth0 nodad
	ip -n cl route add default via 2001:db8:1::1; ip -n web route add 2001:db8:1::/64 via 2001:db8:2::1
	in_ns rt sysctl -qw net.ipv6.conf.all.forwarding=1
	in_ns web netprobe http '[2001:db8:2::80]:8080' >"$WORK/log/web-http6" 2>&1 &
	cl netprobe wait '[2001:db8:2::80]:8080' 5s
fi
before="$(footprint)"
vpn import "$WORK/client.conf" --name mine >/dev/null
eq "before" "$(web)" "$direct"
vpn up mine --mode full --dns 198.51.100.53 || fail "up: $(cat "$STATE/vpn.log")"
eq "web by address" "$(web)" "$exit"
: >"$WORK/log/router-dns"
eq "web by name" "$(cl netprobe get http://www.example.test/)" "$exit"
cl netprobe lookup 10.1.0.1:53 bound.example.test eth0 >/dev/null || fail "a query tied to eth0 got no answer"
[[ ! -s "$WORK/log/router-dns" ]] || fail "the router saw DNS: $(cat "$WORK/log/router-dns")"
has bound.example.test <"$WORK/log/web-dns" || fail "the DNS server behind the exit saw nothing"
has -v "from $exit" <"$WORK/log/web-dns" && fail "DNS from elsewhere: $(cat "$WORK/log/web-dns")"
if [[ -n "$six" ]]; then
	: >"$WORK/log/web-http6"
	if cl netprobe get "$six" 2>/dev/null; then fail "IPv6 left without the tunnel"; fi
	[[ ! -s "$WORK/log/web-http6" ]] || fail "IPv6 leak"
fi
eq "udp" "$(cl netprobe ping-udp 203.0.113.80:7)" "$exit"
eq "local network stays local" "$(cl netprobe get http://10.1.0.1/)" 10.1.0.2
if cl netprobe dial 203.0.113.80:81 2>"$WORK/log/dial"; then fail "a closed port looks open"; fi
has refused <"$WORK/log/dial" || fail "closed port: $(cat "$WORK/log/dial")"

# A hostile router hands out a route of its own.
ip -n cl route add 203.0.113.80/32 via 10.1.0.1
eq "hostile route" "$(web)" "$exit"
ip -n cl route del 203.0.113.80/32

# The exit disappears and comes back.
: >"$WORK/log/web-http"
pkill -KILL -f 'exit run'; sleep 1
if cl timeout 8 netprobe get http://203.0.113.80/ 2>/dev/null; then fail "traffic left without the tunnel"; fi
[[ ! -s "$WORK/log/web-http" ]] || fail "leak: $(cat "$WORK/log/web-http")"
in_ns ex idspoof --state-dir "$WORK/exit" exit run >"$WORK/log/exit" 2>&1 &
back=; for _ in $(seq 20); do back="$(web 2>/dev/null || true)"; [[ -n "$back" ]] && break; sleep 1; done
eq "after the exit came back" "$back" "$exit"

vpn down >/dev/null
eq "footprint after down" "$(footprint)" "$before"
eq "direct again" "$(web)" "$direct"

# Killed without a chance to clean up.
vpn up mine --mode full --dns 198.51.100.53 >/dev/null
eq "second time" "$(web)" "$exit"
pkill -KILL -f __vpn-run
for _ in $(seq 30); do pgrep -f __vpn-guard >/dev/null || break; sleep 0.1; done
eq "footprint after a crash" "$(footprint)" "$before"
eq "direct after a crash" "$(web)" "$direct"
eq "names after a crash" "$(cl netprobe get http://www.example.test/)" "$direct"
