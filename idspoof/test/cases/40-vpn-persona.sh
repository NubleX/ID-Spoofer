# A persona reaches the destination through an exit that forwards packets
# unchanged, and the exit keeps its clients away from itself and its network.
command -v tcpdump >/dev/null || skip "no tcpdump"
vpn() { cl idspoof --state-dir "$STATE" vpn "$@"; }
# A server with Docker or ufw drops forwarded packets by default.
in_ns ex iptables -P FORWARD DROP
exbefore="$(ip -n ex rule; ip -n ex route; in_ns ex nft list ruleset; in_ns ex sysctl net.ipv4.ip_forward; in_ns ex iptables-save 2>/dev/null | grep idspoof || true)"
EXIT_INIT=--kernel start_exit
in_ns ex netprobe http 203.0.113.10:80 >"$WORK/log/ex-http" 2>&1 &
vpn import "$WORK/client.conf" --name mine >/dev/null
syn() { # the SYN of one request as the web server sees it
	in_ns web timeout -s KILL 8 tcpdump -Z root -l -n -v -i eth0 -c 1 'src 203.0.113.10 and dst port 80 and tcp[13] == 2' >"$WORK/log/syn" 2>/dev/null &
	sleep 1
	eq "web" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.10
	for _ in $(seq 30); do grep -q 'Flags \[S\]' "$WORK/log/syn" && break; sleep 0.1; done
	tr '\n' ' ' <"$WORK/log/syn"
}
vpn up mine --mode full --dns 198.51.100.53 --persona windows || fail "up: $(cat "$STATE/vpn.log" "$WORK/log/exit")"
s="$(syn)"
[[ "$s" == *"ttl 127,"* ]] || fail "not the TTL of Windows: $s"
[[ "$s" != *"id 0,"* ]] || fail "IP ID 0: $s"
[[ "$s" =~ options\ \[mss\ [0-9]+,nop,wscale\ [0-9]+,nop,nop,sackOK\] ]] || fail "not the options of Windows: $s"
if cl timeout 5 ping -n -c 1 -W 2 203.0.113.80 >"$WORK/log/ping" 2>&1; then :; else fail "ping: $(cat "$WORK/log/ping")"; fi
if cl timeout 4 netprobe get http://203.0.113.10/ 2>/dev/null; then fail "a client reached the exit's own web server"; fi
vpn down >/dev/null
vpn up mine --mode full --dns 198.51.100.53 >/dev/null
s="$(syn)"
[[ "$s" == *"sackOK,TS val"* ]] || fail "without a persona the packet should be the kernel's own: $s"
vpn down >/dev/null
pkill -TERM -f 'exit run'
for _ in $(seq 50); do pgrep -f 'exit run|__vpn-guard' >/dev/null || break; sleep 0.1; done
eq "exit left clean" "$(ip -n ex rule; ip -n ex route; in_ns ex nft list ruleset; in_ns ex sysctl net.ipv4.ip_forward; in_ns ex iptables-save 2>/dev/null | grep idspoof || true)" "$exbefore"
