# A persona applied or restored while connected reaches the running tunnel.
# Kernels from 2026 on drop rewritten packets inside a user namespace.
need_root
command -v tcpdump >/dev/null || skip "no tcpdump"
vpn() { cl idspoof --state-dir "$STATE" vpn "$@"; }
EXIT_INIT=--kernel start_exit
vpn import "$WORK/client.conf" --name mine >/dev/null
syn() { # the SYN of one request as the web server sees it
	in_ns web timeout -s KILL 8 tcpdump -Z root -l -n -v -i eth0 -c 1 'src 203.0.113.10 and dst port 80 and tcp[13] == 2' >"$WORK/log/syn" 2>/dev/null &
	sleep 1
	eq "web" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.10
	for _ in $(seq 30); do grep -q 'Flags \[S\]' "$WORK/log/syn" && break; sleep 0.1; done
	tr '\n' ' ' <"$WORK/log/syn"
}
vpn up mine --mode full --dns 198.51.100.53 >/dev/null || fail "up: $(cat "$STATE/vpn.log" "$WORK/log/exit")"
s="$(syn)"
[[ "$s" == *"sackOK,TS val"* ]] || fail "before: not the kernel's own packet: $s"
cl idspoof --state-dir "$STATE" -q apply --netident --persona windows || fail "apply exited $?"
s="$(syn)"
[[ "$s" == *"ttl 127,"* && "$s" =~ options\ \[mss\ [0-9]+,nop,wscale\ [0-9]+,nop,nop,sackOK\] ]] || fail "applied while connected, not Windows: $s"
vpn status --json | has '"persona":"windows"' || fail "status: $(vpn status --json)"
cl idspoof --state-dir "$STATE" -q restore --netident || fail "restore exited $?"
if vpn status --json | has '"persona"'; then fail "status after restore: $(vpn status --json)"; fi
s="$(syn)"
[[ "$s" == *"sackOK,TS val"* ]] || fail "restored while connected, still a persona: $s"
vpn down >/dev/null
