# Through a rootless exit (a phone) to one that forwards packets unchanged:
# the persona still reaches the web server, plain and wrapped in QUIC or TLS.
need_root
command -v tcpdump >/dev/null || skip "no tcpdump"
vpn() { cl idspoof --state-dir "$STATE" vpn "$@"; }
exit_at() { # name port [--kernel]
	local d="$WORK/$1"
	mkdir -p "$d"
	in_ns ex idspoof --state-dir "$d" exit init --endpoint "203.0.113.10:$2" ${3:-} >/dev/null
	in_ns ex idspoof --state-dir "$d" exit add-peer laptop >"$WORK/$1.conf"
	in_ns ex idspoof --state-dir "$d" exit run >"$WORK/log/$1" 2>&1 &
	disown -a
	for _ in $(seq 50); do grep -q 'also inside' "$WORK/log/$1" && return; sleep 0.1; done
	fail "$1: $(cat "$WORK/log/$1")"
}
exit_at phone 51820
exit_at server 51830 --kernel
grep -q 'idspoof-wrap = 51831' "$WORK/server.conf" || fail "no wrap line: $(cat "$WORK/server.conf")"
vpn import "$WORK/phone.conf" --name phone >/dev/null
vpn import "$WORK/server.conf" --name server >/dev/null
syn() {
	in_ns web timeout -s KILL 8 tcpdump -Z root -l -n -v -i eth0 -c 1 'src 203.0.113.10 and dst port 80 and tcp[13] == 2' >"$WORK/log/syn" 2>/dev/null &
	sleep 1
	eq "web" "$(cl netprobe get http://203.0.113.80/)" 203.0.113.10
	for _ in $(seq 30); do grep -q 'Flags \[S\]' "$WORK/log/syn" && break; sleep 0.1; done
	tr '\n' ' ' <"$WORK/log/syn"
}
for w in "" quic tls; do
	vpn up server --through phone ${w:+--wrap $w} --mode full --dns 198.51.100.53 --persona windows >"$WORK/log/up" 2>&1 || fail "up ${w:-plain}: $(cat "$WORK/log/up" "$STATE/vpn.log")"
	st="$(vpn status --json)"
	[[ "$st" == *'"through":["phone"]'* ]] || fail "status: $st"
	[[ -z "$w" || "$st" == *"\"wrap\":\"$w\""* ]] || fail "status ${w}: $st"
	s="$(syn)"
	[[ "$s" == *"ttl 127,"* && "$s" =~ options\ \[mss\ [0-9]+,nop,wscale\ [0-9]+,nop,nop,sackOK\] ]] || fail "${w:-plain}: not Windows at the web server: $s"
	vpn down >/dev/null
done
# Straight to the phone the persona is lost: it opens its own connections.
vpn up phone --mode full --dns 198.51.100.53 --persona windows >/dev/null
s="$(syn)"
[[ "$s" == *"sackOK,TS val"* ]] || fail "through the phone alone the packet should be the phone's: $s"
vpn down >/dev/null
