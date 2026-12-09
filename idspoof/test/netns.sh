#!/bin/bash
# Network tests in isolated namespaces. Never touches the host: everything
# runs in its own user, network and mount namespace, with /etc, /run and the
# state directory replaced by throwaway copies.
#
#   test/netns.sh             run every case
#   test/netns.sh persona     run the cases whose file name matches
#
# Layout (192.0.2.0/24 and friends are documentation ranges):
#
#   cl 10.1.0.2 --- 10.1.0.1 rt 203.0.113.1 --- br --- 203.0.113.10 ex (exit)
#   (client)        (home router, NAT, DNS)       +--- 203.0.113.80 web (internet)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export HERE

if [[ -z "${IDSPOOF_NETNS:-}" ]]; then
	WORK="$(mktemp -d)"
	trap 'rm -rf "$WORK"' EXIT
	if [[ -n "${IDSPOOF_PREBUILT:-}" ]]; then
		cp "$IDSPOOF_PREBUILT"/* "$WORK/"
	else
		(cd "$HERE/.." && CGO_ENABLED=0 go build -o "$WORK/idspoof" ./cmd/idspoof && CGO_ENABLED=0 go build -o "$WORK/netprobe" ./test/netprobe)
	fi
	export IDSPOOF_NETNS=1 WORK
	if [[ $EUID -eq 0 ]]; then
		REAL_ROOT=1 unshare -nmpf --mount-proc "$BASH" "${BASH_SOURCE[0]}" "$@"
	else
		unshare -Urnmpf --mount-proc "$BASH" "${BASH_SOURCE[0]}" "$@"
	fi
	exit
fi

# ---- inside the sandbox ----
export PATH="$WORK:/usr/sbin:/usr/bin:/sbin:/bin"
mount --make-rprivate /
mkdir -p "$WORK/etc" "$WORK/log"
cp -a /etc/alternatives /etc/passwd /etc/group /etc/nsswitch.conf "$WORK/etc/" 2>/dev/null || true
[[ -d /etc/iproute2 ]] && cp -a /etc/iproute2 "$WORK/etc/"
cp -a /etc/protocols /etc/services "$WORK/etc/" 2>/dev/null || true
[[ -f /etc/ethertypes ]] && cp /etc/ethertypes "$WORK/etc/"
printf 'nameserver 10.1.0.1\n' >"$WORK/etc/resolv.conf"
printf '127.0.0.1 localhost\n' >"$WORK/etc/hosts"
# Without a shadow file nss-systemd reports root as locked and sshd refuses it.
printf 'root:*:20000::::::\n' >"$WORK/etc/shadow"
chmod 600 "$WORK/etc/shadow"
sed -i 's#^\(root:.*\):[^:]*$#\1:/bin/bash#' "$WORK/etc/passwd"
mount --bind "$WORK/etc" /etc
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/lib
mount -t tmpfs tmpfs /usr/local/bin
mkdir -p /run/netns /run/lock
export STATE="$WORK/state"
unset SUDO_USER SUDO_UID SUDO_GID # exit deploy would use that account's SSH keys

in_ns() { local ns="$1"; shift; nsenter --net="/run/netns/$ns" -- "$@"; }
cl() { in_ns cl "$@"; }
export -f in_ns cl

topology() {
	local n
	for n in cl rt br ex web; do
		ip netns add "$n"
		ip -n "$n" link set lo up
	done
	ip -n cl link add eth0 type veth peer name lan0 netns rt
	ip -n rt link add wan0 type veth peer name p-rt netns br
	ip -n ex link add eth0 type veth peer name p-ex netns br
	ip -n web link add eth0 type veth peer name p-web netns br
	ip -n br link add br0 type bridge
	for n in p-rt p-ex p-web; do ip -n br link set "$n" master br0 up; done
	ip -n br link set br0 up
	ip -n cl addr add 10.1.0.2/24 dev eth0
	ip -n rt addr add 10.1.0.1/24 dev lan0
	ip -n rt addr add 203.0.113.1/24 dev wan0
	ip -n ex addr add 203.0.113.10/24 dev eth0
	ip -n web addr add 203.0.113.80/24 dev eth0
	ip -n web addr add 198.51.100.53/32 dev lo
	for n in cl:eth0 rt:lan0 rt:wan0 ex:eth0 web:eth0; do ip -n "${n%:*}" link set "${n#*:}" up; done
	ip -n cl route add default via 10.1.0.1
	ip -n rt route add default via 203.0.113.80
	ip -n ex route add default via 203.0.113.80
	in_ns rt sysctl -qw net.ipv4.ip_forward=1
	in_ns rt nft add table ip nat
	in_ns rt nft 'add chain ip nat post { type nat hook postrouting priority 100; }'
	in_ns rt nft add rule ip nat post oifname wan0 masquerade
	# "Internet": an HTTP server that answers with the caller's address, and
	# DNS servers that log every query they see.
	in_ns web netprobe http 203.0.113.80:80 >"$WORK/log/web-http" 2>&1 &
	in_ns web netprobe dns 198.51.100.53:53 >"$WORK/log/web-dns" 2>&1 &
	in_ns rt netprobe dns 10.1.0.1:53 >"$WORK/log/router-dns" 2>&1 &
	disown -a
	cl netprobe wait 203.0.113.80:80 5s
}

# An exit in the ex namespace, and a client config for it in $WORK/client.conf.
start_exit() {
	local d="$WORK/exit"
	rm -rf "$d"; mkdir -p "$d"
	in_ns ex idspoof --state-dir "$d" exit init --endpoint 203.0.113.10:51820 ${EXIT_INIT:-} >/dev/null
	in_ns ex idspoof --state-dir "$d" exit add-peer laptop "$@" >"$WORK/client.conf"
	in_ns ex idspoof --state-dir "$d" exit run >"$WORK/log/exit" 2>&1 &
	disown -a
	for _ in $(seq 50); do grep -q listening "$WORK/log/exit" && return; sleep 0.1; done
	fail "exit: $(cat "$WORK/log/exit")"
}

teardown() {
	local n
	pkill -KILL netprobe 2>/dev/null || true
	pkill -KILL idspoof 2>/dev/null || true
	for n in cl rt br ex web; do ip netns del "$n" 2>/dev/null || true; done
	rm -rf "$STATE" "$WORK/log"
	mkdir -p "$STATE" "$WORK/log"
}

skip() { echo "$*"; exit 77; }
need_root() { [[ -n "${REAL_ROOT:-}" ]] || skip "needs real root (use test/vm.sh)"; }
fail() { echo "    FAIL: $*" >&2; exit 1; }
# grep -q closes the pipe early, which pipefail turns into a failure.
has() { grep "$@" >/dev/null; }
eq() { [[ "$2" == "$3" ]] || fail "$1: got '$2', want '$3'"; }
# Everything idspoof can leave behind in the client namespace.
footprint() {
	ip -n cl -br link | awk '{print $1}' | sort
	ip -n cl rule; ip -n cl route show table all | grep -v '^local\|^broadcast' | sort
	cl nft list ruleset 2>/dev/null
}
export -f fail has skip need_root eq footprint start_exit

failed=0 ran=0
for c in "$HERE"/cases/*.sh; do
	name="$(basename "$c" .sh)"
	if [[ $# -gt 0 ]]; then
		hit=
		for want in "$@"; do [[ "$name" == *"$want"* ]] && hit=1; done
		[[ -n "$hit" ]] || continue
	fi
	teardown
	topology
	ran=$((ran + 1))
	rc=0
	(set -euo pipefail; source "$c") >"$WORK/out" 2>&1 || rc=$?
	if [[ $rc -eq 0 ]]; then
		echo "ok    $name"
	elif [[ $rc -eq 77 ]]; then
		echo "skip  $name: $(tail -1 "$WORK/out")"
	else
		echo "FAIL  $name"
		sed 's/^/    /' "$WORK/out"
		failed=$((failed + 1))
	fi
done
teardown
echo "$ran run, $failed failed"
[[ $ran -gt 0 && $failed -eq 0 ]]
