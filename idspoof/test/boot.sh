#!/bin/bash
# The boot identity on a machine that really starts: systemd, NetworkManager
# and the idspoof service of this computer in a VM, restarted several times.
# The disk of this computer is read-only for the VM; its own writes go to a
# temporary image. Needs QEMU, /dev/kvm, mke2fs and tcpdump, not sudo.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KVER="$(uname -r)"
T="$(mktemp -d)"
trap '[[ -n "${KEEP:-}" ]] && echo "kept $T" || rm -rf "$T"' EXIT
mkdir -p "$T"/i/{bin,lib,mod,proc,sys,dev,host,rw,new} "$T/up"

BB="$(command -v busybox)"
cp "$BB" "$T/i/bin/busybox"
{ ldd "$BB" 2>/dev/null || true; } | grep -o '/[^ ]*' | while read -r l; do mkdir -p "$T/i$(dirname "$l")"; cp -L "$l" "$T/i$l"; done
n=10
for m in 9pnet_virtio 9p overlay virtio_blk ext4; do
	modprobe -S "$KVER" --show-depends "$m" 2>/dev/null | awk '$1=="insmod"{print $2}'
done | awk '!seen[$0]++' >"$T/mods"
while read -r f; do
	o="$T/i/mod/$n-$(basename "${f%%.ko*}").ko"
	case "$f" in *.xz) xz -dc "$f" >"$o" ;; *.zst) zstd -qdc "$f" >"$o" ;; *.gz) gzip -dc "$f" >"$o" ;; *) cp "$f" "$o" ;; esac
	n=$((n + 1))
done <"$T/mods"

# What differs from this computer's own files.
u="$T/up"
mkdir -p "$u"/{usr/bin,etc/systemd/system,etc/NetworkManager/conf.d,usr/local/bin,var/log/idspoof,var/lib/idspoof,etc/idspoof}
(cd "$HERE/.." && CGO_ENABLED=0 go build -o "$u/usr/bin/idspoof" ./cmd/idspoof)
cp "$HERE/../packaging/systemd/idspoof.service" "$u/etc/systemd/system/"
cp "$u/usr/bin/idspoof" "$u/usr/local/bin/idspoof" # hides an older one
echo original-name >"$u/etc/hostname"
printf '127.0.0.1\tlocalhost\n127.0.1.1\toriginal-name\n' >"$u/etc/hosts"
: >"$u/etc/fstab"
# The file of earlier versions, which NetworkManager rejects.
printf '[ipv4]\ndhcp-send-hostname=yes\ndhcp-hostname=WIN-OLDONE\n' >"$u/etc/NetworkManager/conf.d/90-idspoof-persona.conf"
cat >"$u/etc/systemd/system/idspoof-test.target" <<'U'
[Unit]
Requires=basic.target
Wants=dbus.service NetworkManager.service idspoof.service idspoof-test.service
After=basic.target
AllowIsolate=yes
U
cat >"$u/etc/systemd/system/idspoof-test.service" <<'U'
[Unit]
After=NetworkManager.service idspoof.service dbus.service
[Service]
Type=oneshot
StandardOutput=tty
TTYPath=/dev/ttyS0
ExecStart=/usr/local/bin/idspoof-test
U
cat >"$u/usr/local/bin/idspoof-test" <<'U'
#!/bin/bash
export PATH=/usr/sbin:/usr/bin
n=$(($(cat /var/lib/idspoof-boots 2>/dev/null || echo 0) + 1)); echo $n >/var/lib/idspoof-boots
user=$(awk -F: '$3>=1000 && $3<60000{print $1":"$6;exit}' /etc/passwd); home=${user#*:}; user=${user%%:*}
lock=$home/.config/idspoof-test/SingletonLock
say() { echo "@$n $1=$2"; }
nm-online -q -t 40; sleep 2
dev=$(nmcli -t -f DEVICE,TYPE device | awk -F: '$2=="ethernet"{print $1;exit}')
say state "$(nmcli -t -f STATE general)"
say name "$(cat /proc/sys/kernel/hostname)"
say file "$(head -1 /etc/hostname)"
say resolves "$(getent hosts "$(hostname)" | awk '{print $1}')"
say original_resolves "$(getent hosts original-name | awk '{print $1}')"
say mac "$(cat /sys/class/net/$dev/address)"
say permanent "$(ip -d link show $dev | grep -o 'permaddr [^ ]*' | cut -d' ' -f2)"
say ttl "$(sysctl -n net.ipv4.ip_default_ttl)"
say owner "$(idspoof status --json | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["hostname"]["set_by"], [i["set_by"] for i in r["interfaces"] if i["name"]=="'$dev'"][0])')"
say rejected "$(journalctl -b -u NetworkManager -o cat | grep -ci 'unknown key')"
say lock "$(readlink $lock || echo none)"
say other "$(readlink $home/.config/idspoof-other/SingletonLock || echo none)"
say journal "$(journalctl -b -u idspoof -o cat | grep -c 'identity of this boot')"
say failed "$(systemctl is-failed idspoof.service)"
journalctl -b -u idspoof -o cat --no-pager | tail -12 | sed "s/^/#$n /"
before=$(cat /proc/sys/kernel/hostname)
case $n in
1)
	# An upgrade restarts the service: nothing may change in a running session.
	systemctl restart idspoof.service; sleep 3
	say name_after_restart "$(cat /proc/sys/kernel/hostname)"
	say mac_after_restart "$(cat /sys/class/net/$dev/address)"
	runuser -u $user -- mkdir -p $home/.config/idspoof-test $home/.config/idspoof-other
	runuser -u $user -- ln -sfn "$before-4242" $lock
	runuser -u $user -- ln -sfn "otherpc-4242" $home/.config/idspoof-other/SingletonLock
	sync; echo b >/proc/sysrq-trigger ;; # as after a freeze
2) sync; systemctl --no-block poweroff ;;
3) idspoof boot off >/dev/null; sync; systemctl --no-block poweroff ;;
*) sync; systemctl --no-block poweroff ;;
esac
U
chmod 755 "$u/usr/local/bin/idspoof-test" "$u/usr/bin/idspoof" "$u/usr/local/bin/idspoof"
mkdir -p "$T/disk/u" "$T/disk/w"; cp -a "$u/." "$T/disk/u/"
mke2fs -q -t ext4 -d "$T/disk" -E root_owner=0:0 "$T/rw.img" 1500M

cat >"$T/i/init" <<'EOI'
#!/bin/busybox sh
b=/bin/busybox
$b mount -t proc proc /proc; $b mount -t sysfs sys /sys; $b mount -t devtmpfs dev /dev
for m in /mod/*.ko; do $b insmod $m 2>/dev/null; done
$b mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=262144,cache=loose host /host || $b poweroff -f
for i in 1 2 3 4 5 6 7 8 9; do [ -e /dev/vda ] && break; $b sleep 1; done
$b mount -t ext4 /dev/vda /rw || $b poweroff -f
$b chown -R 0:0 /rw/u/etc /rw/u/usr /rw/u/var 2>/dev/null
$b mount -t overlay -o lowerdir=/host,upperdir=/rw/u,workdir=/rw/w ov /new || $b poweroff -f
$b mount --move /proc /new/proc; $b mount --move /sys /new/sys; $b mount --move /dev /new/dev
exec $b switch_root /new /usr/lib/systemd/systemd
EOI
chmod +x "$T/i/init"
(cd "$T/i" && find . | cpio -o -H newc --quiet | gzip -1) >"$T/initrd"

vm() { # number, extra kernel parameters
	timeout -k 5 240 qemu-system-x86_64 -enable-kvm -cpu host -m 1400 -smp 2 \
		-nographic -no-reboot -nodefaults -serial stdio -monitor none \
		-netdev user,id=n,restrict=on -device virtio-net-pci,netdev=n,mac=52:54:00:11:22:33 \
		-object filter-dump,id=f,netdev=n,file="$T/net$1.pcap" \
		-drive file="$T/rw.img",if=virtio,format=raw,cache=writethrough \
		-kernel "${VMLINUZ:-/boot/vmlinuz-$KVER}" -initrd "$T/initrd" \
		-append "console=ttyS0 quiet loglevel=3 panic=-1 systemd.unit=idspoof-test.target fstab=no luks=no systemd.show_status=0 systemd.log_level=warning ${2:-}" \
		-virtfs local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap \
		</dev/null 2>"$T/qemu.err" | tr -d '\r' >"$T/out$1" || true
	grep -a '^[@#]' "$T/out$1" || { echo "boot $1 said nothing:"; tail -30 "$T/out$1"; cat "$T/qemu.err"; exit 1; }
}
get() { sed -n "s/^@$1 $2=//p" "$T/out$1" | tail -1; }
dhcp() { tcpdump -nn -v -r "$T/net$1.pcap" 'udp and src port 68' 2>/dev/null | grep -E 'Hostname|Vendor-Class|Client-Ethernet' | sort -u | tr -s ' \t' ' '; }
failed=0
eq() { if [[ "$2" == "$3" ]]; then echo "ok    $1"; else echo "FAIL  $1: got '$2', want '$3'"; failed=1; fi; }
ne() { if [[ -n "$2" && "$2" != "$3" ]]; then echo "ok    $1"; else echo "FAIL  $1: '$2' should differ from '$3'"; failed=1; fi; }
like() { if [[ "$2" =~ $3 ]]; then echo "ok    $1"; else echo "FAIL  $1: '$2' is not like $3"; failed=1; fi; }

for b in 1 2; do
	echo "== boot $b"
	vm $b
	name="$(get $b name)"; d="$(dhcp $b)"
	like "a Windows name" "$name" '^(DESKTOP-[A-Z0-9]{7}|LAPTOP-[A-Z0-9]{8})$'
	eq "the same name in /etc/hostname" "$(get $b file)" "$name"
	eq "the name resolves" "$(get $b resolves)" 127.0.1.1
	eq "the original still resolves" "$(get $b original_resolves)" 127.0.1.1
	ne "a new MAC" "$(get $b mac)" 52:54:00:11:22:33
	like "the DHCP server sees the new name" "$d" "\"$name\""
	like "and the new MAC" "$d" "$(get $b mac)"
	like "and the vendor class of Windows" "$d" 'MSFT 5.0'
	if [[ "$d" == *original-name* || "$d" == *WIN-OLDONE* || "$d" == *52:54:00* ]]; then echo "FAIL  leaked: $d"; failed=1; fi
	eq "NetworkManager accepts every setting" "$(get $b rejected)" 0
	eq "TTL" "$(get $b ttl)" 128
	eq "status knows the owner" "$(get $b owner)" "idspoof idspoof"
	eq "one line in the journal" "$(get $b journal)" 1
done
eq "a restarted service keeps the name" "$(get 1 name_after_restart)" "$(get 1 name)"
eq "and the MAC" "$(get 1 mac_after_restart)" "$(get 1 mac)"
ne "another name after a restart" "$(get 2 name)" "$(get 1 name)"
ne "another MAC after a restart" "$(get 2 mac)" "$(get 1 mac)"
eq "the stale program lock is gone" "$(get 2 lock)" none
eq "another computer's lock is not" "$(get 2 other)" otherpc-4242

for b in 3 4; do
	[[ $b == 3 ]] && { echo "== boot 3, idspoof.disable=1"; vm 3 idspoof.disable=1; }
	[[ $b == 4 ]] && { echo "== boot 4, after 'idspoof boot off'"; vm 4; }
	eq "its own name" "$(get $b name)" original-name
	eq "its own MAC" "$(get $b mac)" 52:54:00:11:22:33
	eq "its own TTL" "$(get $b ttl)" "${OWN_TTL:-$(sysctl -n net.ipv4.ip_default_ttl)}"
done
[[ $failed == 0 ]] && echo "all good"
exit $failed
