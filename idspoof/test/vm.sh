#!/bin/bash
# Run a command as real root in a throwaway VM that boots this machine's own
# kernel and sees its filesystem read-only. Every write goes to memory and is
# lost when the VM stops, so the host cannot be changed. Needs QEMU and access
# to /dev/kvm, not sudo.
#
#   test/vm.sh                          run every namespace test as root
#   test/vm.sh test/netns.sh persona    run one of them
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KVER="$(uname -r)"
VMLINUZ="${VMLINUZ:-/boot/vmlinuz-$KVER}"
MEM="${MEM:-900}"
[[ $# -gt 0 ]] || set -- "$HERE/netns.sh"

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T"/i/{bin,lib,mod,proc,sys,dev,host,rw,new}

# Initramfs: busybox, its libraries and the modules that mount the host.
BB="$(command -v busybox)"
cp "$BB" "$T/i/bin/busybox"
{ ldd "$BB" 2>/dev/null || true; } | grep -o '/[^ ]*' | while read -r l; do
	mkdir -p "$T/i$(dirname "$l")"
	cp -L "$l" "$T/i$l"
done
n=10
for m in 9pnet_virtio 9p overlay; do
	modprobe -S "$KVER" --show-depends "$m" 2>/dev/null | awk '$1=="insmod"{print $2}'
done | awk '!seen[$0]++' >"$T/mods"
while read -r f; do
	o="$T/i/mod/$n-$(basename "${f%%.ko*}").ko"
	case "$f" in
	*.xz) xz -dc "$f" >"$o" ;;
	*.zst) zstd -qdc "$f" >"$o" ;;
	*.gz) gzip -dc "$f" >"$o" ;;
	*) cp "$f" "$o" ;;
	esac
	n=$((n + 1))
done <"$T/mods"

# The job runs from a script so that quoting survives.
printf '#!/bin/bash\nexport HOME=/root GOFLAGS=-mod=mod IDSPOOF_PREBUILT=%q\ncd %q\n' "$T/bin" "$PWD" >"$T/job"
printf '%q ' "$@" >>"$T/job"
echo >>"$T/job"
chmod +x "$T/job"
mkdir -p "$T/bin"
(cd "$HERE/.." && CGO_ENABLED=0 go build -o "$T/bin/idspoof" ./cmd/idspoof && CGO_ENABLED=0 go build -o "$T/bin/netprobe" ./test/netprobe)

cat >"$T/i/init" <<EOI
#!/bin/busybox sh
b=/bin/busybox
\$b mount -t proc proc /proc; \$b mount -t sysfs sys /sys; \$b mount -t devtmpfs dev /dev
for m in /mod/*.ko; do \$b insmod \$m 2>/dev/null; done
\$b mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=262144,cache=loose host /host || \$b poweroff -f
\$b mount -t tmpfs -o size=70% rw /rw; \$b mkdir /rw/u /rw/w
\$b mount -t overlay -o lowerdir=/host,upperdir=/rw/u,workdir=/rw/w ov /new || \$b poweroff -f
\$b mount --move /proc /new/proc; \$b mount --move /sys /new/sys; \$b mount --move /dev /new/dev
\$b mount -t tmpfs run /new/run
\$b mkdir -p /new/tmp/vm /new/dev/pts; \$b chmod 1777 /new/tmp
\$b mount -t devpts devpts /new/dev/pts
exec \$b switch_root /new /bin/bash -c '
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null
ip link set lo up
modprobe tun # no udev here to load it on demand
$T/job; echo "VMEXIT:\$?"; sync; echo o >/proc/sysrq-trigger; while :; do :; done'
EOI
chmod +x "$T/i/init"
(cd "$T/i" && find . | cpio -o -H newc --quiet | gzip -1) >"$T/initrd"

timeout -k 5 "${VM_TIMEOUT:-600}" qemu-system-x86_64 -enable-kvm -cpu host -m "$MEM" -smp 2 \
	-nographic -no-reboot -nodefaults -serial stdio -monitor none -net none \
	-kernel "$VMLINUZ" -initrd "$T/initrd" \
	-append "console=ttyS0 quiet loglevel=3 panic=-1 ${VM_APPEND:-}" \
	-virtfs local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap \
	</dev/null 2>"$T/qemu.err" | tr -d '\r' | tee "$T/out" | grep -v '^VMEXIT:' || true
rc="$(sed -n 's/.*VMEXIT:\([0-9]*\).*/\1/p' "$T/out" | tail -1)"
[[ -n "$rc" ]] || { echo "VM did not finish"; cat "$T/qemu.err"; exit 1; }
exit "$rc"
