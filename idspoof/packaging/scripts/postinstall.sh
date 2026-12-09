#!/bin/sh
# Package post-install (deb/rpm): enable the daemon and refresh desktop caches.
# Nothing is started or restarted: a new identity begins with the next boot, and
# an upgrade must not cut a running connection.
set -e
# The account for tor, ssh and the like. Without it they run as "nobody".
if ! getent passwd _idspoof >/dev/null 2>&1; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers /usr/lib/sysusers.d/idspoof.conf || true
    elif command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin _idspoof || true
    fi
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable idspoof.service || true
    if [ ! -e /etc/idspoof/boot.yaml ]; then
        echo "ID-Spoofer: from the next start on, this machine gets a new host name and new"
        echo "MAC addresses each time. Nothing has changed yet."
        echo "  Show or change this:  sudo idspoof boot   /   sudo idspoof boot off"
        echo "  If a start goes wrong, add idspoof.disable=1 in the boot menu."
    fi
fi
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
exit 0
