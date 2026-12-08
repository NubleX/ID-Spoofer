#!/bin/sh
# Package pre-remove: stop and disable on real removal, not on upgrade.
# deb passes "remove"/"upgrade"; rpm passes the number of remaining installs.
set -e
case "$1" in
    remove|0)
        if [ -d /run/systemd/system ]; then
            # Ends the persona and the tunnel. Name and MAC address live in
            # memory and go with the next restart.
            /usr/bin/idspoof vpn down >/dev/null 2>&1 || true
            systemctl disable --now idspoof.service || true
            systemctl daemon-reload || true
        fi
        sed -i '/# idspoof$/d' /etc/hosts 2>/dev/null || true
        echo "ID-Spoofer: restart to get this machine's own name and MAC address back."
        ;;
esac
exit 0
