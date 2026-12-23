#!/bin/sh
# Runs before ocpanel-witness's .deb, .rpm or .apk is removed: stops the
# witness and takes it out of the boot. dpkg passes "upgrade" on an upgrade,
# rpm the number of copies left, 1; apk runs this on removal alone. The
# witness's settings in /etc/ocpanel/witness.env and its place in the cluster
# in /var/lib/ocpanel-witness stay.
set -e

case ${1:-} in
    upgrade | failed-upgrade | 1)
        exit 0
        ;;
esac
if [ -d /run/systemd/system ]; then
    systemctl disable --now ocpanel-witness.service
elif command -v rc-service >/dev/null 2>&1; then
    if rc-service ocpanel-witness status >/dev/null 2>&1; then
        rc-service ocpanel-witness stop
    fi
    if rc-update show default | grep -q -w ocpanel-witness; then
        rc-update del ocpanel-witness default
    fi
fi
