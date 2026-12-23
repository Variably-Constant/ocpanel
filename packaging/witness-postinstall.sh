#!/bin/sh
# Runs after ocpanel-witness's .deb, .rpm or .apk is installed or upgraded.
# Where ocpanel's server is installed too, it says that the server takes
# precedence and the witness stays off. Otherwise it restarts a running
# witness on the new binary or, before the witness has its settings, says how
# to give them and start it. It changes nothing of ocpanel's or ocserv's.
set -e

if ! reason=$(/usr/libexec/ocpanel-witness/ocpanel witness --check); then
    echo "$reason"
    exit 0
fi
if [ -f /etc/ocpanel/witness.env ]; then
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl try-restart ocpanel-witness.service
    elif command -v rc-service >/dev/null 2>&1 && rc-service ocpanel-witness status >/dev/null 2>&1; then
        rc-service ocpanel-witness restart
    fi
else
    echo "ocpanel-witness is installed. Put the settings the primary's Failover page shows for the witness in /etc/ocpanel/witness.env, readable by root alone, then start it:"
    if [ -d /run/systemd/system ]; then
        echo "    sudo systemctl enable --now ocpanel-witness"
    else
        echo "    sudo rc-update add ocpanel-witness default && sudo rc-service ocpanel-witness start"
    fi
fi
