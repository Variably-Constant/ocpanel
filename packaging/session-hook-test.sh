#!/bin/sh
# Runs packaging/session-hook against a stand-in ocpanel, which writes each
# log line it is given as [<level>] [<source>] <message>, logs every other
# call and fails the one STUB_FAIL names, and a stand-in for the admin's own
# script, which reports its event and exits with ADMIN_EXIT. Prints PASS or
# FAIL for each case and exits non-zero when any failed. POSIX sh, as the
# hook is.
hook=$(cd "$(dirname "$0")" && pwd)/session-hook
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '#!/bin/sh\nif [ "$1" = log ]; then\n    [ "$STUB_FAIL" = log ] && exit 1\n    printf "[%%s] [%%s] %%s\\n" "$2" "$3" "$4"\n    exit 0\nfi\nprintf "%%s\\n" "$*" >> "$STUB_LOG"\ncase $1 in "$STUB_FAIL") printf "stub refused %%s\\n" "$1"; exit 1 ;; esac\nexit 0\n' \
    > "$work/ocpanel"
printf '#!/bin/sh\nprintf "admin hook %%s %%s\\n" "$REASON" "$USERNAME"\nexit "${ADMIN_EXIT:-0}"\n' \
    > "$work/admin-hook"
chmod +x "$work/ocpanel" "$work/admin-hook"
mkdir "$work/events"
printf 'OCPANEL_BIN=%s\nOCPANEL_CONNECT_SCRIPT=%s\nOCPANEL_DISCONNECT_SCRIPT=%s\nPANEL_EVENTS_DIR=%s\n' \
    "$work/ocpanel" "$work/admin-hook" "$work/admin-hook" "$work/events" > "$work/ocpanel.env"
STUB_LOG="$work/calls.log"
export STUB_LOG
failed=0

run() {
    : > "$STUB_LOG"
    out=$(env OCPANEL_ENV_FILE="$work/ocpanel.env" USERNAME=alex IP_REAL=203.0.113.7 "$@" sh "$hook" 2>&1)
    status=$?
    calls=$(tr '\n' ';' < "$STUB_LOG")
}

# Whether the text $1 contains the text $2.
contains() {
    case $1 in
        *"$2"*) return 0 ;;
    esac
    return 1
}

check() {
    if eval "$2"; then
        printf 'PASS %s\n' "$1"
    else
        printf 'FAIL %s\n  status %s\n  out %s\n  calls %s\n' "$1" "$status" "$out" "$calls"
        failed=1
    fi
}

run REASON=connect
check "a connect passes the checks, is recorded and synced, then the admin's script sets the result" \
    '[ $status = 0 ] && contains "$out" "[info] [session] user alex connected from 203.0.113.7" && contains "$out" "admin hook connect alex" && [ "$calls" = "check-address 203.0.113.7;check-user alex;check-device;check-location;record-event;site-sync connect;" ]'

run REASON=connect STUB_FAIL=log
check "a line ocpanel cannot write is written plain, in the same shape" \
    '[ $status = 0 ] && contains "$out" "] [INFO ] [session]    user alex connected from 203.0.113.7"'

run REASON=connect ADMIN_EXIT=3
check "the admin's script's result is ocserv's" '[ $status = 3 ]'

run REASON=connect STUB_FAIL=check-address
check "a blocked address is refused before the admin's script" \
    '[ $status = 1 ] && contains "$out" "refused user alex" && ! contains "$out" "admin hook"'

run REASON=connect STUB_FAIL=check-device
check "a device the device check refuses is refused, before the location check records the sign-in" \
    '[ $status = 1 ] && contains "$out" "refused user alex from 203.0.113.7: stub refused check-device" && [ "$calls" = "check-address 203.0.113.7;check-user alex;check-device;" ]'

run REASON=connect STUB_FAIL=site-sync
check "a connect the firewall policy cannot take in is refused" \
    '[ $status = 1 ] && contains "$out" "so it is refused" && ! contains "$out" "admin hook"'

run REASON=disconnect STUB_FAIL=site-sync
check "a disconnect the sync fails for is logged and still goes to the admin's script" \
    '[ $status = 0 ] && contains "$out" "did not take in this disconnect" && contains "$out" "admin hook disconnect alex"'

run REASON=connect OCPANEL_ENV_FILE="$work/missing.env"
check "a connect is refused when the panel's environment cannot be read" \
    '[ $status = 1 ] && contains "$out" "missing.env cannot be read"'

run REASON=host-update
check "a host update goes straight to the admin's script" \
    '[ $status = 0 ] && [ "$out" = "admin hook host-update alex" ] && [ -z "$calls" ]'

exit "$failed"
