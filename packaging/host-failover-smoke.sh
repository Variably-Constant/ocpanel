#!/bin/sh
# Founds an ocpanel failover cluster across plain hosts and fails it over and
# back: two Debian hosts with ocserv and ocpanel, and a witness host without
# ocserv that has ocpanel-witness, each a container that boots systemd, on a
# network of their own, with the packages from a repository laid out as
# packages.ocpanel.app is. An owner makes the join tokens on the
# first host's panel; the second host joins with its token through its env
# file and `ocpanel setup`, the witness through /etc/ocpanel/witness.env and
# its service, which an upgrade restarts. A VPN user added on the primary
# goes into the replica's password file. An owner replaces the cluster's CA,
# and every member moves to the new one. When the primary's ocpanel stops,
# the replica takes the primary's role, and when it starts again it takes
# the role back. Last, ocpanel-witness installed beside the first host's
# server stays off and says why. Prints PASS or FAIL for each check and
# exits non-zero when any failed. POSIX sh.
#
# OCSERV_FROM=repository has both hosts take the repository's ocserv, which
# saves its sessions. Then a VPN client is connected through an address that
# goes from host to host with the primary's role, and goes on with its
# session at the second host and back at the first.
#
# Usage: host-failover-smoke.sh <repository> [<container engine>]
#   repository  a directory laid out as packages.ocpanel.app is, or
#               the site's address
set -u

usage="usage: host-failover-smoke.sh <repository> [<container engine>]"
source=${1:?$usage}
engine=${2:-podman}
name=ocpanel-failover-smoke-$$
image=localhost/$name:latest
bare=localhost/$name-bare:latest
subnet=10.89.70.0/24
one=10.89.70.11
two=10.89.70.12
witness=10.89.70.13
# The address the VPN client connects to.
shared=10.89.70.10
password=smoke-failover-password-1
failed=0
ocserv_from=${OCSERV_FROM:-distribution}
case $ocserv_from in
    distribution | repository) ;;
    *)
        echo "OCSERV_FROM must be distribution or repository, not $ocserv_from" >&2
        exit 1
        ;;
esac

case $source in
    http://* | https://*) repo=$source ;;
    *)
        if [ ! -d "$source" ]; then
            echo "$source is neither a directory nor an address" >&2
            exit 1
        fi
        repo=file:///srv/site
        ;;
esac

say() {
    printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"
}

check() {
    label=$1
    shift
    if said=$("$@" 2>&1); then
        say "PASS $label"
    else
        say "FAIL $label"
        printf '%s\n' "$said"
        failed=1
    fi
}

# inside <member> <script> runs the script in the member's container.
inside() {
    "$engine" exec "$name-$1" sh -c "$2"
}

contains() {
    case $1 in
        *"$2"*) return 0 ;;
    esac
    printf 'expected to find: %s\nin: %s\n' "$2" "$1"
    return 1
}

# within <seconds> <command>... runs the command once a second until it
# succeeds, then once more to show why it did not.
within() {
    limit=$1
    shift
    i=0
    while [ "$i" -lt "$limit" ]; do
        if "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    "$@"
}

cleanup() {
    for member in one two witness client build bare-build; do
        "$engine" rm -f "$name-$member" >/dev/null 2>&1 || say "could not remove $name-$member"
    done
    "$engine" network rm "$name" >/dev/null 2>&1 || say "could not remove the network $name"
    for built in "$image" "$bare"; do
        "$engine" rmi -f "$built" >/dev/null 2>&1 || say "could not remove the image $built"
    done
}
trap cleanup EXIT

say "building a Debian image with systemd, ocserv and certtool, and one without ocserv"
"$engine" run --name "$name-build" docker.io/library/debian:trixie sh -c '
    apt-get update -qq &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        systemd systemd-sysv ocserv gnutls-bin nftables curl ca-certificates openssl \
        iproute2 netbase >/dev/null' || exit 1
"$engine" commit "$name-build" "$image" >/dev/null || exit 1
"$engine" run --name "$name-bare-build" docker.io/library/debian:trixie sh -c '
    apt-get update -qq &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        systemd systemd-sysv curl ca-certificates netbase openconnect >/dev/null' || exit 1
"$engine" commit "$name-bare-build" "$bare" >/dev/null || exit 1
"$engine" network create --subnet "$subnet" "$name" >/dev/null || exit 1

# boot <member> <address> <image> <package> starts the member's container
# from the image, waits for systemd and installs the package from the
# repository, and with ocpanel the repository's ocserv if that is chosen.
boot() {
    "$engine" run -d --name "$name-$1" --network "$name" --ip "$2" --systemd=always \
        --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun "$3" /lib/systemd/systemd \
        >/dev/null || return 1
    if [ -d "$source" ]; then
        "$engine" cp "$source" "$name-$1:/srv/site" || return 1
    fi
    inside "$1" '
        for i in $(seq 1 30); do
            [ -d /run/systemd/system ] && break
            sleep 1
        done
        curl -fsS '"$repo"'/keys/packages.ocpanel.app.gpg \
            -o /usr/share/keyrings/ocpanel.gpg &&
        printf "%s\n" "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] '"$repo"'/apt stable main" \
            >/etc/apt/sources.list.d/ocpanel.list &&
        apt-get update -qq >/dev/null &&
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq '"$4"' >/dev/null' || return 1
    if [ "$4-$ocserv_from" = ocpanel-repository ]; then
        inside "$1" '
            printf "%s\n" "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] '"$repo"'/apt trixie main" \
                >/etc/apt/sources.list.d/ocpanel-ocserv.list &&
            apt-get update -qq >/dev/null &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocserv >/dev/null'
    fi
}

# certificate makes the self-signed certificate of the first host's ocserv
# and gives it to the second host too, as servers behind one name have it.
certificate() {
    inside one '
        cd /etc/ocserv &&
        certtool --generate-privkey --outfile key.pem &&
        printf "cn = vpn\nexpiration_days = 30\nsigning_key\nencryption_key\ntls_www_server\n" >tmpl &&
        certtool --generate-self-signed --load-privkey key.pem --template tmpl --outfile cert.pem' || return 1
    for file in key.pem cert.pem; do
        "$engine" cp "$name-one:/etc/ocserv/$file" - | "$engine" cp - "$name-two:/etc/ocserv/" || return 1
    done
}

# host <member> configures ocserv with the certificate and a password file
# and sets ocpanel up, admitting the cluster's network.
host() {
    inside "$1" '
        cd /etc/ocserv &&
        printf "%s\n%s\n" pass-word-1 pass-word-1 | ocpasswd -c /etc/ocserv/ocpasswd alex &&
        printf "%s\n" "auth = \"plain[passwd=/etc/ocserv/ocpasswd]\"" \
            "tcp-port = 4443" "udp-port = 4443" "run-as-user = nobody" "run-as-group = nogroup" \
            "socket-file = /run/ocserv-socket" "server-cert = /etc/ocserv/cert.pem" \
            "server-key = /etc/ocserv/key.pem" "use-occtl = true" "pid-file = /run/ocserv.pid" \
            "device = vpns" "ipv4-network = 192.168.99.0/24" "route = default" "dpd = 10" \
            >/etc/ocserv/ocserv.conf &&
        systemctl restart ocserv &&
        ocpanel setup --hostname localhost --allow '"$subnet"' --lan '"$subnet"' >/dev/null'
}

# join <member> <lines>... adds the failover settings to the member's env
# file, with promotion after 10 seconds and failback at once, and runs
# setup again.
join() {
    member=$1
    shift
    lines=$(printf '%s\n' "$@" FAILOVER_PROMOTE_SECONDS=10 FAILOVER_FAILBACK_MINUTES=0)
    inside "$member" "mkdir -p /etc/ocpanel && chmod 0700 /etc/ocpanel &&
        printf '%s\n' '$lines' >>/etc/ocpanel/ocpanel.env && chmod 0600 /etc/ocpanel/ocpanel.env &&
        ocpanel setup >/dev/null"
}

# panel_serves <member> succeeds once the member's panel serves its sign-in
# page, as it does again a moment after setup restarts it.
panel_serves() {
    inside "$1" 'curl -sk -o /dev/null -w "%{http_code}" https://localhost:8443/login | grep -q 200'
}

# role <member> prints the member's role in its cluster.
role_is() {
    out=$(inside "$1" 'set -a; . /etc/ocpanel/ocpanel.env; set +a; ocpanel role' 2>&1)
    contains "$out" "$2"
}

# address_to <member> <other> moves the shared address from the other host
# to the member, as keepalived does when the role moves.
address_to() {
    inside "$2" "if ip -o address show dev eth0 | grep -q -F ' $shared/'; then
        ip address del $shared/24 dev eth0; fi" &&
        inside "$1" "ip address add $shared/24 dev eth0"
}

# client_connects starts a VPN client in a container of its own. It reads
# its password once, so it cannot sign in again.
client_connects() {
    "$engine" run -d --name "$name-client" --network "$name" --cap-add NET_ADMIN \
        --device /dev/net/tun "$bare" sleep infinity >/dev/null || return 1
    pin=$(inside one 'openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout |
        openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64')
    inside client "printf '%s\n' pass-word-1 | openconnect --non-inter --user=alex --passwd-on-stdin \
        --servercert='pin-sha256:$pin' --script=/bin/true --background --pid-file=/tmp/vpn.pid \
        https://$shared:4443 >/tmp/vpn.out 2>&1" && within 20 connected_to one
}

# connected_to <member> [<session>] prints the IDs of the client's sessions
# at the member, the one named left out, and fails when there is none or
# when the client that signed in has ended.
connected_to() {
    inside client 'kill -0 "$(cat /tmp/vpn.pid)"' &&
        inside "$1" 'occtl show users' | sed -n 's/^ *\([0-9][0-9]*\)  *alex .*/\1/p' |
        grep -v -x -e "${2:-none}"
}

check "the first host boots and installs ocpanel" boot one "$one" "$image" ocpanel
check "the second host boots and installs ocpanel" boot two "$two" "$image" ocpanel
check "the witness's host boots and installs ocpanel-witness" boot witness "$witness" "$bare" ocpanel-witness
check "the witness's host has no ocserv" inside witness '! command -v ocserv'
check "both hosts have the first one's certificate" certificate
check "ocserv and ocpanel are set up on the first host" host one
check "ocserv and ocpanel are set up on the second host" host two
check "the first host takes failover's settings" join one FAILOVER_ENABLED=true FAILOVER_NAME=vpn1 \
    "FAILOVER_ADDRESS=$one"
check "the first host's panel responds after setup restarted it" within 60 panel_serves one

# An owner signs in to the first host's panel from the cluster's network and
# makes a join token for a server, which founds the cluster.
once=$(inside one 'journalctl -u ocpanel --no-pager' | sed -n 's/.*one-time password: \([^ ]*\).*/\1/p' |
    head -n 1)
web='curl -sk -m 60 --resolve localhost:8443:'$one' -b /tmp/panel.jar -c /tmp/panel.jar -H "Origin: https://localhost:8443"'
token_page() {
    inside one "
        echo 'the one-time password read from the journal has ${#once} characters'
        echo \"the sign-in returned \$($web -o /dev/null -w '%{http_code} %{redirect_url}' \
            --data-urlencode name=admin --data-urlencode 'password=$once' https://localhost:8443/login)\"
        out=\$($web https://localhost:8443/password)
        csrf=\${out#*name=\\\"csrf\\\" value=\\\"}
        csrf=\${csrf%%\\\"*}
        $web -o /dev/null --data-urlencode \"csrf=\$csrf\" --data-urlencode 'current=$once' \
            --data-urlencode new=$password --data-urlencode repeat=$password \
            https://localhost:8443/password
        out=\$($web https://localhost:8443/failover)
        csrf=\${out#*name=\\\"csrf\\\" value=\\\"}
        csrf=\${csrf%%\\\"*}
        $web --data-urlencode \"csrf=\$csrf\" --data-urlencode kind=$1 https://localhost:8443/failover/token"
}
out=$(token_page server 2>&1)
check "a join token for a server founds the cluster on the first host" contains "$out" "Join token for a server"
token=${out#*FAILOVER_JOIN_TOKEN=}
token=${token%%[!A-Za-z0-9._-]*}
primary=${out#*FAILOVER_PRIMARY=}
primary=${primary%%[!0-9.:]*}
check "the token names the first host's failover address" contains "$primary" "$one:8445"
check "the first host is the primary" within 30 role_is one primary

check "the second host joins with the token" join two FAILOVER_ENABLED=true FAILOVER_NAME=vpn2 \
    "FAILOVER_ADDRESS=$two" "FAILOVER_PRIMARY=$primary" "FAILOVER_JOIN_TOKEN=$token"
check "ocpanel-failover logs the join" contains "$(inside two 'journalctl -u ocpanel-failover --no-pager')" \
    "failover: vpn2 joined the cluster of $primary"
check "the second host is a replica" within 30 role_is two replica

out=$(token_page witness 2>&1)
check "a join token for the witness shows once" contains "$out" "Join token for the witness"
token=${out#*FAILOVER_JOIN_TOKEN=}
token=${token%%[!A-Za-z0-9._-]*}
check "the witness starts with the token in witness.env" inside witness "
    mkdir -p /etc/ocpanel && chmod 0700 /etc/ocpanel &&
    printf '%s\n' FAILOVER_NAME=witness FAILOVER_ADDRESS=$witness FAILOVER_PRIMARY=$primary \
        FAILOVER_JOIN_TOKEN=$token FAILOVER_PROMOTE_SECONDS=10 FAILOVER_FAILBACK_MINUTES=0 \
        >/etc/ocpanel/witness.env && chmod 0600 /etc/ocpanel/witness.env &&
    systemctl enable --now ocpanel-witness"
check "ocpanel-witness runs" inside witness 'systemctl is-active ocpanel-witness'
check "ocpanel-witness logs the join" within 60 sh -c \
    "$engine exec $name-witness journalctl -u ocpanel-witness --no-pager | grep -q 'witness joined the cluster'"
check "upgrading ocpanel-witness restarts the witness" inside witness '
    before=$(systemctl show -p InvocationID --value ocpanel-witness) &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall ocpanel-witness >/dev/null &&
    after=$(systemctl show -p InvocationID --value ocpanel-witness) &&
    [ -n "$before" ] && [ "$before" != "$after" ] && systemctl is-active ocpanel-witness'

# A VPN user added on the primary goes into the replica's password file.
check "a VPN user is added on the primary" inside one "
    out=\$($web https://localhost:8443/users)
    csrf=\${out#*name=\\\"csrf\\\" value=\\\"}
    csrf=\${csrf%%\\\"*}
    $web --data-urlencode \"csrf=\$csrf\" --data-urlencode change=add \
        --data-urlencode name=robin --data-urlencode groups= --data-urlencode password_choice=type \
        --data-urlencode password=robin-password-1 https://localhost:8443/users/change |
        grep -q 'Onboarding kit for robin'"
check "the user is in the replica's password file" within 30 \
    "$engine" exec "$name-two" grep -q '^robin:' /etc/ocserv/ocpasswd

# An owner replaces the cluster's CA on the primary. Over the cluster's own
# connections every member, the witness included, takes a certificate from
# the new CA and presents it, and the old CA goes; the failover below runs
# on the new CA's certificates.
fail_dir=/var/lib/ocpanel/panel/failover
witness_dir=/var/lib/ocpanel-witness/panel/failover
old_ca=$(inside one "cat $fail_dir/ca.pem")
old_witness=$(inside witness "sha256sum $witness_dir/member.pem")
replace_ca() {
    inside one "
        out=\$($web https://localhost:8443/certificates)
        csrf=\${out#*name=\\\"csrf\\\" value=\\\"}
        csrf=\${csrf%%\\\"*}
        $web -o /dev/null -w '%{redirect_url}' --data-urlencode \"csrf=\$csrf\" \
            https://localhost:8443/certificates/failover/replace | grep -q done=failover_ca_replacing"
}
replaced() {
    inside one "! test -e $fail_dir/rotation.json" &&
        inside two "! test -e $fail_dir/rotation.json" &&
        inside witness "! test -e $witness_dir/replacement.json" &&
        ca=$(inside one "cat $fail_dir/ca.pem") &&
        [ "$ca" != "$old_ca" ] &&
        [ "$(inside two "cat $fail_dir/ca.pem")" = "$ca" ] &&
        [ "$(inside witness "cat $witness_dir/ca.pem")" = "$ca" ]
}
witness_renewed() {
    [ "$(inside witness "sha256sum $witness_dir/member.pem")" != "$old_witness" ]
}
check "an owner starts replacing the failover CA on the primary" within 30 replace_ca
check "every member takes the new failover CA as the cluster's" within 120 replaced
check "the primary audits the end of the replacement" inside one \
    'grep -q failover.ca.done /var/lib/ocpanel/panel/audit.log'
check "the first host's failover certificate comes from the new CA" inside one \
    "openssl verify -CAfile $fail_dir/ca.pem $fail_dir/member.pem"
check "the second host's failover certificate comes from the new CA" inside two \
    "openssl verify -CAfile $fail_dir/ca.pem $fail_dir/member.pem"
check "the witness presents a new certificate" witness_renewed
check "the witness logs that it trusts only the new CA" sh -c \
    "$engine exec $name-witness journalctl -u ocpanel-witness --no-pager | grep -q 'trusts only the new failover CA'"
check "the second host is still a replica" role_is two replica

if [ "$ocserv_from" = repository ]; then
    for member in one two; do
        check "the ocserv of host $member saves its sessions and looks for the other host's" inside "$member" '
            grep -x "session-dir = /var/lib/ocpanel/sessions" /etc/ocserv/ocserv.conf &&
                grep -x "session-peer-dir = /var/lib/ocpanel/panel/peer-sessions" /etc/ocserv/ocserv.conf'
    done
    check "the first host has the shared address" address_to one two
    check "a VPN client connects through the shared address" client_connects
    session=$(connected_to one)
    check "the second host has a copy of its session" within 30 inside two '
        find /var/lib/ocpanel/panel/peer-sessions -type f | grep -E "/[0-9a-f]{64}$"'
fi

# The primary's ocpanel stops: the witness grants the replica the role.
inside one 'systemctl stop ocpanel'
check "the replica takes the primary's role" within 90 role_is two primary
if ! role_is two primary >/dev/null; then
    say "the witness's log, and the second host's failover lines"
    inside witness 'journalctl -u ocpanel-witness --no-pager | tail -n 12'
    inside two 'journalctl -u ocpanel --no-pager | grep -i -E "failover|witness|term|primary" | tail -n 12'
fi
if [ "$ocserv_from" = repository ]; then
    check "the shared address moves to the second host" address_to two one
    check "the client goes on with its session at the second host" within 90 connected_to two
    inside client 'tail -n 12 /tmp/vpn.out'
fi
# It starts again, rejoins as a replica, and with failback at once takes the
# role back.
inside one 'systemctl restart ocpanel-failover && systemctl start ocpanel'
check "the first host takes its role back" within 120 role_is one primary
check "and the second is a replica again" within 60 role_is two replica
if [ "$ocserv_from" = repository ]; then
    check "the shared address moves back to the first host" address_to one two
    check "the client goes on with its session at the first host" within 90 connected_to one "$session"
    inside client 'tail -n 12 /tmp/vpn.out'
fi

# ocpanel-witness installed beside the first host's server stays off, without
# failing, and says that the server takes precedence.
out=$(inside one 'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocpanel-witness 2>&1
    systemctl start ocpanel-witness 2>&1
    journalctl -u ocpanel-witness --no-pager 2>&1')
check "ocpanel-witness beside ocpanel's server says the server takes precedence" contains "$out" \
    "takes precedence, so the witness stays off"
check "and stays off without failing" inside one \
    '! systemctl is-active ocpanel-witness && ! systemctl is-failed ocpanel-witness'
check "and the server keeps its role" role_is one primary

say "RESULT $([ "$failed" = 0 ] && echo pass || echo fail)"
exit "$failed"
