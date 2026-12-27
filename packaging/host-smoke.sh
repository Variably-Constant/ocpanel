#!/bin/sh
# Installs ocpanel beside ocserv in a container of a Linux distribution that
# boots its own init, and checks the plain-host path end to end: the service
# starts and loads ocpanel's firewall, ocserv runs the session hook, the
# panel responds on its port, the blocklist guards only ocserv's and
# ocpanel's ports, the helper follows ocserv's log, ocserv runs in FIPS mode
# where its GnuTLS has it, signs a user in through radcli and the
# distribution's FreeRADIUS, a VPN client connects to another computer through
# the host once NAT is on, the distribution's
# Suricata checks the traffic of a VPN client, an IPsec tunnel comes up with
# the distribution's strongSwan where the kernel has XFRM interfaces, all of
# it comes back after a restart of the host, ocpanel's firewall comes back
# after another program emptied it, and removing ocpanel puts ocserv's scripts
# back, ends the tunnel and Suricata, and takes the firewall out. Prints PASS
# or FAIL for each check and exits non-zero when any failed. POSIX sh.
#
# Usage: host-smoke.sh <distribution> <source> [<container engine>]
#   distribution  debian (trixie, systemd and Debian's ocserv), fedora
#                 (systemd and Fedora's ocserv) or alpine (3.24, OpenRC and
#                 the repository's ocserv)
#   source        a static ocpanel binary for this machine's architecture,
#                 which install.sh installs from the files beside this
#                 script; or a package repository laid out as
#                 packages.ocpanel.app is, a directory or the site's
#                 address, from which the distribution's package manager
#                 installs ocpanel before `ocpanel setup` runs
# Alpine has no ocserv package of its own, so it takes a repository.
# FIREWALL=iptables installs iptables and ipset and takes the program nft away,
# so setup gives ocpanel its iptables firewall.
# OCSERV_FROM=repository has Debian take the repository's ocserv from its
# trixie suite in place of its own, as the wiki's install steps show.
set -u

usage="usage: host-smoke.sh <debian|fedora|alpine> <binary|repository> [<container engine>]"
distro=${1:?$usage}
source=${2:?$usage}
engine=${3:-podman}
firewall=${FIREWALL:-nftables}
case $firewall in
    nftables) tools=nftables ;;
    iptables)
        case $distro in
            fedora) tools='iptables-nft ipset' ;;
            *) tools='iptables ipset' ;;
        esac
        ;;
    *)
        echo "FIREWALL must be nftables or iptables, not $firewall" >&2
        exit 1
        ;;
esac
packaging=$(cd "$(dirname "$0")" && pwd)
name=ocpanel-host-smoke-$$
image=localhost/$name:latest
failed=0

case $source in
    http://* | https://*)
        mode=repository
        repo=$source
        ;;
    *)
        if [ -d "$source" ]; then
            mode=repository
            repo=file:///srv/site
        elif [ -f "$source" ]; then
            mode=binary
        else
            echo "$source is neither a binary, a directory nor an address" >&2
            exit 1
        fi
        ;;
esac

case ${OCSERV_FROM:-distribution}-$distro-$mode in
    distribution-* | repository-debian-repository) ocserv_from=${OCSERV_FROM:-distribution} ;;
    *)
        echo "OCSERV_FROM=repository is for debian with a repository, not $distro with a $mode" >&2
        exit 1
        ;;
esac

# The container starts without forwarding, as a new computer does, and with
# kernel settings that its root can change, which ocpanel does for NAT and
# AppArmor's profile for containers forbids. The service that sets a
# distribution's own ones at the start stays off, since some of them belong to
# the machine that runs this test.
kernel='--sysctl net.ipv4.ip_forward=0 --security-opt apparmor=unconfined'
case $("$engine" --version) in
    *[Dd]ocker*) kernel="$kernel --security-opt systempaths=unconfined" ;;
    *) kernel="$kernel --security-opt unmask=/proc/sys" ;;
esac
no_sysctl='ln -s /dev/null /etc/systemd/system/systemd-sysctl.service'

case $distro in
    debian)
        base=docker.io/library/debian:trixie
        # netbase's /etc/services, which every Debian host has and the image
        # lacks, gives radcli 1.2 the radius ports by name. The image's
        # policy-rc.d, which no host has, keeps packages from restarting
        # their services.
        prepare='apt-get update -qq &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
                systemd systemd-sysv ocserv gnutls-bin '"$tools"' curl ca-certificates \
                openconnect openssl iproute2 freeradius netbase >/dev/null &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq charon-systemd >/dev/null &&
            rm -f /usr/sbin/policy-rc.d && '"$no_sysctl"
        init=systemd
        boot=/lib/systemd/systemd
        strongswan_restart='systemctl restart strongswan'
        group=nogroup
        ;;
    fedora)
        base=docker.io/library/fedora:latest
        prepare='dnf -q -y install systemd ocserv gnutls-utils '"$tools"' curl openconnect openssl \
            iproute freeradius strongswan >/dev/null && systemctl enable strongswan && '"$no_sysctl"
        init=systemd
        boot=/usr/sbin/init
        strongswan_restart='systemctl restart strongswan'
        group=nobody
        ;;
    alpine)
        if [ "$mode" != repository ]; then
            echo "alpine has no ocserv of its own, so it takes a repository" >&2
            exit 1
        fi
        base=docker.io/library/alpine:3.24
        prepare='apk add -q openrc openrc-init busybox-openrc '"$tools"' curl gnutls-utils \
            openconnect openssl freeradius iproute2 strongswan strongswan-openrc &&
            printf "%s\n" "rc_sys=\"docker\"" >>/etc/rc.conf && rc-update add syslog boot &&
            rc-update add charon'
        init=openrc
        strongswan_restart='rc-service charon restart'
        group=nogroup
        ;;
    *)
        echo "$usage" >&2
        exit 1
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

inside() {
    "$engine" exec "$name" sh -c "$1"
}

contains() {
    case $1 in
        *"$2"*) return 0 ;;
    esac
    printf 'expected to find: %s\nin: %s\n' "$2" "$1"
    return 1
}

lacks() {
    case $1 in
        *"$2"*)
            printf 'expected not to find: %s\nin: %s\n' "$2" "$1"
            return 1
            ;;
    esac
    return 0
}

cleanup() {
    for container in "$name" "$name-build" "$name-gateway" "$name-client" "$name-web"; do
        if "$engine" container inspect "$container" >/dev/null 2>&1; then
            "$engine" rm -f "$container" >/dev/null 2>&1 || say "could not remove the container $container"
        fi
    done
    "$engine" network rm "$name" >/dev/null 2>&1 || say "could not remove the network $name"
    "$engine" rmi -f "$image" >/dev/null 2>&1 || say "could not remove the image $image"
}
trap cleanup EXIT

say "building a $distro image with $init, $tools and certtool"
"$engine" run --name "$name-build" "$base" sh -c "$prepare" || exit 1
"$engine" commit "$name-build" "$image" >/dev/null || exit 1
"$engine" rm -f "$name-build" >/dev/null || exit 1
# The host keeps its address over a restart, as a server does. Docker gives a
# container a chosen address only in a network that was made with a subnet, so
# the network is made a second time with the subnet that the engine chose.
"$engine" network create "$name" >/dev/null || exit 1
subnet=$("$engine" network inspect "$name" | grep -i -m 1 '"subnet"' | cut -d '"' -f 4)
"$engine" network rm "$name" >/dev/null || exit 1
"$engine" network create --subnet "$subnet" "$name" >/dev/null || exit 1
address=${subnet%.*}.10
say "booting it"
case $init in
    systemd)
        # shellcheck disable=SC2086 # the options are words of their own
        "$engine" run -d --name "$name" --network "$name" --ip "$address" --systemd=always \
            $kernel --cap-add NET_ADMIN --cap-add NET_RAW \
            --device /dev/net/tun "$image" "$boot" >/dev/null || exit 1
        check "systemd runs" inside '
            for i in $(seq 1 30); do
                [ -d /run/systemd/system ] && systemctl is-system-running --wait >/dev/null 2>&1
                [ -d /run/systemd/system ] && exit 0
                sleep 1
            done
            exit 1'
        ;;
    openrc)
        # shellcheck disable=SC2086 # the options are words of their own
        "$engine" run -d --name "$name" --network "$name" --ip "$address" --tmpfs /run \
            $kernel --cap-add NET_ADMIN --cap-add NET_RAW \
            --device /dev/net/tun "$image" /sbin/openrc-init >/dev/null || exit 1
        check "OpenRC boots and runs the system log" inside '
            for i in $(seq 1 30); do
                rc-service syslog status >/dev/null 2>&1 && exit 0
                sleep 1
            done
            rc-status --all
            exit 1'
        ;;
esac

# take_ocserv has Debian take the repository's ocserv in place of its own,
# and keep the host's ocserv.conf, as pressing Enter at dpkg's question does.
take_ocserv() {
    inside "
        printf '%s\n' 'deb [signed-by=/usr/share/keyrings/ocpanel.gpg] $repo/apt trixie main' \
            >/etc/apt/sources.list.d/ocpanel-ocserv.list &&
        apt-get update -qq &&
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o Dpkg::Options::=--force-confold \
            ocserv >/dev/null &&
        dpkg-query -W -f='\${Version}' ocserv | grep -F +ocpanel"
}

case $mode in
    binary)
        "$engine" cp "$source" "$name:/root/ocpanel" || exit 1
        for file in install.sh session-hook ocpanel.service ocpanel.openrc ocpanel-failover.service \
            ocpanel-failover.openrc ocpanel-ids.service ocpanel-ids.openrc; do
            "$engine" cp "$packaging/$file" "$name:/root/$file" || exit 1
        done
        ;;
    repository)
        if [ -d "$source" ]; then
            "$engine" cp "$source" "$name:/srv/site" || exit 1
        fi
        case $distro in
            debian)
                check "apt trusts the repository's key and its signed index" inside "
                    curl -fsS $repo/keys/packages.ocpanel.app.gpg \
                        -o /usr/share/keyrings/ocpanel.gpg &&
                    printf '%s\n' 'deb [signed-by=/usr/share/keyrings/ocpanel.gpg] $repo/apt stable main' \
                        >/etc/apt/sources.list.d/ocpanel.list &&
                    apt-get update -qq 2>&1 | tee /tmp/update.log &&
                    ! grep -q -E '^(W|E):' /tmp/update.log &&
                    apt-cache policy ocpanel | grep -q Candidate"
                if [ "$ocserv_from" = repository ]; then
                    check "apt takes the repository's ocserv in place of Debian's" take_ocserv
                fi
                ;;
            fedora)
                check "dnf trusts the repository's key and its signed metadata" inside "
                    printf '%s\n' '[ocpanel]' 'name=ocpanel' 'baseurl=$repo/rpm' \
                        'gpgcheck=1' 'repo_gpgcheck=1' \
                        'gpgkey=$repo/keys/packages.ocpanel.app.asc' \
                        >/etc/yum.repos.d/ocpanel.repo &&
                    dnf -q -y --setopt=ocpanel.skip_if_unavailable=False makecache --repo ocpanel &&
                    dnf -q repoquery --repo ocpanel ocpanel | grep -q ocpanel"
                ;;
            alpine)
                check "apk trusts the repository's key and its signed index, and installs its ocserv" inside "
                    curl -fsS $repo/keys/packages.ocpanel.app.rsa.pub \
                        -o /etc/apk/keys/packages.ocpanel.app.rsa.pub &&
                    printf '%s\n' \"${repo#file://}/alpine/v\$(cut -d. -f1,2 /etc/alpine-release)/main\" \
                        >>/etc/apk/repositories &&
                    apk update -q && apk add -q ocserv && rc-update add ocserv default"
                ;;
        esac
        ;;
esac

# The distribution's ocserv with a self-signed certificate, a password file
# with one user, a connect-script of the admin's own, and the TLS priorities,
# the isolated workers and the Cisco lines of ocserv's sample configuration.
check "ocserv is configured" inside '
    cd /etc/ocserv &&
    certtool --generate-privkey --outfile key.pem >/dev/null 2>&1 &&
    printf "cn = localhost\nexpiration_days = 30\nsigning_key\nencryption_key\ntls_www_server\n" >tmpl &&
    certtool --generate-self-signed --load-privkey key.pem --template tmpl --outfile cert.pem >/dev/null 2>&1 &&
    printf "%s\n%s\n" pass-word-1 pass-word-1 | ocpasswd -c /etc/ocserv/ocpasswd alex &&
    printf "#!/bin/sh\necho admin-hook \$REASON\n" >/etc/ocserv/admin-hook && chmod +x /etc/ocserv/admin-hook &&
    printf "%s\n" \
        "auth = \"plain[passwd=/etc/ocserv/ocpasswd]\"" \
        "tcp-port = 4443" "udp-port = 4443" "run-as-user = nobody" "run-as-group = '"$group"'" \
        "tls-priorities = \"NORMAL:%SERVER_PRECEDENCE:%COMPAT\"" "isolate-workers = true" \
        "cisco-client-compat = true" "dtls-legacy = true" \
        "socket-file = /run/ocserv-socket" "server-cert = /etc/ocserv/cert.pem" \
        "server-key = /etc/ocserv/key.pem" "use-occtl = true" "pid-file = /run/ocserv.pid" \
        "device = vpns" "ipv4-network = 192.168.99.0/24" "dns = 192.168.99.1" "route = default" \
        "connect-script = /etc/ocserv/admin-hook" "disconnect-script = /etc/ocserv/admin-hook" \
        >/etc/ocserv/ocserv.conf'
case $init in
    systemd) check "ocserv starts" inside \
        'systemctl enable ocserv && systemctl restart ocserv && sleep 2 && occtl show status' ;;
    openrc) check "ocserv starts" inside 'rc-service ocserv restart && sleep 2 && occtl show status' ;;
esac

# The networks the panel admits besides loopback and VPN clients, and where
# a password alone signs in: TEST-NET-1, which nothing here uses.
networks="--allow 192.0.2.0/24 --lan 192.0.2.0/24"
case $mode in
    binary)
        out=$(inside "cd /root && sh install.sh --hostname localhost $networks 2>&1")
        status=$?
        hook=/usr/local/libexec/ocpanel/session-hook
        ;;
    repository)
        case $distro in
            debian) installer='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ocpanel' ;;
            fedora) installer='dnf -y install ocpanel' ;;
            alpine) installer='apk add ocpanel' ;;
        esac
        # The package brings nftables, which setup prefers.
        [ "$firewall" = nftables ] || installer="$installer && rm /usr/sbin/nft"
        out=$(inside "{ $installer; } 2>&1 && ocpanel setup --hostname localhost $networks 2>&1")
        status=$?
        hook=/usr/libexec/ocpanel/session-hook
        ;;
esac
printf '%s\n' "$out"
check "ocpanel installs" test "$status" -eq 0
if [ "$mode" = repository ]; then
    check "the package says how to set ocpanel up" contains "$out" "sudo ocpanel setup --hostname"
fi
check "the installer names the panel's address" contains "$out" "https://localhost:8443"
check "and says that this host does not forward packets" contains "$out" \
    "set Translate client addresses (NAT) to On in the panel"

env=$(inside 'cat /etc/ocpanel/ocpanel.env')
check "the env file takes the password file from the auth line" contains "$env" "PASSWD_FILE='/etc/ocserv/ocpasswd'"
check "the env file keeps the admin's connect-script" contains "$env" "OCPANEL_CONNECT_SCRIPT='/etc/ocserv/admin-hook'"
check "the env file names the firewall" contains "$env" "PANEL_FIREWALL='$firewall'"
check "the env file takes the networks --allow names" contains "$env" "PANEL_ALLOWED_NETWORKS='192.0.2.0/24'"
check "the env file takes the networks --lan names" contains "$env" "PANEL_LAN_NETWORKS='192.0.2.0/24'"
# Commands that an admin types read the env file by themselves.
settings=$(inside 'ocpanel check-config 2>&1')
check "ocpanel check-config takes the settings from the env file" contains "$settings" \
    "lan networks: 192.0.2.0/24"
check "ocpanel role does so too" contains "$(inside 'ocpanel role 2>&1')" "none"
profile=$(inside 'set -a; . /etc/ocpanel/ocpanel.env; set +a
    BACKUP_SERVERS=backup.example.com ocpanel anyconnect-profile /tmp/profile.xml && cat /tmp/profile.xml')
check "the AnyConnect profile names this host as the server" contains "$profile" "<HostAddress>localhost"
conf=$(inside 'cat /etc/ocserv/ocserv.conf')
check "ocserv.conf runs the session hook" contains "$conf" "connect-script = $hook"
check "ocserv.conf keeps its other lines" contains "$conf" "dns = 192.168.99.1"
# The repository's ocserv saves its sessions and passes packets in bursts. A
# distribution's own has neither option and would warn of it at every start.
probe=$(inside '
    { grep -v -e "^session-dir" -e "^packet-bursts" /etc/ocserv/ocserv.conf
      echo "session-dir = /var/lib/ocpanel/sessions"
      echo "packet-bursts = true"; } >/tmp/probe.conf
    ocserv --test-config --config /tmp/probe.conf 2>&1')
case $probe in
    *"skipping unknown option 'session-dir'"*)
        saves=false
        check "ocserv.conf has no line about sessions this ocserv cannot save" lacks "$conf" "session-dir"
        ;;
    *)
        saves=true
        check "ocserv.conf has ocserv save its sessions" contains "$conf" "session-dir = /var/lib/ocpanel/sessions"
        ;;
esac
case $probe in
    *"skipping unknown option 'packet-bursts'"*)
        check "ocserv.conf has no line about bursts this ocserv cannot pass" lacks "$conf" "packet-bursts"
        ;;
    *) check "ocserv.conf has ocserv pass packets in bursts" contains "$conf" "packet-bursts = true" ;;
esac
before=$(inside 'cat /etc/ocserv/ocserv.conf.before-ocpanel')
check "the copy from before setup is the admin's own file" contains "$before" "connect-script = /etc/ocserv/admin-hook"
check "and has no line of ocpanel's own" lacks "$before" "session-dir"

case $init in
    systemd)
        check "the service is active" inside 'systemctl is-active ocpanel'
        logs='journalctl -u ocpanel --no-pager | tail -n 30'
        ;;
    openrc)
        check "the service is active" inside 'rc-service ocpanel status'
        logs='tail -n 30 /var/log/messages'
        ;;
esac
check "the panel responds on its port" inside '
    for i in $(seq 1 30); do
        code=$(curl -ks -o /dev/null -w "%{http_code}" https://localhost:8443/login)
        [ "$code" = 200 ] && exit 0
        sleep 1
    done
    echo "last response: $code"
    '"$logs"'
    exit 1'
handshake=$(inside 'openssl s_client -connect localhost:8443 -groups X25519MLKEM768 </dev/null 2>&1')
case $handshake in
    *"group 'X25519MLKEM768' cannot be set"*)
        say "this host's OpenSSL cannot request the hybrid post-quantum key exchange, so it is not checked here"
        ;;
    *)
        check "the panel negotiates the hybrid post-quantum key exchange" contains "$handshake" \
            "Negotiated TLS1.3 group: X25519MLKEM768"
        ;;
esac
case $firewall in
    nftables)
        table=$(inside 'nft list table inet vpn_gateway')
        check "ocpanel's table is loaded" contains "$table" "chain firewall_policy"
        check "the policy is loaded into its chain" contains "$table" "pol_end"
        check "a block guards only ocserv's and ocpanel's ports" contains "$table" "elements = { 4443, 8443 }"
        check "the forward chain leaves other traffic to the host" contains "$table" "policy accept"
        ;;
    iptables)
        rules=$(inside 'iptables -w -S')
        check "ocpanel's chains are loaded" contains "$rules" "-A FORWARD -j VPN_FORWARD"
        check "the policy is loaded into its chain" contains "$rules" '-A VPN_POLICY -m comment --comment "pol end" -j DROP'
        check "a block guards only ocserv's and ocpanel's ports" contains "$rules" \
            "-A INPUT -p tcp -m multiport --dports 4443,8443 -j VPN_BLOCK"
        check "the forward chain leaves other traffic to the host" contains "$rules" "-P FORWARD ACCEPT"
        check "no nft command is on the host" inside '! command -v nft'
        ;;
esac
case $init in
    systemd)
        log=$(inside 'journalctl -u ocpanel --no-pager')
        followed="following ocserv's log, the journal of ocserv"
        ;;
    openrc)
        log=$(inside 'cat /var/log/messages')
        followed="following ocserv's log, /var/log/messages"
        ;;
esac
check "the helper follows ocserv's log" contains "$log" "$followed"
check "the helper made the client CA" contains "$log" \
    "made the CA for VPN users' client certificates, /var/lib/ocpanel/certs/client-ca.pem"
ca=$(inside 'certtool --crl-info --infile /var/lib/ocpanel/certs/client-crl.pem &&
    stat -c "key mode %a" /var/lib/ocpanel/certs/client-ca-key.pem')
check "the client CA, named after the host, signed its revocation list" contains "$ca" \
    "CN=localhost client CA"
check "only root reads the client CA's key" contains "$ca" "key mode 600"
check "the helper downloads DB-IP Country Lite, the host's country database" inside '
    for i in $(seq 1 120); do
        ls /var/lib/ocpanel/geoip/dbip-country-lite-*.mmdb >/dev/null 2>&1 && exit 0
        sleep 1
    done
    '"$logs"'
    exit 1'
case $init in
    systemd) restart='systemctl restart ocpanel' ;;
    openrc) restart='rc-service ocpanel restart' ;;
esac
# A computer can have iptables without ipset, which only the rules with lists
# of addresses need. The country rule below is the first of them.
if [ "$firewall" = iptables ]; then
    ipset=$(inside 'command -v ipset')
    check "ocpanel starts while ipset is not installed" inside '
        mv '"$ipset $ipset"'.away && '"$restart"' >/dev/null 2>&1
        for i in $(seq 1 30); do
            iptables -w -C FORWARD -j VPN_FORWARD && iptables -w -C INPUT -j VPN_INPUT &&
                curl -sk -m 5 -o /dev/null https://localhost:8443/login && exit 0
            sleep 1
        done
        '"$logs"'
        exit 1'
    check "ipset is installed again" inside "mv $ipset.away $ipset"
fi
case $firewall in
    nftables) countries='nft list table inet vpn_countries' ;;
    iptables) countries='iptables -w -S VPN_COUNTRIES' ;;
esac
check "a country rule loads from the downloaded copy at start" inside '
    printf "COUNTRY_RULE=block\nCOUNTRIES=KP\n" >>/etc/ocpanel/ocpanel.env &&
    : >/run/ocpanel/before-the-restart &&
    '"$restart"' >/dev/null 2>&1 &&
    '"$countries"' >/dev/null'
check "the files about the running sessions stay over a restart" inside 'rm /run/ocpanel/before-the-restart'
check "what the helper runs ends with it, not before it" inside '
    '"$logs"' | grep -F "it again in" && exit 1
    exit 0'

# Certificate sign-in end to end: ocserv takes the lines the Certificates
# page names, an owner signs in from a LAN address and issues alex a key
# file, a client signs in with it, and once it is revoked it is refused.
case $init in
    systemd) ocserv_restart='systemctl restart ocserv' ;;
    openrc) ocserv_restart='rc-service ocserv restart' ;;
esac
check "ocserv takes the client CA's lines for certificate sign-in" inside '
    printf "%s\n" "enable-auth = \"certificate\"" \
        "ca-cert = /var/lib/ocpanel/certs/client-ca-bundle.pem" \
        "crl = /var/lib/ocpanel/certs/client-crl.pem" \
        "cert-user-oid = 0.9.2342.19200300.100.1.1" >>/etc/ocserv/ocserv.conf &&
    '"$ocserv_restart"' >/dev/null 2>&1 && sleep 2 && occtl show status >/dev/null'
once=${log##*one-time password: }
once=$(printf '%s\n' "$once" | awk 'NR == 1 { print $1 }')
certs=$(inside '
    ip addr add 192.0.2.10/32 dev lo 2>/dev/null
    jar=/tmp/panel.jar
    rm -f "$jar"
    base=https://localhost:8443
    web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
    echo "the one-time password read from the log has '"${#once}"' characters"
    for i in $(seq 1 30); do
        [ "$(web -o /dev/null -w "%{http_code}" "$base/login")" = 200 ] && break
        sleep 1
    done
    echo "the sign-in returned $(web -o /dev/null -w "%{http_code} %{redirect_url}" \
        --data-urlencode name=admin --data-urlencode "password='"$once"'" "$base/login")"
    out=$(web "$base/password")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    web -o /dev/null --data-urlencode "csrf=$csrf" --data-urlencode "current='"$once"'" \
        --data-urlencode new=smoke-panel-password-1 --data-urlencode repeat=smoke-panel-password-1 "$base/password"
    out=$(web "$base/certificates")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    out=$(web --data-urlencode "csrf=$csrf" --data-urlencode user=alex --data-urlencode how=key_file \
        --data-urlencode cipher=aes256 "$base/certificates/issue")
    case $out in
        *"Download alex.p12"*) echo "issued a key file" ;;
        *)
            echo "the issue failed"
            printf "%s\n" "$out" | tail -n 5
            ip addr show lo
            curl -sk -o /dev/null -w "the login page returned %{http_code}\n" \
                --resolve localhost:8443:192.0.2.10 https://localhost:8443/login
            '"$logs"'
            exit 0
            ;;
    esac
    phrase=${out#*id=\"key-passphrase\">}
    phrase=${phrase%%<*}
    serial=${out#*Serial number <span class=\"mono\">}
    serial=${serial%%<*}
    p12=${out#*data:application/x-pkcs12;base64,}
    p12=${p12%%\"*}
    printf "%s" "$p12" | base64 -d >/tmp/alex.p12
    certtool --p12-info --inder --infile /tmp/alex.p12 --password "$phrase" >/tmp/alex-p12.txt 2>&1
    awk "/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/" /tmp/alex-p12.txt >/tmp/alex-shrouded.pem
    certtool --key-info --pkcs8 --password "$phrase" --infile /tmp/alex-shrouded.pem >/tmp/alex-key.txt 2>&1
    awk "/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/" /tmp/alex-key.txt >/tmp/alex-key.pem
    value=$(openssl asn1parse -in /tmp/alex-key.pem | grep -m 1 "OCTET STRING")
    echo "the key file has a private value of $(printf "%s\n" "$value" | awk -F "HEX DUMP\\]:" "{ print length(\$2) / 2 }") bytes"
    pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64)
    sign_in() {
        openconnect --authenticate --non-inter --certificate=/tmp/alex.p12 --key-password="$phrase" \
            --servercert="pin-sha256:$pin" https://localhost:4443 </dev/null >/tmp/sign-in.out 2>&1
    }
    if sign_in; then echo "signed in with the key file"; else echo "the sign-in failed"; tail -n 5 /tmp/sign-in.out; fi
    code=$(web -o /dev/null -w "%{http_code}" --data-urlencode "csrf=$csrf" --data-urlencode "serial=$serial" \
        "$base/certificates/revoke")
    echo "the revocation returned $code"
    [ "$code" = 303 ] || { '"$logs"'; }
    sleep 2
    if sign_in; then echo "the revoked certificate still signs in"; else echo "the revoked certificate is refused"; fi')
check "an owner issues a VPN user a key file on the Certificates page" contains "$certs" "issued a key file"
check "the key file's P-384 private value is at the curve's length" contains "$certs" \
    "the key file has a private value of 48 bytes"
check "a client signs in with the key file" contains "$certs" "signed in with the key file"
check "revoking it on the Certificates page is done" contains "$certs" "the revocation returned 303"
check "the revoked certificate no longer signs in" contains "$certs" "the revoked certificate is refused"

# The client CA's replacement: an owner replaces it on Keys and
# certificates, a certificate from either CA signs in at once through the
# overlap, and once the old CA retires only the new CA's certificate signs
# in, all with no restart of ocserv.
rotation=$(inside '
    jar=/tmp/panel.jar
    base=https://localhost:8443
    web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
    token() { out=$(web "$base/certificates"); csrf=${out#*name=\"csrf\" value=\"}; csrf=${csrf%%\"*}; }
    post() { token; web -o /dev/null -w "%{http_code} %{redirect_url}" --data-urlencode "csrf=$csrf" "$base$1"; }
    key_file() {
        token
        out=$(web --data-urlencode "csrf=$csrf" --data-urlencode user=alex --data-urlencode how=key_file \
            --data-urlencode cipher=aes256 "$base/certificates/issue")
        phrase=${out#*id=\"key-passphrase\">}
        printf "%s" "${phrase%%<*}" >"$1.phrase"
        p12=${out#*data:application/x-pkcs12;base64,}
        printf "%s" "${p12%%\"*}" | base64 -d >"$1"
    }
    pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64)
    sign_in() {
        openconnect --authenticate --non-inter --certificate="$1" --key-password="$(cat "$1.phrase")" \
            --servercert="pin-sha256:$pin" https://localhost:4443 </dev/null >/tmp/sign-in.out 2>&1
    }
    key_file /tmp/old.p12
    echo "the replacement returned $(post /certificates/ca/replace)"
    key_file /tmp/new.p12
    if sign_in /tmp/new.p12; then echo "the new key file signs in at once"; else echo "the new key file is refused"; fi
    if sign_in /tmp/old.p12; then echo "the old key file signs in during the overlap"; fi
    echo "the retirement returned $(post /certificates/ca/retire)"
    if sign_in /tmp/old.p12; then echo "the old key file still signs in"; else echo "the old key file is refused"; fi
    if sign_in /tmp/new.p12; then echo "the new key file signs in after the retirement"; fi')
check "an owner replaces the client CA on Keys and certificates" contains "$rotation" \
    "the replacement returned 303 https://localhost:8443/certificates?done=ca_replaced"
check "a key file from the new CA signs in at once" contains "$rotation" \
    "the new key file signs in at once"
check "the old CA's key file signs in during the overlap" contains "$rotation" \
    "the old key file signs in during the overlap"
check "an owner retires the old CA" contains "$rotation" \
    "the retirement returned 303 https://localhost:8443/certificates?done=ca_retired"
check "the old CA's key file is refused at once after the retirement" contains "$rotation" \
    "the old key file is refused"
check "the new CA's key file signs in after the retirement" contains "$rotation" \
    "the new key file signs in after the retirement"

# A password set in the panel goes into the password file as SHA-512-crypt
# with the panel's rounds, which the system's crypt() checks: alex's
# password is set again in the panel, to the one the session below signs
# in with.
vpnpass=$(inside '
    jar=/tmp/panel.jar
    base=https://localhost:8443
    web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
    out=$(web "$base/users")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    echo "the change returned $(web -o /dev/null -w "%{http_code}" --data-urlencode "csrf=$csrf" \
        --data-urlencode change=password --data-urlencode name=alex --data-urlencode password_choice=type \
        --data-urlencode password=pass-word-12 --data-urlencode groups= --data-urlencode email= \
        "$base/users/change")"
    grep "^alex:" /etc/ocserv/ocpasswd')
check "the panel writes alex's new password as SHA-512-crypt with its rounds" contains "$vpnpass" \
    'alex:*:$6$rounds=200000$'

# A session runs ocpanel's session hook as ocserv's connect-script and
# disconnect-script, and wrong passwords at all three of ocserv's prompts
# make it log a failed sign-in; stopping after one leaves no line.
# Each of those lines goes to the system log once, where the helper counts
# failed sign-ins. --script=/bin/true leaves the container's routes alone.
case $init in
    systemd) ocserv_log='journalctl -u ocserv --no-pager' ;;
    openrc) ocserv_log='cat /var/log/messages' ;;
esac
session=$(inside '
    pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64)
    printf "%s\n" pass-word-12 | openconnect --non-inter --user=alex --passwd-on-stdin \
        --servercert="pin-sha256:$pin" --script=/bin/true --background --pid-file=/tmp/session.pid \
        https://localhost:4443 >/tmp/session.out 2>&1 || tail -n 5 /tmp/session.out
    sleep 3
    if [ -f /tmp/session.pid ]; then kill "$(cat /tmp/session.pid)"; fi
    sleep 3
    printf "%s\n" wrong-1 wrong-2 wrong-3 | timeout 20 openconnect --passwd-on-stdin --user=alex \
        --servercert="pin-sha256:$pin" https://localhost:4443 >/dev/null 2>&1
    sleep 2
    '"$ocserv_log"' >/tmp/ocserv.log
    echo "connect lines: $(grep -c "\[session\] *user alex connected from" /tmp/ocserv.log)"
    echo "disconnect lines: $(grep -c "\[session\] *user alex disconnected after" /tmp/ocserv.log)"
    echo "failed sign-in lines: $(grep -c "failed authentication for .alex." /tmp/ocserv.log)"
    grep -i -E "auth|fail" /tmp/ocserv.log | tail -n 12')
check "the session hook's connect line goes to the system log once" contains "$session" "connect lines: 1"
check "its disconnect line goes to the system log once" contains "$session" "disconnect lines: 1"
check "ocserv's line for a wrong password goes to the system log once" contains "$session" "failed sign-in lines: 1"

# A lockdown that an owner starts on the Bans page closes ocserv's port in
# the host's firewall, except to known networks. Its end opens the port.
case $firewall in
    nftables)
        wall='nft list table inet vpn_lockdown'
        closed='th dport @a_ports counter name "dropped" drop'
        opened='No such file or directory'
        ;;
    iptables)
        wall='iptables -w -S VPN_LOCKDOWN'
        closed='-p tcp -m multiport --dports 4443 -j VPN_LOCKDOWN_DROP'
        opened='-N VPN_LOCKDOWN'
        ;;
esac
lockdown=$(inside '
    jar=/tmp/panel.jar
    base=https://localhost:8443
    web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
    out=$(web "$base/bans/attacks")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    post() { web -o /dev/null -w "%{http_code} %{redirect_url}" --data-urlencode "csrf=$csrf" "$@"; }
    dropping() { '"$wall"' 2>/dev/null | grep -q -i -E "[ _]drop$"; }
    echo "the start returned $(post --data-urlencode minutes=30 "$base/bans/attacks/lockdown")"
    for i in $(seq 1 20); do dropping && break; sleep 1; done
    echo "the rules during it: $('"$wall"' 2>&1)"
    echo "the end returned $(post "$base/bans/attacks/lockdown/end")"
    for i in $(seq 1 20); do dropping || break; sleep 1; done
    echo "the rules after it: $('"$wall"' 2>&1)"')
during=${lockdown#*the rules during it: }
during=${during%the rules after it: *}
after=${lockdown##*the rules after it: }
check "an owner locks the server down on the Bans page" contains "$lockdown" \
    "the start returned 303 https://localhost:8443/bans/attacks?done=locked"
check "a lockdown closes ocserv's port in the firewall" contains "$during" "$closed"
check "it names ocserv's port" contains "$during" 4443
check "an owner ends the lockdown" contains "$lockdown" \
    "the end returned 303 https://localhost:8443/bans/attacks?done=ended"
check "the port is open again" contains "$after" "$opened"
check "with no rule of the lockdown left" lacks "$after" "$closed"

# goes_on <user> <password> <command> connects the user, runs the command,
# which restarts ocserv, and prints whether the client goes on afterwards. The
# client reads the password once, so it cannot sign in again.
goes_on() {
    inside '
        pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
            openssl dgst -sha256 -binary | openssl base64)
        printf "%s\n" "'"$2"'" | openconnect --non-inter --user="'"$1"'" --passwd-on-stdin \
            --servercert="pin-sha256:$pin" --script=/bin/true --background --pid-file=/tmp/kept.pid \
            https://localhost:4443 >/tmp/kept.out 2>&1
        sleep 3
        echo "the sessions directory: $(stat -c "%U %a" /var/lib/ocpanel/sessions)"
        process=$(occtl --json show status | grep "\"Server PID\"")
        { '"$3"'; } >/tmp/restart.out 2>&1
        for i in $(seq 1 40); do
            occtl show users 2>/dev/null | grep -q "'"$1"'" && break
            sleep 1
        done
        if [ "$(occtl --json show status | grep "\"Server PID\"")" = "$process" ]; then
            echo "ocserv did not restart"
            tail -n 12 /tmp/restart.out
        elif occtl show users | grep -q "'"$1"'" && kill -0 "$(cat /tmp/kept.pid)"; then
            echo "after the restart: connected"
        else
            echo "after the restart: gone"
            tail -n 12 /tmp/restart.out /tmp/kept.out
        fi
        kill -INT "$(cat /tmp/kept.pid)"
        sleep 2'
}

# An ocserv that saves its sessions has a connected client go on after a
# restart.
if [ "$saves" = true ]; then
    check "robin is a VPN user" inside '
        printf "%s\n%s\n" pass-word-3 pass-word-3 | ocpasswd -c /etc/ocserv/ocpasswd robin'
    kept=$(goes_on robin pass-word-3 "$ocserv_restart")
    check "only root reads the saved sessions" contains "$kept" "the sessions directory: root 700"
    check "a connected client goes on after a restart of ocserv" contains "$kept" "after the restart: connected"
fi

# An update replaces the program that ocserv starts for each new client. The
# repository's package restarts ocserv then, and so do those of Fedora and
# Ubuntu 24.04. Those of Debian 13 and Ubuntu 26.04 do not, which the panel
# shows until an owner restarts ocserv on the Settings page. Installing the
# same release again stands for an update.
restarts=true
if [ "$distro-$ocserv_from" = debian-distribution ] &&
    ! inside 'grep -q "deb-systemd-invoke .*ocserv.service" /var/lib/dpkg/info/ocserv.postinst'; then
    restarts=false
fi
case $distro in
    debian) again='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall ocserv' ;;
    fedora) again='dnf -q -y reinstall ocserv' ;;
    alpine) again='apk fix -q --reinstall ocserv' ;;
esac
if [ "$saves" = true ]; then
    kept=$(goes_on robin pass-word-3 "$again")
    check "a connected client goes on after an update of ocserv" contains "$kept" "after the restart: connected"
else
    check "ocserv is updated" inside "$again"
fi
updated=$(inside '
    jar=/tmp/panel.jar
    base=https://localhost:8443
    web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
    pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64)
    look() {
        sleep 3
        if printf "%s\n" pass-word-12 | timeout 20 openconnect --authenticate --non-inter --user=alex \
            --passwd-on-stdin --servercert="pin-sha256:$pin" https://localhost:4443 >/tmp/updated.out 2>&1; then
            echo "after the $1: a client signs in"
        else
            echo "after the $1: no client signs in"
        fi
        case $(web "$base/") in
            *"An update replaced ocserv."*) echo "after the $1: the panel shows the update" ;;
            *"Needs attention"*) echo "after the $1: the panel shows no update" ;;
            *) echo "after the $1: no dashboard" ;;
        esac
    }
    look update
    out=$(web "$base/settings")
    csrf=${out#*name=\"csrf\" value=\"}
    csrf=${csrf%%\"*}
    echo "the restart returned $(web -o /dev/null -w "%{http_code} %{redirect_url}" \
        --data-urlencode "csrf=$csrf" "$base/settings/restart")"
    look restart')
if [ "$restarts" = false ]; then
    check "no client signs in after an update that does not restart ocserv" contains "$updated" \
        "after the update: no client signs in"
    check "the panel shows it" contains "$updated" "after the update: the panel shows the update"
else
    check "a client signs in after an update" contains "$updated" "after the update: a client signs in"
    check "the panel has nothing to show" contains "$updated" "after the update: the panel shows no update"
fi
check "an owner restarts ocserv on the Settings page" contains "$updated" \
    "the restart returned 303 https://localhost:8443/settings?done=restarted"
check "a client signs in then" contains "$updated" "after the restart: a client signs in"
check "and the panel has nothing to show" contains "$updated" "after the restart: the panel shows no update"

# within <seconds> <command...>: runs the command each second until it works.
within() {
    end=$(($(date +%s) + $1))
    shift
    until tried=$("$@" 2>&1); do
        if [ "$(date +%s)" -ge "$end" ]; then
            printf '%s\n' "$tried"
            return 1
        fi
        sleep 1
    done
}
# page <page>: the page's text.
page() {
    inside 'curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b /tmp/panel.jar "https://localhost:8443'"$1"'"'
}
# page_has <page> <text>
page_has() {
    contains "$(page "$1")" "$2"
}
# post <page> <address> <field>=<value>...: sends the fields to the address
# with the form token of the page, and prints the reply's text, status and new
# address.
post() {
    from=$1
    to=$2
    shift 2
    fields=
    for field in "$@"; do fields="$fields --data-urlencode '$field'"; done
    inside '
        jar=/tmp/panel.jar
        base=https://localhost:8443
        web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
        out=$(web "$base'"$from"'")
        csrf=${out#*name=\"csrf\" value=\"}
        csrf=${csrf%%\"*}
        web -w "%{http_code} %{redirect_url}" --data-urlencode "csrf=$csrf"'"$fields"' "$base'"$to"'"'
}

# FIPS mode, which the Settings page turns on only where ocserv can run in it:
# with a P-384 or P-256 key, and with a GnuTLS that has the mode, as those of
# Fedora, of RHEL and of the repository's ocserv. ocserv and its GnuTLS are in
# it from ocserv's restart on, and the panel's port from the save on. GnuTLS
# refuses a TLS 1.2 client without the extended master secret in this mode
# alone. Turned off, it leaves ocserv.conf and ocserv's service as they were.
fips_tab=/settings/tunnel-and-firewall
fips_saved="303 https://localhost:8443$fips_tab?done=waiting"
fips_set() {
    post "$fips_tab" /settings tab=tunnel-and-firewall "FIPS_MODE=$1"
}
restart_on_page() {
    contains "$(post /settings /settings/restart)" "303 https://localhost:8443/settings?done=restarted" &&
        within 20 inside 'occtl show status'
}
# takes <port> <options>: whether a TLS client with these options of
# openssl s_client connects to the port.
takes() {
    inside "openssl s_client -connect localhost:$1 $2 </dev/null 2>&1"
}
refuses() {
    if takes "$1" "$2"; then return 1; fi
}
takes_without_ems() {
    inside "gnutls-cli --insecure -p 4443 --priority 'NORMAL:-VERS-ALL:+VERS-TLS1.2:%NO_SESSION_HASH' \
        localhost </dev/null 2>&1"
}
in_fips_mode() {
    inside 'tr "\0" "\n" <"/proc/$(cat /run/ocserv.pid)/environ" | grep -x GNUTLS_FORCE_FIPS_MODE=1'
}
# kim_connects [<options>]: connects kim, with further options of openconnect,
# and prints the ciphers of the session.
kim_connects() {
    inside '
        pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
            openssl dgst -sha256 -binary | openssl base64)
        rm -f /tmp/kim.pid
        printf "%s\n" pass-word-5 | openconnect --non-inter --user=kim --passwd-on-stdin '"${1:-}"' \
            --servercert="pin-sha256:$pin" --script=/bin/true --background --pid-file=/tmp/kim.pid \
            https://localhost:4443 >/tmp/kim.out 2>&1
        sleep 3
        occtl show users | grep -q kim || { tail -n 12 /tmp/kim.out; exit 1; }
        occtl show user kim | grep -i cipher
        kill "$(cat /tmp/kim.pid)"'
}
connects_with_udp() {
    contains "$(kim_connects "$1")" "DTLS cipher"
}
connects_without_udp() {
    ciphers=$(kim_connects "$1")
    contains "$ciphers" "TLS ciphersuite" && lacks "$ciphers" "DTLS cipher"
}
config_is_as_before() {
    inside '[ "$(cat /tmp/before-fips.conf)" = "$(cat /etc/ocserv/ocserv.conf)" ] ||
        { cat /etc/ocserv/ocserv.conf; exit 1; }'
}
# The ciphers of the older UDP channel, the only ones Cisco Secure Client offers.
cisco="--dtls-ciphers=AES256-SHA:AES128-SHA --dtls12-ciphers=ECDHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384"
# Whether the ocserv is that of the ocpanel repository, which Alpine takes from
# there as well. The GnuTLS of Debian, Ubuntu and Alpine has no FIPS mode.
case $distro-$mode-$ocserv_from in
    debian-*-repository | alpine-repository-*) own_ocserv=true ;;
    *) own_ocserv=false ;;
esac
case $distro-$own_ocserv in
    debian-false | alpine-false) fips=false ;;
    *) fips=true ;;
esac
check "FIPS mode stays off with a key that it cannot use" contains "$(fips_set true)" \
    "and FIPS mode needs P-384 or P-256"
check "ocserv gets a certificate with a P-384 key" inside '
    cd /etc/ocserv &&
    certtool --generate-privkey --key-type ecdsa --curve secp384r1 --outfile key.pem &&
    certtool --generate-self-signed --load-privkey key.pem --template tmpl --outfile cert.pem &&
    printf "%s\n%s\n" pass-word-5 pass-word-5 | ocpasswd -c /etc/ocserv/ocpasswd kim &&
    cp ocserv.conf /tmp/before-fips.conf &&
    '"$ocserv_restart"' && sleep 2 && occtl show status'
check "a client with the ciphers of Cisco's older UDP channel gets that channel" connects_with_udp "$cisco"
if [ "$fips" = false ]; then
    check "FIPS mode stays off with a GnuTLS that does not have it" contains "$(fips_set true)" \
        "GnuTLS has no FIPS mode; on Debian 13 and Alpine, install ocserv from packages.ocpanel.app"
    check "ocserv.conf is as it was" config_is_as_before
else
    check "an owner turns FIPS mode on" contains "$(fips_set true)" "$fips_saved"
    out=$(inside 'cat /etc/ocserv/ocserv.conf')
    check "ocserv.conf keeps the line that FIPS mode replaces" contains "$out" \
        '# ocpanel has replaced this line while FIPS mode is on: tls-priorities = "NORMAL:%SERVER_PRECEDENCE:%COMPAT"'
    if [ "$own_ocserv" = true ]; then
        check "our ocserv keeps its UDP port" lacks "$out" "udp-port = 0"
    else
        check "ocserv's UDP port is off, since this ocserv keeps Cisco's older channel on" contains "$out" \
            "udp-port = 0"
    fi
    check "the panel's port takes no key exchange but P-384" within 60 refuses 8443 "-groups X25519:P-256"
    check "and takes that" takes 8443 "-groups P-384"
    check "ocserv is as before until it restarts" takes_without_ems
    check "an owner restarts ocserv, now in FIPS mode" restart_on_page
    check "ocserv's service has GnuTLS run in FIPS mode" in_fips_mode
    check "ocserv takes P-384" takes 4443 "-groups P-384"
    check "ocserv refuses X25519" refuses 4443 "-groups X25519"
    check "ocserv refuses ChaCha20" refuses 4443 "-tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256"
    if takes_without_ems >/dev/null; then
        say "FAIL GnuTLS refuses a TLS 1.2 client as it does in FIPS mode alone"
        failed=1
    else
        say "PASS GnuTLS refuses a TLS 1.2 client as it does in FIPS mode alone"
    fi
    check "a VPN client connects in FIPS mode" kim_connects
    check "a client with the ciphers of Cisco's older UDP channel connects without it" \
        connects_without_udp "$cisco"
    check "the panel has nothing to say against FIPS mode" lacks "$(page /)" "FIPS mode is on, but"
    check "an owner turns FIPS mode off" contains "$(fips_set false)" "$fips_saved"
    check "ocserv.conf is as it was" config_is_as_before
    check "an owner restarts ocserv, now without FIPS mode" restart_on_page
    check "ocserv's service has nothing of FIPS mode left" inside '
        grep -r GNUTLS_FORCE_FIPS_MODE "/proc/$(cat /run/ocserv.pid)/environ" /etc/systemd/system \
            /etc/conf.d 2>/dev/null && exit 1
        exit 0'
    check "ocserv takes X25519 again" takes 4443 "-groups X25519"
    check "GnuTLS takes the TLS 1.2 client again" takes_without_ems
fi
# Alpine's OpenConnect, built with OpenSSL, does not name its session on UDP
# with its usual ciphers, so ocserv gives it no UDP channel for them.
usual=
[ "$distro" = alpine ] && usual=$cisco
check "a VPN client connects without FIPS mode, with a UDP channel" connects_with_udp "$usual"

# Intrusion detection with the distribution's own Suricata. While that is not
# installed, the Settings page names the command that installs it, and does not
# turn the setting on. Another container is the VPN client, since what a client
# on this host sends to it passes no tunnel. The client sends a text that a
# rule of ET Open matches: Live events lists it with the user's name, and once
# the rule's family disconnects, the user's session ends. Turning the setting
# off takes Suricata's service and firewall rules away. It is on again when
# ocpanel is removed.
address_of() {
    "$engine" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}
# client <commands>: runs them on the VPN client's computer.
client() {
    "$engine" exec "$name-client" sh -c "$1"
}
# ids_set <setting>=<value>: saves a setting of the Intrusion detection tab.
ids_set() {
    post "$ids_tab" /settings tab=intrusion-detection "$1"
}
# ids_gone: whether nothing of Suricata's is left on the host.
ids_gone() {
    inside '
        { '"$ids_runs"' || '"$ids_starts"' || '"$ids_rules"'; } 2>&1 && exit 1
        grep -i suricata /proc/[0-9]*/comm && exit 1
        [ ! -e /run/ocpanel-ids/suricata.yaml ]'
}
case $distro in
    debian)
        suricata='DEBIAN_FRONTEND=noninteractive apt-get install -y -qq suricata >/dev/null &&
            systemctl disable --now suricata'
        ;;
    fedora) suricata='dnf -q -y install suricata' ;;
    alpine) suricata='apk add -q suricata' ;;
esac
case $init in
    systemd)
        ids_runs='systemctl is-active ocpanel-ids'
        ids_starts='systemctl is-enabled ocpanel-ids'
        ids_log='journalctl -u ocpanel-ids --no-pager'
        ;;
    openrc)
        ids_runs='rc-service ocpanel-ids status'
        ids_starts='rc-update show default | grep -w ocpanel-ids'
        ids_log='grep ocpanel-ids /var/log/messages'
        ;;
esac
case $firewall in
    nftables) ids_rules='nft list table inet vpn_ids' ;;
    iptables) ids_rules='iptables -w -t mangle -S VPN_IDS_IN' ;;
esac
ids_tab=/settings/intrusion-detection
ids_saved="303 https://localhost:8443$ids_tab?done=saved"
check "the panel says that Suricata is not installed" page_has "$ids_tab" \
    "Suricata is not installed on this server."
check "and does not turn intrusion detection on" contains "$(ids_set IDS_ENABLED=true)" \
    "Suricata is not installed on this server; install it with"
check "the distribution's Suricata installs" inside "$suricata"
check "the panel then says that it is off" page_has "$ids_tab" "Suricata is off."
check "an owner turns intrusion detection on" contains "$(ids_set IDS_ENABLED=true)" "$ids_saved"
check "ocpanel's service runs Suricata" within 60 inside "$ids_runs"
check "and starts with the host" inside "$ids_starts"
# rules_loaded: whether Suricata has loaded ET Open's rules. A quick download
# ends before Suricata starts; Suricata loads the rules of a later one while it
# runs.
rules_loaded() {
    inside "
        case \$($ids_log) in
            *'loads them when it starts'*'Engine started'* | *'rule reload complete'*) ;;
            *) exit 1 ;;
        esac"
}
check "Suricata loads ET Open's rules" within 300 rules_loaded
check "which the panel shows" page_has "$ids_tab" "downloaded"
"$engine" run -d --name "$name-client" --network "$name" --cap-add NET_ADMIN --cap-add NET_RAW \
    --device /dev/net/tun "$image" sh -c 'trap : TERM; sleep infinity & wait' >/dev/null || exit 1
# A web server on another computer, to which sam's computer connects through
# the tunnel. It does not know the VPN's network.
"$engine" run -d --name "$name-web" --network "$name" docker.io/library/alpine:3.24 sh -c '
    trap "exit 0" TERM
    apk add -q busybox-extras && mkdir /srv/www && echo "the other computer" >/srv/www/index.html || exit 1
    httpd -f -vv -p 8181 -h /srv/www &
    wait' >/dev/null || exit 1
web=$(address_of "$name-web")
check "sam is a VPN user" inside '
    printf "%s\n%s\n" pass-word-4 pass-word-4 | ocpasswd -c /etc/ocserv/ocpasswd sam'
pin=$(inside 'openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
    openssl dgst -sha256 -binary | openssl base64')
sam_connects() {
    client '
        printf "%s\n" "#!/bin/sh" "[ \"\$reason\" = connect ] || exit 0" \
            "ip link set \"\$TUNDEV\" mtu \"\$INTERNAL_IP4_MTU\" up" \
            "ip addr add \"\$INTERNAL_IP4_ADDRESS/32\" dev \"\$TUNDEV\"" \
            "ip route add 192.168.99.1 dev \"\$TUNDEV\"" \
            "ip route add '"$web"' dev \"\$TUNDEV\"" >/root/up && chmod +x /root/up &&
            printf "%s\n" pass-word-4 | openconnect --non-inter --user=sam --passwd-on-stdin \
                --servercert="pin-sha256:'"$pin"'" --script=/root/up --background \
                https://'"$(address_of "$name")"':4443 >/tmp/sam.out 2>&1
        for i in $(seq 1 10); do ip route show dev tun0 | grep 192.168.99.1 && exit 0; sleep 1; done
        tail -n 12 /tmp/sam.out
        exit 1'
}
# sam_sends: the client sends the text to the panel's port, which takes no
# plain HTTP, so there is no reply to look at.
sam_sends() {
    client 'curl -s -m 5 -o /dev/null --data "uid=0(root)" http://192.168.99.1:8443/; exit 0'
}
check "sam connects from another computer" sam_connects
check "sam's computer sends a text that a rule matches" sam_sends
check "Live events lists it" within 30 page_has "/events?kind=intrusion" \
    "GPL ATTACK_RESPONSE id check returned root"
check "with sam's name" page_has "/events?kind=intrusion" "sam"
check "an owner has the rule's family disconnect" \
    contains "$(ids_set "IDS_ACTIONS=GPL ATTACK_RESPONSE=disconnect")" "$ids_saved"
check "packets then wait for Suricata" within 180 page_has "$ids_tab" "Each packet waits for Suricata"
check "sam's computer sends the text again" sam_sends
check "sam's session ends" within 20 client '! ip link show tun0 2>/dev/null'
check "Live events has why" within 15 page_has "/events?kind=intrusion" "Blocked"
check "sam connects again" sam_connects
check "an owner turns intrusion detection off" contains "$(ids_set IDS_ENABLED=false)" "$ids_saved"
check "nothing of it is left" within 60 ids_gone
check "sam's session goes on" client 'ip route show dev tun0 | grep 192.168.99.1'

# Address translation (NAT). This host starts without forwarding, so sam's
# computer gets the web server's page only once an owner turns NAT on. The web
# server then sees this host's address. While another firewall on the host
# drops what clients send, the panel says so.
nat_set() {
    post "$fips_tab" /settings tab=tunnel-and-firewall "NAT=$1"
}
nat_saved="303 https://localhost:8443$fips_tab?done=saved"
# web_replies: whether sam's computer gets the web server's page.
web_replies() {
    contains "$(client 'curl -s -m 5 http://'"$web"':8181/')" "the other computer"
}
no_web_reply() {
    if web_replies >/dev/null; then
        echo "the web server replied"
        return 1
    fi
}
# other_firewall_shown: whether the panel says that another firewall stops the
# clients, while sam's computer tries.
other_firewall_shown() {
    no_web_reply && page_has / \
        "Another firewall on this server has stopped everything that VPN clients sent to other networks"
}
other_firewall_gone() {
    web_replies && lacks "$(page /)" "Another firewall on this server"
}
case $firewall in
    nftables)
        drops='nft add table inet other &&
            nft add chain inet other forward "{ type filter hook forward priority 0; policy drop; }"'
        drops_no_more='nft delete table inet other'
        nat_rules='nft list set ip vpn_gateway vpn_networks | grep 192.168.99.0/24'
        ;;
    iptables)
        drops='iptables -w -P FORWARD DROP'
        drops_no_more='iptables -w -P FORWARD ACCEPT'
        nat_rules='iptables -w -t nat -S | grep "192.168.99.0/24 .*MASQUERADE"'
        ;;
esac
check "sam's computer gets no page from the web server" no_web_reply
check "an owner turns NAT on" contains "$(nat_set true)" "$nat_saved"
check "ocpanel's firewall translates the VPN's network" inside "$nat_rules"
check "this host forwards packets" inside 'grep -x 1 /proc/sys/net/ipv4/ip_forward'
check "sam's computer gets the web server's page" within 10 web_replies
check "the web server sees this host's address" contains "$("$engine" logs "$name-web" 2>&1)" "$address"
check "another firewall on this host drops what clients send" inside "$drops"
check "the panel says so" within 300 other_firewall_shown
check "the other firewall lets it pass" inside "$drops_no_more"
check "the panel then has nothing to say about it" within 120 other_firewall_gone
check "an owner turns NAT off" contains "$(nat_set false)" "$nat_saved"
check "sam's computer gets no page then" no_web_reply
check "an owner turns NAT on again" contains "$(nat_set true)" "$nat_saved"
starts=$(inside "$ids_log | grep -c 'Engine started'")
started_again() {
    [ "$(inside "$ids_log | grep -c 'Engine started'")" -gt "$starts" ]
}
check "an owner turns it on once more" contains "$(ids_set IDS_ENABLED=true)" "$ids_saved"
check "Suricata runs again" within 300 started_again

# An IPsec tunnel with the distribution's strongSwan, to a second container
# with strongSwan that stands in for another maker's gateway, with 10.61.0.1
# behind it. The owner adds it on the Sites page with a key of their own, it
# comes up, this host connects through it, and it comes back after the
# distribution's strongSwan starts again.
# tunnel_up <seconds>: waits until the tunnel's page shows it as connected and
# the web server behind the gateway replies.
tunnel_up() {
    inside '
        for i in $(seq 1 '"$1"'); do
            page=$(curl -sk -m 20 --resolve localhost:8443:192.0.2.10 -b /tmp/panel.jar https://localhost:8443/sites/tunnels/1)
            case $page in
                *">Connected<"*) [ "$(curl -s -m 5 http://10.61.0.1:8181/)" = "behind the gateway" ] && exit 0 ;;
            esac
            sleep 1
        done
        printf "%s\n" "$page" | grep -A 3 "state-title"
        ip addr show vpnsite1
        ip route show dev vpnsite1
        '"$logs"'
        exit 1'
}
ipsec=false
if inside 'ip link add probe type xfrm if_id 9 && ip link del probe' >/dev/null 2>&1; then
    ipsec=true
    "$engine" run -d --name "$name-gateway" --network "$name" --cap-add NET_ADMIN --cap-add NET_RAW \
        docker.io/library/alpine:3.24 sh -c 'trap : TERM; sleep infinity & wait' >/dev/null || exit 1
    gateway=$(address_of "$name-gateway")
    here=$(address_of "$name")
    "$engine" exec -i "$name-gateway" sh -c 'mkdir -p /etc/swanctl/conf.d && cat >/etc/swanctl/conf.d/smoke.conf' <<CONF
connections {
    smoke {
        version = 2
        remote_addrs = $here
        if_id_in = 7
        if_id_out = 7
        local {
            auth = psk
            id = gateway.example.com
        }
        remote {
            auth = psk
            id = vpn.example.com
        }
        children {
            net {
                local_ts = 0.0.0.0/0
                remote_ts = 0.0.0.0/0
            }
        }
    }
}
secrets {
    ike-smoke {
        id = vpn.example.com
        secret = "host-smoke-key-1234567890"
    }
}
CONF
    check "a gateway has strongSwan and an interface for the tunnel" "$engine" exec "$name-gateway" sh -c '
        apk add -q strongswan iproute2 &&
        printf "charon {\n    install_routes = no\n}\n" >/etc/strongswan.d/smoke.conf &&
        ip addr add 10.61.0.1/24 dev lo &&
        ip link add gateway0 type xfrm if_id 7 &&
        ip link set gateway0 mtu 1390 up &&
        ip route add 192.168.99.0/24 dev gateway0'
    "$engine" exec -d "$name-gateway" sh -c 'exec /usr/lib/strongswan/charon >/tmp/charon.log 2>&1'
    "$engine" exec -d "$name-gateway" sh -c 'while :; do
        printf "HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\nbehind the gateway\n" |
            nc -l -p 8181 >/dev/null
    done'
    check "it waits for the tunnel" "$engine" exec "$name-gateway" sh -c '
        for i in $(seq 1 20); do [ -S /var/run/charon.vici ] && break; sleep 0.5; done
        swanctl --load-all'
    added=$(inside '
        jar=/tmp/panel.jar
        base=https://localhost:8443
        web() { curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -b "$jar" -c "$jar" -H "Origin: $base" "$@"; }
        out=$(web "$base/sites")
        csrf=${out#*name=\"csrf\" value=\"}
        csrf=${csrf%%\"*}
        web -o /dev/null -w "%{http_code} %{redirect_url}" --data-urlencode "csrf=$csrf" \
            --data-urlencode "name=Head office" --data-urlencode maker=other \
            --data-urlencode address='"$gateway"' --data-urlencode gateway_id=gateway.example.com \
            --data-urlencode local_id=vpn.example.com --data-urlencode networks=10.61.0.0/24 \
            --data-urlencode starts=server --data-urlencode sign_in=key \
            --data-urlencode key=host-smoke-key-1234567890 "$base/sites/tunnels/add"')
    check "an owner adds an IPsec tunnel on the Sites page" contains "$added" \
        "303 https://localhost:8443/sites/tunnels/1"
    check "it comes up with the distribution's strongSwan, and this host connects through it" tunnel_up 60
    check "the distribution's strongSwan starts again" inside "$strongswan_restart"
    check "the tunnel then comes back by itself" tunnel_up 90
else
    say "this kernel has no XFRM interfaces, so no IPsec tunnel can be up here"
fi

# The host restarts while sam is connected from the other computer. All of it
# comes back by itself: ocpanel's firewall and Suricata's rules before ocserv
# takes the first client, the panel, the IPsec tunnel, and sam's session where
# ocserv saves its sessions. OpenConnect tries for five minutes to connect
# again. /tmp and the address 192.0.2.10 are gone after a restart.
# started_before <service> <service>: whether the first of the two started
# before the second.
started_before() {
    case $init in
        systemd) start_of='systemctl show --value -p ExecMainStartTimestampMonotonic' ;;
        openrc) start_of='cd /run/openrc/started && stat -c %y' ;;
    esac
    inside "
        first=\$($start_of $1)
        second=\$($start_of $2)
        echo \"$1: \$first, $2: \$second\"
        [ -n \"\$first\" ] && [ \"\$first\" != 0 ] && [ \"\$first\" != \"\$second\" ] &&
            [ \"\$(printf '%s\n' \"\$first\" \"\$second\" | sort -n | head -n 1)\" = \"\$first\" ]"
}
# signs_in: signs the owner in to the panel.
signs_in() {
    contains "$(inside '
        ip addr add 192.0.2.10/32 dev lo 2>/dev/null
        rm -f /tmp/panel.jar
        curl -sk -m 60 --resolve localhost:8443:192.0.2.10 -c /tmp/panel.jar -o /dev/null \
            -w "%{http_code} %{redirect_url}" -H "Origin: https://localhost:8443" \
            --data-urlencode name=admin --data-urlencode password=smoke-panel-password-1 \
            https://localhost:8443/login')" "303 https://localhost:8443/"
}
# system_log prints the system log's lines from ocserv, the session hook and
# ocpanel. They are kept in HOST_SMOKE_LOGS (/tmp unless set) after the
# container is gone. A systemd without a folder for its journal forgets it at
# a restart.
kept_log=${HOST_SMOKE_LOGS:-/tmp}/host-smoke-$distro-$mode.log
system_log() {
    case $init in
        systemd) inside 'journalctl -u ocserv -u ocpanel -u ocpanel-ids --no-pager -o short-iso' ;;
        openrc) inside 'cat /var/log/messages' ;;
    esac
}
system_log >"$kept_log" 2>&1
check "the host restarts" "$engine" restart -t 20 "$name"
check "ocserv runs again" within 120 inside 'occtl show status'
check "ocpanel started before it, with its firewall loaded" started_before ocpanel ocserv
check "Suricata's service started before it too" started_before ocpanel-ids ocserv
check "an owner signs in to the panel" within 60 signs_in
if [ "$ipsec" = true ]; then
    check "the IPsec tunnel comes back" tunnel_up 120
fi
if [ "$saves" = true ]; then
    check "sam goes on without another sign-in" within 240 inside 'occtl show users | grep -w sam'
    check "with the same tunnel" client 'ip route show dev tun0 | grep 192.168.99.1'
else
    check "sam's client ends, since this ocserv does not save its sessions" within 240 \
        client '! ip link show tun0 2>/dev/null'
    check "sam connects again" sam_connects
fi
check "NAT and forwarding are on again" within 20 web_replies
check "each packet waits for Suricata again" within 300 page_has "$ids_tab" "Each packet waits for Suricata"
check "sam's computer still gets the web server's page" within 20 web_replies

# Another program empties the kernel's firewall, as the nftables service of
# Debian and Alpine does whenever it loads the host's own rules. ocpanel loads
# its rules again and starts again, and ocserv and its clients go on.
case $firewall in
    nftables)
        empties='nft flush ruleset'
        own_rules='nft list table inet vpn_gateway && nft list table ip vpn_gateway'
        ;;
    iptables)
        empties='for program in iptables ip6tables; do
            for table in filter nat mangle raw; do "$program" -w -t "$table" -F; done
        done'
        own_rules='iptables -w -C FORWARD -j VPN_FORWARD && iptables -w -C INPUT -j VPN_INPUT &&
            iptables -w -t nat -C POSTROUTING -j VPN_NAT'
        ;;
esac
case $init in
    systemd) panel_log='journalctl -u ocpanel --no-pager' ;;
    openrc) panel_log='cat /var/log/messages' ;;
esac
check "another program empties the firewall, with ocpanel's rules" inside "
    $empties
    if { $own_rules; } >/dev/null 2>&1; then exit 1; fi"
check "ocpanel's rules come back" within 20 inside "$own_rules"
check "Suricata's rules come back too" within 20 inside "$ids_rules"
check "the log says why" within 20 inside "$panel_log | grep -F 'another program removed ocpanel'"
check "an owner signs in to the panel again" within 60 signs_in
check "sam's session goes on" inside 'occtl show users | grep -w sam'
check "with NAT" within 20 web_replies
check "sam's computer sends the text" sam_sends
check "Suricata blocks it, and sam's session ends" within 20 client '! ip link show tun0 2>/dev/null'
for container in "$name-client" "$name-web"; do
    "$engine" rm -f "$container" >/dev/null 2>&1 || say "could not remove the container $container"
done

# RADIUS sign-in as the wiki's RADIUS page has a host set it up: radcli's
# configuration and servers file in /etc/radcli, which ocserv.conf's auth and
# acct lines name, and the distribution's FreeRADIUS on the same host, which
# has a password for alex that the password file does not contain. The session hook
# runs for the session, and FreeRADIUS records its start and stop.
# FreeRADIUS is only the test's server, so it starts as a daemon of its own
# where its systemd unit does not start in a container, Fedora's after the
# certificate bootstrap that unit runs first. Debian's unit tries again every
# 5 seconds and takes FreeRADIUS's runtime directory away each time, so it is
# stopped first.
case $distro in
    debian)
        raddb=/etc/freeradius/3.0 radlog=/var/log/freeradius radacct=/var/log/freeradius/radacct
        start_radius='systemctl stop freeradius; freeradius'
        ;;
    fedora)
        raddb=/etc/raddb radlog=/var/log/radius radacct=/var/log/radius/radacct
        start_radius='sh /etc/raddb/certs/bootstrap >/tmp/bootstrap.log 2>&1 ||
            { tail -n 20 /tmp/bootstrap.log; exit 1; }; radiusd'
        ;;
    alpine)
        raddb=/etc/raddb radlog=/var/log/radius radacct=/var/log/radius/radacct
        start_radius='rc-service radiusd restart'
        ;;
esac
case $init in
    systemd) restart_ocserv='systemctl restart ocserv' listening='ss -lun' ;;
    openrc) restart_ocserv='rc-service ocserv restart' listening='netstat -lun' ;;
esac
check "FreeRADIUS responds on this host" inside "
    printf '%s\n' 'client localhost {' '    ipaddr = 127.0.0.1' '    secret = host-smoke-radius' '}' \
        >$raddb/clients.conf || exit 1
    printf '%s\n' 'alex Cleartext-Password := \"radius-word-1\"' '' |
        cat - $raddb/mods-config/files/authorize >/tmp/authorize || exit 1
    cat /tmp/authorize >$raddb/mods-config/files/authorize || exit 1
    $start_radius || exit 1
    for i in \$(seq 1 20); do $listening | grep -q ':1812 ' && exit 0; sleep 1; done
    tail -n 20 $radlog/radius.log
    exit 1"
check "ocserv takes radcli's configuration for sign-in and accounting" inside "
    printf '%s\n' 'authserver 127.0.0.1' 'acctserver 127.0.0.1' 'servers /etc/radcli/servers' \
        'dictionary /etc/radcli/dictionary' 'default_realm' 'radius_timeout 10' 'radius_retries 3' \
        'bindaddr *' >/etc/radcli/radiusclient.conf &&
    printf '%s\n' '127.0.0.1 host-smoke-radius' >/etc/radcli/servers && chmod 600 /etc/radcli/servers &&
    sed -i 's|^auth = .*|auth = \"radius[config=/etc/radcli/radiusclient.conf]\"|' /etc/ocserv/ocserv.conf &&
    printf '%s\n' 'acct = \"radius[config=/etc/radcli/radiusclient.conf]\"' >>/etc/ocserv/ocserv.conf &&
    $restart_ocserv && sleep 2 && occtl show status >/dev/null"
radius=$(inside '
    connects() {
        '"$ocserv_log"' | grep -c "\[session\] *user alex connected from"
    }
    before=$(connects)
    pin=$(openssl x509 -in /etc/ocserv/cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
        openssl dgst -sha256 -binary | openssl base64)
    printf "%s\n" pass-word-12 | timeout 20 openconnect --non-inter --user=alex --passwd-on-stdin \
        --servercert="pin-sha256:$pin" --script=/bin/true --background --pid-file=/tmp/refused.pid \
        https://localhost:4443 >/dev/null 2>&1
    echo "the password file'"'"'s password: $([ -f /tmp/refused.pid ] && echo signed in || echo refused)"
    if [ -f /tmp/refused.pid ]; then kill "$(cat /tmp/refused.pid)"; sleep 3; fi
    printf "%s\n" radius-word-1 | openconnect --non-inter --user=alex --passwd-on-stdin \
        --servercert="pin-sha256:$pin" --script=/bin/true --background --pid-file=/tmp/radius.pid \
        https://localhost:4443 >/tmp/radius.out 2>&1 || tail -n 5 /tmp/radius.out
    sleep 3
    echo "FreeRADIUS'"'"'s password: $([ -f /tmp/radius.pid ] && echo signed in || echo refused)"
    if [ -f /tmp/radius.pid ]; then kill "$(cat /tmp/radius.pid)"; fi
    for i in $(seq 1 20); do
        cat '"$radacct"'/*/detail-* 2>/dev/null | grep -q "Acct-Status-Type = Stop" && break
        sleep 1
    done
    echo "accounting starts: $(cat '"$radacct"'/*/detail-* 2>/dev/null | grep -c "Acct-Status-Type = Start")"
    echo "accounting stops: $(cat '"$radacct"'/*/detail-* 2>/dev/null | grep -c "Acct-Status-Type = Stop")"
    echo "new connect lines: $(($(connects) - before))"')
check "the password file's password no longer signs in" contains "$radius" "the password file's password: refused"
check "alex signs in with the password FreeRADIUS has" contains "$radius" "FreeRADIUS's password: signed in"
check "the session hook runs for the RADIUS session" contains "$radius" "new connect lines: 1"
check "FreeRADIUS records the session's start" contains "$radius" "accounting starts: 1"
check "and its stop" contains "$radius" "accounting stops: 1"

# A Debian 13 host can take the repository's ocserv while ocpanel runs. The
# package restarts ocserv, and ocpanel then writes the two options that
# Debian's ocserv lacks. The repository has no package for Ubuntu.
if [ "$distro-$mode-$ocserv_from" = debian-repository-distribution ] &&
    inside 'grep -qx VERSION_CODENAME=trixie /etc/os-release'; then
    check "the host takes the repository's ocserv while ocpanel runs" take_ocserv
    check "ocpanel then has it save sessions and pass packets in bursts" inside '
        for i in $(seq 1 90); do
            if grep -q "^session-dir = /var/lib/ocpanel/sessions" /etc/ocserv/ocserv.conf &&
                grep -q "^packet-bursts = true" /etc/ocserv/ocserv.conf; then exit 0; fi
            sleep 1
        done
        tail -n 5 /etc/ocserv/ocserv.conf
        exit 1'
    kept=$(goes_on alex radius-word-1 "$ocserv_restart")
    check "a connected client goes on after a restart of that ocserv" contains "$kept" \
        "after the restart: connected"
fi

# Suricata takes no signal while it loads its rules, which it then does when
# ocpanel is removed.
case $init in
    systemd) inside 'systemctl restart ocpanel-ids' ;;
    openrc) inside 'rc-service ocpanel-ids restart' ;;
esac

system_log >>"$kept_log" 2>&1

case $mode in
    binary)
        out=$(inside 'cd /root && sh install.sh --uninstall 2>&1')
        status=$?
        ;;
    repository)
        case $distro in
            debian) remover='DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq ocpanel' ;;
            fedora) remover='dnf -y remove ocpanel' ;;
            alpine) remover='apk del ocpanel' ;;
        esac
        out=$(inside "$remover 2>&1")
        status=$?
        ;;
esac
printf '%s\n' "$out"
check "ocpanel uninstalls" test "$status" -eq 0
conf=$(inside 'cat /etc/ocserv/ocserv.conf')
check "removal puts the admin's connect-script back" contains "$conf" "connect-script = /etc/ocserv/admin-hook"
check "removal takes the directory of saved sessions out of ocserv.conf" lacks "$conf" "session-dir"
check "removal takes packet bursts out of ocserv.conf" lacks "$conf" "packet-bursts"
check "removal takes ocpanel's runtime directory away" inside '[ ! -e /run/ocpanel ]'
check "removal ends Suricata and takes its rules and files away" ids_gone
check "with its directory" inside '[ ! -e /run/ocpanel-ids ]'
if [ "$ipsec" = true ]; then
    check "removal takes the IPsec tunnel's interface away" inside '[ ! -e /sys/class/net/vpnsite1 ]'
    check "and ends the tunnel at the gateway" "$engine" exec "$name-gateway" sh -c '
        for i in $(seq 1 10); do [ -z "$(swanctl --list-sas)" ] && exit 0; sleep 1; done
        swanctl --list-sas
        exit 1'
fi
case $firewall in
    nftables)
        check "removal takes ocpanel's tables out" inside '! nft list table inet vpn_gateway >/dev/null 2>&1'
        ;;
    iptables)
        rules=$(inside 'iptables -w -S')
        check "removal takes ocpanel's chains out" lacks "$rules" "VPN_FORWARD"
        check "removal takes the jumps to them out" lacks "$rules" "-j VPN_BLOCK"
        ;;
esac
if [ "$mode" = repository ] && [ "$distro" = debian ]; then
    check "purging ocpanel removes its settings and data" inside '
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq ocpanel >/dev/null 2>&1 &&
        [ ! -e /etc/ocpanel ] && [ ! -e /var/lib/ocpanel ]'
fi

say "RESULT $([ "$failed" = 0 ] && echo pass || echo fail)"
exit "$failed"
