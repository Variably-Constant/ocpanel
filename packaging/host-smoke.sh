#!/bin/sh
# Installs ocpanel beside ocserv in a container of a Linux distribution that
# boots its own init, and checks the plain-host path end to end: the service
# starts and loads ocpanel's firewall, ocserv runs the session hook, the
# panel responds on its port, the blocklist guards only ocserv's and
# ocpanel's ports, the helper follows ocserv's log, ocserv signs a user in
# through radcli and the distribution's FreeRADIUS, and removing ocpanel
# puts ocserv's scripts back and takes the firewall out. Prints PASS or FAIL
# for each check and exits non-zero when any failed. POSIX sh.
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
# FIREWALL=iptables installs iptables and ipset in place of nftables, so
# setup gives ocpanel its iptables firewall.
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

case $distro in
    debian)
        base=docker.io/library/debian:trixie
        # netbase's /etc/services, which every Debian host has and the image
        # lacks, gives radcli 1.2 the radius ports by name.
        prepare='apt-get update -qq &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
                systemd systemd-sysv ocserv gnutls-bin '"$tools"' curl ca-certificates \
                openconnect openssl iproute2 freeradius netbase >/dev/null'
        init=systemd
        boot=/lib/systemd/systemd
        group=nogroup
        ;;
    fedora)
        base=docker.io/library/fedora:latest
        prepare='dnf -q -y install systemd ocserv gnutls-utils '"$tools"' curl openconnect openssl \
            iproute freeradius >/dev/null'
        init=systemd
        boot=/usr/sbin/init
        group=nobody
        ;;
    alpine)
        if [ "$mode" != repository ]; then
            echo "alpine has no ocserv of its own, so it takes a repository" >&2
            exit 1
        fi
        base=docker.io/library/alpine:3.24
        prepare='apk add -q openrc openrc-init busybox-openrc '"$tools"' curl gnutls-utils \
            openconnect openssl freeradius &&
            printf "%s\n" "rc_sys=\"docker\"" >>/etc/rc.conf && rc-update add syslog boot'
        init=openrc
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
    "$engine" rm -f "$name" "$name-build" >/dev/null 2>&1 || say "could not remove the containers $name"
    "$engine" rmi -f "$image" >/dev/null 2>&1 || say "could not remove the image $image"
}
trap cleanup EXIT

say "building a $distro image with $init, $tools and certtool"
"$engine" run --name "$name-build" "$base" sh -c "$prepare" || exit 1
"$engine" commit "$name-build" "$image" >/dev/null || exit 1
"$engine" rm -f "$name-build" >/dev/null || exit 1
say "booting it"
case $init in
    systemd)
        "$engine" run -d --name "$name" --systemd=always --cap-add NET_ADMIN --cap-add NET_RAW \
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
        "$engine" run -d --name "$name" --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
            "$image" /sbin/openrc-init >/dev/null || exit 1
        check "OpenRC boots and runs the system log" inside '
            for i in $(seq 1 30); do
                rc-service syslog status >/dev/null 2>&1 && exit 0
                sleep 1
            done
            rc-status --all
            exit 1'
        ;;
esac

case $mode in
    binary)
        "$engine" cp "$source" "$name:/root/ocpanel" || exit 1
        for file in install.sh session-hook ocpanel.service ocpanel.openrc ocpanel-failover.service \
            ocpanel-failover.openrc; do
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
# with one user, and a connect-script of the admin's own.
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
        "socket-file = /run/ocserv-socket" "server-cert = /etc/ocserv/cert.pem" \
        "server-key = /etc/ocserv/key.pem" "use-occtl = true" "pid-file = /run/ocserv.pid" \
        "device = vpns" "ipv4-network = 192.168.99.0/24" "dns = 192.168.99.1" "route = default" \
        "connect-script = /etc/ocserv/admin-hook" "disconnect-script = /etc/ocserv/admin-hook" \
        >/etc/ocserv/ocserv.conf'
case $init in
    systemd) check "ocserv starts" inside 'systemctl restart ocserv && sleep 2 && occtl show status' ;;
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
        out=$(inside "$installer 2>&1 && ocpanel setup --hostname localhost $networks 2>&1")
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

env=$(inside 'cat /etc/ocpanel/ocpanel.env')
check "the env file takes the password file from the auth line" contains "$env" "PASSWD_FILE='/etc/ocserv/ocpasswd'"
check "the env file keeps the admin's connect-script" contains "$env" "OCPANEL_CONNECT_SCRIPT='/etc/ocserv/admin-hook'"
check "the env file names the firewall" contains "$env" "PANEL_FIREWALL='$firewall'"
check "the env file takes the networks --allow names" contains "$env" "PANEL_ALLOWED_NETWORKS='192.0.2.0/24'"
check "the env file takes the networks --lan names" contains "$env" "PANEL_LAN_NETWORKS='192.0.2.0/24'"
profile=$(inside 'set -a; . /etc/ocpanel/ocpanel.env; set +a
    BACKUP_SERVERS=backup.example.com ocpanel anyconnect-profile /tmp/profile.xml && cat /tmp/profile.xml')
check "the AnyConnect profile names this host as the server" contains "$profile" "<HostAddress>localhost"
conf=$(inside 'cat /etc/ocserv/ocserv.conf')
check "ocserv.conf runs the session hook" contains "$conf" "connect-script = $hook"
check "ocserv.conf keeps its other lines" contains "$conf" "dns = 192.168.99.1"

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
check "the panel negotiates the hybrid post-quantum key exchange" contains "$handshake" \
    "Negotiated TLS1.3 group: X25519MLKEM768"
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
check "the client CA signed its revocation list" contains "$ca" "CN=VPN client CA"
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
case $firewall in
    nftables) countries='nft list table inet vpn_countries' ;;
    iptables) countries='iptables -w -S VPN_COUNTRIES' ;;
esac
check "a country rule loads from the downloaded copy at start" inside '
    printf "COUNTRY_RULE=block\nCOUNTRIES=KP\n" >>/etc/ocpanel/ocpanel.env &&
    '"$restart"' >/dev/null 2>&1 &&
    '"$countries"' >/dev/null'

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

# A password set in the panel reaches the password file as SHA-512-crypt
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
# Each of those lines reaches the system log once, where the helper counts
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
check "the session hook's connect line reaches the system log once" contains "$session" "connect lines: 1"
check "its disconnect line reaches the system log once" contains "$session" "disconnect lines: 1"
check "ocserv's line for a wrong password reaches the system log once" contains "$session" "failed sign-in lines: 1"

# RADIUS sign-in as the wiki's RADIUS page has a host set it up: radcli's
# configuration and servers file in /etc/radcli, which ocserv.conf's auth and
# acct lines name, and the distribution's FreeRADIUS on the same host, which
# knows alex by a password the password file does not contain. The session hook
# runs for the session, and FreeRADIUS records its start and stop.
# FreeRADIUS is only the test's server, so it starts as a daemon of its own
# where its systemd unit does not start in a container, Fedora's after the
# certificate bootstrap that unit runs first.
case $distro in
    debian)
        raddb=/etc/freeradius/3.0 radlog=/var/log/freeradius radacct=/var/log/freeradius/radacct
        start_radius='freeradius'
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
    echo "connect lines: $('"$ocserv_log"' | grep -c "\[session\] *user alex connected from")"')
check "the password file's password no longer signs in" contains "$radius" "the password file's password: refused"
check "alex signs in with the password FreeRADIUS has" contains "$radius" "FreeRADIUS's password: signed in"
check "the session hook runs for the RADIUS session" contains "$radius" "connect lines: 2"
check "FreeRADIUS records the session's start" contains "$radius" "accounting starts: 1"
check "and its stop" contains "$radius" "accounting stops: 1"

# The system log's lines from ocserv, the session hook and ocpanel, kept in
# HOST_SMOKE_LOGS (/tmp unless set) after the container is gone.
case $init in
    systemd) inside 'journalctl -u ocserv -u ocpanel --no-pager -o short-iso' ;;
    openrc) inside 'cat /var/log/messages' ;;
esac >"${HOST_SMOKE_LOGS:-/tmp}/host-smoke-$distro-$mode.log" 2>&1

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
