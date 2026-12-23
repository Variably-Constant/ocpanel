#!/bin/sh
# Installs ocpanel beside the ocserv on this host, from the files next to
# this script: the ocpanel binary, the session hook and the service files.
# It writes /etc/ocpanel/ocpanel.env from ocserv.conf, starts ocpanel's
# service under systemd or OpenRC, and makes the session hook ocserv's
# connect-script and disconnect-script; the hook hands each session on to
# the script ocserv.conf named before. --uninstall puts those scripts back
# and removes ocpanel, keeping its settings and data unless --purge. An
# existing /etc/ocpanel/ocpanel.env is kept, so running this again upgrades.
#
# --packaged is ocpanel's .deb, .rpm and .apk, which put the binary in
# /usr/bin, the session hook and this script in /usr/libexec/ocpanel and the
# service in place: `ocpanel setup` runs this with it, which copies nothing,
# and the package's removal runs --packaged --uninstall, which puts ocserv's
# scripts back, stops ocpanel and leaves the package's files to the package
# manager, and does nothing when setup never ran. Stays POSIX sh.
set -eu

usage='Usage: install.sh [--packaged] [--hostname <name>] [--port <port>]
                  [--allow <networks>] [--lan <networks>]
                  [--config <ocserv.conf>] [--service <ocserv service>]
       install.sh [--packaged] --uninstall [--purge]

--allow names the networks that may reach the panel besides loopback and
VPN clients, and --lan those where a password alone signs in, each a
comma-separated list such as 192.168.1.0/24,fd00::/64.'

bin=/usr/local/bin/ocpanel
libexec=/usr/local/libexec/ocpanel
hook=$libexec/session-hook
env_dir=/etc/ocpanel
env_file=$env_dir/ocpanel.env
data_dir=/var/lib/ocpanel
here=$(cd "$(dirname "$0")" && pwd)

name=""
port=8443
allow=""
lan=""
conf=/etc/ocserv/ocserv.conf
service=ocserv
action=install
purge=false
packaged=false

say() {
    printf 'ocpanel: %s\n' "$*"
}

die() {
    printf 'ocpanel: %s\n' "$*" >&2
    exit 1
}

while [ $# -gt 0 ]; do
    case $1 in
        --hostname | --port | --allow | --lan | --config | --service)
            [ $# -ge 2 ] || die "$1 needs a value; see --help"
            case $1 in
                --hostname) name=$2 ;;
                --port) port=$2 ;;
                --allow) allow=$2 ;;
                --lan) lan=$2 ;;
                --config) conf=$2 ;;
                --service) service=$2 ;;
            esac
            shift 2
            ;;
        --uninstall)
            action=uninstall
            shift
            ;;
        --purge)
            purge=true
            shift
            ;;
        --packaged)
            packaged=true
            shift
            ;;
        -h | --help)
            printf '%s\n' "$usage"
            exit 0
            ;;
        *)
            die "$1 is not an option; see --help"
            ;;
    esac
done

if [ "$packaged" = true ]; then
    bin=/usr/bin/ocpanel
    libexec=/usr/libexec/ocpanel
    hook=$libexec/session-hook
fi

[ "$(id -u)" = 0 ] || die "run this as root"
if [ -d /run/systemd/system ]; then
    init=systemd
elif command -v openrc-run >/dev/null 2>&1; then
    init=openrc
elif [ "$packaged" = true ] && [ "$action" = uninstall ]; then
    # A package removed where no init system runs, as in an image build.
    init=none
else
    die "neither systemd nor OpenRC runs this host"
fi

# Prints each value ocserv.conf's global options give the option $1.
option() {
    "$tool" ocserv-option "$conf" "$1"
}

# Prints the value the option $1 of ocserv.conf's plain password method
# names, as in plain[passwd=/etc/ocserv/ocpasswd,otp=/etc/ocserv/users.oath].
plain_option() {
    option auth | while IFS= read -r method; do
        case $method in
            'plain['*']')
                inner=${method#"plain["}
                inner=${inner%"]"}
                set -f
                saved_ifs=$IFS
                IFS=,
                for part in $inner; do
                    case $part in
                        "$1="*) printf '%s\n' "${part#*=}" ;;
                    esac
                done
                IFS=$saved_ifs
                set +f
                ;;
        esac
    done
}

# Prints the script ocserv.conf names for the option $1, unless it is
# ocpanel's own hook.
chained() {
    script=$(option "$1" | tail -n 1)
    if [ "$script" != "$hook" ]; then
        printf '%s\n' "$script"
    fi
}

# Prints the variable $1 with the value $2, quoted as sh and systemd read it.
env_line() {
    case $2 in
        *"'"* | *'
'*)
            die "the value of $1, $2, cannot be written to $env_file"
            ;;
    esac
    printf "%s='%s'\n" "$1" "$2"
}

# Creates the account the web process runs as, when it does not exist.
make_account() {
    if id ocpanel >/dev/null 2>&1; then
        return 0
    fi
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin ocpanel
    else
        addgroup -S ocpanel
        adduser -S -D -H -h /var/empty -s /sbin/nologin -G ocpanel -g ocpanel ocpanel
    fi
}

# Writes /etc/ocpanel/ocpanel.env from ocserv.conf and this script's options.
write_env() {
    if command -v nft >/dev/null 2>&1; then
        firewall=nftables
    elif command -v iptables >/dev/null 2>&1; then
        firewall=iptables
    else
        die "neither nft nor iptables is installed; ocpanel needs one for its firewall"
    fi
    if [ -z "$name" ]; then
        name=$(hostname -f 2>/dev/null || hostname)
    fi
    passwd=$(plain_option passwd | tail -n 1)
    otp=$(plain_option otp | tail -n 1)
    listen=$(option tcp-port | tail -n 1)
    connect=$(chained connect-script)
    disconnect=$(chained disconnect-script)
    if ! source_check=$(PANEL_HOST=true PANEL_FIREWALL=$firewall "$tool" host-firewall --probe); then
        source_check=false
    fi
    if [ "$source_check" != true ]; then
        say "this kernel cannot check where tunnel traffic comes from, so a VPN client could send as another and no site-to-site rule opens anything"
    fi
    install -d -m 0700 "$env_dir"
    {
        printf '%s\n' "# ocpanel's settings on this host, written by install.sh from $conf."
        printf '%s\n' "# Restart ocpanel after a change; the session hook reads them at each session."
        env_line PANEL_HOST true
        env_line PANEL_HOSTNAME "$name"
        env_line PANEL_PORT "$port"
        if [ -n "$allow" ]; then
            env_line PANEL_ALLOWED_NETWORKS "$allow"
        fi
        if [ -n "$lan" ]; then
            env_line PANEL_LAN_NETWORKS "$lan"
        fi
        env_line CONFIG_DIR "$data_dir"
        env_line RUNTIME_DIR /run/ocpanel
        env_line PANEL_RUNTIME_DIR /run/ocpanel
        env_line PANEL_EVENTS_DIR /run/ocpanel/events
        env_line OCSERV_CONFIG "$conf"
        if [ -n "$passwd" ]; then
            env_line PASSWD_FILE "$passwd"
        fi
        if [ -n "$otp" ]; then
            env_line OTP_FILE "$otp"
        fi
        if [ -n "$listen" ]; then
            env_line LISTEN_PORT "$listen"
        fi
        env_line PANEL_FIREWALL "$firewall"
        env_line PANEL_SOURCE_CHECK "$source_check"
        env_line PANEL_OCSERV_SERVICE "$service"
        env_line OCPANEL_BIN "$bin"
        env_line OCPANEL_SESSION_HOOK "$hook"
        env_line OCPANEL_CONNECT_SCRIPT "$connect"
        env_line OCPANEL_DISCONNECT_SCRIPT "$disconnect"
    } >"$env_file.new"
    chmod 0600 "$env_file.new"
    mv "$env_file.new" "$env_file"
    say "wrote $env_file"
}

# Whether the env file turns failover on, so ocpanel-failover runs before
# ocserv.
failover_on() {
    grep -q -E "^FAILOVER_ENABLED='?true'?$" "$env_file"
}

# Installs ocpanel's service and its failover start, with the binary's path
# in them, unless the package already has, then enables and starts the
# service, and with failover on, the failover start first.
start_service() {
    case $init in
        systemd)
            if [ "$packaged" != true ]; then
                for unit in ocpanel ocpanel-failover; do
                    sed "s|/usr/bin/ocpanel|$bin|g" "$here/$unit.service" >"/etc/systemd/system/$unit.service"
                    chmod 0644 "/etc/systemd/system/$unit.service"
                done
            fi
            systemctl daemon-reload
            # ocserv restarts after the failover start, so it runs with every
            # setting that wrote, those a reload leaves for a restart too.
            if failover_on; then
                systemctl enable ocpanel-failover.service
                systemctl restart ocpanel-failover.service
                systemctl restart "$service"
            fi
            systemctl enable ocpanel.service
            systemctl restart ocpanel.service
            ;;
        openrc)
            if [ "$packaged" != true ]; then
                sed "s|/usr/bin/ocpanel|$bin|g" "$here/ocpanel.openrc" >/etc/init.d/ocpanel
                sed "s|/usr/bin/ocpanel|$bin|g" "$here/ocpanel-failover.openrc" >/etc/init.d/ocpanel-failover
                chmod 0755 /etc/init.d/ocpanel /etc/init.d/ocpanel-failover
            fi
            if failover_on; then
                rc-update add ocpanel-failover default
                rc-service ocpanel-failover restart
                rc-service "$service" restart
            fi
            rc-update add ocpanel default
            rc-service ocpanel restart
            ;;
    esac
}

# Has ocserv reload its configuration, which applies the session scripts and
# keeps every session.
reload_ocserv() {
    if ! occtl reload >/dev/null 2>&1; then
        say "ocserv did not reload; run occtl reload for it to $1"
    fi
}

# Whether the env file contains a witness's role, which belongs on a host
# without ocserv, in the ocpanel-witness package's settings.
witness_on() {
    [ -f "$env_file" ] && grep -q -E "^FAILOVER_ROLE='?witness'?$" "$env_file"
}

install_ocpanel() {
    if [ "$packaged" = true ]; then
        for file in "$bin" "$hook"; do
            [ -x "$file" ] || die "$file is missing; reinstall ocpanel's package"
        done
    else
        for file in ocpanel session-hook ocpanel.service ocpanel.openrc ocpanel-failover.service \
            ocpanel-failover.openrc; do
            [ -f "$here/$file" ] || die "$here/$file is missing; run this from ocpanel's release archive"
        done
    fi
    if witness_on; then
        die "FAILOVER_ROLE=witness in $env_file is a witness's setting; a witness runs on a host without ocserv, from the ocpanel-witness package, with its settings in $env_dir/witness.env"
    fi
    [ -f "$conf" ] || die "$conf does not exist; name ocserv's configuration with --config"
    command -v occtl >/dev/null 2>&1 || die "occtl is not installed; ocpanel reads ocserv's sessions with it"
    command -v certtool >/dev/null 2>&1 ||
        say "certtool is not installed, so the panel cannot issue VPN users' certificates; install gnutls-bin, or gnutls-utils on Fedora and Alpine"
    case $init in
        systemd)
            systemctl cat "$service.service" >/dev/null 2>&1 ||
                die "systemd has no unit $service.service; name ocserv's with --service"
            ;;
        openrc)
            [ -x "/etc/init.d/$service" ] || die "OpenRC has no service $service; name ocserv's with --service"
            ;;
    esac
    make_account
    if [ "$packaged" != true ]; then
        install -d -m 0755 "$(dirname "$bin")" "$libexec"
        install -m 0755 "$here/ocpanel" "$bin"
        install -m 0755 "$here/session-hook" "$hook"
    fi
    tool=$bin
    if [ -f "$env_file" ]; then
        say "keeping $env_file"
        if [ -n "$name$allow$lan" ] || [ "$port" != 8443 ]; then
            say "--hostname, --port, --allow and --lan apply only to a new $env_file; change PANEL_HOSTNAME, PANEL_PORT, PANEL_ALLOWED_NETWORKS or PANEL_LAN_NETWORKS in it and restart ocpanel"
        fi
    else
        write_env
    fi
    (
        set -a
        # shellcheck source=/dev/null # the env file setup wrote
        . "$env_file"
        set +a
        "$bin" check-config
    ) || die "ocpanel refuses the settings in $env_file; correct them and run this again"
    start_service
    if [ ! -f "$conf.before-ocpanel" ]; then
        cp -p "$conf" "$conf.before-ocpanel"
    fi
    "$bin" set-ocserv-option "$conf" connect-script "$hook"
    "$bin" set-ocserv-option "$conf" disconnect-script "$hook"
    case $(option use-occtl | tail -n 1) in
        true | yes) ;;
        *)
            "$bin" set-ocserv-option "$conf" use-occtl true
            say "set use-occtl = true in $conf; ocpanel sees ocserv's sessions after ocserv restarts, which ends them"
            ;;
    esac
    reload_ocserv "run ocpanel's session hook"
    address=$(
        # shellcheck source=/dev/null # the env file setup wrote
        . "$env_file"
        printf 'https://%s:%s' "$PANEL_HOSTNAME" "${PANEL_PORT:-8443}"
    )
    say "installed; the panel is reachable at $address once this host's firewall lets its port in"
    case $init in
        systemd) say "the first admin's one-time password: journalctl -u ocpanel | grep 'one-time password'" ;;
        openrc) say "the first admin's one-time password: grep 'one-time password' /var/log/messages" ;;
    esac
}

# Gives the option $1 back the script ocpanel's hook handed on to, $2, or
# removes it when there was none.
put_back() {
    if [ -n "$2" ]; then
        "$bin" set-ocserv-option "$conf" "$1" "$2"
    else
        "$bin" set-ocserv-option "$conf" "$1"
    fi
}

uninstall_ocpanel() {
    if [ ! -f "$env_file" ]; then
        if [ "$packaged" = true ]; then
            say "ocpanel setup never ran, so ocserv.conf has nothing of ocpanel's to put back"
            return 0
        fi
        die "$env_file does not exist; ocpanel is not installed here"
    fi
    connect=$(
        # shellcheck source=/dev/null # the env file setup wrote
        . "$env_file"
        printf '%s' "${OCPANEL_CONNECT_SCRIPT:-}"
    )
    disconnect=$(
        # shellcheck source=/dev/null # the env file setup wrote
        . "$env_file"
        printf '%s' "${OCPANEL_DISCONNECT_SCRIPT:-}"
    )
    conf=$(
        # shellcheck source=/dev/null # the env file setup wrote
        . "$env_file"
        printf '%s' "$OCSERV_CONFIG"
    )
    tool=$bin
    if [ -f "$conf" ]; then
        put_back connect-script "$connect"
        put_back disconnect-script "$disconnect"
        reload_ocserv "stop running ocpanel's session hook"
    else
        say "$conf is gone, so there are no scripts to put back in it"
    fi
    case $init in
        systemd)
            if [ "$packaged" = true ]; then
                systemctl disable --now ocpanel.service ocpanel-failover.service
            else
                for unit in ocpanel ocpanel-failover; do
                    if [ -f "/etc/systemd/system/$unit.service" ]; then
                        systemctl disable --now "$unit.service"
                        rm -f "/etc/systemd/system/$unit.service"
                    fi
                done
                systemctl daemon-reload
            fi
            ;;
        openrc)
            if [ -f /etc/init.d/ocpanel ]; then
                if rc-service ocpanel status >/dev/null 2>&1; then
                    rc-service ocpanel stop
                fi
                rc-update del ocpanel default
                if [ "$packaged" != true ]; then
                    rm -f /etc/init.d/ocpanel
                fi
            fi
            if [ -f /etc/init.d/ocpanel-failover ]; then
                if rc-service ocpanel-failover status >/dev/null 2>&1; then
                    rc-service ocpanel-failover stop
                fi
                if rc-update show default | grep -q -w ocpanel-failover; then
                    rc-update del ocpanel-failover default
                fi
                if [ "$packaged" != true ]; then
                    rm -f /etc/init.d/ocpanel-failover
                fi
            fi
            ;;
    esac
    if ! (
        set -a
        # shellcheck source=/dev/null # the env file setup wrote
        . "$env_file"
        set +a
        "$bin" host-firewall --remove
    ); then
        say "ocpanel's firewall could not be taken out; its tables or chains are named vpn_gateway, VPN_* and vpn_countries"
    fi
    if [ "$packaged" != true ]; then
        rm -f "$bin" "$hook"
        rmdir "$libexec"
    fi
    if [ "$purge" = true ]; then
        rm -rf "$data_dir"
        rm -f "$env_file"
        # The ocpanel-witness package's witness.env stays beside it.
        if [ -z "$(ls -A "$env_dir")" ]; then
            rmdir "$env_dir"
        fi
        say "removed ocpanel, its settings and its data"
    else
        say "removed ocpanel; its settings stay in $env_dir and its data in $data_dir"
    fi
}

case $action in
    install) install_ocpanel ;;
    uninstall) uninstall_ocpanel ;;
esac
