<p align="center">
  <img src="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/assets/logo.svg" alt="ocpanel logo" width="128"/>
</p>

<h1 align="center">ocpanel</h1>

<p align="center">
A web admin panel and user portal for an OpenConnect VPN server.
</p>

<p align="center">
<a href="https://ocpanel.app"><b>Website</b></a> | <a href="https://docs.ocpanel.app/">Documentation</a> | <a href="https://docs.ocpanel.app/docs/tutorials/getting-started/">Getting started</a> | <a href="https://github.com/Variably-Constant/ocpanel/blob/main/CHANGELOG.md">Changelog</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/wiki/static/images/readme/dashboard-dark.png">
  <img src="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/wiki/static/images/readme/dashboard.png" alt="The admin panel's dashboard: the VPN server's state, the connected sessions and the traffic over the last day, beside the menu of pages" width="900">
</picture>

## Features

<details open>
<summary><b>What you get</b></summary>

- [VPN users and groups](https://docs.ocpanel.app/docs/how-to/manage-users/) with routes, limits and [data allowances](https://docs.ocpanel.app/docs/how-to/set-data-allowances-and-last-days/), [onboarded by email](https://docs.ocpanel.app/docs/how-to/onboard-users-by-email/) or [provisioned from a directory](https://docs.ocpanel.app/docs/how-to/provision-users-from-a-directory/) such as Microsoft Entra ID, Okta or Google Workspace.
- Admins who are owners, operators or viewers, with [a passkey or an authenticator app](https://docs.ocpanel.app/docs/how-to/add-two-factor-login/) as their second factor, or who sign in through [an identity provider](https://docs.ocpanel.app/docs/how-to/sign-in-to-the-panel-with-an-identity-provider/) such as Microsoft Entra ID or Google Workspace, with their password at [an LDAP directory](https://docs.ocpanel.app/docs/how-to/sign-in-with-an-ldap-directory/) such as Active Directory, or through [Cloudflare Access](https://docs.ocpanel.app/docs/how-to/put-the-panel-behind-cloudflare-access/) in front of the panel, any of which can [sign VPN users in to the portal](https://docs.ocpanel.app/docs/how-to/sign-in-to-the-portal-with-an-identity-provider/) too.
- A user portal that opens [web apps](https://docs.ocpanel.app/docs/how-to/publish-web-apps-through-the-portal/), [SSH](https://docs.ocpanel.app/docs/how-to/open-ssh-terminals-through-the-portal/), [VNC](https://docs.ocpanel.app/docs/how-to/open-vnc-desktops-through-the-portal/), [RDP](https://docs.ocpanel.app/docs/how-to/open-rdp-desktops-through-the-portal/), [Windows](https://docs.ocpanel.app/docs/how-to/open-windows-apps-through-the-portal/) and [Linux](https://docs.ocpanel.app/docs/how-to/open-linux-apps-through-the-portal/) apps in the browser, without the VPN.
- [Single sign-on](https://docs.ocpanel.app/docs/how-to/sign-in-to-apps-with-the-portal/): the portal is an OpenID Connect provider for apps such as Grafana and Gitea.
- An ordered [firewall policy](https://docs.ocpanel.app/docs/how-to/control-what-vpn-clients-reach/), [CrowdSec](https://docs.ocpanel.app/docs/how-to/block-attackers-with-crowdsec/), [country rules](https://docs.ocpanel.app/docs/how-to/block-countries/) and [sites connected through the VPN](https://docs.ocpanel.app/docs/how-to/connect-sites-through-the-vpn/).
- [Location checks](https://docs.ocpanel.app/docs/how-to/check-where-sign-ins-come-from/) on every sign-in, live events, [Prometheus metrics](https://docs.ocpanel.app/docs/how-to/read-the-metrics-with-prometheus/) with a [Grafana dashboard](https://docs.ocpanel.app/docs/how-to/chart-the-metrics-in-grafana/), [alerts and events](https://docs.ocpanel.app/docs/how-to/get-alerts/) by ntfy, Gotify, Pushover, Telegram, Microsoft Teams, Matrix, a signed webhook or email, and the audit log and VPN events [streamed to a SIEM](https://docs.ocpanel.app/docs/how-to/stream-logs-to-a-siem/) over syslog, Splunk, Datadog or JSON.
- [Failover](https://docs.ocpanel.app/docs/how-to/set-up-failover/) to a second server, [upgrades without downtime](https://docs.ocpanel.app/docs/how-to/upgrade-without-downtime/), and a [dynamic DNS name](https://docs.ocpanel.app/docs/how-to/use-a-dynamic-dns-name/) kept on the server's addresses at Cloudflare or DuckDNS.
- [Encrypted backups](https://docs.ocpanel.app/docs/how-to/back-up-and-restore-the-server/), and an audit log of every sign-in, refusal and change.
- A [REST API](https://docs.ocpanel.app/docs/how-to/use-the-rest-api/) for VPN users, groups, firewall rules, sessions, bans and blocks, with personal and service tokens, an OpenAPI description and a built-in explorer.
- A Keys and certificates page that grades every key and [moves VPN users to post-quantum keys](https://docs.ocpanel.app/docs/how-to/move-to-post-quantum-keys/), with ocserv and OpenConnect packages that have ML-KEM key exchange and ML-DSA keys.
- Signed packages for Debian, Ubuntu, Fedora, RHEL and Alpine; every change checked against the RustSec advisories, newly locked crates at least 14 days old, and no unsafe code.

</details>

## Quick start

ocpanel runs beside a configured ocserv on a Linux host with systemd or OpenRC. Add the package repository, install ocpanel and set it up. On Debian or Ubuntu:

```bash
curl -fsSL https://packages.ocpanel.app/keys/packages.ocpanel.app.gpg \
  | sudo tee /usr/share/keyrings/ocpanel.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel.list
sudo apt update && sudo apt install ocpanel
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

On Debian 13, the repository's `trixie` suite also has ocserv, built with a GnuTLS of its own that has ML-KEM key exchange and ML-DSA keys; apt prefers it to Debian's ocserv by its version:

```bash
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt trixie main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel-ocserv.list
sudo apt update && sudo apt install ocserv
```

<details>
<summary>Fedora and RHEL</summary>

```bash
sudo tee /etc/yum.repos.d/ocpanel.repo >/dev/null <<'EOF'
[ocpanel]
name=ocpanel
baseurl=https://packages.ocpanel.app/rpm
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://packages.ocpanel.app/keys/packages.ocpanel.app.asc
EOF
sudo dnf install ocpanel
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

On RHEL and its rebuilds, ocserv comes from EPEL.

</details>

<details>
<summary>Alpine</summary>

The repository has ocserv for Alpine too, and `ocserv-oidc` with single sign-on. It installs upstream's sample configuration as `/etc/ocserv/ocserv.conf`, to edit before setting ocpanel up.

```sh
wget -qO /etc/apk/keys/packages.ocpanel.app.rsa.pub \
  https://packages.ocpanel.app/keys/packages.ocpanel.app.rsa.pub
echo "https://packages.ocpanel.app/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >>/etc/apk/repositories
apk add ocpanel
ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

</details>

On Docker, the [docker-openconnect](https://github.com/MarkusMcNugen/docker-openconnect) image runs ocserv with ocpanel built in.

`ocpanel setup` writes `/etc/ocpanel/ocpanel.env` from ocserv.conf, makes ocpanel's session hook ocserv's connect-script and disconnect-script, which hands each session on to the scripts ocserv.conf named before, and starts ocpanel. `--allow` names the networks that may reach the panel besides VPN clients, and `--lan` those where a password alone signs in; without `--allow`, only the host itself and VPN clients reach it. setup prints the panel's address, and ocpanel's log shows the first admin's one-time password. `ocpanel setup --uninstall` undoes it, as removing the package does. Each release also has a static binary for each architecture with `install.sh`, for a host without these package managers.

## Building and testing

```bash
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
cargo run -- dev-server 8090
```

The last runs a development server with sample data at `http://localhost:8090/`, in debug builds only. The root helper and the web process run only on Linux; elsewhere the tests and the development server run.

## Releases

Pushing a tag `vX.Y.Z` that matches `Cargo.toml` publishes a release with the version's [CHANGELOG](CHANGELOG.md) entry as its notes: the source archive, which leaves the wiki out, and its SHA-256; for x86_64, aarch64 and armv7, a static binary with `install.sh` in one archive and a `.deb`, `.rpm` and `.apk`; and `SHA256SUMS` with its OpenPGP signature. The same packages then go into the signed apt, dnf and apk repositories at packages.ocpanel.app, beside the Alpine packages of ocserv that `ocserv/` builds. A locked crates.io release is at least 14 days old unless `crate-age-exceptions.toml` lists it as the fix for an advisory or a release that fix requires, as a release of one of the author's own crates, or as a release one of those requires. A version's commit goes to main first, and its tag only once CI, which builds and packages each architecture with the release's own scripts, has passed on that commit.

## Repository layout

| Path | Role |
|---|---|
| `src/` | The root helper, the web process, the failover service, and the commands run at start and from ocserv's hooks |
| `templates/`, `assets/` | The pages, styles, scripts, logo, flags and fonts, compiled into the binary |
| `data/eff_large_wordlist.txt` | The word list for generated passphrases |
| `packaging/` | The plain-host installer, the systemd unit, the OpenRC service, ocserv's session hook, their tests, and the package site's index scripts |
| `ocserv/` | The ocserv package: its Alpine recipe and OpenRC service, its Debian packaging, the patches ocpanel applies to ocserv, the key upstream releases are signed with, and the scripts CI builds and checks it with |
| `scripts/check-crate-age.py` | The check that locked crates.io releases are at least 14 days old |
| `deny.toml`, `crate-age-exceptions.toml` | cargo-deny's policy and the age check's exceptions |
| `wiki/` | The documentation site |
| `.github/workflows/` | CI and releases |
| `CHANGELOG.md` | What changed in each version |

## License

GPL-3.0-only.
