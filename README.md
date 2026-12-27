<p align="center">
  <img src="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/assets/logo.svg" alt="ocpanel logo" width="128"/>
</p>

<h1 align="center">ocpanel</h1>

<p align="center">
A web admin panel and user portal for an OpenConnect VPN server.
</p>

<p align="center">
<a href="https://ocpanel.app"><b>Website</b></a> | <a href="https://docs.ocpanel.app/">Documentation</a> | <a href="https://docs.ocpanel.app/docs/get-started/">Get started</a> | <a href="https://github.com/Variably-Constant/ocpanel/blob/main/CHANGELOG.md">Changelog</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/wiki/static/images/readme/dashboard-dark.png">
  <img src="https://raw.githubusercontent.com/Variably-Constant/ocpanel/main/wiki/static/images/readme/dashboard.png" alt="The dashboard of the admin panel with the state of the VPN server, the connected sessions, the traffic of the last day, and the menu with all pages" width="900">
</picture>

## Features

<details open>
<summary><b>What you get</b></summary>

- Give each [VPN user or group](https://docs.ocpanel.app/docs/users-and-groups/manage-users/) its own networks, limits and [data allowance](https://docs.ocpanel.app/docs/users-and-groups/set-data-allowances-and-last-days/). [Invite users by email](https://docs.ocpanel.app/docs/users-and-groups/onboard-users-by-email/), or let [a directory](https://docs.ocpanel.app/docs/users-and-groups/provision-users-from-a-directory/) such as Microsoft Entra ID, Okta or Google Workspace add them.
- Give [each admin](https://docs.ocpanel.app/docs/server/add-admins/) the role owner, operator or viewer. Admins sign in with a [second factor](https://docs.ocpanel.app/docs/sign-in/add-two-factor-login/), their [company account](https://docs.ocpanel.app/docs/sign-in/sign-in-to-the-panel-with-an-identity-provider/), or their password from an [LDAP directory](https://docs.ocpanel.app/docs/sign-in/sign-in-with-an-ldap-directory/).
- Let users open [websites, terminals, desktops and files](https://docs.ocpanel.app/docs/apps/) of your network in the browser, without a VPN client.
- Let users [sign in to apps](https://docs.ocpanel.app/docs/apps/sign-in-to-apps-with-the-portal/) such as Grafana and Gitea with their VPN account.
- Decide with [firewall rules](https://docs.ocpanel.app/docs/network-and-firewall/control-what-vpn-clients-reach/) which computers a user can connect to. Connect other networks through [a router](https://docs.ocpanel.app/docs/network-and-firewall/connect-sites-through-the-vpn/) or [an IPsec tunnel](https://docs.ocpanel.app/docs/network-and-firewall/connect-a-gateway-with-ipsec/).
- Stop attackers with bans, [lockdowns](https://docs.ocpanel.app/docs/protection/stop-password-attacks/), [location checks](https://docs.ocpanel.app/docs/protection/check-where-sign-ins-come-from/), [country rules](https://docs.ocpanel.app/docs/protection/block-countries/) and [CrowdSec](https://docs.ocpanel.app/docs/protection/block-attackers-with-crowdsec/). [Suricata](https://docs.ocpanel.app/docs/protection/detect-intrusions-with-suricata/) checks what the VPN users send and receive, and can end the session of a user whose computer attacks others.
- See every connection live, and get [alerts](https://docs.ocpanel.app/docs/monitoring/get-alerts/) by email or chat. Send the numbers to [Prometheus](https://docs.ocpanel.app/docs/monitoring/read-the-metrics-with-prometheus/) and all events to [your own log system](https://docs.ocpanel.app/docs/monitoring/stream-logs-to-a-siem/).
- Let a [second server](https://docs.ocpanel.app/docs/several-servers/set-up-failover/) take over when the first one fails. Manage [several servers in one panel](https://docs.ocpanel.app/docs/several-servers/manage-several-servers/).
- Save the whole server in an [encrypted backup](https://docs.ocpanel.app/docs/server/back-up-and-restore-the-server/), and see in the [audit log](https://docs.ocpanel.app/docs/monitoring/read-the-audit-log/) who changed what. Your own programs can use the [REST API](https://docs.ocpanel.app/docs/automation/use-the-rest-api/).
- Find out which keys of your server a quantum computer could break, and [replace them](https://docs.ocpanel.app/docs/protection/move-to-post-quantum-keys/). In [FIPS mode](https://docs.ocpanel.app/docs/server/turn-on-fips-mode/), the VPN, the panel and the portal use only the encryption algorithms of the US standard FIPS 140-3.
- Install signed packages on Debian, Ubuntu, Fedora, RHEL and Alpine. Every change of ocpanel is checked against the RustSec list of known security problems in Rust libraries. ocpanel uses a new version of a library only when the version is at least 14 days old, unless it fixes a security problem. ocpanel contains no unsafe Rust code.

</details>

## Quick start

You need a Linux computer with systemd or OpenRC on which the VPN server ocserv already works. On Debian or Ubuntu, add the ocpanel package repository, install ocpanel, and set it up. Replace `vpn.example.com` with the name of your server, and `192.168.1.0/24` with your own network:

```bash
curl -fsSL https://packages.ocpanel.app/keys/packages.ocpanel.app.gpg \
  | sudo tee /usr/share/keyrings/ocpanel.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel.list
sudo apt update && sudo apt install ocpanel
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

For Debian 13, the repository also has an ocserv that can do more than the ocserv from Debian. Users stay signed in when the server restarts, data transfer is faster, and the server can use post-quantum keys. To install this ocserv, add a second line to the repository list:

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

On RHEL and systems based on it, such as AlmaLinux, ocserv is in the EPEL repository. Turn on EPEL before you install ocserv.

</details>

<details>
<summary>Alpine</summary>

Alpine itself has no package for ocserv, so install ocserv from the ocpanel package repository too:

```sh
wget -qO /etc/apk/keys/packages.ocpanel.app.rsa.pub \
  https://packages.ocpanel.app/keys/packages.ocpanel.app.rsa.pub
echo "https://packages.ocpanel.app/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >>/etc/apk/repositories
apk add ocpanel ocserv
```

The file `/etc/ocserv/ocserv.conf` contains only an example. Enter your certificate, your password file and your network there. Then start ocserv, and set up ocpanel:

```sh
rc-update add ocserv default
rc-service ocserv start
ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

</details>

For Docker, the image [docker-openconnect](https://github.com/MarkusMcNugen/docker-openconnect) contains ocserv together with ocpanel. For other Linux systems, each [release](https://github.com/Variably-Constant/ocpanel/releases) contains the program with the installation script `install.sh`.

At the end of the setup, the command shows the address of the admin panel. The password for the first sign-in is in the log of ocpanel: run `sudo journalctl -u ocpanel`. [Install on a Linux host](https://docs.ocpanel.app/docs/get-started/install-on-a-linux-host/) explains each step and each option.

## Building and testing

```bash
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
cargo run -- dev-server 8090
```

The last command starts a development server with sample data at `http://localhost:8090/`. Only debug builds contain it. The real server runs only on Linux. On other systems, you can run the tests and the development server.

The client that shows Windows programs and desktops in the browser is a project of its own in the folder `remoteapp/`. For each change, the tests on GitHub check both projects and their libraries, and all shell scripts.

## Releases

To publish a version, push its commit to `main` and wait until CI has passed. CI builds the packages with the same scripts as the release. Then push a tag `vX.Y.Z` with the version from `Cargo.toml`. The release workflow does the rest:

- It creates a release on GitHub. The notes of the release are two short sentences with links: one to the version's entry in the [changelog](CHANGELOG.md), and one to the documentation.
- It adds the files to the release: the source code, and for x86_64, aarch64 and armv7 the program together with `install.sh`, and packages for Debian, Fedora and Alpine. The file `SHA256SUMS` contains the checksums of all files, and has an OpenPGP signature.
- It adds the packages to the signed repositories at packages.ocpanel.app. Two other workflows add ocserv for Debian 13 and Alpine, and the OpenConnect client for Debian and Ubuntu.

A library from crates.io must be at least 14 days old before ocpanel uses it. The file `crate-age-exceptions.toml` lists the exceptions and their reasons, for example a version that fixes a security problem.

## Repository layout

| Path | What you find there |
|---|---|
| `src/` | The source code of the program: the helper that runs as root, the web process that shows the panel and the portal, the failover service, and the commands that run at the start of the computer and at the start and end of each VPN session. |
| `templates/`, `assets/` | The pages, styles, scripts, flags and fonts of the panel and the portal. The build puts them into the program. |
| `remoteapp/` | The client that shows Windows programs and desktops in the browser. |
| `data/eff_large_wordlist.txt` | The word list for generated passphrases. |
| `packaging/` | The files for the packages: the setup command, the services for systemd and OpenRC, the license texts, the tests on a Linux host, and the scripts that build the package repositories. |
| `ocserv/` | The files for the ocserv packages for Debian 13 and Alpine: the build scripts, the changes that we make to ocserv, and the keys that prove the origin of the downloaded source code. |
| `openconnect/` | The files for the OpenConnect packages for Debian and Ubuntu. |
| `scripts/check-crate-age.py` | The check that each library from crates.io is at least 14 days old. |
| `deny.toml`, `crate-age-exceptions.toml` | The rules for the licenses and known security problems of the libraries, and the exceptions from the 14 days. |
| `wiki/` | The documentation at docs.ocpanel.app. |
| `site/` | The website ocpanel.app. |
| `.github/workflows/` | The automatic tests and the release workflows. |
| `CHANGELOG.md` | The changes in each version. |

## Credits

ocpanel manages [ocserv](https://gitlab.com/openconnect/ocserv), the VPN server by Nikos Mavrogiannopoulos and its contributors. ocpanel itself uses these works:

| Part of ocpanel | Work | License |
|---|---|---|
| Icons | [Phosphor Icons](https://phosphoricons.com/) 2.1.1 | MIT |
| Country flags | [flag-icons](https://flagicons.lipis.dev/) by Panayiotis Lipiridis | MIT |
| Typefaces | [Geist and Geist Mono](https://github.com/vercel/geist-font) 1.9.2 by the Geist Project Authors | SIL Open Font License 1.1 |
| Words in generated passwords | [EFF large word list](https://www.eff.org/dice) by the Electronic Frontier Foundation | CC BY 3.0 |
| Countries and places of addresses | [IP Geolocation by DB-IP](https://db-ip.com) | CC BY 4.0 |
| Terminal in the browser | [xterm.js](https://xtermjs.org/) 6.0.0 with addon-fit | MIT |
| VNC desktops in the browser | [noVNC](https://novnc.com/) 1.7.0 with [pako](https://github.com/nodeca/pako) | MPL 2.0, and MIT for pako |
| Windows programs and desktops in the browser | [IronRDP](https://github.com/Devolutions/IronRDP) by Devolutions | MIT or Apache 2.0 |
| Page with the REST API | [Swagger UI](https://github.com/swagger-api/swagger-ui) 5.36.0 by SmartBear Software | Apache 2.0 |

The folder `packaging/licenses/` contains the license texts of the icons, the flags and the typefaces. The Linux packages install them in `/usr/share/licenses/ocpanel/`. The panel delivers the license texts of xterm.js, noVNC and Swagger UI together with their scripts. `Cargo.lock` lists the Rust libraries in ocpanel, and `deny.toml` lists the licenses that they may have.

## License

GPL-3.0-only.
