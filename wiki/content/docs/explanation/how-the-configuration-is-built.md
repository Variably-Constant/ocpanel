---
title: How The Configuration Is Built
weight: 2
---

On a plain host ocserv runs from your own `ocserv.conf`, and ocpanel never writes a whole one: it changes, in place, the lines of the options its Settings page saves, and leaves everything else as you wrote it. Its own settings, such as the panel's port and the networks it admits, live apart in `/etc/ocpanel/ocpanel.env`.

## What setup changes

`ocpanel setup` reads `ocserv.conf` once, for the password and one-time password files its `plain` method names, its TCP port and the scripts it runs, and writes them into `/etc/ocpanel/ocpanel.env`. It then copies the file to `ocserv.conf.before-ocpanel`, makes ocpanel's session hook its `connect-script` and `disconnect-script`, sets `use-occtl = true` when the file did not have it, and has ocserv reload. The hook hands each session on to the scripts the file named before, and removing ocpanel puts them back.

## The start sequence

ocpanel's service, under systemd or OpenRC, runs three steps at every start:

1. `ocpanel restore-staged` moves a restore an owner checked in the panel into place.
2. `ocpanel host-firewall` loads ocpanel's own firewall, the nftables tables `vpn_gateway` or, with iptables, the `VPN_*` chains, each reached by one jump, with the firewall policy and the country rules. The first time, it writes the policy from the Sites page's rules.
3. `ocpanel helper`, the root side of the panel, records what `ocserv.conf` sets for each setting the Settings page manages, makes the client CA the first time and writes its revocation list, starts the unprivileged web process, and follows ocserv's log.

## What a save writes

The Settings page keeps what owners save in `/var/lib/ocpanel/panel/settings.env`, and each setting reaches `ocserv.conf` in one of these ways:

| Kind | Settings | In ocserv.conf |
|---|---|---|
| One option | limits, timeouts, bans, keepalive, MTU, messages and the like | one line, such as `max-clients = 64` |
| A list | DNS servers, split DNS domains, networks kept out of the tunnel | a line for each item, such as `dns = 9.9.9.9` |
| The groups offered | the groups offered at sign-in | a `select-group` line for each, with the name users see |
| The tunnel | the tunnel mode with its routes | the `route` lines, together |
| ocserv's own | how users sign in, RADIUS, single sign-on, DTLS, the backup servers | nothing: they stay as you set them |
| The panel's own | metrics, backups, data allowances, onboarding | nothing: the panel applies them itself |
| Not on a host | NAT, intrusion detection | nothing |

Two settings write more than their own line: choosing a group by its address writes `select-group-by-url = true` only while it is on, and Cisco client compatibility writes `cisco-client-compat` and `dtls-legacy`, with `match-tls-dtls-ciphers = true` while they are off.

A save rewrites only the lines of the options the saved settings give, and removes those of a setting the panel set before and no longer keeps, which returns it to ocserv's default. Comments, blank lines, every other option and every section stay as they are, and the file the save replaced stays beside it as `ocserv.conf.previous`. A change ocserv takes with a reload applies at once, with users still connected; one that waits for ocserv's restart, such as the tunnel's, shows as waiting until an owner restarts ocserv from the page, which ends every session. Since the panel keeps what it saved, a hand edit to one of its options is replaced at its next save; every other option is yours to edit, as [Customize ocserv](../../how-to/customize-ocserv/) shows.

## What the panel reads from ocserv.conf

- `server-cert` and `server-key`, which the panel serves unless `PANEL_CERT` and `PANEL_KEY` name its own. A renewed certificate reaches it within `PANEL_SAMPLE_SECONDS`.
- `ca-cert`, from which it takes browsers' client certificates.
- The VPN pools, from `ipv4-network` and `ipv6-network` and the groups' files, which it admits.
- `config-per-user` and `config-per-group`, where it writes users' and groups' settings.
