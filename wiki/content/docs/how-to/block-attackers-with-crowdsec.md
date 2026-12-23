---
title: Block Attackers With CrowdSec
weight: 4
---

[CrowdSec](https://www.crowdsec.net) determines which addresses to ban from what its agents read in logs, and serves its decisions through its local API, the LAPI. The admin panel is a CrowdSec bouncer: it pulls the LAPI's bans into ocpanel's firewall, which drops their addresses on ocserv's and ocpanel's ports before ocserv or the panel sees them, and it reports the panel's own automatic blocks back to the LAPI. SSH and the host's other services stay as the host's own firewall has them. CrowdSec itself is yours to run, on this host or another.

## 1. Make the panel a bouncer key

On the machine that runs CrowdSec:

```bash
cscli bouncers add vpn-gateway
```

It prints the key once. In a failover cluster, add one key for each server: the LAPI keeps each key's place in its stream of decisions, so two servers sharing a key would each miss changes the other took.

To report the panel's automatic blocks, add a machine login too:

```bash
cscli machines add vpn-gateway --password 'a long random password'
```

## 2. Point the panel at the LAPI

### In the admin panel

On the **Bans** page's **CrowdSec** tab, the card's pencil opens its settings: the LAPI's address, such as `http://127.0.0.1:8080` with CrowdSec on the same host, the bouncer key, and the machine ID and password. **Save** stores them and the bouncer pulls at once. Only owners change the settings, and each server of a cluster keeps its own, set on its own panel. The key and the password are stored readable by root only and never shown again; leave either field empty to keep the saved one.

![The CrowdSec card on the Bans page, with 5 addresses and ranges blocked, its last pull and report, and an address looked up](/images/panel/crowdsec.png)

### From the env file

Add the settings to `/etc/ocpanel/ocpanel.env` and restart ocpanel:

```text
CROWDSEC_LAPI_URL=http://127.0.0.1:8080
CROWDSEC_BOUNCER_KEY=the key cscli printed
CROWDSEC_MACHINE_ID=vpn-gateway
CROWDSEC_MACHINE_PASSWORD=the machine's password
```

Each variable fixes its field on the card. `CROWDSEC_POLL_SECONDS` sets the seconds between pulls, 10 unless set, and `CROWDSEC_CA_FILE` names a CA certificate file for a LAPI served over https whose certificate no public CA signs. See [Environment variables](../../reference/environment-variables/#admin-panel).

### Either way

- ocpanel must reach the LAPI. CrowdSec listens on 127.0.0.1:8080 unless its `config.yaml` sets another `listen_uri`, which suits CrowdSec on the same host; on another machine, have it listen on an address this host reaches.
- The first pull loads every ban in force, and each pull after it takes only what changed. Each address or range keeps the time CrowdSec gave it, and the firewall lifts it when that runs out, or within one pull of its deletion in CrowdSec.
- Only bans of an address or a range load; captcha and other decisions are left out.
- Where the host uses legacy iptables, the bans go into ipset sets, which need the kernel's `ip_set`, `ip_set_hash_net` and `xt_set` modules.
- A LAPI that stops responding leaves the loaded bans in place until their time runs out, and the card says why the last pull failed.

## 3. What the panel reports

When the panel blocks an address after repeated bans from ocserv (`PANEL_BLOCK_AFTER_BANS`), it sends the LAPI an alert with a ban of the same length, under the scenario `ocpanel/vpn-sign-in-bans`, unless the address is on a CrowdSec allowlist. The admin's other bouncers then block the address too, and with CrowdSec's signal sharing on, it reaches the community blocklist. Blocks an admin makes by hand are not reported. A report the LAPI does not respond to waits for the next pull.

## 4. Check it

The **CrowdSec** card counts the addresses and ranges blocked, says how the last pull and the last report went, and looks an address up: the bans that block it, when each lifts, and where it came from.

The bans live in two sets of ocpanel's table:

```bash
sudo nft list set inet vpn_gateway crowdsec4
sudo nft list set inet vpn_gateway crowdsec6
```

With legacy iptables they are ipset sets of the same names:

```bash
sudo ipset list crowdsec4
sudo ipset list crowdsec6
```

In CrowdSec, `cscli bouncers list` shows the panel's last pull, and `cscli alerts list` its reports.
