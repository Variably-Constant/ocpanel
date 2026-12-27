---
title: Block Attackers With CrowdSec
weight: 6
---

[CrowdSec](https://www.crowdsec.net) is a separate program that finds attackers in the logs of your servers and bans their addresses. It also downloads a list of addresses that attacked other CrowdSec users. You run CrowdSec yourself, on the same machine as ocpanel or on another machine.

When you connect ocpanel to CrowdSec, two things happen:

- ocpanel fetches the bans from CrowdSec every 10 seconds, and the server's firewall drops connections from the banned addresses. In Docker, the firewall closes every port of the container for them. On a Linux host, it closes only the ports of ocserv and ocpanel, so SSH and other services are not affected.
- ocpanel can report the addresses that it blocks to CrowdSec, so that your other servers can block these addresses too.

This page uses two terms of CrowdSec. The **LAPI** is the part of CrowdSec that other programs connect to. A **bouncer** is a program that fetches bans from the LAPI, such as ocpanel.

## 1. Create a key for ocpanel in CrowdSec

ocpanel needs a key to fetch the bans.

{{< tabs >}}
{{< tab name="Docker" >}}
**If you do not have CrowdSec yet**, use the service in the repository's `docker-compose.yml`. It is there as a comment:

1. In `docker-compose.yml`, remove the comment signs from the `crowdsec` service.
2. In the `openconnect` service, remove the comment signs from `CROWDSEC_LAPI_URL` and `CROWDSEC_BOUNCER_KEY`.
3. Make a long random key of letters and digits. Enter the same key for `BOUNCER_KEY_openconnect` and for `CROWDSEC_BOUNCER_KEY`.
4. Start both services with `docker compose up -d`.

CrowdSec creates the key when it starts, and ocpanel connects with it. You can go on with [step 3](#3-check-the-connection).

**If you already have CrowdSec**, create a key on the machine that runs it:

```bash
cscli bouncers add vpn-gateway
```
{{< /tab >}}
{{< tab name="Linux host" >}}
Create a key on the machine that runs CrowdSec:

```bash
cscli bouncers add vpn-gateway
```
{{< /tab >}}
{{< /tabs >}}

`cscli` shows the key only once, so copy it now.

If you have several servers in a failover cluster, create a separate key for each server. CrowdSec records for each key which bans it has already sent. If two servers used the same key, each of them would miss some bans.

If ocpanel should also report its own blocks to CrowdSec, create a machine account with a long random password:

```bash
cscli machines add vpn-gateway --password 'a long random password'
```

## 2. Enter the key in ocpanel

### In the admin panel

1. Open **Bans** and select the tab **CrowdSec**.
2. Select the pencil on the card.
3. Enter the address of the LAPI. For the CrowdSec service of the compose file, this is `http://crowdsec:8080`. If ocpanel and CrowdSec run on the same Linux host, it is `http://127.0.0.1:8080`.
4. Enter the bouncer key from step 1.
5. If you created a machine account, enter its name (the machine ID) and its password.
6. Select **Save**. The panel fetches the bans immediately.

![The CrowdSec card on the Bans page, with 5 addresses and ranges blocked, its last pull and report, and an address looked up](/images/panel/crowdsec.png)

Only owners can change these settings. In a failover cluster, enter them on the panel of each server, because each server has its own key.

The panel never shows the saved key and password again. If you change another field later, leave the key and the password empty to keep the saved ones.

### With variables

You can also set these [variables](../change-a-setting/#with-a-variable). A variable replaces the field on the card.

```text
CROWDSEC_LAPI_URL=http://crowdsec:8080
CROWDSEC_BOUNCER_KEY=the key that cscli showed
CROWDSEC_MACHINE_ID=vpn-gateway
CROWDSEC_MACHINE_PASSWORD=the password of the machine account
```

Two more settings exist only as variables:

- `CROWDSEC_POLL_SECONDS` is the number of seconds between two fetches. The default is 10.
- `CROWDSEC_CA_FILE` is the path of a CA certificate. Set it if the LAPI uses HTTPS with a certificate from your own CA. In Docker, put the file into the folder that is mounted at `/config`.

### If the panel cannot connect to CrowdSec

After its installation, CrowdSec accepts connections only from programs on the same host, at `127.0.0.1:8080`. A container is not on the same host in this sense. You have two choices:

- Run CrowdSec in a container on the same Docker network as ocpanel.
- In CrowdSec's `config.yaml`, set `listen_uri` to an address that ocpanel can connect to, and restart CrowdSec.

## 3. Check the connection

In the panel, the **CrowdSec** card shows how many addresses and ranges are blocked, and the results of the last fetch and the last report. To find out whether an address is blocked, enter it on the card. The card then shows the bans for the address, when they end and where they come from.

In CrowdSec, `cscli bouncers list` shows when ocpanel last fetched the bans, and `cscli alerts list` shows the reports of ocpanel.

The firewall stores the banned addresses in two sets, one for IPv4 and one for IPv6. These commands show them:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect nft list set inet vpn_gateway crowdsec4
docker exec openconnect nft list set inet vpn_gateway crowdsec6
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo nft list set inet vpn_gateway crowdsec4
sudo nft list set inet vpn_gateway crowdsec6
```
{{< /tab >}}
{{< /tabs >}}

If the server uses legacy iptables, use `ipset list crowdsec4` and `ipset list crowdsec6` instead.

## Good to know

- **When a ban ends**: The firewall removes a ban when its time is over. If you delete a ban in CrowdSec, the firewall removes it after the next fetch.
- **What ocpanel uses**: ocpanel uses only bans of addresses and ranges. It ignores CrowdSec's other decisions, such as captchas.
- **If CrowdSec stops**: The firewall keeps the bans it has until their time is over. The card shows why the last fetch failed.
- **What ocpanel reports**: ocpanel reports an address when it blocks the address after [repeated bans](../ban-and-block-addresses/#change-when-the-panel-blocks-an-address). The report has the scenario name `ocpanel/vpn-sign-in-bans` and a ban that lasts as long as the block. If your CrowdSec shares its signals with the community, the address can appear on the community's blocklist.
- **What ocpanel does not report**: ocpanel does not report blocks that an admin made by hand, or addresses on an allowlist in CrowdSec.
- **Legacy iptables**: The kernel of the host needs the modules `ip_set`, `ip_set_hash_net` and `xt_set`.
