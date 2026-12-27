---
title: Protection
weight: 7
---

The port of a VPN server is open to the internet, so strangers find it and try passwords. ocpanel and ocserv have several protections against this. Each protection stops a different kind of attack:

| Protection | What this protection stops | On a new server |
|---|---|---|
| [Camouflage](../hide-the-server-with-camouflage/) | Programs that search the internet for VPN servers. They see an empty web server. | On in the Docker image, off on a Linux host. |
| [Country rules](../block-countries/) | Connections from the countries you choose. | The Docker image blocks Iran and North Korea. A Linux host blocks no country. |
| [Bans](../ban-and-block-addresses/) | One address that tries many passwords. | On. |
| [Attack protection](../stop-password-attacks/) | Many addresses that each try a few passwords, on many accounts. | On. For the first 7 days it only sends alerts. |
| [Location checks](../check-where-sign-ins-come-from/) | A stolen password that someone uses from a place where the user cannot be. | On. |
| [CrowdSec](../block-attackers-with-crowdsec/) | Addresses that attacked other servers before. | Off until you connect the panel to CrowdSec. |
| [Suricata](../detect-intrusions-with-suricata/) | Attacks in the traffic of connected devices, for example from a computer with malware. | On in the Docker image, but Suricata only sends alerts at first. Off on a Linux host until you install Suricata and turn it on. |
| [Post-quantum keys](../move-to-post-quantum-keys/) | Someone who records encrypted traffic today to decrypt it with a future quantum computer. | On for the key exchange, if the server and the client both support it. |

These protections do not replace a second factor. If users also need a [one-time code](../add-two-factor-login/) or a [client certificate](../sign-in-with-certificates/), an attacker cannot connect to the VPN with a stolen password alone.

{{< cards >}}
  {{< card link="ban-and-block-addresses/" title="Ban And Block Addresses" subtitle="Lift a ban, block an address or a network, and change when the server bans an address." >}}
  {{< card link="stop-password-attacks/" title="Stop Password Attacks" subtitle="Refuse passwords from new networks while many sign-ins fail." >}}
  {{< card link="check-where-sign-ins-come-from/" title="Check Where Sign-ins Come From" subtitle="Compare each sign-in with the account's usual places, networks and devices." >}}
  {{< card link="block-countries/" title="Block Or Allow Countries" subtitle="Drop connections by the country they come from." >}}
  {{< card link="block-attackers-with-crowdsec/" title="Block Attackers With CrowdSec" subtitle="Block the addresses that CrowdSec bans, and report your own blocks to CrowdSec." >}}
  {{< card link="detect-intrusions-with-suricata/" title="Detect Intrusions With Suricata" subtitle="Get alerts about attacks in the traffic of your VPN clients, and block these attacks." >}}
  {{< card link="hide-the-server-with-camouflage/" title="Hide The Server With Camouflage" subtitle="Show an empty web server to everyone who does not have the secret address." >}}
  {{< card link="move-to-post-quantum-keys/" title="Move To Post-Quantum Keys" subtitle="See which keys a quantum computer could break, and replace them." >}}
{{< /cards >}}
