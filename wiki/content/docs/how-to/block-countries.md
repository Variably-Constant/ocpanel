---
title: Block Or Allow Countries
weight: 4
---

ocpanel's firewall can drop new connections by the country they come from: from the countries you list, or from every country but those. The rules guard ocserv's ports and ocpanel's: the admin panel's, the user portal's and the metrics port. They apply before ocserv or the panel sees a connection, and leave connections already open alone. Countries come from DB-IP's IP to Country Lite database, which ocpanel downloads when it first starts and again each month, or from MaxMind GeoLite2 with the key of a free MaxMind account.

## 1. Choose the rule and the countries

### In the admin panel

On the **Bans** page's **Countries** tab, the **Countries** card has the rule and the list. Choose **Block the listed countries** or **Allow only the listed countries**, add countries with **Add a country**, clear one to take it off the list, and select **Save and apply**. The firewall loads the rule at once. Only owners change it.

![The Countries card on the Bans page blocking Russia, with China suggested, beside the failed sign-ins of the last 24 hours by country](/images/panel/countries.png)

Beside the card, **Failed sign-ins by country** counts the failed sign-ins of the live events the panel keeps, by the country of their address. When at least 10 of them, and a tenth of them all, come from one country, no VPN user connected from there, and the list does not have it yet, the card suggests adding it.

### From the env file

Add the rule and the countries to `/etc/ocpanel/ocpanel.env` and restart ocpanel:

```text
COUNTRY_RULE=block
COUNTRIES=CN, RU
```

Each overrides the panel's on its own: set only `COUNTRY_RULE`, and the panel still chooses the countries. See [Environment variables](../../reference/environment-variables/#firewall).

### Either way

- Loopback, the private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, the shared range 100.64.0.0/10, link-local addresses, fc00::/7) and the networks in `PANEL_LAN_NETWORKS` always pass.
- An allow rule also drops addresses that belong to no country.
- The panel refuses a rule that would drop the address you are signed in from, which would lose you the panel at your next connection.
- Until ocpanel has downloaded its first copy of DB-IP Lite, the panel refuses a rule and says why, and a rule from the env file waits, as ocpanel's log says; it loads when the copy lands.
- Where the firewall is legacy iptables, the countries' networks go into ipset sets, which need the host's `ip_set`, `ip_set_hash_net`, `xt_set` and `xt_multiport` modules.

## 2. Use MaxMind GeoLite2 instead (optional)

MaxMind's GeoLite2 Country is free with a MaxMind account. Create a license key in the account, then give ocpanel the account ID and the key.

### In the admin panel

On the same tab, the **Country database** card names the database in use and takes the key. **Save and download** fetches GeoLite2 with it and keeps the key once MaxMind accepts it; reload the page to see how the download ended. **Remove the key** goes back to DB-IP Lite.

![The Country database card on the Bans page, with DB-IP Lite in use and fields for a MaxMind account ID and license key](/images/panel/country-database.png)

### From the env file

```text
MAXMIND_ACCOUNT_ID=123456
MAXMIND_LICENSE_KEY=your_license_key
```

The env file's key overrides the panel's.

### Either way

- ocpanel checks five minutes after it starts, or at once when it has no country database yet, and every six hours after that. With a key, it fetches GeoLite2 when there is no copy or the copy is three days old; without one, it fetches DB-IP Lite once a month has begun that its copy is older than, and keeps only the newest copy. Either way it then loads the country rules again from the new copy.
- The copies and the panel's key live in `/var/lib/ocpanel/geoip`, readable by root only. The audit log names the account, never the license key.
- A download that fails leaves the countries to the copy in place. ocpanel's log, or the card, says why.

## 3. Check it

The rules live in a table of their own:

```bash
sudo nft list table inet vpn_countries
```

With legacy iptables, `sudo ipset list -n` lists the countries' sets, whose names begin with `countries-`.

**Live events**, **Sessions** and the dashboard show each address's country with its flag.

## Behind a load balancer

With the PROXY protocol on, `listen-proxy-proto` in ocserv.conf, VPN connections reach the host from the balancer, so the firewall sees the balancer's address, not the client's, and a country rule judges the balancer. Filter VPN clients by country on the balancer then; the rules still guard the panel and the portal, which you reach directly. See [Run Several Servers Behind A Load Balancer](../run-several-servers-behind-a-load-balancer/).
