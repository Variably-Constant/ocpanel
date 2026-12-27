---
title: Block Or Allow Countries
weight: 5
---

The server's firewall can drop new connections by the country they come from. You choose one of two rules:

- **Block the listed countries**: Connections from the countries on your list are dropped.
- **Allow only the listed countries**: Connections from all other countries are dropped.

The rule applies to the ports of the VPN, the admin panel, the user portal and the metrics. Connections that are already open stay open.

A new Docker server blocks Iran and North Korea. These two countries are on FATF's call for action, under OFAC sanctions, and among the main cyber threats in the US Annual Threat Assessment. If the server's own address is in one of them, no country is blocked. You can change the list like any other. On a Linux host, no country is blocked until you choose one.

## 1. Choose the rule and the countries

### In the admin panel

1. Open **Bans** and select the tab **Countries**.
2. On the card **Countries**, choose the rule.
3. Add each country with **Add a country**. To remove a country, clear it in the list.
4. Select **Save and apply**. The rule applies immediately.

Only owners can change the rule.

![The Countries card on the Bans page blocking Russia, with China suggested, beside the failed sign-ins of the last 24 hours by country](/images/panel/countries.png)

The card **Failed sign-ins by country** shows from which countries the failed sign-ins came. If many of them come from one country, the panel suggests to add that country. It does so when all of these are true:

- At least 10 failed sign-ins, and at least a tenth of all failed sign-ins, came from the country.
- No VPN user connected from the country.
- The country is not on your list yet.

### With variables

You can also set the rule and the countries with [variables](../change-a-setting/#with-a-variable). Use the two-letter codes of the countries:

```text
COUNTRY_RULE=block
COUNTRIES=CN, RU
```

Each variable replaces only its own setting in the panel. For example, if you set only `COUNTRY_RULE`, you still choose the countries in the panel. [Environment variables](../environment-variables/#firewall) lists the possible values.

### Which connections the rule does not drop

- **Private networks**: Connections from private addresses, from the server itself and from the networks in `PANEL_LAN_NETWORKS` are always allowed.
- **Connected VPN users**: A user who is connected to the VPN can always open the panel and the portal through the VPN. The rule already applied when the user connected to the VPN.

An address that belongs to no country is dropped if you allow only the listed countries.

The panel refuses to save a rule that would drop your own address, because you could no longer open the panel.

## 2. Use the MaxMind database instead (optional)

To find the country of an address, ocpanel uses the free database IP to Country Lite from DB-IP. The Docker image contains this database, and each new image has a newer copy. On a Linux host, ocpanel downloads the database at its first start and again each month. Until the first download is complete, the panel refuses to save a country rule, and a rule from a variable does not apply yet.

You can use GeoLite2 Country from MaxMind instead, which is also free. Create an account at MaxMind, and create a license key in the account.

### In the admin panel

1. Open **Bans** and select the tab **Countries**.
2. On the card **Country database**, enter the account ID and the license key.
3. Select **Save and download**.
4. Reload the page to see whether the download worked. The panel saves the key only if MaxMind accepts it.

To use the DB-IP database again, select **Remove the key**.

![The Country database card on the Bans page, with DB-IP Lite in use and fields for a MaxMind account ID and license key](/images/panel/country-database.png)

### With variables

```text
MAXMIND_ACCOUNT_ID=123456
MAXMIND_LICENSE_KEY=your_license_key
```

If you set these variables, ocpanel uses this key and not the key from the panel.

### How ocpanel updates the database

ocpanel checks at the start and every six hours whether its copy of GeoLite2 is three days old or older. It then downloads a new copy and applies the country rule again. If a download fails, ocpanel goes on with the copy it has, or with the DB-IP database. The card and the log show why the download failed.

The databases and the key are in the folder `geoip` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). Only root can read them.

## 3. Check the rule

This command shows the rule and its networks in the firewall:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect nft list table inet vpn_countries
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo nft list table inet vpn_countries
```
{{< /tab >}}
{{< /tabs >}}

If the server uses legacy iptables, use `ipset list -n` instead. The names of the sets for the countries begin with `countries-`. Legacy iptables needs the kernel modules `ip_set`, `ip_set_hash_net`, `xt_set` and `xt_multiport` on the host.

In the panel, **Live events**, **Sessions** and the dashboard show the country of each address with its flag.

## Behind a load balancer

If VPN users connect through a load balancer, the firewall sees the address of the load balancer and not the address of the user. The country rule then cannot filter VPN users. Set a country rule on the load balancer instead. The rule on the server still protects the panel and the portal, if you open them directly and not through the load balancer. See [Run Several Servers Behind A Load Balancer](../run-several-servers-behind-a-load-balancer/).
