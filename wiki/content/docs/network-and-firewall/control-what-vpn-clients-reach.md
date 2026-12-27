---
title: Control What VPN Clients Can Connect To
weight: 2
---

With firewall rules, you choose which computers, networks and services your VPN users can connect to. For example, you can allow the group `staff` to use the file server, and deny all other users.

All rules are in one list, on the page **Firewall** of the panel. When a device opens a connection through the VPN, the firewall goes through the list from top to bottom. It uses the first rule that matches and ignores all rules below it. If no rule matches, the firewall blocks the connection. The order of the rules is therefore important.

You cannot lock yourself out of the panel with a rule. The admin panel, the user portal and the metrics have their own settings that control who can open them.

## The rules at the beginning

A new server has these two rules:

1. VPN clients cannot connect to each other.
2. Every VPN client can connect to everything else.

This means that a new server allows almost everything. To limit your users, first add rules that allow what they need. Then turn off or remove **Allow every VPN client to anywhere**.

In addition, some protections are always active. You cannot change them:

- The firewall allows the replies to connections that it has allowed.
- It blocks damaged packets.
- It blocks packets with a sender address that does not belong to the device.
- It blocks the addresses 169.254.169.254 and fd00:ec2::254. In the networks of cloud providers, these addresses can give out secrets of the server.
- In Docker, VPN clients can use only ping, the panel and the user portal on the container itself.

On a Linux host, your own firewall is still responsible for two things: traffic that has nothing to do with the VPN, and connections from VPN clients to the server itself, for example to a DNS server on the same computer.

## Change the rules

Owners and operators can change the rules.

### Add a rule

1. Open the page **Firewall**. On the card **Rules**, select **Add a rule**.
2. Fill in the form:

   | Field | What to enter |
   |---|---|
   | **Action** | Allow or deny. |
   | **From** | Who opens the connection: every VPN client, a user, a group, a network, or a name from the section **Addresses**. |
   | **To** | What the connection goes to: a network, a [domain name](#use-a-domain-name-in-a-rule), a name from the section **Addresses**, or anywhere. |
   | **Service** | The TCP or UDP ports, ping (ICMP), a name from the section **Services**, or any service. |
   | **When** | Always, or only on certain days and between two times. If the end is earlier than the start, the rule applies past midnight. |
   | **Last day** | The last day on which the rule applies. Leave it empty if the rule has no end. |
   | **Remark** | A note for you and the other admins. |

   In the same form, you can choose that each match appears on the page **Live events**.
3. Select **Add to the draft**. The rule is now in the draft, but it does not work yet.
4. Move the rule to the correct place, with the buttons in its row or by dragging it.
5. Select {{< ui "Apply" >}} at the top of the page. The panel shows all changes. When you confirm, all of them start to work at the same moment.

![The form of a rule that denies the web services for a network from Monday to Friday between 22:00 and 06:00](/images/panel/firewall-rule.png)

If you do not want to keep the changes of the draft, select {{< ui "Discard" >}}. If the system cannot load the new rules, the old rules stay active and the draft stays as it is.

### The list of rules

| Column | What you see there |
|---|---|
| **Order** | The place of the rule. The firewall checks the rule with the lowest number first. |
| **ID** | A number that never changes, even when you move the rule. The audit log uses this number. |
| **Hits** | How many packets have matched the rule since the last start or the last **Apply**. |

The buttons in each row change the rule, turn it off or on, move it, or remove it.

### When a rule ends

After its last day, a rule does not match anything any more. The list marks it as **Ended**. To use it again, enter a later day.

If the rule allowed connections, the firewall also ends the connections that are still open, unless another rule allows them. This is different when only the hours of a rule end: open connections then stay open, and only new ones are blocked.

The audit log contains an entry when a rule ends. You also get an alert if you have turned on the topic **Data allowances and last days**.

## Use names for networks, devices and services

You do not have to type the same address in many rules. Give it a name, and use the name in your rules. If the address changes later, you change it in one place.

- **Addresses**: Here you can add networks, single devices, and address groups. An address group can contain networks, domain names, devices, other groups, users and groups of users.
- **Services**: Here you can add a name for a set of ports, and groups of services.

If you change a name, the panel changes it in all rules. You cannot remove a name while a rule uses it. The row shows which rules use the name, and marks names that no rule uses as **Unused**.

![The section Addresses with a network, a device and an address group. Each row shows where the name is used](/images/panel/firewall-addresses.png)

### Find devices in your network

The section **Devices** lists the computers that your server has seen in its own networks, with their addresses. Select **Add as device** to use one of them in your rules. The section also shows the connected VPN clients. Do not add these as devices, because their addresses can change at each connection. Use the user or the group in your rules instead.

You can also scan a network to find more devices:

1. In the section **Devices**, enter the network, and start the scan. The panel sends a ping to each address and tries to connect to a few common ports. It lists every device that replies, with its name if it can find one.
2. Select the devices that you need, and then **Add to the draft**. The panel adds the devices, and an address group with all of them.

In the settings of the scan, you can change the ports, the number of attempts per second, and how long the scan waits for a reply. The default is 2 seconds. Slower devices are not in the list. You can stop a scan at any time.

## Use a domain name in a rule

A rule can also contain a domain name. In **From** or **To**, choose **A domain name**, and write it in one of two ways:

- `files.example.com` is only this one name.
- `*.example.com` is every name that ends with `.example.com`, such as `www.example.com` and `a.b.example.com`. It does not include `example.com` itself.

You can also add domain names to a named network or to an address group.

### How a rule with a domain name works

A firewall can compare only addresses and not names. ocpanel therefore has to find out which addresses belong to a name:

- **For a single name**, ocpanel asks the DNS servers once a minute. You can choose a longer time on the page **Settings**, on the tab **Domain names in rules**, or with the variable `DOMAIN_LOOKUP_MINUTES`.
- **For a name with `*`**, nobody can ask for a list of all names. ocpanel instead reads the replies that your DNS servers send to the VPN clients. When a client looks up `www.example.com`, ocpanel adds the address from the reply to the rule before the client gets the reply. The rule therefore already applies to the first connection.

ocpanel uses an address for as long as the DNS server allows, but for at least one hour and at most one day. In the section **Addresses**, the list **Domain names in the rules** shows each name, the rules that use it, the number of its addresses, and the time of the last lookup. Select the number to see the addresses.

### Limits of rules with domain names

- **Several websites can have the same address.** This is common with large hosting companies. A rule for one of these websites then applies to all of them.
- **The owner of a domain chooses its addresses.** With a rule that allows `*.example.com`, the owner of `example.com` could use addresses of your own network. Allow a name with `*` only if you trust the owner of the domain.
- **Some devices use a different DNS server.** ocpanel can read only the replies of the DNS servers that the VPN gives to its clients. It cannot read encrypted DNS, such as DNS over HTTPS. For a device that uses a different DNS server, a rule with `*` does not work: it allows nothing, and it does not block anything either. Rules with a single name do work.
- **A DNS server in a connected site does not work for names with `*`**, because ocpanel cannot read the replies that come through a tunnel.
- **A split tunnel needs the networks too.** With a [split tunnel](../tunnel-only-some-networks/), a device sends only the data for the listed networks through the VPN. ocpanel adds the private addresses of single names to this list by itself. You have to add public addresses, and the addresses for names with `*`, yourself.
- **The Linux kernel must support packet queues.** Without them, rules with `*` do not work. The page **Firewall** then shows a message. Rules with a single name still work.

Two more limits matter only in large networks:

- ocpanel stores at most 250,000 addresses for all names together. You can change this number with the variable `DOMAIN_MAX_ADDRESSES`. If there are more, ocpanel continues with half of this number, and uses the newest addresses of each name. The page shows a message when this has happened.
- In a few cases, ocpanel has to look up a name again before it passes the reply to the client. For each client, up to 100 replies can wait for this. If there are more, the firewall may block the connection to one of these names until the client looks it up again.

## Find users who cannot connect to anything

If you forget to add a rule for a user, the firewall blocks every connection of this user. The panel shows this in three places:

- The page **VPN users** marks a user as **No allow rule** if no rule allows this user anything.
- The page **Groups** shows **Firewall: No allow rule** for such a group. Its members may still have their own rules.
- The page **Apps** has the card **Access**. It lists users and groups who cannot open an app because of a rule, and offers a change that fixes this. [Publish Web Apps Through The Portal](../publish-web-apps-through-the-portal/) describes it.

## Watch what a rule does

In the form of a rule, you can choose that each match appears on the page **Live events**. You then see which user has opened the connection, where it went, whether it was allowed, and the ID of the rule. To see only these events, use the filter **Firewall**.

An allowed connection appears once. A blocked device usually tries again several times, and each attempt appears. If one user causes very many matches, the page shows [one row with the number of matches](../watch-the-server/#live-events).

## Let VPN clients connect to each other

At the beginning, a rule prevents connections between VPN clients. You can change or remove it on the page **Firewall**.

In Docker, you can also use the variable `CLIENT_TO_CLIENT`. With `true`, VPN clients can connect to each other. With `false`, they cannot. If the variable is set, you can move the rule on the page **Firewall**, but you cannot turn it off or remove it there.

## Change the rules without the panel

The rules are in the file `panel/firewall-policy.json` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). ocpanel reads this file when it starts. If you want to change the file yourself, stop ocpanel first, and start it again afterwards. While ocpanel is running, it writes the file itself, and your change would be lost.

This example allows the group `staff` to use a few ports in the network 10.10.0.0/24:

```json
{
  "version": 1,
  "applied": {
    "rules": [
      {
        "id": 3,
        "action": "allow",
        "from": { "group": "staff" },
        "to": { "network": "10.10.0.0/24" },
        "service": { "entries": [{ "tcp": "443" }, { "tcp": "8000-8080" }, "icmp"] },
        "enabled": true,
        "log": false,
        "by": "admin",
        "created": 0
      }
    ]
  },
  "applied_by": "admin",
  "applied_at": 0
}
```

| Field | Possible values |
|---|---|
| `from` and `to` | `"anywhere"`, `"clients"`, `{ "user": "alex" }`, `{ "group": "staff" }`, `{ "network": "10.10.0.0/24" }`, `{ "domain": "*.example.com" }`, or `{ "object": "Lab" }` for a name from the section **Addresses** |
| `service` | `"any"`, `{ "named": "Web" }`, or `{ "entries": [...] }` as in the example |
| `schedule` | `{ "days": ["monday", "friday"], "start": "22:00", "end": "06:00" }`. You can leave it out. |
| `last_day` | A date such as `"2026-12-31"`. You can leave it out. |
| `remark` | A text. You can leave it out. |

## If the panel shows a warning about the kernel

The firewall has to check that a VPN client does not use the address of another client. A few Linux kernels cannot do this. The page **Firewall** and the log then show a warning. In this case, rules that allow only certain users or networks do not open anything, because the firewall could not be sure who has sent the data.

On computers with the older firewall program iptables, the numbers in the column **Hits** begin at zero each time a user connects or disconnects.
