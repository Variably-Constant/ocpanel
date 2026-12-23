---
title: Control What VPN Clients Reach
weight: 4
---

The firewall policy is one ordered list of rules for every packet a VPN client sends through the VPN: to your networks, to the internet, to another client or to a site. The first rule that matches applies, and a packet no rule allows is dropped. What VPN clients send to the host itself, such as a DNS server running on it, and traffic that touches no tunnel stay with the host's own firewall. ocpanel's own ports, for the admin panel, the user portal and the metrics, keep the networks the env file admits, so no rule can lock an admin out of the panel.

## How the policy starts

Four protected rules come first, and no one can change them:

1. Replies to allowed connections pass.
2. Invalid packets drop.
3. A client sending from an address that is not its own drops.
4. The cloud metadata addresses 169.254.169.254 and fd00:ec2::254 drop.

Your rules follow, and a deny that no one can remove ends the list. At the first start with the policy, it takes in the rules the Sites page had, then a rule keeping VPN clients from each other, then **Allow every VPN client to anywhere**. A new server is open until you narrow or remove that last rule.

## Change the rules

### In the admin panel

On **Firewall**, the **Rules** section lists the rules in the order they are checked, each with its place in **Order**, its fixed number in **ID**, the packets it matched since the last Apply or start, and whether it is on; a column's header sorts by that column. The add button in the card's header adds a rule; each rule's buttons move it up or down, change it, turn it off or on, and remove it, and while the rules are sorted by **Order**, dragging a row to a new place moves it there.

A rule names:

- **Action**: allow or deny.
- **From** and **To**: every VPN client, a user, a group, a network, a named network, device or group, or anywhere.
- **Service**: any, TCP and UDP ports and ICMP, or a named service or service group.
- **When**: always, or on days between two times of the server's day. An end before the start runs past midnight.
- **Remark**, and whether each match goes on Live events.

![The dialog that changes rule 5: deny the address group Lab and staff to 10.40.0.0/16 for the service group Web, Monday to Friday from 22:00 until 06:00, logged, with the remark Night freeze](/images/panel/firewall-rule.png)

Changes collect in a draft until **Apply**, which lists each one and loads the whole policy at once; **Discard** drops the draft. When the firewall refuses a new policy, the one before stays and the draft keeps the changes. A rule keeps its ID when it moves, and the preview and the audit log name rules by their IDs.

### From the command line

The policy lives in `/var/lib/ocpanel/panel/firewall-policy.json`, which ocpanel loads at every start. To change the `applied` policy by hand, stop ocpanel first, then start it again:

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

An end is `"anywhere"`, `"clients"`, `{ "user": "alex" }`, `{ "group": "staff" }`, `{ "network": "10.10.0.0/24" }` or `{ "object": "Lab" }`, and a service is `"any"`, `{ "named": "Web" }` or `{ "entries": [...] }`. A rule may add `"schedule": { "days": ["monday", "friday"], "start": "22:00", "end": "06:00" }` and a `"remark"`. While ocpanel runs, change the policy on the Firewall page instead, since the panel rewrites the file with each change.

## Name networks, devices and services

The **Addresses** section lists networks, devices with one address each, and address groups, whose members are networks, devices, other groups, users and groups of VPN users. The **Services** section lists services, each a set of TCP and UDP ports and ICMP, and service groups. Renaming one changes the name in every rule and group that uses it, and one still in use cannot be removed; its row says what uses it. A network, device or address group that no rule names, directly or through an address group, is marked **Unused**.

![The Addresses section: the network Lab networks, the device Lab printer and the address group Lab and staff, each with what uses it](/images/panel/firewall-addresses.png)

The **Devices** section lists the addresses on the host's own networks that replied to it, from the kernel's neighbor table, with their hardware addresses and the device that already has each address. **Add as device** opens the device dialog with the address and hardware address filled in, and the device goes into the draft. The section also lists the VPN clients connected now, for reference: rules match VPN clients by user or group, since their addresses change each session.

An owner or operator can scan a network from the same section. Each address gets a ping and a TCP connection to each of the scan's ports; one that replies to either, or refuses a connection, counts as found, and gets a reverse DNS lookup and, over IPv4, a NetBIOS name query. The scan settings are the probes a second (empty sends them as fast as the server can), the ports (21, 22, 23, 53, 80, 139, 443, 445, 3389, 8080 and 8443 to start with) and how long each probe waits for its reply (2 s to start with); a host replying later is not listed. A scan of any size runs until it ends or is stopped. **Add to the draft** puts the checked hosts in as devices, named from their NetBIOS or DNS names, and an address group named after the network, with all of them in it.

## Find users and groups no rule lets through

**VPN users** marks a user **No allow rule** when no enabled allow rule takes traffic from them: none from anywhere, from every VPN client, from the user, or from a group of theirs, directly or through an address group. Every connection such a user opens through the VPN is dropped. **Groups** shows **Firewall: No allow rule** for a group that no enabled allow rule takes traffic from, from anywhere, every VPN client or the group itself; its members may still have rules of their own. The **Access** card on **Apps** names each user and group that cannot reach an app, and offers the change that lets them through; see [Publish Web Apps Through The Portal](../publish-web-apps-through-the-portal/).

## Log matches on Live events

A rule with logging on puts each match on Live events: the user whose session sent it, or the address when no session had it, whether it was allowed or denied, where it went, and the rule's ID. An allowed connection logs once, since its replies pass before the policy; a denied packet logs each time. The **Firewall** filter shows these alone.

## When rules cannot work

- The firewall checks that every packet from a tunnel comes from an address that tunnel owns. On a kernel that cannot make the check, a client could pose as another, so a rule that allows only some sources opens nothing; ocpanel warns at start, and the Firewall page says the kernel cannot check where tunnel traffic comes from.
- With legacy iptables, hit counts start over as sessions connect and disconnect.
