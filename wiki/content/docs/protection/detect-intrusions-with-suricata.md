---
title: Detect Intrusions With Suricata
weight: 7
---

[Suricata](https://suricata.io) is a program that looks for attacks in network traffic. ocpanel can run Suricata on your VPN server. Suricata then reads the traffic of the VPN clients after the server has decrypted it, and compares it with the free rules of [ET Open](https://rules.emergingthreats.net/). If a rule matches, you get an alert. This happens, for example, when malware on the computer of a user contacts its operator, or when a VPN client scans your network.

In Docker, Suricata is part of the image and is on by default. On a Linux host, Suricata is off until you [install it and turn it on](#turn-suricata-on-or-off).

At first, Suricata only reports what it finds. You can also choose kinds of attacks that Suricata should [block](#block-attacks).

## What you need

| Resource | What you need for Suricata |
|---|---|
| **Memory** | The rules of ET Open need about 0.5 GB of memory. While Suricata loads new rules once a day, it needs up to 0.75 GB. If the VPN has very much traffic, it uses up to 0.3 GB more. |
| **Space in `/run`** | The unpacked rules need about 35 MB. The folder `/run` is in the memory of the computer. |
| **Processor** | Suricata checks each packet of each VPN client. It therefore needs computing time whenever the clients send or receive data. |
| **Internet** | The server downloads the rules from `https://rules.emergingthreats.net`. If a firewall limits its connections, allow this address. |

{{< tabs >}}
{{< tab name="Docker" >}}
The Linux kernel of the computer must support packet logging (`nfnetlink_log`). If Suricata should block attacks, the kernel must also support packet queues (`nfnetlink_queue` and `nft_queue`). Without packet queues, Suricata can only report, and the panel shows a note on the tab **Intrusion detection**.

If the computer uses the older iptables, load the kernel modules `xt_NFLOG`, `xt_mark` and `iptable_raw`, and also `xt_NFQUEUE` if Suricata should block attacks.
{{< /tab >}}
{{< tab name="Linux host" >}}
You need the package `suricata` of your distribution. The next section shows how to install it. The kernels of the [supported distributions](../requirements/) contain everything that Suricata needs.
{{< /tab >}}
{{< /tabs >}}

## Turn Suricata on or off

{{< tabs >}}
{{< tab name="Docker" >}}
Suricata is on by default. If the computer has little memory, for example, you can turn it off:

1. Open **Settings** in the panel, and select the tab {{< ui "Intrusion detection" >}}.
2. Set **Watch the tunnels' traffic with Suricata** to **Off**, and select **Save settings**.
3. Restart the container with `docker restart openconnect`.

You can also set the variable `IDS_ENABLED` in `docker-compose.yml`:

```yaml
    environment:
      IDS_ENABLED: "false"
```

The manual lists [all variables for Suricata](../environment-variables/#intrusion-detection).
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Install the package `suricata` on the server.

   On Debian and Ubuntu, the package also starts a service of its own, which checks the traffic of the network card. ocpanel does not need this service, so the second command turns it off. Leave out the second command if you use this service yourself.

   ```bash
   sudo apt install suricata
   sudo systemctl disable --now suricata
   ```

   On Fedora, RHEL, AlmaLinux and Rocky Linux:

   ```bash
   sudo dnf install suricata
   ```

   On Alpine:

   ```bash
   apk add suricata
   ```

2. Open **Settings** in the panel, and select the tab {{< ui "Intrusion detection" >}}.
3. Set **Watch the tunnels' traffic with Suricata** to **On**, and select **Save settings**.

Suricata starts immediately, and also each time the server starts. You do not have to restart ocserv. To turn Suricata off, set the same field to **Off**.
{{< /tab >}}
{{< /tabs >}}

If you change the other fields on this tab, you do not have to restart anything. These changes apply within about a minute.

![The tab Intrusion detection of the page Settings, with the field that turns Suricata on or off, the priorities that are sent as messages, the groups of rules with their numbers, and what each group does](/images/panel/settings-intrusion-detection.png)

## See the alerts

| Place | What you find there |
|---|---|
| **The page Live events** | Choose **Intrusions** to see all alerts. Each alert shows the VPN user, both addresses and ports, the protocol, the kind and the priority of the attack, and the number and the text of the rule. |
| **Messages** | The panel can send you alerts by email or to a chat, for example. [Get Alerts](../get-alerts/) explains how to set this up. The topic on the page **Alerts** is **Intrusion detection**. |
| **The log of the container** | Only in Docker: If you do not use the panel, each alert is a line in the log, after the word `ids`. The text begins with `alert, priority 2`, for example, or with `blocked, priority 2` if Suricata blocked the packet. If very many alerts come in, the log shows the first 100. After that, it shows one line every 10 seconds with the number of the alerts since the last line. |

![The page Live events with three alerts of Suricata. The first one was blocked, and the user was disconnected](/images/panel/ids-alerts.png)

## Choose which alerts you get as a message

ET Open has more than 50,000 rules. Some of them match traffic that is harmless in your network. With these three fields on the tab **Intrusion detection**, you choose which alerts the panel sends you. The page **Live events** still shows all alerts.

| Field | What you can choose |
|---|---|
| **Priorities sent to the alert channels** | The lowest priority for which you get a message. Priority 1 is the most serious one, for example for trojans. Priority 2 stands for traffic that may be dangerous, and priority 3 for other activity. At first, you get messages only for priority 1. |
| **Rule families kept off the alert channels** | The groups of rules for which you do not get messages. The name of a group is the first two words of its rules, such as `ET INFO`. The number beside the name shows how many rules the group has. |
| **Count an alert's repeats for** | You get a message about an alert immediately. If the same alert comes from the same address again within this time, the panel only counts it. At the end of the time, you get one message with the number. The default is 10 minutes. With 0, you get a message for each alert. |

If a single rule causes useless alerts, mute it. Only owners can do this:

1. Open **Live events**, and find an alert of this rule.
2. Select the bell beside the alert, and confirm the dialog **Mute signature**.

You do not get messages for this rule any more, and **Live events** hides its alerts. To show the hidden alerts, select the eye at the top of the list. The tab **Intrusion detection** lists all muted rules. Select the bell beside a rule to unmute it.

## Block attacks

At first, every group of rules only reports. On the tab **Intrusion detection**, under **What each rule family does**, you can choose what else happens when a rule of a group matches:

| Choice | What happens |
|---|---|
| **Only alert** | You get an alert, and nothing else happens. |
| **Block** | Suricata blocks the packet and everything that follows in the same connection. |
| **Block and disconnect** | Suricata also ends the VPN session of the user who sent the packet. The user can connect again. |
| **Block and lock** | Suricata also locks the user who sent the packet. This ends all VPN sessions of the user. The user can connect again only after you unlock the user on the page **VPN users**. |

In Docker, you can also set this in `docker-compose.yml`. The words for the choices are `block`, `disconnect` and `lock`:

```yaml
    environment:
      IDS_ACTIONS: "ET MALWARE=block,ET EXPLOIT_KIT=lock"
```

Choose groups whose rules match only attacks, such as `ET MALWARE` or `ET EXPLOIT_KIT`. The rules of other groups can also match normal traffic. The [descriptions of ET Open](https://tools.emergingthreats.net/docs/ETPro%20Rule%20Categories.pdf) warn about this for the group Hunting, for example. Before you block with a group, let it only report, and look at **Live events** to see which traffic it would have blocked.

A muted rule does not block anything, and no user is disconnected or locked because of it.

### Which user is disconnected or locked

Suricata disconnects or locks only the user whose device sent the attack. If a user only receives one, for example from a website, the user stays connected. Otherwise, any website could cause your users to be locked.

ocpanel finds the user by the VPN address of the packet. The firewall makes sure that no other device can use this address. It blocks each packet from a VPN client whose sender address is not the client's own address. It also blocks packets from outside the VPN whose sender address is a VPN address. If the Linux kernel cannot check this, nobody is disconnected or locked. The tab **Intrusion detection** then shows a note.

- Users who are not in the password file of the VPN cannot be locked. Such users come, for example, from a RADIUS server or an identity provider. Their sessions end instead.
- To disconnect or lock users, you need the admin panel. If you use the Docker image without the panel, Suricata can only block.

### Where you see what was blocked

- **Live events** shows **Blocked** at the alert, and what happened to the user.
- You get a message for each blocked attack, whatever its priority is. The only exceptions are the groups for which you do not get messages.
- The audit log contains an entry `ids.disconnect` for each user who was disconnected, and an entry `ids.lock` for each user who was locked.

### What changes when Suricata blocks

- Suricata starts again when you choose the first group that blocks. This takes about half a minute.
- From then on, each packet waits until Suricata has checked it. This makes the VPN slower, above all for uploads. On our test computer, the upload of one user was about 1,000 Mbit/s without blocking, and between 200 and 600 Mbit/s with blocking.
- If Suricata stops, you get a message, and the dashboard shows it until Suricata runs again.

### Packets that Suricata cannot check

Suricata cannot check packets while it is stopped or loads its rules, or if more packets come in than it can check. If at least one group blocks, you choose what happens to these packets under **Packets Suricata cannot check**:

| Choice | What happens |
|---|---|
| **Let them pass** | The packets pass without a check. The VPN still works while Suricata is stopped. This is the default. |
| **Drop them** | The packets are blocked. No packet passes between a VPN client and another computer unless Suricata has checked it. The VPN works only while Suricata runs. |

With **Let them pass**, an attacker can send so much traffic that some packets pass without a check. Connections that were already open when Suricata started also pass without a check until they end. If you want to prevent both, choose **Drop them**. This has the following effects:

- While Suricata is stopped or loads its rules, VPN clients can connect only to the server itself, for example to open the admin panel or the user portal. Suricata needs about half a minute to load its rules after each start.
- If the VPN has very much traffic, it becomes slower for everyone.
- A large download that runs while Suricata starts can stop. The user has to start it again.

You can also choose **Drop it** under **VPN traffic to this server while Suricata is not running**. Then VPN clients cannot connect to the server itself either while Suricata does not run. During this time, you can open the panel only from a network outside the VPN. First check that you can do this. The variable [`PANEL_ALLOWED_NETWORKS`](../environment-variables/#admin-panel) lists these networks.

In Docker, you can also set the two choices in `docker-compose.yml`:

```yaml
    environment:
      IDS_UNCHECKED: drop
      IDS_UNCHECKED_SERVER: drop
```

## Check that Suricata works

The log shows when Suricata has new rules:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker logs openconnect 2>&1 | grep 'ET Open'
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo journalctl -u ocpanel-ids | grep 'ET Open'
```

On Alpine, the command is `grep 'ET Open' /var/log/messages`.
{{< /tab >}}
{{< /tabs >}}

```text
[ids] ET Open 11345 downloaded and checked: 51,837 rules; Suricata loads them now
```

You can also cause a harmless alert:

1. On a web server that a VPN client can open without encryption, create a page with the text `uid=0(root)`.
2. Connect a device to the VPN, and open the page with it.
3. Open **Live events** in the panel. The rule 2100498 of the group `GPL ATTACK_RESPONSE` has matched. If you have chosen that this group blocks, the page does not load.

## If Suricata does not run

The panel shows the reason on the tab **Intrusion detection**. The log contains more details:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker logs openconnect 2>&1 | grep 'ids'
```
{{< /tab >}}
{{< tab name="Linux host" >}}
ocpanel runs Suricata as the service `ocpanel-ids`. These commands show whether the service runs, and what it wrote last:

```bash
sudo systemctl status ocpanel-ids
sudo journalctl -u ocpanel-ids -n 50
```

On Alpine, the commands are `rc-service ocpanel-ids status` and `grep ocpanel-ids /var/log/messages`.
{{< /tab >}}
{{< /tabs >}}

If Suricata stops because of an error, the server starts it again by itself.

## How Suricata gets its rules

The server looks for new rules each time Suricata starts, and once a day. It downloads them only if they are newer than its own, and checks the file with the checksum of ET Open. Then Suricata loads the new rules while it continues to run. If the download fails, the server tries again every hour. Until then, Suricata uses the rules that it has. If it has none, because this is the first start, it runs without rules.

The rules are in the folder `ids` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). A backup does not contain them.

## How Suricata gets the traffic

This section is for readers who want to know the technical details.

If no group blocks, the firewall sends Suricata a copy of each packet that comes from a VPN client or goes to one, through the group 8 of the kernel's packet logging. If at least one group blocks, the firewall sends the packets themselves to Suricata. It uses packet queues for this, one for each processor, with numbers from 800 on. The Suricata packages of Fedora and RHEL do not support packet logging. On these distributions, Suricata always gets the packets through the queues.

The firewall leaves out two kinds of packets, and blocks them itself: packets with an address that does not belong to the VPN client, and packets of a TCP connection that the kernel considers faulty, for example because of a wrong checksum.

Suricata runs under its own account with few rights. In Docker, the name of this account is `suricata`. On a Linux host, it is `ocpanel-ids`. The account has only the right `NET_ADMIN`. Suricata checks each connection completely. For this, it uses up to 64 MiB of memory to follow the connections, and up to 256 MiB to put the packets in order. If a packet is missing, it stores up to 4 MiB of the data that follows. Traffic for which this memory is not enough passes without a check, or is blocked if you have chosen **Drop them**.

Suricata sends each alert to ocpanel, which adds the name of the VPN user. Alerts that Suricata sends while ocpanel restarts are lost.

On a Linux host, ocpanel uses its own configuration for Suricata, and does not read or change the files in `/etc/suricata`. The service `ocpanel-ids` starts before ocserv, so no client connects before the firewall sends its traffic to Suricata. The service starts Suricata again when an update has replaced the program. If another program removes its firewall rules, the service loads them again within a few seconds. If you remove ocpanel, the service and its firewall rules are removed too. The package `suricata` stays installed.
