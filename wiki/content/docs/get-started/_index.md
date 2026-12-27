---
title: Get Started
weight: 1
---

ocserv is a VPN server. Computers and phones connect to it with a VPN client, such as OpenConnect or Cisco Secure Client. ocpanel adds a website to ocserv, the admin panel, in which you manage the server and its users. It also adds a portal for your users, a firewall, alerts and backups.

You can install both programs in two ways:

| | Docker | Linux host |
|---|---|---|
| **What you install** | One container. It contains ocserv, ocpanel, strongSwan for IPsec tunnels, and Suricata for intrusion detection. | The packages ocserv and ocpanel, on a Linux computer. If ocserv already runs on the computer, you only add ocpanel. |
| **Choose this if** | You already use Docker, or you want to set up a new VPN server with few steps. | You already run ocserv on a Linux computer, or you do not want to use Docker. |
| **Where you change settings** | On the page **Settings** of the panel, or in the variables of the container. | On the page **Settings** of the panel, in `/etc/ocpanel/ocpanel.env`, or in `/etc/ocserv/ocserv.conf`. |
| **How you update** | You start the container again with a new image. | You use the package manager of your system. |

The rest of this manual applies to both. Where a step is different, the page has two tabs, **Docker** and **Linux host**. When you select one of them, all other pages show the same tab.

Select how you want to install the server. Then read these pages in order:

{{< tabs >}}
{{< tab name="Docker" >}}
{{< cards >}}
  {{< card link="how-it-works/" title="1. How The Parts Work Together" subtitle="What each program does, and what happens when a device connects." >}}
  {{< card link="requirements/" title="2. Requirements" subtitle="What the computer, the kernel and the container need." >}}
  {{< card link="install-with-docker/" title="3. Install With Docker" subtitle="Start the server in a container." >}}
  {{< card link="first-steps/" title="4. First Steps" subtitle="Sign in to the panel, add a user and connect a device." >}}
  {{< card link="update-and-remove/" title="5. Update And Remove" subtitle="Install a new version, or remove the server again." >}}
{{< /cards >}}
{{< /tab >}}
{{< tab name="Linux host" >}}
{{< cards >}}
  {{< card link="how-it-works/" title="1. How The Parts Work Together" subtitle="What each program does, and what happens when a device connects." >}}
  {{< card link="requirements/" title="2. Requirements" subtitle="Which systems are supported, and which settings the computer needs." >}}
  {{< card link="set-up-ocserv/" title="3. Set Up ocserv On A New Computer" subtitle="Install the VPN server on a computer that has none yet. Skip this page if ocserv already works." >}}
  {{< card link="install-on-a-linux-host/" title="4. Install On A Linux Host" subtitle="Add ocpanel on Debian, Ubuntu, Fedora, RHEL or Alpine." >}}
  {{< card link="first-steps/" title="5. First Steps" subtitle="Sign in to the panel, add a user and connect a device." >}}
  {{< card link="update-and-remove/" title="6. Update And Remove" subtitle="Install a new version, or remove ocpanel again." >}}
{{< /cards >}}
{{< /tab >}}
{{< /tabs >}}
