---
title: Connect Devices
weight: 2
---

These pages are for the people who use the VPN. If you are an administrator, you can send your users a link to the page for their device.

Before you start, you need this from your administrator:

- **The address of the server**, such as `vpn.example.com`. Some addresses have a port or a secret at the end, such as `vpn.example.com:4443/?a1b2c3`. Always enter the whole address.
- **Your user name and your password.** Some servers also ask for a code from an authenticator app, or need a certificate file.
- **The key pin of the server.** This is a text that begins with `pin-sha256:`. Most VPN clients show it when you connect for the first time. Compare the two texts. If they are the same, you are connected to the right server and not to a copy of it.

If your server has a user portal, the page **Connect** there shows the address, your user name and the key pin. If the page has the row **Address with its secret**, use this address:

![The page Connect of the user portal. The address of the server and its key pin are marked](/images/panel/portal-connect.png?box=40,190,1960,700&mark=94,342,1176,430)

{{< cards >}}
  {{< card link="windows/" title="Windows" subtitle="Connect with the OpenConnect GUI or Cisco Secure Client." >}}
  {{< card link="macos/" title="macOS" subtitle="Connect with OpenConnect or Cisco Secure Client." >}}
  {{< card link="linux/" title="Linux" subtitle="Connect in a terminal or in the network settings of the desktop." >}}
  {{< card link="iphone-and-ipad/" title="iPhone And iPad" subtitle="Connect with Cisco Secure Client from the App Store." >}}
  {{< card link="android/" title="Android" subtitle="Connect with the OpenConnect app or Cisco Secure Client." >}}
  {{< card link="use-the-portal/" title="Use The User Portal" subtitle="Change your password, set up an authenticator app, and open apps." >}}
  {{< card link="when-it-does-not-connect/" title="When It Does Not Connect" subtitle="Find out what a message means and what you can do." >}}
{{< /cards >}}
