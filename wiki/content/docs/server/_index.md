---
title: Operate The Server
weight: 9
---

These pages are for the person who takes care of the server. They describe its settings, the admins, the certificate, backups and speed.

{{< cards >}}
  {{< card link="change-a-setting/" title="Change A Setting" subtitle="On the Settings page or with a variable." >}}
  {{< card link="use-the-admin-panel/" title="Use The Admin Panel" subtitle="Turn the panel on, sign in, and find the right page." >}}
  {{< card link="add-admins/" title="Add Admins" subtitle="Give other people access to the panel, and choose what they can do." >}}
  {{< card link="use-your-own-certificate/" title="Use Your Own Certificate" subtitle="Use a certificate from Let's Encrypt or another public certificate authority." >}}
  {{< card link="back-up-and-restore-the-server/" title="Back Up And Restore The Server" subtitle="Save the whole server in one encrypted file, and restore it later." >}}
  {{< card link="keep-users-signed-in-through-a-restart/" title="Keep Users Signed In Through A Restart" subtitle="Let VPN clients connect again after a restart without a new sign-in." >}}
  {{< card link="make-the-vpn-faster/" title="Make The VPN Faster" subtitle="Check what limits the speed, and turn on what helps." >}}
  {{< card link="customize-ocserv/" title="Customize ocserv" subtitle="Set options of ocserv that the panel does not have." >}}
  {{< card link="run-behind-a-reverse-proxy/" title="Run Behind A Reverse Proxy" subtitle="Use port 443 for the VPN and for a web server at the same time." >}}
  {{< card link="put-the-panel-behind-cloudflare-access/" title="Put The Panel Behind Cloudflare Access" subtitle="Let Cloudflare check who opens the panel." >}}
  {{< card link="turn-on-fips-mode/" title="Turn On FIPS Mode" subtitle="Use only the algorithms that the US standard FIPS 140 approves." >}}
{{< /cards >}}

To install a new version, see [Update And Remove](../get-started/update-and-remove/). To do this while your users stay connected, see [Upgrade Without Downtime](../several-servers/upgrade-without-downtime/).
