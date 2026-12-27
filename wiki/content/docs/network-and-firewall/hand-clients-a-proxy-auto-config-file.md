---
title: Give Clients A Proxy Auto-config File
weight: 6
---

Some companies use a web proxy, which is a server that opens websites for the browsers of the employees. A proxy auto-config file (PAC file) tells a browser for which websites it uses the proxy, and which ones it opens directly.

The VPN server can send the address of such a file to each VPN client. You need a web server on which the file is stored.

**This works only with Cisco Secure Client and AnyConnect.** OpenConnect receives the address too, but it does not change the settings of the computer. With OpenConnect, your users have to enter the proxy in the settings of the system or the browser.

## Set the address

In the panel, open **Settings**, and select the tab **Web proxy**. Enter the address of the file in **Proxy auto-config (PAC) URL**, and select **Save settings**. Each VPN client gets the address the next time it connects. If the field is empty, the server sends no address.

![The tab Web proxy of the Settings page with the address of a PAC file that contains the name of the user](/images/panel/settings-web-proxy.png)

You can also do this without the panel:

{{< tabs >}}
{{< tab name="Docker" >}}
```yaml
    environment:
      PROXY_PAC_URL: https://proxy.example.com/vpn.pac
```
{{< /tab >}}
{{< tab name="Linux host" >}}
Add this line to `/etc/ocserv/ocserv.conf`, and run `sudo occtl reload`:

```text
proxy-url = "https://proxy.example.com/vpn.pac"
```
{{< /tab >}}
{{< /tabs >}}

The address must begin with `http://` or `https://`. It must not contain spaces, double quotation marks or backslashes.

## Use a different file for each user or group

Write `%{U}` in the address where the name of the user should be, or `%{G}` for the name of the group. With the address `https://proxy.example.com/%{U}.pac`, for example, the user `alice` gets the address `https://proxy.example.com/alice.pac`.

## Check whether a client gets the address

Connect with OpenConnect and the option `-v`. The program then shows everything that the server sends. Look for this line:

```text
X-CSTP-MSIE-Proxy-Pac-URL: https://proxy.example.com/alice.pac
```
