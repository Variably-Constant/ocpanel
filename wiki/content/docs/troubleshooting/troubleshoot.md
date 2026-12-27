---
title: Connection Problems
weight: 2
---

If a user cannot connect, first find out whether the connection gets to the server:

1. In the panel, open **Live events**.
2. Search for the name or the address of the user.

**If there is a row**, it shows why the server refused the user. Look for the reason in the next section.

**If there is no row**, the connection did not get to the server. Check these points:

- Did the user enter the correct address and the correct port?
- Does the router forward the port to the server, and does every firewall in front of the server allow it?
- Is the address of the user on the page **Bans**?
- Does a [country rule](../block-countries/) drop connections from the user's country?
- Is a [lockdown](../stop-password-attacks/) active?

## A user is refused with the correct password

| What you see | What to do |
|---|---|
| The address of the user is banned. | Someone entered too many wrong passwords from this address. [Lift the ban](../ban-and-block-addresses/#lift-a-ban). |
| "Password sign-ins from new networks are paused, because many sign-ins failed" | Someone attacks the server or the account of this user. See [Let a user in during an attack](#let-a-user-in-during-an-attack). |
| The location checks refused the sign-in. | The user signed in from an unusual place. [Allow the place](../check-where-sign-ins-come-from/#4-help-a-user-who-was-refused). |
| The device check refused the sign-in. | The device is not compliant or has no valid certificate. See [Require A Compliant Device](../require-a-compliant-device/). |
| The user used all of their data allowance, or their last day is over. | Change the allowance or the day in the row of the user. See [Set Data Allowances And Last Days](../set-data-allowances-and-last-days/). |
| The user is locked. | On the page **VPN users**, select **Unlock** for the user. |

### Let a user in during an attack

During a lockdown, or while the account of a user is locked for new networks, the password works only from networks and browsers that the user used before. You have two ways to help the user:

- **The user has a passkey or a company account**: The user signs in to the portal with it. This works from every network. The server then records the network for this user, and the user can also connect to the VPN from there.
- **The user has only a password**: In the panel, open **Bans** and select the tab **Attack protection**. Select **Lift the lock** in the row of the account. If the whole server is locked down, select **End the lockdown**. Do this only if the attack is over.

[Stop Password Attacks](../stop-password-attacks/) explains lockdowns and locks.

## The client does not trust the server

### Cisco Secure Client shows an untrusted server

The device does not trust the certificate of the server. You can solve this in two ways:

- Use a certificate from a public CA. See [Use Your Own Certificate](../use-your-own-certificate/).
- Install the certificate of the server's CA on the device. In Docker, this is the file `/config/certs/ca.pem`. Users find it as `ca.crt` in the portal on the page **Connect**.

### OpenConnect asks whether to accept the certificate

This is normal when a user connects for the first time and the certificate is not from a public CA. The user compares the text in the client with the text in their onboarding kit or in the portal on the page **Connect**. If the two are the same, the user accepts the certificate.

- Most clients show the key pin, which begins with `pin-sha256:`. It changes only when the server gets a new key.
- OpenConnect for Android and the network settings of GNOME show the SHA-1 fingerprint of the certificate. It changes each time the certificate is renewed.

### The client shows that the key has changed

Either you gave the server a new key, or someone is trying to intercept the connection. Compare the pin in the client with the pin in the portal before the user accepts the new key.

## Cisco Secure Client cannot connect to a server with camouflage

The client needs a profile from the server before it connects for the first time. See [Set up Cisco Secure Client](../hide-the-server-with-camouflage/#set-up-cisco-secure-client).

## The connection is slow

A VPN connection is faster over UDP than over TCP. Check on the server which one the client uses:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect occtl show users
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo occtl show users
```
{{< /tab >}}
{{< /tabs >}}

If the row of the user shows `(no-dtls)`, the client uses only TCP. There are two possible reasons:

- **UDP does not get to the server.** Forward the UDP port on your router, and allow it in every firewall in front of the server. The UDP port has the same number as the TCP port, unless you changed `UDP_PORT` in Docker or `udp-port` in `ocserv.conf`. In the router and in the compose file, the UDP port must have the same number as on the server, for example `"4443:4443/udp"`.
- **The client cannot use UDP with this server.** This applies to versions of OpenConnect that were built with OpenSSL, such as the package of Alpine. The packages of Debian, Ubuntu and Fedora can use UDP.

If the client already uses UDP, see [Make The VPN Faster](../make-the-vpn-faster/).

## A computer in the network does not respond

The user is connected but cannot open a certain computer or website in your network.

1. In the panel, open **VPN users** and select the user. Under **What sessions get**, check whether the network of the computer is in the routes. If it is not, add the network. See [Tunnel Only Some Networks](../tunnel-only-some-networks/).
2. Open **Firewall** and check whether a rule allows the connection. If you turned on logging for a rule that refuses connections, **Live events** shows the refused connections. See [Control What VPN Clients Can Connect To](../control-what-vpn-clients-reach/).
3. Check the firewall of the computer itself. For example, Windows refuses connections from other networks until you allow them.

## Get more details in the log

1. In the panel, open **Settings** and select the tab **Tunnel and firewall**.
2. Set **Log level** to **Debugging**. If you also want to see the requests of the clients, choose **HTTP**.
3. Restart the server. This disconnects your users for a short time, unless you [keep them signed in](../keep-users-signed-in-through-a-restart/).
4. Set the log level back when you are done, because the log becomes large.

In Docker, you can also set the variable `LOG_LEVEL` to `3` or `4`.

This command shows the complete configuration that ocserv uses in Docker:

```bash
docker exec openconnect cat /run/ocserv/ocserv.conf
```
