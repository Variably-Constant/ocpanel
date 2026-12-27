---
title: Make The VPN Faster
weight: 8
---

Two things on the server have a large effect on the speed of the VPN: packet bursts, and special AES instructions in the processor. To see whether your server uses them, open **Settings** in the panel, select the tab **Connections**, and look at the card **Speed**.

![The card Speed on the Settings page. It shows that both VPN sessions use packet bursts, and that the processor has instructions for AES](/images/panel/speed.png)

Two other things can also make the VPN slow:

- **UDP does not get through.** VPN clients then use only TCP, which is slower. Make sure that the port of the VPN is also open for UDP in your router and firewall.
- **The internet connection of the server is slow.** A client that uses the internet through the VPN downloads all data to the server first, and the server then sends it to the client. The upload speed of the server's internet connection is therefore the limit for the client's downloads.

## Packet bursts

All data in a network is divided into small packets. Without packet bursts, ocserv processes each packet separately. With packet bursts, ocserv processes many packets in one step. This makes the VPN faster, and the server needs less of its processor.

Packet bursts are on by default, if your ocserv supports them:

- The ocserv in the Docker image supports them. The ocserv for Alpine and Debian 13 from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages) supports them too.
- The ocserv packages of Debian, Ubuntu and Fedora themselves do not support them. If you use one of them, the page **Settings** shows **Off**, and you cannot turn packet bursts on.

If you install ocserv from the ocpanel package repository later, ocpanel turns packet bursts on by itself within a few seconds.

We measured the speed of one VPN client on a computer with an AMD Ryzen 9 7900X. The numbers are in Mbit/s:

| Direction | Without packet bursts | With packet bursts |
| --- | --- | --- |
| Download over UDP | 722 | 1,455 |
| Upload over UDP | 393 | 1,238 |
| Download over TCP | 737 | 1,388 |
| Upload over TCP | 242 | 1,011 |

One VPN session can use only one core of the processor. Several clients together can therefore be faster than a single one.

### Calls and games during a download

When a user downloads a large file over a slow line, packets have to wait in the server. Without a limit, a phone call or a game in the same VPN session would then be delayed. ocserv prevents this. When packets wait too long, it drops a few of them on purpose. The download then becomes a little slower, and the dropped packets are sent again, so no data is lost.

In our test with a line of 10 Mbit/s, a small packet waited 57 ms during a download. Without packet bursts, it waited 354 ms.

### Turn packet bursts off

If a VPN client has problems, you can turn packet bursts off to find out whether they are the cause:

1. Open **Settings**, and select the tab **Connections**.
2. Set **Pass packets in bursts** to **Off**, and select **Save settings**. In Docker, you can also set the variable `PACKET_BURSTS=false`.
3. Disconnect the VPN client, and connect it again. The change applies only to new sessions.

## AES instructions in the processor

The VPN encrypts all data, usually with the method AES. Most processors have special instructions that make AES very fast. Some small or old processors do not have them. A virtual machine has them only if you have chosen a processor type that includes them.

If the card **Speed** shows **Not available** beside **AES in the processor**, the server does not have these instructions. AES is then slow. Another method, ChaCha20-Poly1305, is just as safe and does not need special instructions. In our test without the AES instructions, ocserv needed 5.4 to 6.6 seconds of computing time for 1 GB of data with AES, and only 2.0 to 2.8 seconds with ChaCha20.

What to do:

{{< tabs >}}
{{< tab name="Docker" >}}
You do not have to do anything. When the processor has no AES instructions, the container uses ChaCha20 by itself and writes a line about it to its log. If you have set the variable `TLS_PRIORITIES`, the container uses your order instead.
{{< /tab >}}
{{< tab name="Linux host" >}}
Tell ocserv to use ChaCha20 first. Change the line `tls-priorities` in `/etc/ocserv/ocserv.conf`, and then restart ocserv:

- **If the file has no line `tls-priorities`**, add this one. It contains the same methods as the default of ocserv, but with ChaCha20 first:

  ```text
  tls-priorities = "NORMAL:%SERVER_PRECEDENCE:%COMPAT:-CIPHER-ALL:+CHACHA20-POLY1305:+AES-256-GCM:+AES-256-CCM:+AES-256-CBC:+AES-128-GCM:+AES-128-CCM:+AES-128-CBC"
  ```

  If the file also contains `cisco-client-compat = true`, add `:-VERS-TLS1.3` before the last quotation mark. ocserv does not use TLS 1.3 together with this setting by default.

- **If the file already has this line**, add the following text at the end of its value, before the last quotation mark. A VPN client that supports none of these three methods can then not connect any more:

  ```text
  :-CIPHER-ALL:+CHACHA20-POLY1305:+AES-256-GCM:+AES-128-GCM
  ```
{{< /tab >}}
{{< /tabs >}}

**If the server is a virtual machine**, it is better to choose a processor type with AES instructions. In Proxmox VE, the types `host` and `x86-64-v2-AES` have them, and the type `kvm64` does not.

## Network cards that encrypt IPsec

Some network cards can encrypt IPsec themselves, so that the processor has less work. ocpanel does not use this for its [IPsec tunnels](../connect-a-gateway-with-ipsec/). The Linux kernel does not allow it for this kind of tunnel since version 6.16. The processor therefore does the encryption. In our test, one core of the processor encrypted about 4 Gbit/s.
