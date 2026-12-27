---
title: Turn On FIPS Mode
weight: 12
---

FIPS 140 is a standard of the US government for encryption. Some authorities and companies may use only software that uses the algorithms of this standard. If this rule applies to you, turn on FIPS mode. The VPN, the admin panel, the user portal and the web apps then use only these algorithms:

| Part of the encryption | What FIPS mode allows |
|---|---|
| **Version of TLS** | TLS 1.3 and TLS 1.2. |
| **Cipher** | AES-256-GCM and AES-128-GCM. |
| **Key exchange** | P-384 and P-256 for the VPN. Only P-384 for the panel, the portal and the web apps. |
| **Certificates** | Certificates with a P-384 or P-256 key. |

If this rule does not apply to you, leave FIPS mode off. It does not make your VPN safer. For example, there is no key exchange in FIPS mode that [protects against quantum computers](../move-to-post-quantum-keys/).

FIPS mode does not mean that the software is certified. ocpanel has no FIPS 140-3 certificate, and the encryption libraries in the Docker image and in our ocserv packages do not have one either. If you must use certified software, ask the maker of your Linux distribution which of its libraries have a certificate.

## What you need

- **A certificate with a suitable key**: The certificate of the VPN server must have a P-384 or P-256 key. The certificates that the Docker image creates itself have a P-384 key. If you use [your own certificate](../use-your-own-certificate/), this command shows its key:

  ```bash
  sudo openssl x509 -in /etc/letsencrypt/live/vpn.example.com/cert.pem -noout -text | grep 'Public'
  ```

  The key is suitable if you see `id-ecPublicKey` and `(384 bit)` or `(256 bit)`. If you see `rsaEncryption`, you need a new certificate. With certbot, this command creates it:

  ```bash
  sudo certbot renew --cert-name vpn.example.com --key-type ecdsa --elliptic-curve secp384r1 --force-renewal
  ```

- **Client certificates with a suitable key**: If your users [sign in with certificates](../sign-in-with-certificates/), their certificates need a P-384 or P-256 key too. The certificates that the panel creates have a P-384 key, unless you have set the variable `CERT_KEY_TYPE` to another kind.
- **On a Linux host, a suitable encryption library**: ocserv uses the library GnuTLS. Not every distribution builds this library with FIPS mode:

  | Your system | What you need |
  |---|---|
  | Fedora, RHEL, AlmaLinux and Rocky Linux | You can use the ocserv of your distribution. |
  | Debian 13 and Alpine | You need the ocserv from the [ocpanel package repository](../install-on-a-linux-host/). |
  | Ubuntu | FIPS mode does not work. |

## Turn FIPS mode on

{{< tabs >}}
{{< tab name="Docker" >}}
In the admin panel:

1. Open **Settings**, and select the tab {{< ui "Tunnel and firewall" >}}.
2. Set **FIPS mode** to **On**, and select **Save settings**.
3. Restart the container with `docker restart openconnect`.

If you do not use the panel, set the variable in `docker-compose.yml`, and start the container again with `docker compose up -d`:

```yaml
    environment:
      FIPS_MODE: "true"
```

If you have set the variable `TLS_PRIORITIES`, remove it. The container does not start with both variables.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Open **Settings** in the panel, and select the tab {{< ui "Tunnel and firewall" >}}.
2. Set **FIPS mode** to **On**, and select **Save settings**. The panel and the portal use FIPS mode from now on.
3. Select {{< ui "Restart ocserv" >}} at the top of the page. This interrupts all VPN connections for a few seconds. After that, the VPN uses FIPS mode too.
{{< /tab >}}
{{< /tabs >}}

If your server cannot use FIPS mode, the panel shows the reason and does not turn it on.

To turn FIPS mode off, set the same field to **Off**, and restart the container or ocserv again. Do this soon after you have saved the change. Until the restart, some clients with TLS 1.2 may not be able to connect.

## What changes for your users

- Most clients send all data over TCP instead of UDP. This makes the VPN slower. It applies to Cisco Secure Client, and to the OpenConnect of Debian, Fedora, AlmaLinux and most other Linux distributions.
- A client that supports only other algorithms cannot connect any more.

ocpanel also uses only these algorithms when it connects to other servers, for example to your identity provider or your mail server. These servers must therefore support TLS 1.2 or TLS 1.3 with AES-GCM, and P-384 or P-256. Most servers do.

## Check that FIPS mode is on

Run these two commands on another computer. Replace the name and the port with those of your server. In Docker, the port is usually 4443.

```bash
openssl s_client -connect vpn.example.com:443 -groups P-384 </dev/null
openssl s_client -connect vpn.example.com:443 -groups X25519 </dev/null
```

The first command shows the certificate of the server. The second command must show `no peer certificate available`, because FIPS mode does not allow X25519.

## What ocpanel changes on a Linux host

ocpanel changes these lines in `/etc/ocserv/ocserv.conf`:

| Line | What it does |
|---|---|
| `tls-priorities` | It lists the algorithms that ocserv may use. |
| `dtls-legacy = false` | It turns off the older UDP connection of Cisco clients, which can use other algorithms. |
| `udp-port = 0` | It turns off UDP for all clients. ocpanel only sets this line if your ocserv does not turn off the older UDP connection by itself. This is the case for the ocserv of Fedora, RHEL, AlmaLinux and Rocky Linux while `cisco-client-compat` is on. |

Each of your own lines stays in a comment above the new line. When you turn FIPS mode off, ocpanel puts your lines back.

ocpanel also sets the variable `GNUTLS_FORCE_FIPS_MODE` for the service of ocserv. This variable turns on the FIPS mode of GnuTLS. It is in the file `/etc/systemd/system/ocserv.service.d/ocpanel-fips.conf`, or on Alpine in `/etc/conf.d/ocserv`.

If you remove ocpanel, ocserv stays in FIPS mode. If you do not want this, turn FIPS mode off first.

## Which algorithms ocserv may use

In FIPS mode, `tls-priorities` in the configuration of ocserv has one of these values. Both allow the same algorithms. The value for a Linux host is shorter, because the ocserv of some distributions does not accept a long one.

{{< tabs >}}
{{< tab name="Docker" >}}
```text
NORMAL:%SERVER_PRECEDENCE:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-CIPHER-ALL:+AES-256-GCM:+AES-128-GCM:-MAC-ALL:+AEAD:-KX-ALL:+ECDHE-ECDSA:-GROUP-ALL:+GROUP-SECP384R1:+GROUP-SECP256R1:-SIGN-ALL:+SIGN-ECDSA-SECP384R1-SHA384:+SIGN-ECDSA-SECP256R1-SHA256:+SIGN-ECDSA-SHA384
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```text
SUITEB192:%SERVER_PRECEDENCE:%PROFILE_MEDIUM:+VERS-TLS1.3:+AES-128-GCM:+GROUP-SECP256R1:+SIGN-ECDSA-SECP256R1-SHA256
```
{{< /tab >}}
{{< /tabs >}}
