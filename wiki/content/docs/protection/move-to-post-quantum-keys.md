---
title: Move To Post-Quantum Keys
weight: 9
---

A large quantum computer could break the RSA and elliptic-curve keys that most servers use today. No such computer exists yet, but an attacker can record encrypted traffic now and decrypt it when one exists. New kinds of keys, called post-quantum keys, protect against this.

A VPN connection uses two kinds of keys, and they are not equally urgent:

- **Key exchange**: The server and the client agree on a secret for each connection. An attacker who records traffic today needs to break this. Move the key exchange first.
- **Certificates**: The server proves its identity with the key of its certificate. An attacker can only misuse this at the time of the connection, so recorded traffic is not at risk.

## 1. See which keys you have

In the panel, open **Keys and certificates**. The page gives each key one of three ratings:

| Rating | Keys and key exchange |
|---|---|
| Post-quantum | Keys of the kind ML-DSA, and key exchange with ML-KEM. |
| Interim | P-384, P-521, and RSA with 3072 bits or more. A quantum computer could break these keys, but they are the strongest of the older kinds. |
| Advisory | P-256, X25519, EdDSA, and RSA with less than 3072 bits, as the NSA recommends. Signatures with SHA-1 and MD5 also get this rating. Replace these keys. |

If a certificate file also contains the certificates of its CA, the page shows the rating of the weakest key in the file.

The page shows these keys:

- The certificate of the VPN server, and the certificates of the panel, the user portal and the web apps if they have their own.
- The CA for the certificates of VPN users, and the keys of the users' certificates.
- The CA for the users' devices, if the [device check](../require-a-compliant-device/) uses one.
- In a failover cluster, the CA of the cluster and the certificate of this server.

The card **Key exchange** shows which kinds of key exchange the panel and the VPN server offer, and which kinds the connected users have.

![The Key exchange card: X25519MLKEM768 first for the panel, portal and failover, marked Post-quantum; P-256 first for this VPN server, marked Advisory; and the group the open VPN sessions use](/images/panel/key-exchange.png)

On the dashboard, the card **Needs attention** lists every key with the rating Advisory.

Chrome and Edge plan to reject certificates from P-256 CAs from March 15, 2027.

## 2. Move the key exchange {#key-exchange}

{{< tabs >}}
{{< tab name="Docker" >}}
You do not have to do anything. The image offers a key exchange with ML-KEM first. If you set the variable `TLS_PRIORITIES` yourself, remove it to use the image's default.
{{< /tab >}}
{{< tab name="Linux host" >}}
ocserv uses the encryption library GnuTLS, and not every version of GnuTLS has ML-KEM:

- The ocserv packages from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages) for Alpine and for Debian 13 have it.
- Fedora 45 has it and uses it by default.
- The GnuTLS versions of Debian 13 and Alpine themselves do not have it.

1. Check whether your GnuTLS has ML-KEM:

   ```bash
   gnutls-cli --list | grep -i mlkem
   ```

   If the command shows nothing, your GnuTLS does not have ML-KEM.

2. If it does, put this line into `/etc/ocserv/ocserv.conf`. If the file already has a line `tls-priorities` with other options, add these options before `-GROUP-ALL`:

   ```text
   tls-priorities = "NORMAL:%SERVER_PRECEDENCE:-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024:+GROUP-SECP384R1:+GROUP-SECP521R1:+GROUP-SECP256R1:+GROUP-X25519:+GROUP-X448:+GROUP-FFDHE2048:+GROUP-FFDHE3072:+GROUP-FFDHE4096:+GROUP-FFDHE6144:+GROUP-FFDHE8192"
   ```

   The server then prefers ML-KEM. Clients without ML-KEM use P-384 if they can.

3. Restart ocserv.

To see what ocserv offers and in which order, run this command with the value of your `tls-priorities` line:

```bash
gnutls-cli --list --priority 'NORMAL:%SERVER_PRECEDENCE:%COMPAT' | grep '^Groups'
```
{{< /tab >}}
{{< /tabs >}}

The VPN client must also support ML-KEM. See [Which VPN clients support post-quantum keys](#which-vpn-clients-support-post-quantum-keys).

## 3. Replace the keys of certificates

Before you change to ML-DSA, check whether your [VPN clients](#which-vpn-clients-support-post-quantum-keys) and [browsers](#ml-dsa-in-browsers) support ML-DSA. A client without ML-DSA cannot connect to a server that has an ML-DSA key. If you are not sure, use P-384, which all of them support.

In Docker, you choose with the variable `CERT_KEY_TYPE` which kind of key the panel creates. The default is P-384. [Environment variables](../environment-variables/) lists the possible values.

### Certificates that you got from a CA {#your-own-certificates}

The panel cannot replace a certificate that you brought yourself. Ask your CA for a certificate with an ML-DSA key. If the CA does not offer ML-DSA yet, ask for P-384, P-521 or RSA with 3072 bits. [Use Your Own Certificate](../use-your-own-certificate/) explains where to put the files.

On a Linux host, this also applies to the VPN server's certificate, because `ocserv.conf` names its file.

### Certificates of VPN users {#vpn-users-certificates}

**Renew** creates a new certificate for the same key, so it does not change the rating. To give a user a new key:

1. Create a new key file for the user, or sign a certificate request that the user made with a new key. See [Sign In With Certificates](../sign-in-with-certificates/).
2. When the user has the new file, revoke the old certificate.

### The VPN server's key (Docker) {#the-vpn-servers-key-in-the-image}

1. In the panel, open **Keys and certificates**.
2. On the card **VPN server**, select **New key**. The server still uses the old key.
3. Give your users the new pin. A pin is a short text with which a client recognizes the server's key. The onboarding kits and the user portal now show the pins of both keys.
4. When your users have the new pin, select **Switch** on the card of the new key. The server uses the new key immediately.

A client that has only the old pin cannot connect after the switch.

### The image's CA (Docker) {#the-images-ca}

The image has its own CA, which signs the certificates of the VPN server, the panel and the web apps.

1. In the panel, open **Keys and certificates**.
2. On the card **Certificate authority**, select **Replace** and choose the kind of key. Choose ML-DSA only if all browsers that open the panel and the portal [support it](#ml-dsa-in-browsers).
3. Install the new CA on every device that trusts the old one, for example on devices with Cisco Secure Client and on computers that open the panel. The onboarding kits and the user portal now contain both, as `ca.crt` and `ca-new.crt`.
4. When all devices have the new CA, select **Retire**. The dialog lists the VPN users who have not received the new CA yet.

After **Retire**, the server's certificates come from the new CA. The keys of the certificates stay the same, so clients that check the pin can still connect.

If the old CA has the name `VPN CA`, the new one gets the name of your server instead. [Hide The Server With Camouflage](../hide-the-server-with-camouflage/#what-camouflage-cannot-hide) explains why.

### The panel's key (Docker) {#the-panels-key-in-the-image}

On the card **Admin panel**, select **New key**. The panel uses the new key immediately. Browsers that trust the image's CA show no warning. If `CERT_KEY_TYPE` is an ML-DSA kind, the panel gets a P-384 key, because not every browser supports ML-DSA.

### The web apps' key (Docker) {#the-web-apps-key-in-the-image}

The image's CA also signs certificates for the [host names of web apps](../publish-web-apps-through-the-portal/#4-give-an-app-its-own-name) if your own certificates do not contain these names. To replace their key, change `CERT_KEY_TYPE` and start the container again. If `CERT_KEY_TYPE` is an ML-DSA kind, the web apps also get a P-384 key.

### The CA of a failover cluster {#the-failover-ca}

On the primary, open **Keys and certificates** and select **Replace** on the card **Failover CA**. All servers of the cluster then change to the new CA, and failover works during the change. The kind of key comes from the variable `FAILOVER_KEY_TYPE`. The default is ML-DSA-87. See [Replace the failover CA](../set-up-failover/#replace-the-failover-ca).

## Which VPN clients support post-quantum keys

Whether OpenConnect supports ML-KEM and ML-DSA depends on the encryption library that it was built with. We tested these versions against the Docker image:

| OpenConnect | Key exchange | Connects to a server with an ML-DSA-65 key |
|---|---|---|
| 9.21 on Fedora 45 (GnuTLS 3.8.14) | X25519-MLKEM768 | Yes. |
| 9.12 on Alpine 3.24 (OpenSSL 3.5) | X25519-MLKEM768 | Yes. |
| 9.12 on Debian 13 (GnuTLS 3.8.9) | P-384 | No. |
| 9.12 on Ubuntu 24.04 (GnuTLS 3.8.3) | P-384 | No. |
| 9.12 on Ubuntu 26.04 (GnuTLS 3.8.12) | P-384 | No. |

OpenConnect 9.21 from Homebrew on macOS 15.8 has neither ML-KEM nor ML-DSA. Clients without ML-KEM can still connect to a server with an older kind of key.

### Get a newer OpenConnect for Debian and Ubuntu

The ocpanel package repository has OpenConnect 9.21 with ML-KEM and ML-DSA for Debian 13, Ubuntu 24.04 and Ubuntu 26.04. These packages replace the packages `openconnect` and `libopenconnect5` of the system. They bring their own GnuTLS and do not change the GnuTLS of the system.

On the user's computer, add the repository and install the client:

```bash
curl -fsSL https://packages.ocpanel.app/keys/packages.ocpanel.app.gpg \
  | sudo tee /usr/share/keyrings/ocpanel.gpg >/dev/null
. /etc/os-release
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel-openconnect.list
sudo apt update && sudo apt install openconnect
```

If you already added the repository on a Debian 13 host to install ocserv, you need only `sudo apt install openconnect`.

NetworkManager also uses this OpenConnect for the VPN connection. Only its sign-in window still uses the GnuTLS of the system, so the sign-in itself has no ML-KEM.

If you remove the repository later, OpenConnect 9.21 stays installed until you install the older version of your system again.

## Which browsers support ML-DSA {#ml-dsa-in-browsers}

If the image's CA has an ML-DSA key, a browser can open the panel and the portal only if it supports ML-DSA and trusts the CA. We tested these versions with a CA that has an ML-DSA-65 key:

| Browser | Opens the page | Where we installed the CA |
|---|---|---|
| Chrome 158 and Edge 158 on Windows 11 | Yes. | The computer's Trusted Root Certification Authorities. |
| Chrome 158 on Debian 13 | Yes. | Chrome's policy `CACertificates`. The tool `certutil` could not add the CA to the NSS database. |
| Firefox 161 and Firefox ESR 153 on Debian 13 | No. | Firefox's policy `Certificates`. |
| Safari 27.2 and Chrome 158 on macOS 15.8 | No. | macOS refused to add the CA to the System keychain. |
| Safari in the iOS 18.5 Simulator | No. | The Simulator refused to add the CA. |
| Browsers on Android, iPhone and iPad | Not tested. | Not tested. |

Firefox will support ML-DSA certificates from version 162 ([bug 2092696](https://bugzilla.mozilla.org/show_bug.cgi?id=2092696)).
