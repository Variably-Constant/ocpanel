---
title: Move To Post-Quantum Keys
weight: 5
---

A large enough quantum computer will break the elliptic-curve and RSA keys in use today. Traffic recorded now can be read once one exists, so key exchange matters first.

## Standings

**Keys and certificates** gives each key one of three standings:

| Standing | Keys and key exchange |
|---|---|
| Post-quantum | ML-DSA keys, and key exchange with ML-KEM |
| Interim | P-384, P-521, and RSA of 3072 bits or more |
| Advisory | P-256, X25519, EdDSA, and RSA below 3072 bits, per the NSA's advisory; also SHA-1 and MD5 signatures |

Chrome and Edge plan to stop trusting certificates from P-256 CAs on March 15, 2027. A certificate whose file contains its chain stands no better than the weakest key in it.

## See each key's standing

### In the admin panel

**Keys and certificates** shows each certificate's key, signature and standing:

- the VPN server's certificate, and the panel's and the user portal's when they have their own;
- the CA of VPN users' certificates, and the key of each user's certificate, with a count of the keys of those that still sign in;
- in a failover cluster, the cluster's CA and this server's certificate.

**Key exchange** shows the groups the panel offers, the groups ocserv's `tls-priorities` enable, each with the preferred one first, and the groups the connected sessions use.

![The Key exchange card: X25519MLKEM768 first for the panel, portal and failover, marked Post-quantum; P-256 first for this VPN server, marked Advisory; and the group the open VPN sessions use](/images/panel/key-exchange.png)

The dashboard's **Needs attention** card lists everything under advisory.

### From the command line

A certificate's key and signature, here the file `server-cert` names in ocserv.conf:

```bash
sudo certtool --certificate-info --infile /etc/ocserv/server-cert.pem \
  | grep -E 'Public Key Algorithm|Security Level|Curve|Signature Algorithm'
```

The key exchange groups ocserv enables, preferred first. Give `--priority` the value of `tls-priorities` in ocserv.conf, or ocserv's default, shown here, when it sets none:

```bash
gnutls-cli --list --priority 'NORMAL:%SERVER_PRECEDENCE:%COMPAT' | grep '^Groups'
```

## Act on an advisory

### Your own certificates

The panel does not replace a certificate you brought: the VPN server's in ocserv.conf, `PANEL_CERT`, the user portal's, or `CLIENT_CA_CERT`. Ask your CA or vendor for ML-DSA, or for P-384, P-521 or RSA 3072 meanwhile. [Use Your Own Certificate](../use-your-own-certificate/) shows where the files go.

### VPN users' certificates

**Renew** keeps a certificate's key. To give a user a new key, issue them a new key file, or sign a request for a new key of their own, then revoke the old certificate. The panel makes keys of the kind [`CERT_KEY_TYPE`](../../reference/environment-variables/) names, P-384 unless set.

### The VPN server's key in the image

In the docker-openconnect image, **New key** on the **VPN server** card makes a key on the kind `CERT_KEY_TYPE` names, with a certificate from the image's CA. Until you switch, onboarding kits, the user portal and emailed kits give both keys' pins, so a client given both connects before and after the switch. **Switch** on the new key's card moves ocserv to it at once. A client that pins only the old key then stops connecting. On an ML-DSA key, every client must verify ML-DSA in each handshake: OpenConnect built with OpenSSL 3.5, as on Alpine 3.24, connects to an ML-DSA-65 server key, and OpenConnect built with GnuTLS 3.8.9, as on Debian 13, does not; see [OpenConnect on clients](#openconnect-on-clients). On a plain host the server certificate is ocserv.conf's own; see [Your own certificates](#your-own-certificates).

### The image's CA

In the docker-openconnect image, **Replace** on the **Certificate authority** card makes a new CA on the kind of key you pick: the classical kind `CERT_KEY_TYPE` names, or P-384 when it names ML-DSA; or ML-DSA, at the level `CERT_KEY_TYPE` names or ML-DSA-65, which not every browser that opens the panel or the portal can verify yet (see [ML-DSA in browsers](#ml-dsa-in-browsers)). Until you retire the old one, the page, onboarding kits, the user portal and emailed kits offer both, as `ca.crt` and `ca-new.crt`: install the new one wherever the old one is trusted, such as devices with Cisco Secure Client and browsers that open the panel. **Retire** then issues the VPN server's and the panel's certificates again from the new CA with their own keys, so pins still match. Its dialog names the VPN users no kit or portal page has given the new CA yet.

### The panel's key in the image

**New key** on the **Admin panel** card gives the panel a key on the kind `CERT_KEY_TYPE` names, or P-384 when it names ML-DSA, with a certificate from the image's CA, at once. Browsers trust the panel through the CA, so they see no change.

### ML-DSA in browsers

A browser opens the panel and the user portal only when it verifies the image's CA, so after an ML-DSA CA's retirement only browsers that verify ML-DSA certificates open them, each with the CA installed where it looks for one. Checked with these versions:

| Browser | A certificate from an ML-DSA CA | The CA trusted through |
|---|---|---|
| Chrome 158 and Edge 158 on Windows 11 | Verified | The computer's Trusted Root Certification Authorities |
| Chrome 158 on Debian 13 | Verified | Chrome's `CACertificates` policy; `certutil` would not add the CA to the NSS database |
| Firefox 161 and Firefox ESR 153 on Debian 13 | Refused | Firefox's `Certificates` policy, which stored it in the profile |
| Safari 27.2 and Chrome 158 on macOS 15.8 | Refused | The System keychain, which would not import the ML-DSA CA |
| Safari in the iOS 18.5 Simulator | Refused | The Simulator's keychain, which would not import it either |
| Browsers on Android, and on iPhone and iPad devices | Not checked | |

Chrome 158 in a Debian 13 container opened pages whose P-384 and ML-DSA-65 certificates came from an ML-DSA-65 CA in its `CACertificates` policy, and refused them with the CA in its NSS database, where `certutil` would not add it. Firefox 161.0.1, Mozilla's current release, and Debian 13's Firefox ESR 153.8 refused a P-384 certificate from an ML-DSA-65 CA that their `Certificates` policy had installed, and could not complete a handshake signed with ML-DSA-65; both opened a page whose certificate came from a P-384 CA installed the same way. Mozilla's [bug 2092696](https://bugzilla.mozilla.org/show_bug.cgi?id=2092696), Support ML-DSA certificates, is fixed for Firefox 162. On Windows 11, Chrome 158 and Edge 158 opened pages whose P-384 and ML-DSA-65 certificates came from an ML-DSA-65 CA in the computer's Trusted Root Certification Authorities, and refused them with `ERR_CERT_AUTHORITY_INVALID` once it was removed; Windows' own `certutil -verify` built the same chains to that root. On a macOS 15.8 runner, `security add-trusted-cert` refused the ML-DSA-65 CA ("Unknown format in import"), so Safari 27.2 and Chrome 158 refused its pages while opening the P-384 CA's, and Safari could not complete a handshake signed with ML-DSA-65; in the iOS 18.5 Simulator, `simctl keychain add-root-cert` refused the CA as well, and Safari called its page not private.

### The failover CA

On the primary, **Replace** on the **Failover CA** card moves every member of the cluster to a new CA on the kind of key `FAILOVER_KEY_TYPE` names, ML-DSA-87 unless set, with no gap in failover. See [Replace the cluster's CA](../set-up-failover/#replace-the-clusters-ca).

### Key exchange

ocserv offers an ML-KEM group only when its GnuTLS has one and `tls-priorities` enables it, which GnuTLS's `NORMAL` does not. The docker-openconnect image's ocserv and the ocserv packages on packages.ocpanel.app, for Alpine and in the apt repository's trixie suite for Debian 13, link a GnuTLS built with leancrypto that has the hybrid groups X25519-MLKEM768, SECP256R1-MLKEM768 and SECP384R1-MLKEM1024, and the image's default `TLS_PRIORITIES` lists them first. Debian 13's and Alpine's own GnuTLS have none. Fedora 45's has them, and its system policy, `@SYSTEM`, lists them first. To see what yours has:

```bash
gnutls-cli --list | grep -i mlkem
```

On a host whose GnuTLS has them, list them first in ocserv.conf, then P-384 and P-521 ahead of P-256 and X25519 for clients without them, keeping any other options your line has before `-GROUP-ALL`, then restart ocserv:

```text
tls-priorities = "NORMAL:%SERVER_PRECEDENCE:-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024:+GROUP-SECP384R1:+GROUP-SECP521R1:+GROUP-SECP256R1:+GROUP-X25519:+GROUP-X448:+GROUP-FFDHE2048:+GROUP-FFDHE3072:+GROUP-FFDHE4096:+GROUP-FFDHE6144:+GROUP-FFDHE8192"
```

### OpenConnect on clients

A VPN client gets ML-KEM key exchange, and connects to an ML-DSA server key, only when the TLS library its OpenConnect is built with has them. Against the docker-openconnect image:

| OpenConnect | Key exchange with the image | An ML-DSA-65 server key |
|---|---|---|
| 9.21 on Fedora 45, built with GnuTLS 3.8.14 | X25519-MLKEM768 | Connects |
| 9.12 on Alpine 3.24, built with OpenSSL 3.5 | X25519-MLKEM768 | Connects |
| 9.12 on Debian 13, built with GnuTLS 3.8.9 | P-384 | Does not connect |
| 9.12 on Ubuntu 24.04, built with GnuTLS 3.8.3 | P-384 | Does not connect |
| 9.12 on Ubuntu 26.04, built with GnuTLS 3.8.12 | P-384 | Does not connect |

A client without ML-KEM still connects to a classical server key, and the image gives it P-384 key exchange where it offers P-384. Homebrew's OpenConnect 9.21 on macOS 15.8 is built with a GnuTLS 3.8.14 that has neither ML-KEM nor ML-DSA.

#### OpenConnect from packages.ocpanel.app

For Debian 13, Ubuntu 24.04 and Ubuntu 26.04, the package repository has OpenConnect 9.21 built with a GnuTLS of its own that has leancrypto's ML-KEM and ML-DSA, in the suite named for each release: `trixie`, `noble` and `resolute`. Its openconnect and libopenconnect5 replace the release's own 9.12, and the system's GnuTLS stays as it is. With ocserv on the image's TLS priorities, it negotiated X25519-MLKEM768 on all three releases, against a P-384 and an ML-DSA-65 server key. Add the repository's key and your release's suite, then install it:

```bash
curl -fsSL https://packages.ocpanel.app/keys/packages.ocpanel.app.gpg \
  | sudo tee /usr/share/keyrings/ocpanel.gpg >/dev/null
. /etc/os-release
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel-openconnect.list
sudo apt update && sudo apt install openconnect
```

A Debian 13 host that already has the `trixie` suite for ocserv has the client in it too, and needs only `sudo apt install openconnect`.

NetworkManager's OpenConnect plugin starts this openconnect for the tunnel, so the tunnel gets ML-KEM too. Its sign-in dialog, from network-manager-openconnect-gnome, runs libopenconnect in a process that has already loaded the release's own GnuTLS, so the sign-in itself uses that GnuTLS, without ML-KEM.

Removing the suite leaves 9.21 installed until you downgrade to the release's own version.
