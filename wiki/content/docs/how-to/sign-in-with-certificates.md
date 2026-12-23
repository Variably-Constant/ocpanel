---
title: Sign In With Certificates
weight: 5
---

ocserv can sign VPN users in with a client certificate instead of their password, or together with it. ocpanel keeps a certificate authority for that alone, the client CA, in `/var/lib/ocpanel/certs`. It makes the CA when it first starts and signs nothing else with it, so no other certificate, such as the server's, can sign anyone in. The CA's key and the keys the panel makes for users are P-384 unless [`CERT_KEY_TYPE`](../../reference/environment-variables/#admin-panel) names another kind. To issue them from a CA of your own instead, see [Use your own CA](#use-your-own-ca).

## 1. Point ocserv at the client CA

On **Keys and certificates**, under **VPN users' certificates**, the panel shows the lines ocserv.conf needs for certificate sign-in, with a button to copy them:

```
ca-cert = /var/lib/ocpanel/certs/client-ca-bundle.pem
crl = /var/lib/ocpanel/certs/client-crl.pem
cert-user-oid = 0.9.2342.19200300.100.1.1
```

Add them to ocserv.conf, then choose how users sign in with its `auth` lines, here with the password file `/etc/ocserv/ocpasswd`:

| A user signs in with | ocserv.conf |
|---|---|
| a certificate alone | `auth = "certificate"` and `cert-group-oid = 2.5.4.11` |
| a certificate and the password | `auth = "certificate"`, then `auth = "plain[passwd=/etc/ocserv/ocpasswd]"` |
| a certificate or the password | `auth = "plain[passwd=/etc/ocserv/ocpasswd]"`, `enable-auth = "certificate"` and `cert-group-oid = 2.5.4.11` |

and restart ocserv:

```bash
sudo systemctl restart ocserv
```

The certificate names the user in its user ID field and their groups in its organizational unit fields, so a certificate for `alex` in the group `staff` signs in as `alex` with the settings of `staff`. With the certificate and the password together, the user must sign in with the password of the user the certificate names, and the groups come from the password file, which is why that row has no `cert-group-oid`. A code from the [one-time-password file](../add-two-factor-login/) is asked with the password whenever the password is.

## 2. Issue a certificate

### In the admin panel

On **Keys and certificates**, under **VPN users' certificates**, choose the user and how the key comes to be, then **Issue a certificate**:

![The VPN users' certificates section: the form to issue a certificate, and the certificates issued so far with buttons to renew and revoke each](/images/panel/certificates-users.png)

- **A new key in a key file:** the panel makes a key and its certificate and issues them once, in a PKCS#12 file with a generated passphrase. It keeps neither, so give the user the file and the passphrase then, by two different ways. Choose **3DES, for older devices** for macOS 14 or earlier, iOS 17 or earlier and some Android versions, which cannot open AES-256 key files.
- **The user's own key, from a signing request:** paste the user's certificate signing request (CSR), and the panel signs a certificate for its key, which never leaves the user's device. The certificate names the user and their groups, whatever the request says. A key weaker than RSA 2048 is refused.

![An issued certificate's key file, shown once: the passphrase, the encryption, and the button to download the file](/images/panel/certificate-issued.png)

A certificate is valid for `PANEL_CLIENT_CERT_DAYS` days, 365 by default, and the page warns from 30 days before it expires.

### From the command line

In a root shell, such as `sudo -i`, make the key and the certificate with the client CA's key:

```bash
cd /root &&
  certtool --generate-privkey --key-type=ecdsa --curve=secp384r1 --outfile alex-key.pem &&
  printf "uid = alex\ncn = alex\nunit = staff\nexpiration_days = 365\nsigning_key\ntls_www_client\n" >alex.tmpl &&
  certtool --generate-certificate --load-privkey alex-key.pem \
    --load-ca-certificate /var/lib/ocpanel/certs/client-ca.pem \
    --load-ca-privkey /var/lib/ocpanel/certs/client-ca-key.pem \
    --template alex.tmpl --outfile alex-cert.pem &&
  certtool --to-p12 --load-privkey alex-key.pem --load-certificate alex-cert.pem \
    --p12-name alex --pkcs-cipher aes-256 --outder --outfile alex.p12 &&
  rm -f alex-key.pem alex.tmpl
```

`certtool --to-p12` asks for a passphrase that protects the key file. Keep the certificate, here `/root/alex-cert.pem`, to revoke it later. For older devices, make the file with `--pkcs-cipher 3des-pkcs12 --hash SHA1` instead.

## 3. Connect with it

- **OpenConnect:** `openconnect --certificate alex.p12 vpn.example.com`, which asks for the passphrase. With a certificate from a signing request, `--certificate alex-cert.pem --sslkey alex-key.pem`.
- **Cisco Secure Client and AnyConnect:** import `alex.p12` into the user's certificate store, then connect as usual.
- **Network Manager:** choose the certificate and key in the VPN connection's settings.

## Renew and revoke

### In the admin panel

On **Keys and certificates**, **Renew** issues a new certificate the same way, naming the user's groups as they are then, and leaves the old one valid until it expires. **Revoke** stops one at once and ends its user's sessions. Removing a user revokes their certificates. While certificates sign users in, the panel also refuses a certificate whose user is locked or no longer in the password file. Every issue, renewal and revocation is in the audit log.

### From the command line

Put the certificate in `/var/lib/ocpanel/certs/client-revoked` and restart ocpanel, which writes the revocation list again as it starts. ocserv loads a changed list by itself.

```bash
sudo install -d -m 700 /var/lib/ocpanel/certs/client-revoked
sudo install -m 600 /root/alex-cert.pem /var/lib/ocpanel/certs/client-revoked/alex-cert.pem
sudo systemctl restart ocpanel
```

The revocation list is valid for a year, and ocpanel writes it again at every start and once a day. On an OpenRC host, restart with `rc-service` instead of `systemctl`.

## Replace the client CA

To move VPN users to a CA on another kind of key, such as ML-DSA, an owner replaces the client CA on **Keys and certificates**. **Replace** on the VPN users' CA makes a new CA on the kind of key `CERT_KEY_TYPE` names, and new certificates come from it. ocserv trusts both CAs at once, with no restart, so users keep signing in with their old certificates while they get new ones. The new CA's card shows how many users have a certificate from it.

Once they all do, **Retire** on the old CA leaves the new one as the only CA at once; its dialog names anyone still without a certificate from the new CA. Sessions already connected stay connected. Both steps are in the audit log.

The panel replaces the CA only while ocserv.conf's `ca-cert` names `/var/lib/ocpanel/certs/client-ca-bundle.pem`, the bundle of both CAs. If it names `client-ca.pem`, as the lines did in ocpanel 1.1.0 and earlier, change it to the bundle and restart ocserv first. A CA that `CLIENT_CA_CERT` names is yours to replace.

## Use your own CA

To issue VPN users' certificates from a CA of your own, name its certificate and key in `/etc/ocpanel/ocpanel.env` and restart ocpanel:

```bash
CLIENT_CA_CERT=/etc/pki/vpn/client-ca.pem
CLIENT_CA_KEY=/etc/pki/vpn/client-ca-key.pem
```

ocpanel then signs the certificates and the revocation list with that key, keeps the revocation list and the revoked certificates in `/var/lib/ocpanel/certs`, and makes no CA of its own. The lines on **Keys and certificates** name the bundle, which then contains your CA. ocserv signs in every certificate that CA signs with a user ID in it, so use one that signs nothing else.
