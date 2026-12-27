---
title: Sign In With Certificates
weight: 2
---

VPN users can sign in with a certificate that is stored on their device. They can use it instead of the password or together with it. An attacker who has only the password can then not connect.

The server has a special certificate authority (CA) for these certificates. The panel calls it the VPN users' CA. Each certificate that this CA signs contains the name of one user and the groups of this user. The server does not accept certificates from any other CA.

## 1. Choose how users sign in

There are four possibilities:

| How users sign in | Value of `AUTH_MODE` in Docker |
|---|---|
| With the password. This is the default. | `password` |
| With a certificate. | `certificate` |
| With a certificate and the password. This is the safest way. | `both` |
| With a certificate or the password. The user can choose. | `either` |

{{< tabs >}}
{{< tab name="Docker" >}}
1. In the panel, open **Settings**, and select the tab **Sign-in**.
2. Choose one of the possibilities in **How VPN users sign in**, and select **Save settings**.
3. Restart the container with `docker restart openconnect`. At this start, the container also creates the VPN users' CA.

You can also set the variable `AUTH_MODE` in `docker-compose.yml`:

```yaml
    environment:
      AUTH_MODE: both
```
{{< /tab >}}
{{< tab name="Linux host" >}}
On a Linux host, you change `/etc/ocserv/ocserv.conf` yourself:

1. Add these three lines. The first one names the VPN users' CA, the second one names the list of revoked certificates, and the third one tells ocserv where to find the name of the user in the certificate. The panel shows the same lines on the page **Keys and certificates**, under **VPN users' certificates**:

   ```text
   ca-cert = /var/lib/ocpanel/certs/client-ca-bundle.pem
   crl = /var/lib/ocpanel/certs/client-crl.pem
   cert-user-oid = 0.9.2342.19200300.100.1.1
   ```

2. Change the lines that begin with `auth`. The examples use the password file `/etc/ocserv/ocpasswd`:

   | How users sign in | Lines in `ocserv.conf` |
   |---|---|
   | With a certificate | `auth = "certificate"` and `cert-group-oid = 2.5.4.11` |
   | With a certificate and the password | `auth = "certificate"` and `auth = "plain[passwd=/etc/ocserv/ocpasswd]"` |
   | With a certificate or the password | `auth = "plain[passwd=/etc/ocserv/ocpasswd]"`, `enable-auth = "certificate"` and `cert-group-oid = 2.5.4.11` |

3. Restart ocserv with `sudo systemctl restart ocserv`.
{{< /tab >}}
{{< /tabs >}}

- If you require both, the certificate and the password must belong to the same user.
- If you require both, the groups of the user come from the password file. In all other cases, they come from the certificate.
- If a user has an authenticator app, the server asks for the code after the password. It does not ask for a code if the user signs in with only a certificate.

## 2. Create a certificate for a user

1. In the panel, open the page **Keys and certificates**, and go to **VPN users' certificates**.
2. Choose the user.
3. Choose one of the two ways below, and select **Issue a certificate**.

![The form for a new certificate. The field for the user and the button Issue a certificate are marked](/images/panel/certificates-users.png?box=20,460,1995,1170&mark=69,534,915,614,2&mark=67,954,151,1038,3)

### The panel creates the key

This is the simple way. The panel creates a key file and a passphrase that protects it, and shows both once. The key file contains the certificate and its private key.

Give the file and the passphrase to the user in two different ways, for example the file by email and the passphrase by phone. The panel does not save them, so you cannot show them again.

If the user has an old device, choose the encryption **3DES, for older devices**. It is necessary for macOS 14, for iOS 17, for older versions of both, and for some versions of Android.

![The page with a new key file. It shows the passphrase, the kind of encryption, and a button to download the file](/images/panel/certificate-issued.png)

### The user creates the key

With this way, the private key never leaves the device of the user. The user creates a key and a certificate signing request (CSR) on the device, and sends you only the request. Copy the text of the request into the field on the page.

The certificate always gets the name of the user that you have chosen, even if the request contains a different name. The panel refuses RSA keys with less than 2048 bits.

### How long a certificate is valid

A certificate is valid for 365 days. You can change this number with the variable `PANEL_CLIENT_CERT_DAYS`. The page shows a warning when a certificate ends in less than 30 days.

### Let users create their own certificate

If the [user portal](../turn-on-the-user-portal/) is on, users can create a key file themselves on the page **Connect** of the portal. This works only as long as the user has no certificate.

## 3. Connect with the certificate

| VPN client | What to do |
|---|---|
| OpenConnect on the command line | `openconnect --certificate alex.p12 vpn.example.com`. The program asks for the passphrase. If the user has created the key, use `--certificate alex-cert.pem --sslkey alex-key.pem` instead. |
| Cisco Secure Client | Open the key file to install it in the certificate store of the device. Then connect. |
| Linux desktops | Choose the certificate and the key in the settings of the VPN connection. |

[Connect Devices](../../connect-devices/) describes the steps for each system.

## Renew or revoke a certificate

The page **Keys and certificates** lists all certificates of your users. Each row has two buttons:

- **Renew**, the left button, creates a new certificate for the same user, with the groups that the user has now. The old certificate still works until its last day.
- **Revoke**, the right button, makes the certificate invalid immediately, and ends all connections of the user. Do this when a device is lost.

![The list of the certificates with the user, the kind of key and the last day of each certificate. The buttons Renew and Revoke in the first row are marked](/images/panel/certificates-users.png?box=20,1285,1995,1897&mark=1715,1398,1863,1466)

If you remove a user, ocpanel revokes all certificates of this user. If you lock a user, the server refuses the certificates of the user until you unlock the user.

## Replace the VPN users' CA

You may want a new CA, for example to use a different kind of key. The old and the new CA work at the same time until every user has a new certificate, so nobody is disconnected:

1. Set the variable `CERT_KEY_TYPE` to the kind of key that you want. The default is P-384.
2. On the page **Keys and certificates**, select **Replace** beside the VPN users' CA. All new certificates now come from the new CA. The old certificates still work.
3. Create a new certificate for each user. The card of the new CA shows how many users already have one.
4. Select **Retire** beside the old CA. The dialog lists the users who do not have a new certificate yet. After you confirm, the old certificates do not work any more. Users who are connected stay connected.

On a Linux host, the line `ca-cert` in `ocserv.conf` must name the file `client-ca-bundle.pem` for this. If it names `client-ca.pem`, which was the file in ocpanel 1.1.0 and earlier, change the line and restart ocserv first.

## Use your own CA

If your company already has a CA for its VPN users, ocpanel can use it. Enter the paths of its certificate and its private key in these [variables](../change-a-setting/#with-a-variable). In Docker, also add the folder with the two files under `volumes`:

```text
CLIENT_CA_CERT=/path/to/client-ca.pem
CLIENT_CA_KEY=/path/to/client-ca-key.pem
```

The panel then uses this CA to create and to revoke certificates.

Use a CA that signs only certificates for VPN users. The server accepts every certificate that this CA has signed and that contains the name of a user.

## Without the panel

You can also create and revoke certificates with the program `certtool`. The examples create a certificate for the user `alex` in the group `staff`.

[Add the user](../manage-users/) first, even if the user signs in only with the certificate. If a certificate contains the name of a user that does not exist, ocpanel ends the connection directly after the sign-in. Only a server in Docker on which the panel is off does not check this.

{{< tabs >}}
{{< tab name="Docker" >}}
Create the key and the certificate, and copy the key file to the present folder. `certtool` asks you to choose a passphrase for the key file:

```bash
docker exec -it openconnect sh -c 'cd /tmp &&
  certtool --generate-privkey --key-type=ecdsa --curve=secp384r1 --outfile alex-key.pem &&
  printf "uid = alex\ncn = alex\nunit = staff\nexpiration_days = 365\nsigning_key\ntls_www_client\n" >alex.tmpl &&
  certtool --generate-certificate --load-privkey alex-key.pem \
    --load-ca-certificate /config/certs/client-ca.pem \
    --load-ca-privkey /config/certs/client-ca-key.pem \
    --template alex.tmpl --outfile alex-cert.pem &&
  certtool --to-p12 --load-privkey alex-key.pem --load-certificate alex-cert.pem \
    --p12-name alex --pkcs-cipher aes-256 --outder --outfile alex.p12'
docker exec openconnect cat /tmp/alex.p12 > alex.p12
docker exec openconnect sh -c 'cp /tmp/alex-cert.pem /config/certs/alex-cert.pem; rm -f /tmp/alex*'
```

The last command saves the certificate in the data folder. You need this file if you want to revoke the certificate later. To revoke it, run:

```bash
docker exec openconnect sh -c 'mv /config/certs/alex-cert.pem /config/certs/client-revoked/ &&
  /usr/local/libexec/ocserv-docker/client-crl /config/certs && occtl reload'
```
{{< /tab >}}
{{< tab name="Linux host" >}}
Open a terminal as root with `sudo -i`, and create the key and the certificate. `certtool` asks you to choose a passphrase for the key file:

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

The key file for the user is `/root/alex.p12`. Do not delete `/root/alex-cert.pem`, because you need it if you want to revoke the certificate later. To revoke it, run:

```bash
install -d -m 700 /var/lib/ocpanel/certs/client-revoked
install -m 600 /root/alex-cert.pem /var/lib/ocpanel/certs/client-revoked/alex-cert.pem
systemctl restart ocpanel
```

When ocpanel starts, it writes a new list of revoked certificates. ocserv reads the new list by itself.
{{< /tab >}}
{{< /tabs >}}

For an old device, replace `--pkcs-cipher aes-256` with `--pkcs-cipher 3des-pkcs12 --hash SHA1`.
