---
title: Use Your Own Certificate
weight: 5
---

A certificate proves to a VPN client or a browser that it is connected to the correct server. If the certificate comes from a public certificate authority (CA), such as Let's Encrypt, clients and browsers accept it without a question. Cisco Secure Client even requires this, unless the user changes a setting.

If the server has created its certificate itself, your users have to do something first. They either compare the key pin of the server, or they install the CA of the server on their device.

## Use a public certificate

First get a certificate for the name of your server, for example with the program certbot. The examples on this page use the folder `/etc/letsencrypt`, in which certbot saves its certificates.

{{< tabs >}}
{{< tab name="Docker" >}}
1. Add the folder and the paths of the two files to `docker-compose.yml`:

   ```yaml
       volumes:
         - ./config:/config
         - /etc/letsencrypt:/certs:ro
       environment:
         SERVER_CERT: /certs/live/vpn.example.com/fullchain.pem
         SERVER_KEY: /certs/live/vpn.example.com/privkey.pem
   ```

   Add the whole folder `/etc/letsencrypt`, as in this example. The files in the folder `live` are only links to files in another folder.
2. Start the container again with `docker compose up -d`.

If one of the two files is missing, the container stops, and the last line of its log names the file.

The panel has its own certificate. To use the public certificate for the panel too, set the variables `PANEL_CERT` and `PANEL_KEY` to the same two files.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Enter the paths of the two files in `/etc/ocserv/ocserv.conf`:

   ```text
   server-cert = /etc/letsencrypt/live/vpn.example.com/fullchain.pem
   server-key = /etc/letsencrypt/live/vpn.example.com/privkey.pem
   ```

2. Restart ocserv with `sudo systemctl restart ocserv`. On Alpine, use `rc-service ocserv restart`.

The panel uses the same certificate as ocserv. To use a different one for the panel, set the variables `PANEL_CERT` and `PANEL_KEY` in `/etc/ocpanel/ocpanel.env`.
{{< /tab >}}
{{< /tabs >}}

Use the file `fullchain.pem`, as in the examples, and not `cert.pem`. The file `fullchain.pem` also contains the certificates of the CA. Some clients cannot check the server without them.

## Renew the certificate

ocserv checks regularly whether the two files have changed. It then uses the new certificate without a restart. If you do not want to wait, run this command:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect occtl reload
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo occtl reload
```
{{< /tab >}}
{{< /tabs >}}

The panel and the user portal use the new certificate within a few seconds.

### Use the same private key again

Some VPN clients recognize your server by its key pin. The key pin is calculated from the private key of the server, so a new private key has a new key pin. A client that has stored the old key pin then refuses to connect.

By default, certbot creates a new private key each time it renews a certificate. To use the same key again, do one of these two things:

- Renew the certificate with `certbot renew --reuse-key`.
- Add the line `reuse_key = True` to the settings file of the certificate, `/etc/letsencrypt/renewal/vpn.example.com.conf`.

## Without a public certificate

{{< tabs >}}
{{< tab name="Docker" >}}
If you do not set `SERVER_CERT` and `SERVER_KEY`, the container creates its own CA and a certificate. The certificate is for the names in the variables `SRV_CN` and `SRV_SAN`.

- The certificate is valid for 397 days. You can change this number with the variable `SRV_DAYS`. The container renews the certificate 30 days before its end. It uses the same private key again, so the key pin stays the same.
- Your users can install the CA on their devices. The VPN client then trusts the server, and nobody has to compare a key pin. The file of the CA is `ca.crt`. Your users find it in the user portal, in their onboarding kit, or in the email that invites them.
- To create a new CA and a new private key, delete the folder `certs` in the data folder, and restart the container. All your users then have to accept the new key.

You can also change to a new key while your users stay connected. [Move To Post-Quantum Keys](../move-to-post-quantum-keys/#the-vpn-servers-key-in-the-image) describes this.
{{< /tab >}}
{{< tab name="Linux host" >}}
You can create a private key and a certificate yourself with the program `certtool`:

1. Create both files. Replace `vpn.example.com` in both places with the name of your server:

   ```bash
   sudo certtool --generate-privkey --outfile /etc/ocserv/server-key.pem
   printf '%s\n' 'cn = vpn.example.com' 'dns_name = vpn.example.com' \
     'expiration_days = 3650' signing_key encryption_key tls_www_server \
     | sudo tee /etc/ocserv/server.tmpl >/dev/null
   sudo certtool --generate-self-signed \
     --load-privkey /etc/ocserv/server-key.pem \
     --template /etc/ocserv/server.tmpl \
     --outfile /etc/ocserv/server-cert.pem
   ```

2. Enter the paths of the two files `server-cert.pem` and `server-key.pem` in `/etc/ocserv/ocserv.conf`, as described above, and restart ocserv.
3. Give your users the [key pin](#look-at-the-certificate-and-the-key-pin) of the server.

This certificate is valid for 3650 days, which is about 10 years. Before it ends, run only the last command again. It creates a new certificate with the same private key, so the key pin stays the same.
{{< /tab >}}
{{< /tabs >}}

## Look at the certificate and the key pin

Open the page **Keys and certificates** in the panel. For each certificate of the server, it shows the names, the CA, the kind of key, and the day on which it ends. The card **VPN server** also shows the key pin. The panel warns you when a certificate ends in less than 30 days.

![The certificate of the VPN server on the page Keys and certificates, with its names, its key, its last day and the key pin](/images/panel/certificates-server.png)

You can also show the certificate with a command. The key pin is in the output, below **Public Key PIN**:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect certtool --certificate-info --infile /config/certs/server-cert.pem
```

If you have set `SERVER_CERT`, use the path from this variable in the command. The container also writes the key pin to its log at each start:

```bash
docker logs openconnect 2>&1 | grep "server key pin"
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo certtool --certificate-info --infile /etc/letsencrypt/live/vpn.example.com/fullchain.pem
```
{{< /tab >}}
{{< /tabs >}}
