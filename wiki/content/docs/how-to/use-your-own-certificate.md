---
title: Use Your Own Certificate
weight: 2
---

With a certificate from a public CA such as Let's Encrypt, clients trust the server without a pin or an installed CA, which Cisco Secure Client and AnyConnect need by default.

## Point ocserv at the files

Name the certificate and its key in ocserv.conf:

```text
server-cert = /etc/letsencrypt/live/vpn.example.com/fullchain.pem
server-key = /etc/letsencrypt/live/vpn.example.com/privkey.pem
```

and restart ocserv: `sudo systemctl restart ocserv`, or `sudo rc-service ocserv restart` under OpenRC. Use the full chain, not only the certificate, so clients can verify it without fetching intermediates.

The panel serves the same certificate, so admins' browsers trust the panel too, unless `PANEL_CERT` and `PANEL_KEY` in `/etc/ocpanel/ocpanel.env` name the panel's own.

## Renewals

ocserv checks the certificate files periodically and loads a renewed certificate without a restart; `sudo occtl reload` loads it at once. The panel serves a renewed certificate within `PANEL_SAMPLE_SECONDS`, 10 s unless set.

Keep the same private key across renewals if clients pin the key (`certbot renew --reuse-key`, or `reuse_key = True` in the renewal file). A new key changes the pin, and pinned clients then refuse the server until they are given the new one.

## See the certificate the server presents

### In the admin panel

**Keys and certificates** shows the VPN server's certificate with the key pin clients check, the panel's own certificate when it has one, the user portal's, and the CA of VPN users' certificates: who each is issued to and by, its key and signature, when it is valid, and when it expires, with a warning from 30 days before. [Move To Post-Quantum Keys](../move-to-post-quantum-keys/) explains each key's standing.

![The VPN server's certificate on the Keys and certificates page: issued to vpn.example.com by VPN CA, its P-256 key marked Advisory, its signature, its validity and the key pin](/images/panel/certificates-server.png)

### From the command line

`certtool` prints the certificate and, under **Public Key PIN**, the pin clients check:

```bash
sudo certtool --certificate-info --infile /etc/letsencrypt/live/vpn.example.com/fullchain.pem
```

## A self-signed certificate instead

Without a public CA, make a key and a certificate for the server's name, and give clients its pin:

```bash
cd /etc/ocserv
sudo certtool --generate-privkey --outfile server-key.pem
printf 'cn = vpn.example.com\ndns_name = vpn.example.com\nexpiration_days = 3650\nsigning_key\nencryption_key\ntls_www_server\n' | sudo tee server.tmpl >/dev/null
sudo certtool --generate-self-signed --load-privkey server-key.pem --template server.tmpl --outfile server-cert.pem
```

Name the two files in `server-cert` and `server-key` as above. When the certificate nears its end, make a new one from the same key, so the pin stays the same.
