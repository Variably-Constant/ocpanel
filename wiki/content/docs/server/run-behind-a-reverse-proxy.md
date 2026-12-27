---
title: Run Behind A Reverse Proxy
weight: 10
---

A web server and a VPN server normally cannot both use port 443 on the same computer. A reverse proxy solves this. It receives all connections on port 443, looks at the name that the client has asked for, and passes the connection to the web server or to the VPN server.

The proxy must not decrypt the connections for the VPN, because ocserv does this itself. It only passes them on. In proxy programs, this setting is often called TLS passthrough.

The examples on this page use the name `vpn.example.com` for the VPN, and TCP port 4443 for ocserv. In Docker, this is already the port of ocserv. On a Linux host, set `tcp-port = 4443` in `/etc/ocserv/ocserv.conf`, and restart ocserv.

## 1. Tell ocserv the addresses of the clients

Without this step, ocserv would see only the address of the proxy for every connection. After a few wrong passwords from any client, ocserv would ban this address, and nobody could connect any more.

The PROXY protocol solves this. With it, the proxy sends the real address of the client at the beginning of each connection. You have to turn it on in ocserv and in the proxy. This is how you turn it on in ocserv:

1. In the panel, open **Settings**, and select the tab **Load balancer**.
2. Turn on **PROXY protocol from a load balancer**.
3. Select **Save settings**.

![The tab Load balancer of the page Settings. The field PROXY protocol from a load balancer and the button Save settings are marked](/images/panel/settings-load-balancer.png?box=0,0,2015,530&mark=58,168,690,356,2&mark=58,392,160,492,3)

You can also do this without the panel:

{{< tabs >}}
{{< tab name="Docker" >}}
```yaml
    environment:
      PROXY_PROTOCOL: "true"
```
{{< /tab >}}
{{< tab name="Linux host" >}}
Add this line to `/etc/ocserv/ocserv.conf`, and run `sudo occtl reload`:

```text
listen-proxy-proto = true
```
{{< /tab >}}
{{< /tabs >}}

From now on, a VPN client that connects to TCP port 4443 directly gets an error.

## 2. Allow only the proxy to connect to port 4443

ocserv now uses the address that it receives at the beginning of each connection. If everybody could connect to TCP port 4443, an attacker could send a false address and get around your blocked addresses. Therefore allow only the proxy to connect to this port:

{{< tabs >}}
{{< tab name="Docker" >}}
In `docker-compose.yml`, write `127.0.0.1:` before the two numbers of the TCP port. Then only programs on the same computer can connect to the port:

```yaml
    ports:
      - "127.0.0.1:4443:4443/tcp"
```

If the proxy runs in Docker too, delete the line of the TCP port instead, and put both containers in the same Docker network. The proxy then uses the name of the container as the address. In the examples in step 3, replace `127.0.0.1:4443` with `openconnect:4443`.
{{< /tab >}}
{{< tab name="Linux host" >}}
Add these two lines to `/etc/ocserv/ocserv.conf`, and restart ocserv:

```text
listen-host = 127.0.0.1
udp-listen-host = 0.0.0.0
```

With the first line, only programs on the same computer can connect to the TCP port. The second line keeps the UDP port open for your users. You need the UDP port in step 4.

The second line opens the UDP port only for IPv4. Users who connect over IPv6 can use the VPN too, but it is slower for them, because it has no UDP connection.
{{< /tab >}}
{{< /tabs >}}

## 3. Set up the proxy

This section shows the settings for Traefik, HAProxy and nginx. In all examples, the proxy runs on the same computer as ocserv.

HAProxy and nginx need port 443 for themselves. Your web server must therefore use a different port. In the examples, it uses port 444.

### Traefik

Traefik can read its settings from a file. The documentation of Traefik explains how you [set up such a file](https://doc.traefik.io/traefik/reference/install-configuration/providers/others/file/). Add these lines to the file:

```yaml
tcp:
  routers:
    vpn:
      entryPoints: [websecure]
      rule: HostSNI(`vpn.example.com`)
      service: vpn
      tls:
        passthrough: true
  services:
    vpn:
      loadBalancer:
        serversTransport: vpn
        servers:
          - address: 127.0.0.1:4443
  serversTransports:
    vpn:
      proxyProtocol:
        version: 2
```

- `websecure` is the name of the entry point for port 443. If yours has a different name, use that name.
- `passthrough` lets Traefik pass on the connection without decrypting it.
- `proxyProtocol` turns on the PROXY protocol. The example needs Traefik 3.5.2 or later. For an older version, delete the line `serversTransport: vpn` and the last four lines, and write `proxyProtocol` with its `version` under `loadBalancer`.

You do not have to change the settings of your websites.

### HAProxy

Add these lines to the end of `/etc/haproxy/haproxy.cfg`, and reload HAProxy:

```text
frontend tls
    bind :443
    bind [::]:443 v6only
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.ssl_hello_type 1 }
    use_backend vpn if { req.ssl_sni -i vpn.example.com }
    default_backend web

backend vpn
    mode tcp
    timeout tunnel 1h
    server ocserv 127.0.0.1:4443 send-proxy-v2

backend web
    mode tcp
    server web 127.0.0.1:444
```

- The two lines `bind` are for IPv4 and IPv6. Do not write them as one line with `v4v6`. ocserv would then count the wrong passwords of all IPv4 clients together, and ban all of these clients when only one of them has entered wrong passwords.
- `send-proxy-v2` turns on the PROXY protocol.
- `timeout tunnel` is important for the VPN. The usual settings of HAProxy close a connection after about one minute without data. When a user does nothing, the VPN client sends data only every 90 seconds, and a phone only every 30 minutes. Without this line, HAProxy would interrupt the connections of these users again and again.
- Your web server now sees the address of HAProxy instead of the address of the visitor. If your web server supports the PROXY protocol, turn it on there, and write `send-proxy-v2` at the end of the line `server web` too.

### nginx

nginx needs its module `stream` for this. On Debian and Ubuntu, install the package `libnginx-mod-stream`. On Fedora, RHEL and Alpine, install the package `nginx-mod-stream`. The Docker image of nginx already contains the module.

1. Add these lines to the end of `/etc/nginx/nginx.conf`, below the block `http`:

   ```nginx
   stream {
       map $ssl_preread_server_name $target {
           vpn.example.com  127.0.0.1:4443;
           default          127.0.0.1:444;
       }

       server {
           listen 443;
           listen [::]:443;
           ssl_preread on;
           proxy_protocol on;
           proxy_timeout 1h;
           proxy_pass $target;
       }
   }
   ```

2. Each of your websites has a block `server` with the lines `listen 443 ssl;` and `listen [::]:443 ssl;`. Replace these two lines with the following three lines:

   ```nginx
       listen 127.0.0.1:444 ssl proxy_protocol;
       set_real_ip_from 127.0.0.1;
       real_ip_header proxy_protocol;
   ```

3. Check the settings and reload nginx:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

- `proxy_protocol on` turns on the PROXY protocol for ocserv and for your websites. The lines in step 2 let your websites read it, so that they still see the addresses of your visitors.
- `proxy_timeout` is the time after which nginx closes a connection without data. Without this line, it would be 10 minutes. This is too short for phones, because the VPN client on a phone sends data only every 30 minutes when the phone is asleep.

## 4. Let UDP connections bypass the proxy

VPN clients also use UDP, because it is faster than TCP. In the examples, the proxy passes on only TCP. Let the clients connect to the UDP port of ocserv directly. A web server that uses only TCP port 443 leaves UDP port 443 free, so ocserv can use it:

{{< tabs >}}
{{< tab name="Docker" >}}
In `docker-compose.yml`, set the UDP port of ocserv to 443, and publish this port:

```yaml
    environment:
      UDP_PORT: "443"
    ports:
      - "443:443/udp"
```

The port must have the same number inside and outside the container, because ocserv tells each client the number of its own UDP port.
{{< /tab >}}
{{< tab name="Linux host" >}}
Set the two ports in `/etc/ocserv/ocserv.conf`, and restart ocserv:

```text
tcp-port = 4443
udp-port = 443
```
{{< /tab >}}
{{< /tabs >}}

If you skip this step, the VPN still works, but it is slower.

If your web server uses HTTP/3, it needs UDP port 443 itself. Then use another UDP port for ocserv, such as 4443, and open this port in your firewall and your router.

## 5. Show your users the new address

Your users now connect to port 443 of the proxy. The user portal and the onboarding kits show the address of the VPN server to your users. Enter the new address, so that both show the right port:

{{< tabs >}}
{{< tab name="Docker" >}}
```yaml
    environment:
      VPN_ADDRESS: vpn.example.com:443
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
echo "VPN_ADDRESS='vpn.example.com:443'" | sudo tee -a /etc/ocpanel/ocpanel.env
sudo systemctl restart ocpanel
```
{{< /tab >}}
{{< /tabs >}}

## 6. Test the connection

1. Connect a device to `vpn.example.com`.
2. In the panel, open the page **Sessions**. It shows the public address of the device. If it shows `127.0.0.1` or the address of the proxy instead, the PROXY protocol is not turned on in the proxy.
3. Check on the same page that the device uses UDP.
4. Open one of your websites.
