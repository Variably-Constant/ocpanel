---
title: Run Behind A Reverse Proxy
weight: 6
---

To share port 443 with a web server, put a TCP proxy that routes by TLS server name (SNI) in front of both, and have it pass the VPN's connections through without decrypting them (TLS passthrough), so ocserv still terminates TLS itself. The examples below run the proxy on the VPN host, with ocserv on TCP port 4443 (`tcp-port = 4443` in ocserv.conf).

## Keep the client addresses

Behind a proxy, every connection would appear to come from the proxy, and ocserv's ban system and logs would see only that address. Turn on the PROXY protocol on both sides so the proxy passes the real client address: with **PROXY protocol from a load balancer** on the **Load balancer** tab of **Settings**, or in ocserv.conf followed by `sudo occtl reload`:

```text
listen-proxy-proto = true
```

With it on, ocserv accepts only connections that start with a PROXY protocol header, so every TCP connection to its port must come through the proxy.

## Traefik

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
        proxyProtocol:
          version: 2
        servers:
          - address: 127.0.0.1:4443
```

## HAProxy

```text
frontend tls
    bind :443
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
    use_backend vpn if { req_ssl_sni -i vpn.example.com }

backend vpn
    mode tcp
    server ocserv 127.0.0.1:4443 send-proxy-v2
```

## The UDP channel

The proxy passes only TCP. Let clients reach ocserv's UDP port directly so they can use the faster UDP channel; without it they stay on TCP. TCP and UDP ports are separate, so ocserv can take UDP port 443 while the proxy uses TCP port 443:

```text
tcp-port = 4443
udp-port = 443
```
