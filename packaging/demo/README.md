# ocpanel's public demo

`ocpanel demo-server` serves the admin panel and the user portal over sample data, as `ocpanel dev-server` does, behind a TLS proxy. Each visitor gets an instance of their own: the first page their browser opens starts it, and a cookie routes their later requests to it. The sign-in pages name the demo's credentials: the admin `admin` with the password `ocpanel-demo`, and the VPN user `sam` with the password `sam-password`.

Only builds with debug assertions have the command. The `demo` profile is one; no release uses it.

## Build

```bash
podman build -f packaging/demo/Dockerfile -t ocpanel-demo .
```

## Run behind the proxy

The proxy serves two names over HTTPS, the panel's and the portal's, and forwards each to its port with the `Host` header the browser sent and the visitor's address appended to `X-Forwarded-For`. Run the container on a network that connects to the proxy alone: the demo sends no alert or email, and that network keeps any other connection a visitor's settings try from leaving it.

```bash
podman run -d --name ocpanel-demo --network demo-net \
  -e DEMO_PANEL_HOST=demo.ocpanel.app \
  -e DEMO_PORTAL_HOST=portal.ocpanel.app \
  -e DEMO_COOKIE_DOMAIN=ocpanel.app \
  -e DEMO_PROXY=172.20.0.0/16 \
  ocpanel-demo
```

| Variable | Default | What it sets |
|---|---|---|
| `DEMO_PANEL_HOST` | required | The panel's name. |
| `DEMO_PORTAL_HOST` | required | The portal's name. |
| `DEMO_PANEL_LISTEN` | `0.0.0.0:8080` | Where the proxy connects to the panel. |
| `DEMO_PORTAL_LISTEN` | `0.0.0.0:8081` | Where the proxy connects to the portal. |
| `DEMO_COOKIE_DOMAIN` | the panel's name | The demo cookie's domain, which must cover both names. |
| `DEMO_PROXY` | none | The proxy's networks. Only their `X-Forwarded-For` names a visitor; otherwise the connection's own address does. |
| `DEMO_RESERVE_MB` | `512` | Memory kept for the host's other services when the container has no memory limit. |
| `DEMO_INSTANCE_MB` | `25` | What one instance needs. |
| `DEMO_MEMORY_MB` | unset | A fixed budget for all the instances, in place of reading the container's limit or the host's memory. |
| `DEMO_IDLE_MINUTES` | `30` | How long an instance waits unused before it ends. |
| `DEMO_LIFETIME_HOURS` | `4` | How long an instance lasts in all. |
| `DEMO_PER_ADDRESS` | `2` | The most instances one visitor address may have. |

A visitor is admitted while their address has fewer than `DEMO_PER_ADDRESS` instances and memory has room for one more: under the container's cgroup v2 memory limit when it has one, or else in the host's available memory less `DEMO_RESERVE_MB`. Past that, the demo shows "The demo is full; try again in a few minutes."
