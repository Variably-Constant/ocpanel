---
title: Read The Metrics With Prometheus
weight: 6
---

Prometheus is a program that regularly collects numbers from servers and saves them. ocpanel provides the numbers of the VPN server for it, such as the number of sessions, failed sign-ins and bans. You can then show them as [charts in Grafana](../chart-the-metrics-in-grafana/).

You can give Prometheus access in two ways:

- **With a token on the port of the panel**: The connection is encrypted. Use this if Prometheus is in another network.
- **On a separate port without a token**: The connection is not encrypted, and only the networks that you list can connect. Use this only inside your own network.

## Give access with a token

### 1. Create the token

1. In the panel, open **Settings** and select the tab **Metrics**.
2. Select **Make a token** and enter a name, for example the name of the Prometheus server.
3. Copy the token. The panel shows it only once.

Only owners can create tokens. The tab shows who created each token and when it was last used since the panel started. To withdraw a token, select **Revoke**. In a [failover cluster](../set-up-failover/), the same token works on all servers.

![The Metrics tab of the Settings page, with a plain port and the network that may connect to it, each user's figures off, and two tokens, one presented by a scraper since the panel started](/images/panel/settings-metrics.png)

### 2. Copy the CA certificate

Prometheus checks the certificate of the panel. If the certificate comes from a public CA such as Let's Encrypt, you can skip this step and leave out `tls_config` below. Otherwise, copy the certificate of the CA to the Prometheus server:

- **In Docker**, the panel uses the CA of the image. The file is `/config/certs/ca.pem`.
- **On a Linux host**, the panel uses the certificate of ocserv, which is named in the line `server-cert` in `ocserv.conf`. Copy the certificate of the CA that signed it.
- **If you set `PANEL_CERT`**, copy the certificate of the CA that signed this certificate.

### 3. Set up Prometheus

On the Prometheus server, save the token in a file and add this to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: openconnect
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/openconnect-token
    tls_config:
      ca_file: /etc/prometheus/openconnect-ca.pem
    static_configs:
      - targets: ["vpn.example.com:8443"]
```

Under `targets`, enter the name from `PANEL_HOSTNAME`. The panel refuses requests that use another name.

The limits of the panel also apply to Prometheus. If you set `PANEL_ALLOWED_NETWORKS`, it must contain the address of the Prometheus server. If you set `PANEL_REQUIRE_CLIENT_CERT=true`, Prometheus needs a client certificate in `tls_config`.

If Prometheus reports status 404, there is no token yet. If it reports status 401, the token is wrong.

## Give access on a separate port

1. In the panel, open **Settings** and select the tab **Metrics**.
2. Enter a port, such as `8447`, and the networks that are allowed to connect, such as `10.0.20.0/24`.
3. Select **Save settings**.
4. In Docker, publish the port only to this network, and start the container again. On a Linux host, the change applies immediately.
5. On the Prometheus server, add this to `prometheus.yml`:

   ```yaml
   scrape_configs:
     - job_name: openconnect
       static_configs:
         - targets: ["10.0.20.5:8447"]
   ```

You can also set the port and the networks with [variables](../change-a-setting/#with-a-variable):

```text
METRICS_PORT=8447
METRICS_NETWORKS=10.0.20.0/24
```

The server's firewall drops connections to this port from all other addresses. The panel does not accept a network that contains all addresses, such as `0.0.0.0/0`. If there is another firewall in front of the server, do not open the port there.

Under `targets`, enter the address of the server or the name from `PANEL_HOSTNAME`. The panel refuses other names, so that a website cannot use a browser in your network to read the metrics.

## The metrics

| Metric | Type | Meaning |
|---|---|---|
| `ocserv_up` | Gauge | 1 if the VPN server runs. If it is 0, only the metrics that begin with `ocpanel_` follow. |
| `ocserv_start_time_seconds` | Gauge | The time when the VPN server started, in Unix seconds. |
| `ocserv_sessions` | Gauge | The number of connected sessions. |
| `ocserv_sessions_closed_total` | Counter | The number of sessions that ended since the VPN server started. |
| `ocserv_authentication_failures_total` | Counter | The number of failed VPN sign-ins since the VPN server started. |
| `ocserv_banned_addresses` | Gauge | The number of addresses that ocserv bans. |
| `ocserv_sessions_received_bytes`, `ocserv_sessions_sent_bytes` | Gauge | The traffic of the connected sessions in bytes. |
| `ocserv_period_*` | Gauge | The numbers of the current statistics period. See below. |
| `ocpanel_blocked_networks` | Gauge | The number of addresses and networks that the panel blocks. |
| `ocpanel_country_dropped_packets_total`, `ocpanel_country_dropped_bytes_total` | Counter | What the [country rules](../block-countries/) dropped since ocpanel started. The metrics appear only if you use country rules. |
| `ocpanel_attack_failed_sign_ins` | Gauge | The number of failed sign-ins of the last 10 minutes from networks that are new for the accounts, on all servers that exchange their numbers. |
| `ocpanel_attack_under_way` | Gauge | 1 during an attack, otherwise 0. |
| `ocpanel_attack_lockdown` | Gauge | 1 during a lockdown, otherwise 0. |
| `ocpanel_attack_locked_accounts` | Gauge | The number of accounts that are locked for new networks. |

The four metrics that begin with `ocpanel_attack_` appear only while the [attack protection](../stop-password-attacks/) is on.

**The statistics period.** ocserv starts its statistics again at regular intervals. The line `server-stats-reset-time` in `ocserv.conf` sets the interval. The metrics that begin with `ocserv_period_` contain the numbers since the last start:

- When the period began.
- How many sessions ended, and how many of them ended because of a timeout, because the user was idle or because of an error.
- How many sign-ins failed.
- The average and the longest duration of sign-ins and sessions, in seconds.
- The smallest and the largest MTU of the sessions.
- The received and sent bytes. ocserv counts them in thousands.

**Numbers for each user.** If you turn on **Each user's sessions and bytes** on the tab **Metrics**, or set `METRICS_PER_USER=true`, there are three more metrics: `ocserv_user_sessions`, `ocserv_user_received_bytes` and `ocserv_user_sent_bytes`. The label `user` contains the name of the user. Prometheus then also saves the names of your users, so check whether your privacy rules allow this.
