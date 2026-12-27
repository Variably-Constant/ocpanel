---
title: Chart The Metrics In Grafana
weight: 7
---

Grafana shows the numbers that Prometheus collects as charts. ocpanel has a finished dashboard for Grafana, so you do not have to build the charts yourself.

![The ocpanel dashboard in Grafana with the state of the server and charts of the sessions in the last 30 minutes](/images/panel/grafana-dashboard.png?box=20,285,1768,1675)

## 1. Collect the metrics

Set up Prometheus as described in [Read The Metrics With Prometheus](../read-the-metrics-with-prometheus/).

## 2. Download the dashboard

1. In the panel, open **Settings** and select the tab **Metrics**.
2. Under **Grafana dashboard**, download one of the two files. Both contain the same charts:

   - `ocpanel-grafana-classic.json` uses the older format, which works with most versions of Grafana.
   - `ocpanel-grafana-v2.json` uses the newer format, the dashboard schema v2.

We tested both files with Grafana 13.4.0. They are also in the folder `assets/grafana` of ocpanel's repository.

## 3. Import the dashboard

1. In Grafana, open **Dashboards**, select **New** and then **Import dashboard**.
2. Upload the file and select **Import**.
3. At the top of the dashboard, choose your Prometheus server under **Data source**.

Two more lists are at the top. **Server** shows only one of your VPN servers. **Per** changes whether the charts show numbers per second, per minute or per hour.

The dashboard shows the last 6 hours and loads new numbers every minute. You can change both in Grafana.

## What the dashboard shows

| Row | Charts |
|---|---|
| Server | Whether the server runs and for how long, the number of sessions, banned addresses, blocked networks and failed VPN sign-ins. |
| Sessions | The connected sessions, and the ended sessions per minute. |
| Traffic | The traffic of the connected sessions, and the traffic of the current statistics period. |
| Users | The sessions and the traffic of each user. |
| Security | Failed VPN sign-ins, banned addresses, blocked networks, dropped connections from blocked countries, attacks, lockdowns and locked accounts. |
| Statistics period | When the period began, how many sessions ended and why, failed sign-ins, the average and the longest sign-in and session, and the smallest and largest MTU. |

Some charts stay empty until you turn a feature on:

- The row **Users** needs **Each user's sessions and bytes** on the tab **Metrics**, or the variable `METRICS_PER_USER=true`.
- The charts for countries need a [country rule](../block-countries/).
- The charts for attacks, lockdowns and locked accounts need the [attack protection](../stop-password-attacks/).
