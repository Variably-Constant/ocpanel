---
title: Chart The Metrics In Grafana
weight: 4
---

ocpanel ships a Grafana dashboard for the metrics it [serves to Prometheus](../read-the-metrics-with-prometheus/): whether the VPN server is up and for how long, the sessions connected and closed, the bytes through them, each user's sessions and bytes, failed sign-ins, bans, the blocklist, the country rules' drops and the current statistics period.

![The ocpanel dashboard in Grafana over the last 30 minutes, with the Server, Sessions and Traffic rows](/images/panel/grafana-dashboard.png)

## Get the file

On the **Metrics** tab of **Settings**, **Grafana dashboard** offers the dashboard as two files with the same panels:

- `ocpanel-grafana-classic.json`, in Grafana's Classic model, the model of Grafana's dashboard collection.
- `ocpanel-grafana-v2.json`, in its V2 Resource model, dashboard schema v2.

The same files are in ocpanel's repository under `assets/grafana`. Both were imported into Grafana 13.4.0 and checked against a running server's metrics.

## Import it

1. Have Prometheus scrape the panel, as [Read The Metrics With Prometheus](../read-the-metrics-with-prometheus/) shows.
2. In Grafana, choose **Dashboards**, then **New**, then **Import dashboard**.
3. Upload the file and choose **Import**.

The import keeps the dashboard's UID, `ocpanel`, so it opens at `/d/ocpanel`. At the top, **Data source** picks the Prometheus data source, **Server** picks among the servers Prometheus scrapes, every one at first, and **Per** shows rates per second, minute or hour, per minute at first. It shows the last 6 hours and refreshes every minute; Grafana's time and refresh pickers change both.

## What it shows

| Row | Panels |
|---|---|
| Server | Up or down, how long it has run, sessions now, banned addresses, blocked networks, failed VPN sign-ins in the time range shown |
| Sessions | Sessions connected, sessions closed per minute |
| Traffic | Bytes through the sessions connected now, bytes in the current statistics period |
| Users | Each user's sessions and bytes now, and over time |
| Security | Failed VPN sign-ins per minute, banned addresses and blocked networks, packets and bytes the country rules dropped |
| Statistics period | When it began, or when the server started before ocserv's first reset, the sessions it closed and why, its failed sign-ins, the average and longest sign-in and session, the smallest and largest MTU |

The Users row needs **Each user's sessions and bytes** on the Metrics tab, or `METRICS_PER_USER=true` in the env file. The country-rule panels have data only while the [country rules](../block-countries/) are on or have dropped something.
