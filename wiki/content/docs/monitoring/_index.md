---
title: Monitoring
weight: 8
---

The panel shows in four places what happens on the server:

| Place | What you see there | How long the data is saved |
|---|---|---|
| **Dashboard** | The state of the server, problems that need an admin, and charts of the sessions and the traffic. | 24 hours, unless you change `PANEL_HISTORY_HOURS`. |
| **Live events** | Each connection, sign-in, ban and alert at the moment it happens. | 24 hours, unless you change `PANEL_HISTORY_HOURS`. |
| **Audit log** | Every change that an admin made and every sign-in, with the name, the time and the address. | The log contains all entries since the first start of the server. |
| **Metrics** | Numbers for the monitoring programs Prometheus and Grafana. | You set this time in Prometheus. |

You do not have to look at these pages all the time. The panel can [send you a message](../get-alerts/) when something important happens, and it can [send all events](../stream-logs-to-a-siem/) to the log system of your company.

{{< cards >}}
  {{< card link="watch-the-server/" title="Dashboard And Live Events" subtitle="See whether the server works and what happened on it." >}}
  {{< card link="get-alerts/" title="Get Alerts" subtitle="Get a message by email, Telegram, Teams and other services when something happens." >}}
  {{< card link="read-the-audit-log/" title="Read The Audit Log" subtitle="Find out who changed what, and when." >}}
  {{< card link="search-the-audit-log-with-a-pattern/" title="Search The Audit Log With A Pattern" subtitle="Search for a network, a time or the value of one field." >}}
  {{< card link="stream-logs-to-a-siem/" title="Stream Logs To A SIEM" subtitle="Send the audit log and the VPN events to syslog, Splunk, Datadog or another system." >}}
  {{< card link="read-the-metrics-with-prometheus/" title="Read The Metrics With Prometheus" subtitle="Collect the numbers of sessions, sign-ins and bans." >}}
  {{< card link="chart-the-metrics-in-grafana/" title="Chart The Metrics In Grafana" subtitle="Import a finished dashboard with charts of these numbers." >}}
{{< /cards >}}
