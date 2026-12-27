---
title: Monitoring and alerts
weight: 5
icon: bell-ringing
description: See what happens on an OpenConnect VPN server. Dashboard, live events, audit log, messages by email and chat, Prometheus metrics, a Grafana dashboard and log streaming.
line: See what happens on the server, get a message when something is wrong, and send all events to your own systems.
lede: The panel shows what happens on the server. It sends you a message when something important happens, and it can pass all events on to the systems that you already use.
features:
  - id: dashboard
    title: Dashboard
    text: |
      The dashboard shows whether the VPN server works, how many users are connected, how many sign-ins failed, and how many addresses are banned. Charts show the sessions and the traffic of the last 24 hours.

      If an admin has to do something, the card **Needs attention** appears at the top. It has one line for each problem, for example a certificate that ends soon, an attack on passwords, or a tunnel that does not work. Each line has a link to the page where you can solve the problem.
    shot:
      name: dashboard
      alt: The dashboard with the state of the server, the connected sessions, failed sign-ins, bans, and charts of the last day
      height: 1560
    docs:
      - page: monitoring/watch-the-server/
        text: Dashboard and live events
  - id: live-events
    title: Live events
    text: |
      The page **Live events** shows each connection, sign-in, ban and alert at the moment it happens, with the user, the address and the country. You can show only one kind of event, or only the events of one user.

      One infected device can cause thousands of events in a second. The page then shows the first 100, and after that one line every 10 seconds with the number of events.
    shot:
      name: events
      alt: The Live events page with failed, refused and unusual sign-ins, connections and an alert of the intrusion detection
      height: 1500
    limits:
      - The panel saves the events of the last 24 hours, and at most 200,000 events. You can choose a longer time. If you want to keep all events, send them to your own log system.
    docs:
      - page: monitoring/watch-the-server/
        text: Dashboard and live events
  - id: audit-log
    title: Audit log
    text: |
      The audit log shows who did what. It records every sign-in, every refused sign-in and every change in the panel, the portal and the REST API, with the time, the address and the result. It goes back to the first start of the server, and only owners can read it.

      You can search for words, for a person or for a time. With a pattern, you can find all entries from one network, for example. You can save the result as a CSV file.
    shot:
      name: audit
      alt: The audit log with a search form and a list of entries, each with the time, the person, the address, the action and the result
      height: 1500
    docs:
      - page: monitoring/read-the-audit-log/
        text: Read the audit log
      - page: monitoring/search-the-audit-log-with-a-pattern/
        text: Search the audit log with a pattern
  - id: alerts
    title: Alerts
    text: |
      The panel can send you a message when something important happens, for example when someone attacks the server, when a user has used up a data allowance, or when another server does not respond.

      The messages come by email or through ntfy, Gotify, Pushover, Telegram, Microsoft Teams, Matrix, Discord, Slack or any other service that accepts a webhook. Each admin chooses the subjects and the channels. The panel can sign the messages to a webhook, so that your own program can check that they come from your server.

      During an attack, you do not get hundreds of messages, because all alerts of one minute come together in one message.
    shot:
      name: alerts
      alt: The channels of an admin with ntfy, Telegram, a webhook, email, Pushover and Matrix, and the result of the last message to each of them
    needs:
      - If you want to get the messages by email, you need a mail server that sends them.
    limits:
      - If a service does not respond, the panel tries three times within about ten minutes. After that, it deletes the message. The panel shows that the message was not sent.
    docs:
      - page: monitoring/get-alerts/
        text: Get alerts
  - id: metrics
    title: Metrics for Prometheus and Grafana
    text: |
      Prometheus is a program that collects numbers from servers. ocpanel gives it the numbers of your VPN server: the sessions, the traffic, the failed sign-ins, the bans, the blocks and the attacks. ocpanel also has a finished dashboard for Grafana that shows these numbers as charts.

      Prometheus can use the port of the panel with a token. In your own network, you can also open a separate port that needs no token.
    shot:
      name: grafana-dashboard
      alt: The Grafana dashboard with the state of the server, the sessions and the traffic
      height: 1700
    needs:
      - You have to install Prometheus yourself. If you want to see the charts, you also need Grafana.
    limits:
      - The separate port is not encrypted. Only the networks that you enter can use it.
      - The numbers of single users are off at first, because Prometheus then saves the names of your users.
    docs:
      - page: monitoring/read-the-metrics-with-prometheus/
        text: Read the metrics with Prometheus
      - page: monitoring/chart-the-metrics-in-grafana/
        text: Chart the metrics in Grafana
  - id: log-streaming
    title: Log streaming
    text: |
      Many companies collect the logs of all their servers in one system, called a SIEM. ocpanel can send its audit log and all VPN events to such a system at the moment they happen. It supports syslog over TLS, Splunk, Datadog, and every other system that accepts JSON over HTTP.

      If the system does not respond, ocpanel saves the events on the disk and sends them later, so no event is lost.
    limits:
      - If the system refuses the token or the settings, ocpanel stops sending and shows the reason on the dashboard. The events wait until you have corrected the settings.
    docs:
      - page: monitoring/stream-logs-to-a-siem/
        text: Stream logs to a SIEM
---

The panel shows what happens on the server in four places:

| Place | What you see there | How long the data is saved |
|---|---|---|
| Dashboard | The state of the server, problems that need an admin, and charts | 24 hours, unless you choose a longer time |
| Live events | Each connection, sign-in, ban and alert at the moment it happens | 24 hours, unless you choose a longer time |
| Audit log | Every sign-in, and every change that someone made | The log contains all entries since the first start of the server |
| Metrics | Numbers for Prometheus and Grafana | You set this time in Prometheus |
