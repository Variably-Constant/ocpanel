---
title: Stream Logs To A SIEM
weight: 5
---

A SIEM is a system that collects the logs of all servers of a company in one place. ocpanel can send its audit log and the VPN events to such a system at the moment they happen. It supports syslog over TLS, Splunk, Datadog, and every other system that accepts JSON over HTTP.

## Add a destination

Only owners can do this.

1. In the panel, open the page **Log streaming**.
2. On the card **Destinations**, select the button for your system. The four buttons are, from left to right: **Add syslog over TLS**, **Add Splunk HEC**, **Add Datadog** and **Add a JSON destination**. Use the last button for every other system.

   ![The card Destinations. The four buttons at the top right of the card are marked](/images/panel/log-streaming.png?box=15,15,2000,360&mark=1637,65,1945,133,2)

3. Fill in the fields. The sections below explain them for each system.
4. Under **Events**, choose which events the panel sends. **Audit log** and **VPN sessions** are already selected.

   ![The part Events of the dialog, with nine kinds of events](/images/panel/log-streaming-add.png?box=20,735,1284,1690)

5. If the system should also get older entries, select **Also send earlier events**. The panel then first sends the audit log and the live events that it still has.
6. Select **Add**.
7. Select **Send a test** in the row of the destination. The panel sends one event with the name `test` and shows the reply of the system.

   ![The row of the new destination. The button Send a test is marked](/images/panel/log-streaming.png?box=15,15,2000,360&mark=1725,263,1793,331,7)

In a [failover cluster](../set-up-failover/), add destinations on the primary. It also sends the events of the replicas.

## Syslog over TLS

- **Address**: Enter the name of the syslog server. The panel uses port 6514 unless you enter another one.
- **Certificate**: The panel checks the certificate of the server. If the certificate comes from your own CA, paste the CA into the dialog. If the server requires a client certificate, paste the certificate and its key too.
- **Facility**: The facility tells the syslog server what kind of message it gets. By default, the audit log uses log audit (13), and all other events use security/authorization (4). You can also choose one facility for all messages.
- **Framing**: By default, the panel sends the length before each message, as the standard RFC 5425 requires. If your syslog server reads line by line, choose one message per line.

The messages have the format of RFC 5424. The field APP-NAME is `ocpanel`, the field MSGID is the kind of event, and the message itself is JSON.

## Splunk

First create a token in Splunk Enterprise:

1. In Splunk Web, open **Settings** > **Data Inputs** > **HTTP Event Collector** > **Global Settings** and turn the collector on.
2. Open **Settings** > **Add Data** > **monitor** > **HTTP Event Collector** and create a token.

Then enter these values in the panel:

![The upper part of the dialog Add Splunk HEC, filled in](/images/panel/log-streaming-add.png?box=20,20,1284,725)

- **URL**: The address of the collector, such as `https://splunk.example.com:8088/services/collector/event`. For Splunk Cloud Platform, it is `https://http-inputs-<customer>.splunkcloud.com/services/collector/event`.
- **HEC token**: The token that you created.
- **Index**: The index for the events. If you leave it empty, Splunk uses the index of the token.
- **Events per request**: How many events the panel sends at a time. The default is 1,000.

The sourcetype of each event begins with `ocpanel:`, for example `ocpanel:audit`.

## Datadog

- **Site**: The Datadog site of your account, such as `datadoghq.com` or `datadoghq.eu`.
- **API key**: An API key of your account. An application key does not work.
- **Tags**: Tags that Datadog adds to each log. This field is optional.

The source and the service of each log are `ocpanel`. A tag such as `event:connected` shows the kind of event.

## Other systems (JSON)

- **URL**: The address that receives the events. The panel sends them as a JSON array in a POST request.
- **Events per request**: How many events the panel sends at a time.
- **Token header** and the token: Fill them in if the system needs a token. If the header is `Authorization`, the panel sends `Bearer` and the token. In any other header, it sends only the token.

For Splunk and JSON, you can use `https://` or `http://`. With `http://`, the token and the events are not encrypted, and the panel marks the destination as **Unencrypted**. With `https://`, the panel checks the certificate of the system. You can paste your own CA and a client certificate as for syslog.

## What the panel sends

Each event is a JSON object with the time, the host name of the server, the source `ocpanel` and the fields of the event. The field `event` contains the kind of event, such as `audit`, `connected` or `banned`.

An event of the kind `banned` also has the field `refused`. It is `false` if ocserv does not refuse the address, [because the address is in the server's own network](../ban-and-block-addresses/#addresses-that-ocserv-does-not-ban).

If one VPN user causes very many firewall matches or intrusion alerts, the panel sends [one event for many of them](../watch-the-server/#many-events-at-the-same-time). The field `times` then contains their number.

## If the other system does not respond

The panel saves the events on the disk until the system accepts them, so no events are lost while the system is down. It tries again after 5 seconds, then after 10 seconds, and then doubles the time until it tries every 5 minutes.

If the system refuses the events with status 400, 401 or 403, the panel stops sending, because the token or the settings are wrong. Correct the destination to start it again.

In both cases, the card **Needs attention** on the dashboard shows the problem. The row of the destination on the page **Log streaming** shows the complete reply of the system.

Backups do not contain events that still wait to be sent.
