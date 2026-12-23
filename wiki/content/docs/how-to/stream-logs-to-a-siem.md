---
title: Stream Logs To A SIEM
weight: 7
---

ocpanel sends the audit log and VPN events to SIEM destinations as they happen: a syslog collector over TLS, Splunk's HTTP Event Collector, Datadog's logs intake, or any URL that takes JSON. Owners add destinations on **Log streaming**.

## What a destination gets

- The kinds of event chosen in its dialog: the audit log and VPN sessions by default, and failed VPN sign-ins, bans, location checks, firewall rule matches and intrusion alerts on request.
- Each event as JSON: its time, the server's host name, `ocpanel` as its source, and the event's fields, with `event` naming what happened, such as `audit`, `connected` or `banned`.
- With **Also send what the panel already holds**, a new destination first gets the audit log and the live events still kept.

Events wait in a queue on disk until the destination takes them, however long that is. A failed send is tried again after 5 seconds, then 10, doubling to every 5 minutes, until one is delivered. A destination that answers 400, 401 or 403 stops until it is changed. The dashboard's **Needs attention** lists a stopped destination, and one whose last send failed, with what the destination answered.

In a [failover cluster](../set-up-failover/), replicas forward their live events to the primary, which sends everything. Backups leave the queues out.

## Syslog over TLS

- Messages follow RFC 5424 and travel over TLS as RFC 5425 describes, to port 6514 unless the address names another.
- Each message carries the time, the host name, `ocpanel` as its APP-NAME, what happened as its MSGID, and the event as JSON.
- **Facility**: by event kind, log audit (13) for the audit log and security/authorization (4) for the rest, or one of the 24 for every message.
- **Framing**: the length first, as RFC 5425 sets, or one message per line, for collectors that read lines.
- The collector's certificate is checked against the public CAs, or against a CA pasted in the dialog. A client certificate and key pasted there go to collectors that ask for one.

## Splunk HTTP Event Collector

In Splunk Enterprise's Splunk Web, turn the collector on at **Settings** > **Data Inputs** > **HTTP Event Collector** > **Global Settings**, and make a token at **Settings** > **Add Data** > **monitor** > **HTTP Event Collector**. The collector listens on port 8088 unless changed, over HTTPS or, with **Enable SSL** off, over HTTP.

- **URL**: the event endpoint, such as `https://splunk.example.com:8088/services/collector/event`. On Splunk Cloud Platform it is `https://http-inputs-<customer>.splunkcloud.com/services/collector/event`.
- **HEC token**: sent as `Authorization: Splunk <token>`.
- **Index**: empty for the index the token sets.
- Each event's sourcetype is `ocpanel:` and what happened, such as `ocpanel:audit`.
- **Events per request**: 1,000 unless set.

## Datadog

- **Site**: the one the Datadog account is on, such as `datadoghq.com` or `datadoghq.eu`.
- **API key**: an API key, not an application key.
- Each log has `ocpanel` as its source and service, the host name, the tag `event:` and what happened, the **Tags** given, and a one-line summary as its message.
- A request takes at most 1,000 logs and 5 MB, Datadog's limits.

## JSON

- Events go to the URL as a JSON array in a POST, **Events per request** at a time.
- **Token header**: with `Authorization`, the token goes as `Bearer <token>`; another header carries the token alone. The token is optional.

## HTTP or HTTPS

Splunk and JSON destinations take `https://` or `http://` URLs. An `http://` URL sends the token and the events unencrypted, and its row says **Unencrypted**. For `https://`, the collector's certificate is checked against the public CAs or a pasted CA, and a pasted client certificate and key go to collectors that ask for one.

## Test a destination

**Send a test** on a destination's row sends one event, named `test`, and shows the answer. When a send fails, the row shows the HTTP status and the whole reply.
