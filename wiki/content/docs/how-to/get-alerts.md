---
title: Get Alerts
weight: 4
---

The admin panel can tell you when something needs your attention, and send you the VPN's events as they happen: through ntfy, Gotify, Pushover, a Telegram bot, Microsoft Teams, a Matrix room, a webhook such as Discord, Slack or Home Assistant, or email. Each admin chooses what alerts them and where it goes, on the panel's **Alerts** page. The panel's bell shows every alert the page can send you, whatever you choose here; see [Use The Admin Panel](../use-the-admin-panel/#notifications).

## 1. Choose what alerts you

On **Alerts**, tick what you want to hear about under **What alerts you**, then select **Save**:

- **Automatic blocks**: an address the firewall blocked after repeated bans (see `PANEL_BLOCK_AFTER_BANS`), as it happens.
- **Sign-ins from outside**: a sign-in to the panel from outside `PANEL_LAN_NETWORKS`, as it happens. Owners hear of every admin's; operators and viewers hear of their own.
- **Country rule drops**: once a day, just after midnight UTC, how many packets the [country rules](../block-countries/) dropped the day before. A day without drops sends nothing.
- **Location checks**: a sign-in the [location checks](../check-where-sign-ins-come-from/) refused or found unusual, as it happens, with its score and reasons, and a VPN sign-in that went through unchecked because its check could not run. Owners hear of every admin's panel sign-ins; other admins hear of their own and of every VPN user's.
- **Data allowances and last days**: a VPN user who passes the warning share of a [data allowance](../set-data-allowances-and-last-days/) or uses all of one, once a period, and one whose last day passed. Owners with a channel hear of these until they choose; other admins choose them.
- **Intrusion detection**: Suricata's alerts that pass the filters on the panel's **Intrusion detection** tab, as they happen, then a count of each one's repeats. Owners with a channel hear of these until they choose; other admins choose them.

## 2. Add where alerts go

Under **Where alerts go**, select **Add a channel** and choose its kind. You can have up to ten channels. Each one gets every alert you chose, and the events you tick for it in the same dialog (step 3).

![The Where alerts go card with an ntfy topic, a Telegram chat, an unencrypted webhook on a home network, an email address, a Pushover user and a Matrix room, each with how its last message went](/images/panel/alerts.png)

### ntfy

Install the ntfy app and subscribe to a topic name only you know, then choose **ntfy** and enter the same topic. Leave the server empty for ntfy.sh, or give your own ntfy server; a protected topic takes its access token. On ntfy.sh anyone who knows a topic's name can read it, so make the name long and hard to guess.

### Gotify

In your Gotify server's web UI, add an application on the **Apps** tab and copy its token; Gotify 3 shows a token only once. Choose **Gotify**, enter the server's URL and the token, and pick a priority, 8 for a new channel. The Gotify Android app shows nothing for priority 0, an icon from 1, plays a sound from 4, and also vibrates from 8. **The app's default** sends no priority, so the application's own, set in Gotify's web UI, applies. Messages arrive as plain text.

### Pushover

Your user key is on your Pushover dashboard, and a group key works in its place. Register an application there for its API token. Choose **Pushover**, enter both and pick a priority: **Lowest**, **Low**, **Normal** or **High**, Normal for a new channel. Emergency, which repeats until someone acknowledges it, is not offered.

Pushover takes up to 1,024 characters a message, so a longer one keeps whole alerts and ends with "and N more". An account sends 10,000 messages a month for free, shared by its applications; past that, Pushover answers 429 until midnight Central Time on the 1st, and the message waits until then.

### Telegram

Message @BotFather to create a bot, which gives you its token, then send your bot any message. Open `https://api.telegram.org/bot<token>/getUpdates` in a browser: the number after `"chat":{"id":` is your chat ID. Choose **Telegram** and enter both.

### Microsoft Teams

In the Teams channel or chat, add the Workflows template **Send webhook alerts to a channel** and copy the URL it gives you, then choose **Microsoft Teams** and paste it. Each message arrives as a card from the Workflows bot, its subject in bold. The URL holds the signature that lets anyone post, so it is kept as a secret.

### Matrix

Make an account for alerts on your homeserver, invite it to the room, and copy its access token. Choose **Matrix** and enter the homeserver's URL, the room's alias, such as `#alerts:example.org`, or its ID, and the token. The panel joins the account to the room when you add the channel, and again when you send a test, then sends each message to the room as a notice. Messages are not end-to-end encrypted.

### A webhook

Choose **Webhook** and enter the URL a service gives you. Discord and Slack webhooks get messages in their own shape; any other URL gets a JSON body with `title`, `message` and `text`, which Home Assistant, Mattermost and most others read, and each alert and event in `events`; see [What a webhook gets](#what-a-webhook-gets).

Two settings are optional. A **Bearer token** goes with each message as `Authorization: Bearer <token>`. A **Signing secret** signs each message; see [Check a webhook's signature](#check-a-webhooks-signature).

### Email

Choose **Email** and enter your address. Email goes through the panel's mail server, which an owner sets in step 4.

Then select **Send a test** beside the channel. Its line says how the last message went; reload the page to see a test arrive.

## 3. Choose the events each channel takes

A channel also takes the events ticked for it, each as it happens. The dialog that adds a channel has the ticks, and so does each channel's **Events** button:

- **Live events**, for every admin: VPN sessions started and ended, VPN sign-ins refused, addresses banned, sign-ins the location checks refused, flagged or could not check, matches of firewall rules that log them, and intrusion alerts.
- **Audit log** actions, for owners, who read the audit log: every action the log records, such as `vpn.user.add`, grouped by part of the panel. A ticked action sends each of its lines, refused ones included. These reach a channel only while its admin is an owner. `alert.send`, which records each message a channel sends, cannot be ticked.

A new channel starts with VPN session started, VPN session ended and VPN sign-in refused ticked, and for an owner `vpn.user.add` and `vpn.user.remove`. A channel from an earlier version takes no events until you save its **Events**, which opens with those ticked.

## 4. Set the mail server, for email

Owners set one mail server for every admin's email alerts. On **Alerts**, the **Mail server** card takes the server's name, how it is reached, the port when it is not the usual one, the address alerts come from, and the user name and password:

- **TLS**, usually on port 465, and **STARTTLS**, usually on port 587, are what mail providers offer.
- **None**, usually on port 25, reaches only a relay that takes no password, such as one on your network. A password is never sent unencrypted.

The password is never shown again. An empty password field keeps the saved one while the server and user name stay the same, so a saved password never goes to another server.

The environment can set the mail server instead, and then overrides the panel's:

```text
PANEL_SMTP_HOST=smtp.example.com
PANEL_SMTP_SECURITY=starttls
PANEL_SMTP_USER=alerts@example.com
PANEL_SMTP_PASSWORD=your-app-password
PANEL_SMTP_FROM=alerts@example.com
```

See [Environment variables](../../reference/environment-variables/#admin-panel).

## What a webhook gets

A webhook other than Discord's and Slack's gets one JSON object a message:

```json
{
  "title": "vpn.example.com: VPN session started",
  "message": "14:05 UTC  Session started: alice\n203.0.113.7 (Sweden) · Group staff · VPN 10.10.0.5",
  "text": "vpn.example.com: VPN session started\n\n14:05 UTC  Session started: alice\n203.0.113.7 (Sweden) · Group staff · VPN 10.10.0.5",
  "events": [
    {
      "type": "connected",
      "time": "2026-12-17T14:05:10Z",
      "message": "Session started: alice\n203.0.113.7 (Sweden) · Group staff · VPN 10.10.0.5",
      "data": {
        "event": "connected",
        "user": "alice",
        "group": "staff",
        "session": 7,
        "from": "203.0.113.7",
        "vpn_ipv4": "10.10.0.5",
        "vpn_ipv6": null,
        "client": null,
        "method": "plain"
      }
    }
  ],
  "omitted": 0
}
```

- `type` is `alert`, `test`, a live event's kind (`connected`, `disconnected`, `sign_in_failed`, `banned`, `location_refused`, `location_flagged`, `location_unchecked`, `firewall_match` or `intrusion_alert`), or an audit action such as `vpn.user.add`.
- `data` holds an alert's `topic`, or an event's fields as [log streaming](../stream-logs-to-a-siem/#what-a-destination-gets) sends them; a test has none.
- A message lists up to 50 alerts and events; `omitted` counts those after them, which its text names as "and N more".

## Check a webhook's signature

With a signing secret, each message carries a header like this:

```text
Ocpanel-Webhook-Signature: t=1797516310,v1=<64 hex digits>
```

`t` is the Unix time the try was sent, and `v1` is the hex HMAC-SHA256, keyed with the secret, of `t`, a dot and the body exactly as received. A message tried again is signed again. A receiver checks it like this, here in Python:

```python
import hashlib
import hmac

def verified(secret: bytes, header: str, body: bytes) -> bool:
    fields = dict(part.split("=", 1) for part in header.split(","))
    signed = fields["t"].encode() + b"." + body
    expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, fields["v1"])
```

Comparing `t` with the receiver's own clock also refuses a message replayed later.

## How alerts go out

- Alerts and events that come within a minute of a message to a channel wait and go together in the next one, so an attack that sets off many blocks arrives as a few messages, inside ntfy.sh's 250 messages a day and Telegram's limits.
- A message that cannot be sent is tried again after a minute and after ten minutes; each try waits at most 10 s to connect and 30 s in all. After the third try, the channel's line says why, and the audit log records it.
- A service that refuses a message with a 4xx status other than 408, 425 and 429, such as 401 for a revoked token or 404 for a removed webhook, refuses it again unchanged, so that message fails at once; the channel's line says why.
- A service that answers 429, or 503 with a `Retry-After` header, gets the message again as long after as its `Retry-After`, Pushover's `X-Limit-App-Reset`, Discord's or Telegram's `retry_after`, or Matrix's `retry_after_ms` asks, and a minute later when it does not say. That try is not one of the three, and the channel's line shows **Rate limited** until the next.
- `https://` URLs work anywhere. `http://` URLs reach only private addresses: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, link-local addresses and fc00::/7. Such a channel shows **Unencrypted**. Redirects are not followed, so a token never goes on to another host.
- Tokens, user keys, signing secrets, passwords and webhook URLs stay in `/var/lib/ocpanel/panel/alerts.json`, readable by root only, and are never shown again in full. Each message sent, or dropped after its last try, is in the audit log as `alert.send`.
