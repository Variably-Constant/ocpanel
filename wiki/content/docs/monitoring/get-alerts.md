---
title: Get Alerts
weight: 2
---

The panel can send you a message when something important happens, for example when someone attacks the server or a user connects. It can send messages by email and through ntfy, Gotify, Pushover, Telegram, Microsoft Teams, Matrix, Discord, Slack and other services that accept a webhook.

Each admin sets this up for themselves on the page **Alerts**. Your choices do not change what other admins get. The bell at the top of the panel shows all alerts, also those that you do not choose here. See [Use The Admin Panel](../use-the-admin-panel/#notifications).

## 1. Choose what alerts you

1. In the panel, open **Alerts**.
2. Under **What alerts you**, select the subjects from this table.
3. Select {{< ui "Save" >}} below the list.

| Subject | When you get a message |
|---|---|
| **Automatic blocks** | The panel blocked an address after [several bans](../ban-and-block-addresses/#change-when-the-panel-blocks-an-address). |
| **Sign-ins from outside** | An admin signed in to the panel from an address that is not in `PANEL_LAN_NETWORKS`. |
| **Country rule drops** | Once a day, shortly after midnight UTC: the number of packets that the [country rules](../block-countries/) dropped the day before. If there were none, you get no message. |
| **Location checks** | A [location check](../check-where-sign-ins-come-from/) refused a sign-in, found it unusual, or could not check it. |
| **Attack protection** | An [attack on passwords](../stop-password-attacks/) or a lockdown started or ended, an account was locked, or someone probably guessed a password. |
| **Device check** | The [device check](../require-a-compliant-device/) refused a sign-in or ended a session, or it cannot connect to Microsoft anymore. |
| **Data allowances and last days** | A user is close to their [data allowance](../set-data-allowances-and-last-days/) or used all of it, or a user's last day is over. You also get a message when the last day of an [app access](../add-extra-checks-to-an-app/#set-a-last-day) or of a [firewall rule](../control-what-vpn-clients-reach/#change-the-rules) is over. |
| **Intrusion detection** | Suricata reported an alert that passes the filters on the tab **Intrusion detection**, or blocked a packet. If the same alert repeats, you get the number of repeats and not a message for each one. You also get a message when Suricata stops and when it works again. |
| **Other servers** | A server on the page [Servers](../manage-several-servers/#get-a-message-when-a-server-fails) does not respond, refuses its token or has no running VPN server, in two checks one after the other. You also get a message when it works again. |
| **IPsec tunnels** | An [IPsec tunnel](../connect-a-gateway-with-ipsec/) has been down for a minute, with the reason. You also get a message when it works again. |

Which alerts you get depends on your role:

- Owners get the alerts about the sign-ins of all admins to the panel. Operators and viewers get only those about their own sign-ins to the panel.
- For **Other servers**, you get alerts only about servers that you are allowed to use. If you are allowed to use a server only because of a group at your identity provider, you do not get its alerts.

For the last six subjects in the table, owners get messages as soon as they add a channel, unless they clear the subject. Other admins get them only after they select the subject.

## 2. Add a channel

A channel is a place where the panel sends your messages, such as an email address or a Telegram chat. You can have up to ten channels. Each channel gets all alerts from step 1.

1. On the page **Alerts**, go to **Where alerts go** and select **Add a channel**.
2. Choose the service and fill in the fields. The sections below explain them.
3. Choose which [events](#3-choose-the-events-for-each-channel) the channel gets in addition to the alerts, and select **Add channel**.
4. Select **Send a test** next to the channel. The panel shows whether the service accepted the message.

![The card Where alerts go. The button for a new channel and the button for a test are marked. Each row shows a service and how its last message went](/images/panel/alerts.png?box=20,20,1995,1022&mark=1877,64,1945,132,1&mark=1717,226,1785,294,4)

### Email

Choose **Email** and enter your address. The panel needs a mail server for this. An owner enters it once for all admins, as described in [step 4](#4-enter-the-mail-server).

### ntfy

1. Install the ntfy app on your phone.
2. Think of a long name that nobody can guess, and subscribe to it as a topic in the app. On ntfy.sh, everyone who knows the name of a topic can read its messages.
3. In the panel, choose **ntfy** and enter the same topic.
4. If you have your own ntfy server, enter its address. If you use ntfy.sh, leave the field empty.
5. If the topic is protected, enter its access token.

### Gotify

1. Open the web page of your Gotify server, go to the tab **Apps**, and add an application.
2. Copy the token of the application. Gotify 3 shows it only once.
3. In the panel, choose **Gotify** and enter the address of the server and the token.
4. Choose a priority. The Gotify app for Android shows only an icon from priority 1, plays a sound from 4 and also vibrates from 8. With priority 0, it shows nothing. With **The app's default**, the priority that you set for the application in Gotify applies.

### Pushover

1. On your Pushover dashboard, copy your user key. You can also use a group key.
2. Register an application there and copy its API token.
3. In the panel, choose **Pushover**, enter both, and choose a priority. The priority Emergency is not available.

Pushover shows at most 1,024 characters. If a message is longer, the panel sends the first alerts completely and writes "and N more" at the end. A free Pushover account can send 10,000 messages a month. When these are used up, the panel sends the waiting messages in the next month.

### Telegram

1. In Telegram, send a message to @BotFather and create a bot. BotFather gives you a token.
2. Send any message to your new bot.
3. Open `https://api.telegram.org/bot<token>/getUpdates` in a browser, with your token in place of `<token>`. The number after `"chat":{"id":` is your chat ID.
4. In the panel, choose **Telegram** and enter the token and the chat ID.

### Microsoft Teams

1. In the channel or chat in Teams, add the Workflows template **Send webhook alerts to a channel**.
2. Copy the URL that the template shows.
3. In the panel, choose **Microsoft Teams** and enter the URL.

Do not give the URL to anyone, because everyone who has it can post in the channel.

### Matrix

1. On your homeserver, create an account for the alerts and invite it to the room.
2. Copy the access token of this account.
3. In the panel, choose **Matrix** and enter the address of the homeserver, the token, and the room. For the room, you can enter its alias, such as `#alerts:example.org`, or its ID.

The account joins the room when you add the channel. The messages are not end-to-end encrypted.

### Discord, Slack and other webhooks

1. In the other service, create a webhook and copy its URL.
2. In the panel, choose **Webhook** and enter the URL.

Discord and Slack get messages in their own format. All other services get JSON, which Home Assistant, Mattermost and many others can read. [What a webhook receives](#what-a-webhook-receives) describes it.

Two more fields are optional. If the service needs a token, enter it as **Bearer token**. If the service should check that a message really comes from your panel, enter a **Signing secret**. See [Check the signature of a webhook](#check-the-signature-of-a-webhook).

## 3. Choose the events for each channel

Alerts are for problems. A channel can also get normal events, for example each time a user connects. You choose them in the dialog where you add the channel, or later with the button {{< ui "Events" >}} next to the channel:

- **Live events**: VPN sessions that started or ended, refused sign-ins, bans, results of the location checks and the device check, matches of firewall rules and alerts of the intrusion detection. All admins can choose these.
- **Audit log**: Every action that the audit log records, such as `vpn.user.add` when someone adds a VPN user. Only owners can choose these, because only owners can read the audit log.

For a new channel, the panel already selects three events: a VPN session started, a VPN session ended, and a VPN sign-in was refused. For owners, it also selects `vpn.user.add` and `vpn.user.remove`.

If you added a channel in an older version of ocpanel, it gets no events until you select {{< ui "Events" >}} next to the channel, choose the events, and select **Save**.

## 4. Enter the mail server

The panel needs a mail server to send email. An owner enters it once, and all admins use it.

1. On the page **Alerts**, go to the card **Mail server**.
2. Enter the name of the server, such as `smtp.example.com`.
3. Choose the encryption that your mail provider uses:

   - **TLS** usually uses port 465.
   - **STARTTLS** usually uses port 587.
   - **None** usually uses port 25. Use it only for a mail server in your own network that needs no password. The panel does not send a password without encryption.

4. Enter a port only if your provider uses a different one.
5. Enter the address from which the messages come, the user name and the password.
6. Select {{< ui "Save" >}} below the fields.

The panel does not show the password again. If you change another field later, leave the password empty to keep it. If you change the server or the user name, you have to enter the password again.

You can also set the mail server with [variables](../change-a-setting/#with-a-variable). They replace what you entered in the panel:

```text
PANEL_SMTP_HOST=smtp.example.com
PANEL_SMTP_SECURITY=starttls
PANEL_SMTP_USER=alerts@example.com
PANEL_SMTP_PASSWORD=your-app-password
PANEL_SMTP_FROM=alerts@example.com
```

[Environment variables](../environment-variables/#admin-panel) explains them.

## When a message does not arrive

The row of each channel shows whether the last message was sent and, if not, the reason.

- **The service does not respond**: The panel tries again after one minute and after ten minutes. After the third failed try, it deletes the message.
- **The service refuses the message**: The panel does not try again, because the service would refuse the message again. Common reasons are a token that is no longer valid (status 401) and a webhook that was deleted (status 404).
- **Rate limited**: The service received too many messages. The panel waits as long as the service asks for, or one minute, and then sends the message.
- **Several alerts in one message**: After each message, the panel waits a minute before it sends the next one to the same channel. All alerts of this minute come in one message, so you do not get hundreds of messages during an attack.

The audit log records each sent and each deleted message as `alert.send`.

## How the panel protects the channels

- **Encryption**: On the internet, the panel sends messages only to `https://` addresses. It accepts `http://` only for private addresses, such as `192.168.0.10`, and marks such a channel as **Unencrypted**.
- **Redirects**: If a service sends the panel to another address, the panel does not follow, so that your token does not get to another server.
- **Passwords and tokens**: They are in the file `panel/alerts.json` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). Only root can read the file, and the panel never shows them completely again.

## What a webhook receives

The panel sends one JSON object for each message:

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

| Field | Contents |
|---|---|
| `title` | The name of the server and the subject. |
| `message` | The text of all alerts and events in this message. |
| `text` | The title and the message together, for services that read only one field. |
| `events` | The alerts and events one by one, at most 50. |
| `events[].type` | `alert`, `test`, the kind of a live event, or an action of the audit log such as `vpn.user.add`. The kinds of live events are `connected`, `disconnected`, `sign_in_failed`, `banned`, `location_refused`, `location_flagged`, `location_unchecked`, `device_refused`, `firewall_match` and `intrusion_alert`. |
| `events[].data` | For an alert, its subject in the field `topic`. For an event, the same fields that [log streaming](../stream-logs-to-a-siem/#what-the-panel-sends) sends. A test has no data. |
| `omitted` | How many alerts and events did not fit into the message. |

## Check the signature of a webhook

If you entered a signing secret, each message has a header like this:

```text
Ocpanel-Webhook-Signature: t=1797516310,v1=<64 hex digits>
```

`t` is the time at which the panel sent the message, in Unix seconds. `v1` is the HMAC-SHA256 of the value of `t`, a period and the body of the message, with the secret as the key. This example in Python checks the signature:

```python
import hashlib
import hmac

def verified(secret: bytes, header: str, body: bytes) -> bool:
    fields = dict(part.split("=", 1) for part in header.split(","))
    signed = fields["t"].encode() + b"." + body
    expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, fields["v1"])
```

Also compare `t` with the clock of the receiving computer, and refuse old messages. Otherwise, someone who recorded a message could send it again later.
