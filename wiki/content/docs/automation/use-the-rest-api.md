---
title: Use The REST API
weight: 1
---

With the REST API, your own scripts and programs can manage the server. They can add VPN users, change groups and firewall rules, end sessions, block addresses, and read the state of the server. The API is at the address of the panel with `/api/v1` at the end, for example `https://vpn.example.com:8443/api/v1`.

The API makes the same checks as the panel, and the audit log records every change.

## 1. Create a token

Each request needs a token. There are two kinds:

- **Personal token**: It has the same role as your admin account. When your account is removed, the token stops working. Use it for your own scripts. You create it on the page **Your account**, under **API tokens**.
- **Service token**: It does not belong to a person, so it continues to work when an admin leaves. Use it for programs. Only owners can create one, on the page **API**, and they choose its role: viewer, operator or owner.

To create a token:

1. For a personal token, open the page **Your account**. For a service token, open the page **API**.
2. Below the list of the tokens, select **Make an API token** for a personal token, or **Make a service token** for a service token.

   ![The card Service tokens on the page API. The button Make a service token below the list is marked](/images/panel/api.png?box=537,319,2516,884&mark=590,776,658,844,2)

3. Enter a name for the token. For a service token, also choose its role.
4. If the token should stop working on a certain day, enter this day. The day ends at midnight UTC.
5. Select **Make token**, and copy the token. The panel shows it only once.

If your last sign-in was more than 10 minutes ago, the panel asks you to sign in again first. The [variable](../change-a-setting/#with-a-variable) `PANEL_REAUTH_MINUTES` changes this time.

The list of tokens shows when each token was last used since the panel started. If you remove a token, it stops working immediately. In a [failover cluster](../set-up-failover/), the same token works on all servers.

## 2. Send a request

Send the token in the header `Authorization`. This request lists the VPN users:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" https://vpn.example.com:8443/api/v1/users
```

If you get no reply at all, the firewall of the server dropped the connection. The computer that sends the request must be in a network that is allowed to open the panel. Add its address to `PANEL_ALLOWED_NETWORKS`, for example `PANEL_ALLOWED_NETWORKS=192.168.1.0/24,203.0.113.10`, and restart the server.

If the panel is [behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/) and the request comes from outside `PANEL_LAN_NETWORKS`, it also needs a token of Cloudflare Access. A service token of Access works.

## Try requests in the browser

The page **API** in the panel lists all requests and can send them:

1. On the card **Explorer**, select **Authorize** and enter a token.
2. Select a request. It opens and shows its values.
3. Select **Try it out**, fill in the values, and select **Execute**.

![A part of the card Explorer. The button Authorize and the first request are marked](/images/panel/api.png?box=537,1680,2516,2266&mark=2144,1714,2460,1790,1&mark=594,2042,2462,2130,2)

These requests change the real server. The page forgets the token when you close it.

Programs can read the complete description of the API in the format OpenAPI 3.1 at `/api/v1/openapi.json`.

## Examples

Add a VPN user:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "kim", "groups": ["staff"], "email": "kim@example.com"}' \
  https://vpn.example.com:8443/api/v1/users
```

The reply contains the onboarding kit with the password. The server shows the password only this once.

Allow the group `staff` to connect to a network. The first request adds the rule to the firewall draft, and the second request applies the draft:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"rule": {"action": "allow", "from": {"group": "staff"}, "to": {"network": "10.20.0.0/16"}, "service": {"entries": [{"tcp": "443"}]}, "log": false, "remark": "Staff to the lab"}}' \
  https://vpn.example.com:8443/api/v1/firewall/rules
curl -X POST -H "Authorization: Bearer $OCPANEL_TOKEN" https://vpn.example.com:8443/api/v1/firewall/apply
```

The draft is the same as on the page **Firewall**. If an admin has changes in the draft at this moment, the second request applies these changes too.

Set the routes and the DNS server of a group. The other settings of the group stay the same:

```sh
curl -X PATCH -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"routes": ["10.20.0.0/16"], "dns": ["10.20.0.53"]}' \
  https://vpn.example.com:8443/api/v1/groups/staff
```

### Lock the server down during an attack

A monitoring program can start a [lockdown](../stop-password-attacks/) for 30 minutes and end it again:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"minutes": 30}' \
  https://vpn.example.com:8443/api/v1/attack-protection/lockdown
curl -X DELETE -H "Authorization: Bearer $OCPANEL_TOKEN" \
  https://vpn.example.com:8443/api/v1/attack-protection/lockdown
```

If you leave out `minutes` or send `0`, the lockdown lasts until you end it. `GET /attack-protection` shows whether a lockdown is active and why it began, and how many sign-ins failed in the last 10 minutes.

## All requests

The column Role shows the lowest role that a token needs. Owners can do everything that operators can do.

<details open>
<summary>List of all requests</summary>

| Method and path | Role | What the request does |
|---|---|---|
| `GET /users` | Viewer | Lists the VPN users. Also shows whether the VPN needs codes and whether a RADIUS server checks the passwords. |
| `POST /users` | Operator | Adds a user. The reply contains the onboarding kit with the password and the authenticator key. |
| `GET /users/{name}` | Viewer | Shows one user. |
| `PATCH /users/{name}` | Operator | Changes `groups` or `email`. An empty email address removes the address. |
| `DELETE /users/{name}` | Operator | Removes a user and ends their sessions. |
| `POST /users/{name}/lock`, `/unlock` | Operator | Locks or unlocks a user. Locking also ends the user's sessions. |
| `POST /users/{name}/reset-usage` | Operator | Sets the used data of the user back to zero. |
| `POST /users/{name}/password` | Operator | Sets the `password` that you send, or creates one. The reply contains the onboarding kit. |
| `POST /users/{name}/key` | Operator | Creates a new authenticator key. The reply contains the onboarding kit. |
| `GET /groups`, `GET /groups/{name}` | Viewer | Shows groups with their members and settings. |
| `POST /groups` | Operator | Creates settings for a group. |
| `PATCH /groups/{name}` | Operator | Changes some settings of a group. The format is JSON merge patch (RFC 7396). |
| `DELETE /groups/{name}` | Operator | Removes the settings of a group. |
| `GET /firewall` | Viewer | Shows the active firewall rules, the draft and its changes, the hits of each rule, and the domain names in the rules. |
| `GET /firewall/domains/{domain}` | Viewer | Shows the addresses of a domain name in the rules, 100 on each page. For the next page, add `page=2`. |
| `POST /firewall/rules` | Operator | Adds a rule to the draft. |
| `GET /firewall/rules/{id}` | Viewer | Shows a rule of the draft. |
| `PUT /firewall/rules/{id}` | Operator | Replaces a rule in the draft. |
| `PATCH /firewall/rules/{id}` | Operator | Turns a rule on or off with `enabled`, or moves it with `position`. |
| `DELETE /firewall/rules/{id}` | Operator | Removes a rule from the draft. |
| `POST /firewall/apply`, `/discard` | Operator | Applies the draft or deletes it. |
| `GET /sessions` | Viewer | Lists the connected VPN sessions. |
| `DELETE /sessions/{id}` | Operator | Ends a session. |
| `GET /bans` | Viewer | Lists the banned addresses and the ban points of each address. The field `refused` is `false` for an address that ocserv lists but does not refuse, because the address is in the server's own network. |
| `DELETE /bans/{address}` | Operator | Lifts a ban and deletes the points of the address. |
| `GET /blocks` | Viewer | Lists the blocked addresses and networks. |
| `POST /blocks` | Operator | Blocks a `network` for a number of `hours`, or until you lift the block. |
| `DELETE /blocks/{network}` | Operator | Lifts a block. |
| `POST /blocks/{network}/keep` | Operator | Removes the end of a block, so that it stays until you lift it. |
| `GET /attack-protection` | Viewer | Shows failed sign-ins, attacks, lockdowns and locked accounts, also those that other servers report. |
| `POST /attack-protection/lockdown` | Operator | Starts a lockdown for a number of `minutes`, up to 1440, or until you end it. |
| `DELETE /attack-protection/lockdown` | Operator | Ends the lockdown. |
| `POST /attack-protection/signals` | Operator | Exchanges information about attacks with another ocpanel server. Your own programs do not need it. |
| `GET /status` | Viewer | Shows the state, the name and the versions of the server. |
| `GET /token` | Viewer | Shows the name, the kind, the role and the end of the token that you use. |
| `GET /settings` | Owner | Shows the settings of the server. |
| `GET /audit` | Owner | Shows the audit log, with the newest entry first. |

</details>

If a path contains a network, write `%2F` in place of the slash, for example `/blocks/198.51.100.0%2F24`.

## Error codes

Requests and replies are in JSON. If the server refuses a request, the field `detail` of the reply contains the reason. The format is RFC 9457.

| Status | Meaning |
|---|---|
| `400` | The server cannot read the request or one of its values. |
| `401` | The token is missing, wrong, removed or expired. |
| `403` | The role of the token is not high enough. The audit log records this. |
| `404` | The user, group, rule or session does not exist. |
| `405` | This path does not support the method. The header `Allow` lists the methods that work. |
| `409` | The entry exists already. |
| `413` | The request is larger than 1 MiB. |
| `422` | A value is not allowed. |
| `503` | This server accepts no changes at the moment, for example because it is a failover replica. Send the request to the primary. A replica can still end sessions and lift bans. |

## Read the audit log

`GET /audit` has the same filters as the page **Audit log**: `text`, `actor`, `action`, `result` (`allowed` or `denied`), and `from` and `to` for the days in UTC, such as `2026-12-20`.

Without further values, the reply contains all entries that match. To read a long log in parts, send `count` with the number of entries that you want. The reply then contains a value `older`. Send this value as `before` in the next request to get the older entries.

## What the audit log records about the API

For a personal token, the audit log contains the name of the admin and the token, such as `sam via token backup`. For a service token, it contains `token` and the name of the token.

If your program works for several people, it can send the name of the person in the header `Ocpanel-Acting-For`. The audit log then contains `token <name> for <person>`. The name must be percent-encoded. ocpanel does not check whether the name is true.

## How tokens are protected

The panel saves only a SHA-256 digest of each token, in a file that only root can read. If you lose a token, nobody can show it to you again, and you have to create a new one. All tokens begin with `ocp_`, so programs that search source code for secrets can find them.
