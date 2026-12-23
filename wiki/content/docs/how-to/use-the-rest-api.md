---
title: Use The REST API
weight: 7
---

ocpanel's REST API manages VPN users, groups, firewall rules, sessions, bans and blocks, and reads the server's status, settings and audit log. It answers at `/api/v1` on the panel's address. Each request carries a token, runs the same checks as the panel's pages, and goes in the audit log under the token's name.

## Make a token

- **Personal token**: on **Your account**, under **API tokens**. It acts as you, with your role, and goes when your admin account is removed.
- **Service token**: owners make these on **API**, each with a role of its own: viewer, operator or owner. It suits an integration that should not depend on a person's account.
- Each takes a name and an optional last day, in UTC, after which it stops working.
- The token is shown once. The panel keeps only its SHA-256 digest, in a file only root can read.
- Making a token needs a sign-in within the last `PANEL_REAUTH_MINUTES` minutes, 10 unless set.
- Each token's row shows when it was last used since the panel started. A removed token is refused from then on.
- Tokens start with `ocp_`, which secret scanners can match.

In a [failover cluster](../set-up-failover/), the primary's tokens work on every server.

## Send a request

Send the token in an `Authorization: Bearer` header:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" https://vpn.example.com:8443/api/v1/users
```

- Bodies and answers are JSON. A refusal is a problem detail (RFC 9457) whose `detail` says why.
- Any role reads. Operators and owners also change VPN users, groups, firewall rules, sessions, bans and blocks. Only owners read the settings and the audit log.
- `400`: the body or a parameter cannot be read. `401`: no token, or one that is unknown, removed or expired. `403`: the token's role falls short; the audit log records the refusal. `404`: no such user, group, rule or session. `405`: the path takes other methods, listed in `Allow`. `409`: it exists already. `413`: the body is over 1 MiB. `422`: the panel's checks refused it. `503`: this server takes no changes now, as a failover replica, which still ends sessions and lifts bans.

## Endpoints

<details open>
<summary>Every path, with the role it needs</summary>

| Method and path | Role | What it does |
|---|---|---|
| `GET /users` | Any | The VPN users, with whether the VPN asks for codes and whether RADIUS checks the passwords |
| `POST /users` | Operator | Adds a user; answers with the onboarding kit, which shows the password and authenticator key once |
| `GET /users/{name}` | Any | One user |
| `PATCH /users/{name}` | Operator | Changes `groups` or `email`; an empty email removes it |
| `DELETE /users/{name}` | Operator | Removes a user and ends their sessions |
| `POST /users/{name}/lock`, `/unlock` | Operator | Locks or unlocks a user; locking ends their sessions |
| `POST /users/{name}/reset-usage` | Operator | Starts each data allowance over |
| `POST /users/{name}/password` | Operator | Sets the `password` given, or generates one; answers with the kit |
| `POST /users/{name}/key` | Operator | Gives a new authenticator key; answers with the kit |
| `GET /groups`, `GET /groups/{name}` | Any | Groups, with their members and own settings |
| `POST /groups` | Operator | Gives a group settings of its own |
| `PATCH /groups/{name}` | Operator | Changes a group's settings as a JSON merge patch (RFC 7396) |
| `DELETE /groups/{name}` | Operator | Removes a group's settings |
| `GET /firewall` | Any | The applied policy, its draft, the draft's changes and each rule's hits |
| `POST /firewall/rules` | Operator | Adds a rule to the draft |
| `GET /firewall/rules/{id}` | Any | A rule as the draft has it |
| `PUT /firewall/rules/{id}` | Operator | Replaces a rule in the draft |
| `PATCH /firewall/rules/{id}` | Operator | Turns a rule on or off with `enabled`, or moves it with `position` |
| `DELETE /firewall/rules/{id}` | Operator | Removes a rule from the draft |
| `POST /firewall/apply`, `/discard` | Operator | Applies or drops the draft |
| `GET /sessions` | Any | Connected VPN sessions |
| `DELETE /sessions/{id}` | Operator | Ends a session |
| `GET /bans` | Any | Banned addresses and every address's ban points |
| `DELETE /bans/{address}` | Operator | Lifts a ban and clears the address's points |
| `GET /blocks` | Any | The firewall's blocklist |
| `POST /blocks` | Operator | Blocks a `network` for `hours`, or until lifted |
| `DELETE /blocks/{network}` | Operator | Lifts a block |
| `POST /blocks/{network}/keep` | Operator | Keeps a timed block until it is lifted |
| `GET /status` | Any | The VPN server's status |
| `GET /settings` | Owner | The server settings |
| `GET /audit` | Owner | The audit log, newest first |

</details>

In a path, write a network's slash as `%2F`, as in `/blocks/198.51.100.0%2F24`.

## Examples

Add a VPN user:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "kim", "groups": ["staff"], "email": "kim@example.com"}' \
  https://vpn.example.com:8443/api/v1/users
```

Let a group reach a network, then apply the change:

```sh
curl -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"rule": {"action": "allow", "from": {"group": "staff"}, "to": {"network": "10.20.0.0/16"}, "service": {"entries": [{"tcp": "443"}]}, "log": false, "remark": "Staff to the lab"}}' \
  https://vpn.example.com:8443/api/v1/firewall/rules
curl -X POST -H "Authorization: Bearer $OCPANEL_TOKEN" https://vpn.example.com:8443/api/v1/firewall/apply
```

Give a group its routes and DNS server, keeping its other settings:

```sh
curl -X PATCH -H "Authorization: Bearer $OCPANEL_TOKEN" -H "Content-Type: application/json" \
  -d '{"routes": ["10.20.0.0/16"], "dns": ["10.20.0.53"]}' \
  https://vpn.example.com:8443/api/v1/groups/staff
```

## The firewall draft

Rule changes go to the firewall policy's draft, as on the **Firewall** page. `POST /firewall/apply` makes the draft the policy the firewall enforces, with every change in it, including those made on the page.

## The audit log

- Without `before` or `count`, `GET /audit` answers with every line that matches.
- With `count`, it answers with that many lines at most and an `older` position. Pass that as `before` to read on.
- It takes the Audit log page's filters: `text`, `actor`, `action`, `result` (`allowed` or `denied`), and `from` and `to`, UTC days written YYYY-MM-DD.
- API requests are logged with the actor `<admin> via token <name>`, or `token <name>` for a service token.

## The description and the explorer

- The OpenAPI 3.1 description is at `/api/v1/openapi.json`.
- **API** has an explorer, Swagger UI. Select **Authorize**, enter a token, then try requests. The token stays in that page until it is closed.

## Behind Cloudflare Access

With the panel [behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/), a request from outside `PANEL_LAN_NETWORKS` needs an Access token too. `/api/v1` accepts an Access service token, which names no user, and still needs an ocpanel token.
