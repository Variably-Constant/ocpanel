---
title: Publish Web Apps Through The Portal
weight: 4
---

The user portal can open internal web apps for VPN users who are not connected to the VPN, such as a NAS's pages, a wiki or a dashboard. An admin lists each app on the panel's **Apps** page with the users and groups who may open it, and the portal's **Apps** tab, the page it opens on, lists the apps each user may open. Web apps need the user portal, `PANEL_PORTAL_ENABLED=true`.

## 1. Let browsers reach the web apps' port

The apps are served on a port of their own, `PANEL_APPS_PORT`, `8448` unless set, each at `https://<host>:8448/apps/<name>/`, where the host is that of `VPN_ADDRESS`. The port uses the portal's certificate and admits the networks `PANEL_PORTAL_NETWORKS` admits. The portal links to the apps at the same port number, so when a router forwards ports to the host, forward the same port.

The web apps' port is an origin apart from the portal's: an app's pages cannot read the portal's pages, and forms they send to the portal are refused.

## 2. Add an app

On **Apps**, under **Access**, the add button's **Web app** opens a dialog:

- **Name**: the app's path, `/apps/<name>/`, in lower-case letters, digits and hyphens.
- **Title**: what the portal's list calls it.
- **Address**: where the server reaches the app, `http://` or `https://`, with a port and the path its pages start at where needed, such as `http://10.0.0.5:8080/wiki/`.
- **Users** and **Groups**: who may open it, separated by commas.

An HTTPS app is trusted when a public CA vouches for its certificate for its host. When none does, saving shows the certificate's subject and SHA-256 and asks whether to trust it. Trusting pins that certificate, and a new certificate needs trusting again.

The page lists the apps in **Details**, one table with a **Kind** column, until the buttons at its top right pick **Icons**, **List** or **Panels**; each admin's choice is kept on the server they use. In those three, selecting an app opens its dialog, which also removes it.

![The Apps page in Details: the web app NAS, the SSH host Build server and two desktops, each with where it opens and who may open it, above the single sign-on apps](/images/panel/web-apps.png)

## 3. Let the users reach it

The firewall policy determines whether a user reaches an app, as it does for the user's VPN sessions: an allow rule from the user or a group of theirs to the app's address and port. See [Control What VPN Clients Reach](../control-what-vpn-clients-reach/). The portal never opens one of the server's own addresses or a cloud metadata address, and when the policy refuses an app, opening it says which rule refused it.

The **Apps** page checks every user and group an app names against the applied policy. Its **Access** card, above the apps, names each one that cannot reach an app, marked **No access**, with the reason: **No allow rule**, **Denied by rule N**, **Server's own address** or **Cloud metadata address**. When the firewall draft lets them through, the warning reads **Allowed in draft** until the draft is applied. An app whose host resolves to no address is marked **Unresolved**, with the reason. An app the card lists shows a warning badge in every view.

The warning's grant button opens **Grant access to** the app, with only the changes that let the user or group through, each tried on a copy of the draft first:

- **Add to address group**: joins an address group that an enabled allow rule takes its sources from. The option names that rule and anything else that uses the group, which joining it also affects.
- **New allow rule**: TCP to the app's address and port, from the user or group, first in the rule list.

No change is offered for the server's own address or a cloud metadata address.

**Add to draft** puts the choice in the firewall draft. The page then says the draft has unapplied changes, with a button that opens the draft on **Firewall** and one that lists the changes and applies them.

## 4. What users see

The portal opens on its **Apps** tab, which lists a user's apps under **Web apps**; a user with nothing to open lands on **Connect**, the VPN's details. Each opens at its path on the web apps' port. A browser with no portal session there is sent to the portal's sign-in page.

![The portal's Apps tab: the web app NAS, the terminal Build server, and the desktops Lab desktop and Office PC](/images/panel/portal-apps.png)

## How the proxy treats an app

- Every request needs the user's portal session. A change to who may open an app, or the end of the session, reaches open apps within 30 seconds, and signing out of the portal ends them at once. An open WebSocket is checked every 30 seconds and closed when the session may no longer open the app.
- Requests that change something, WebSockets among them, are taken only from the apps' own pages.
- The app is asked by its own host name, with `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Prefix` (`/apps/<name>`), and never gets the panel's or the portal's cookies.
- Its redirects, links and cookies stay under `/apps/<name>/`. A cookie it names `__Host-...` is kept as `__Secure-ochost-...` in the browser and reaches the app under its own name.
- A path cannot step out of the app's base with `..`, and a request body stops at 1 GiB.
- An app cannot clear the host's cookies, widen a service worker past its path, or move the origin to another port or protocol with `Alt-Svc`. Its own Content-Security-Policy is left as it is.

An app whose pages link to absolute paths outside the path its pages start at may break behind `/apps/<name>/`. The apps share the web apps' origin with each other.
