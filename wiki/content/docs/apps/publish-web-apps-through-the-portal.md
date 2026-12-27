---
title: Publish Web Apps Through The Portal
weight: 1
---

Users can open an internal website, such as a wiki, a dashboard or the pages of a NAS, through the user portal. They need only a browser and no VPN client. The website itself stays closed to the internet.

You need the [user portal](../turn-on-the-user-portal/) for this.

## 1. Open the port for web apps

The portal shows web apps on a separate port, 8448. Because of this, a web app cannot read the pages of the portal.

{{< tabs >}}
{{< tab name="Docker" >}}
Publish the port in the compose file, and start the container again with `docker compose up -d`. The port outside the container must have the same number as inside:

```yaml
    ports:
      - "8448:8448"
```
{{< /tab >}}
{{< tab name="Linux host" >}}
If the computer has a firewall, open TCP port 8448 in it. [Ports And Connections](../ports/#open-a-port-in-the-firewall-of-a-linux-host) shows the commands.
{{< /tab >}}
{{< /tabs >}}

If the server is behind a router, also forward TCP port 8448 to the server.

To use another port, set the [variable](../change-a-setting/#with-a-variable) `PANEL_APPS_PORT`. If you limited the portal to certain networks with `PANEL_PORTAL_NETWORKS`, the same limit applies to the web apps.

## 2. Add an app

1. In the panel, open **Apps**. Select {{< ui "Add" >}} at the top right of the page, and then **Web app**.
2. Fill in the fields:

   | Field | What to enter |
   |---|---|
   | **Name** | A short name of lowercase letters, digits and hyphens, such as `wiki`. It becomes a part of the address, `https://vpn.example.com:8448/apps/wiki/`. |
   | **Title** | The name that users see in the portal. |
   | **Address** | The address of the website in your network, with the port and the path if there are any, such as `http://10.0.0.5:8080/wiki/`. |
   | **Host name** | A separate name for this app. Leave it empty at first. [Step 4](#4-give-an-app-its-own-name) explains when you need it. |
   | **Users** and **Groups** | Who can open the app. Separate several names with commas. |
   | **Extra checks** | [More conditions](../add-extra-checks-to-an-app/), such as a passkey. A new app has none. |

3. Select **Add** at the bottom of the form.

If the address begins with `https://` and the certificate of the website is not from a public CA, the panel shows the certificate and asks whether to trust it. Compare the SHA-256 value with the certificate of the website before you confirm. When the website gets a new certificate, you have to confirm it again.

![The page Apps with a web app, a terminal and two desktops. Each row shows the address of the app and who can open it. The button for a new app is marked](/images/panel/web-apps.png?box=0,0,2062,955&mark=1925,122,2009,206,1)

With the buttons at the top right of the page, you choose how the panel shows the apps. **Details** shows a table. In the other views, select an app to change or remove it.

## 3. Allow the connection in the firewall

If the card **Access** on the page **Apps** shows a warning for the app, the firewall rules do not allow the connection yet. [Allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall) explains what to do.

Now sign in to the portal as one of the users and open the app. If its pages and links work, you are done.

## 4. Give an app its own name

Some websites do not work under an address such as `/apps/wiki/`. Their links lead to `/login` and not to `/apps/wiki/login`, so they show an error or a page without styles. Give such an app its own name. It then opens at an address such as `https://wiki.example.com:8448/`.

1. Choose the name in the panel. You have two choices:

   - **For one app**: Enter the name in the field **Host name** of the app, such as `wiki.example.com`.
   - **For all apps**: Open **Settings**, select the tab **User portal**, and enter a domain in **Domain for web apps**, such as `apps.example.com`. The app `wiki` then opens at `wiki.apps.example.com`.

2. At your DNS provider, create a DNS record that points the name to the VPN server. If you entered a domain for all apps, one record for `*.apps.example.com` is enough.
3. Get a certificate for the name, or for `*.apps.example.com`. Set the variable `PANEL_PORTAL_APPS_CERT` to the path of the certificate and `PANEL_PORTAL_APPS_KEY` to the path of its key. Then restart ocpanel.

You do not need step 3 if the certificate of the portal already contains the name. In Docker, you can also leave it out if your users' browsers trust the CA of the image, because the image then creates the certificates itself.

The page **Apps** shows a warning for each name that no certificate contains.

Chrome and Firefox do not accept a wildcard certificate for a domain with only one part, such as `*.lan`. For such a domain, use a certificate that lists the name of each app.

### What changes when an app has its own name

- **Users can open the whole website.** Under `/apps/wiki/`, users can open only the pages below the path that you entered in **Address**. With its own name, they can open every page of the web server.
- **Apps are better separated from each other.** Apps under `/apps/` run in the browser as one website, so a harmful app could read the pages of another app. An app with its own name cannot do this. Apps under the same domain can still set cookies for each other.

### Behind a reverse proxy

Your reverse proxy must send the `Host` header of the browser to ocpanel, because ocpanel recognizes the app by its name. The certificate of the proxy must contain the names of the apps. Set `PANEL_PORTAL_APPS_PUBLIC_URL` to the address at which browsers open the web apps.

## What users see

After the sign-in, the portal shows the tab **Apps** with the web apps of the user. If a user opens the address of an app directly, for example from a bookmark, the portal first asks them to sign in and then opens the app.

![The portal's Apps tab: the web app NAS, the terminal Build server, and the desktops Lab desktop and Office PC](/images/panel/portal-apps.png)

Web apps work only in a browser. If a website also has a program for phones or computers, this program cannot sign in to the portal. Users need the VPN for it.

## Limits

- **Uploads**: A user can upload at most 1 GiB in one request.
- **Forms from other websites**: ocpanel refuses forms that another website sends to an app. For example, a sign-in with SAML does not work.

## Technical details

- **Headers**: The app receives requests with its own host name and with the headers `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`. Under `/apps/`, it also receives `X-Forwarded-Prefix`. It never receives the cookies of the panel or the portal, or the Cloudflare Access token of the user.
- **Cookies and links under `/apps/`**: ocpanel changes redirects, links and cookies of the app so that they stay below `/apps/<name>/`. It saves a cookie with the name `__Host-...` in the browser as `__Secure-ochost-...`, and the app receives it under its original name.
- **Cookies with an own name**: ocpanel does not change the links. A cookie applies only to the name of the app and not to the domain above it.
- **WebSockets**: They work. ocpanel checks every 30 seconds whether the user is still allowed to open the app, and otherwise closes them.
- **What an app cannot do**: An app cannot delete the cookies of other apps with `Clear-Site-Data`, and cannot move the browser to another port with `Alt-Svc`. ocpanel does not change the Content-Security-Policy of the app.
