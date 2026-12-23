---
title: Customize The Portal's Apps Tab
weight: 7
---

Each web app, remote app, SSH host, VNC desktop and RDP desktop on the panel's **Apps** page has a look on the portal's **Apps** tab, and each user picks how the tab lays them out.

## 1. Give an app its look

An app's **Add** and **Change** dialogs set its look under **On the Apps page**:

- **Description**: one line of up to 160 characters.
- **Icon**: its kind's icon, or one of the panel's own icons.
- **Upload an icon**: a PNG, JPEG or WebP image of up to 256 KB and 1024 pixels a side, in place of the icon chosen above it.
- **Accent color**: one of nine colors, or none. It colors the app's icon.
- **Preview image**: a PNG, JPEG or WebP image of up to 8 MB and 4096 pixels a side, which the Panels view shows in place of the icon. **Remove this preview** takes it off.

An image is judged by its content, not its name. An SVG image is refused, since it can contain script. The server keeps the images it is given, and they go into backups and to every server of a cluster; an image no app uses any more is removed an hour or more after it was uploaded, at the next change on the panel's **Apps** page.

## 2. Choose the views on offer

The **Apps** tab has four views, which the buttons at its top right switch between:

- **Icons**: a grid of icons, with web apps, terminals and desktops apart.
- **List**: each app's icon, title and description in rows, the kinds apart.
- **Details**: one table of every app's name, kind, description, the address or host it opens, and when the user last opened it.
- **Panels**: large tiles with each app's preview image, or its icon when it has none.

The tab opens in `PORTAL_APPS_VIEW`, `icons` unless set, until a user switches; the portal then keeps that user's choice. `PORTAL_APPS_ICONS`, `PORTAL_APPS_LIST`, `PORTAL_APPS_DETAILS` and `PORTAL_APPS_PANELS` offer each view, all `true` unless set, and the one `PORTAL_APPS_VIEW` names is offered either way. With one view offered, the buttons are hidden. An owner sets them on the **User portal** tab of **Settings**; see [Environment Variables](../../reference/environment-variables/).

## 3. Find apps

The search box under the title narrows every view to the apps whose title or description contains every word typed, with a count of those that match; without the page's script, Enter sends the same search. Above the sections, **Recent** shows the six apps the user opened last, newest first, and hides while the box has words. Each app's pin button lifts it to the top of its section for that user, and pressing it again unpins it.

## What the portal keeps about opening apps

For the Details view and **Recent**, the portal notes when each user opens each app: a web app when the portal lets them into it, and a terminal or desktop when its session starts. It keeps each note, and each pin, with what it keeps about each VPN user until the app is removed or renamed, and writes new notes to disk at most every ten minutes and when it stops. The Details view shows each note's time in the browser's time zone.
