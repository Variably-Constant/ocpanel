---
title: Customize The Portal's Apps Tab
weight: 10
---

You can give each app in the portal its own icon, color, description and preview picture, so that users find it quickly. You also choose which views users can select.

## Change how an app looks

1. In the panel, open **Apps**, and select the app. Its dialog opens.
2. In the dialog, go to the part **On the Apps page**, and fill in the fields that you need:

   ![The part On the Apps page of an app's dialog, with a description, the icons and the accent colors](/images/panel/app-look.png)

   | Field | What to enter |
   |---|---|
   | **Description** | One line with up to 160 characters. |
   | **Icon** | One of the icons of the panel. |
   | **Upload an icon** | Your own picture in place of the icon: PNG, JPEG or WebP, up to 256 KB and 1024 pixels on each side. |
   | **Accent color** | One of nine colors for the icon, or none. |
   | **Preview image** | A larger picture for the view **Panels**: PNG, JPEG or WebP, up to 8 MB and 4096 pixels on each side. **Remove this preview** deletes it. |

3. Select **Save** at the bottom of the dialog.

You cannot use SVG pictures, because they can contain scripts. Backups contain the pictures, and all servers of a failover cluster have them.

## Choose the views

Users can switch between four views with the buttons at the top right of the tab **Apps**:

| View | What users see |
|---|---|
| **Icons** | The icons and titles of the apps. |
| **List** | The icon, the title and the description of each app in a row. |
| **Details** | A table with the name, the kind, the description, the address and the time when the user last opened the app. |
| **Panels** | Large tiles with the preview pictures. |

An owner can choose which views users can select and which view they see first. In the panel, open **Settings** and select the tab **User portal**. You can also set these [variables](../change-a-setting/#with-a-variable):

- `PORTAL_APPS_VIEW` is the view that users see first. The default is `icons`. If a user selects another view, the portal opens with this view the next time.
- `PORTAL_APPS_ICONS`, `PORTAL_APPS_LIST`, `PORTAL_APPS_DETAILS` and `PORTAL_APPS_PANELS` turn single views on or off. The default is `true` for all of them. You cannot turn off the view that users see first.

If only one view is left, the portal does not show the buttons.

## How users find their apps

- **Search**: The search field at the top shows only the apps whose title or description contains all of the words.
- **Recent**: The portal shows the six apps that the user opened last above the other apps.
- **Pin**: With the pin button, a user moves an app to the top of its section.

For this, the portal saves when each user last opened each app. It deletes this time when you remove or rename the app.
