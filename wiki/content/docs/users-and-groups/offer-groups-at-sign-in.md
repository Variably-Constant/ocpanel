---
title: Offer Groups At Sign-in
weight: 5
---

If a user is in several groups, the server normally uses the settings of the first one. You can let the user choose instead. The VPN client then shows a list of groups at the sign-in. The user selects one of them and gets the networks, the DNS servers and the limits of this group.

If a user selects a group in which they are not a member, the server refuses the sign-in.

## Offer a group in the panel

Only owners can do this:

1. Open the page **Groups**, and select **Sign-in choice** on the card of the group.
2. Set **Offer this group** to **Yes**.
3. In **Name users see**, you can enter a name that your users understand. For the group `staff`, this could be `Staff network`.
4. Select **Save**. Repeat these steps for every group that you want to offer.

Users who are connected stay connected. They see the list the next time they sign in.

![The dialog for the group staff, which is offered at sign-in with the name Staff network](/images/panel/groups-sign-in.png)

The card of each group shows under **At sign-in** whether users can choose the group, and with which name. You can also change all groups in one place, on the page **Settings**, on the tab **Groups at sign-in**.

## Offer a group without the panel

{{< tabs >}}
{{< tab name="Docker" >}}
Set the variable `SIGN_IN_GROUPS` to the list of groups. If your users should see a different name, write this name in square brackets directly after the group:

```yaml
    environment:
      SIGN_IN_GROUPS: "staff[Staff network], guests"
```

You cannot change the list in the panel any more when this variable is set.
{{< /tab >}}
{{< tab name="Linux host" >}}
Add one line for each group to `/etc/ocserv/ocserv.conf`. If your users should see a different name, write this name in square brackets directly after the group:

```text
select-group = "staff[Staff network]"
select-group = "guests"
```

Then run `sudo occtl reload`. The panel shows these groups too.
{{< /tab >}}
{{< /tabs >}}

The name of the group and the name that users see can together have at most 100 characters. If you do not enter a different name, the name of the group counts twice. Letters with accents and other special characters count as two or more. With a longer name, ocserv would send an incomplete sign-in form, and nobody could sign in. The panel therefore does not save it, and the container does not start with it.

## Give each group its own address

Users can also choose a group with the address to which they connect. For example, a user who connects to `https://vpn.example.com:4443/staff` can sign in only with the group `staff`. This is useful if you want to give your users a profile or a link, and they should not have to choose anything.

- **In the panel**, open **Settings**, select the tab **Groups at sign-in**, and turn on **Connect to a group at the server's address plus its name**.
- **In Docker without the panel**, set the variable `GROUP_BY_URL=true`.
- **On a Linux host without the panel**, add `select-group-by-url = true` to `/etc/ocserv/ocserv.conf`.

If the server also accepts Cisco's VPN clients, which is the default, this setting is always on. The panel then shows it in gray.

## Choose a group in the VPN client

- **Cisco Secure Client and AnyConnect** show the groups as a list in the sign-in window.
- **OpenConnect on the command line** asks for the group if there is more than one. You can also enter the group in the command:

  ```bash
  sudo openconnect --authgroup=staff --user=alice --servercert=pin-sha256:... https://vpn.example.com:4443/
  ```
