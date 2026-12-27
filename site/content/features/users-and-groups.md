---
title: Users and groups
weight: 6
icon: users-three
description: Manage the users of an OpenConnect VPN server in the browser. Groups with their own settings, invitations by email, users from a company directory, data allowances and admin roles.
line: Add users by hand, invite them by email, or let your company's directory do it. Give groups their own settings.
lede: You add VPN users by hand, invite them by email, or let the directory of your company do it. Groups give them their networks, limits and apps.
features:
  - id: users
    title: VPN users
    text: |
      You enter a name, and the panel creates a password. It then shows a page with everything that the user needs: the address of the server, the password, the QR code for the authenticator app, and the steps for each VPN client. You can print this page or send it.

      The list shows which users are active, locked or connected, and how much data they have used. You can search the list and change many users in one step. If you lock a user, all connections of this user end immediately.

      For each user, the panel shows the devices from which the user has signed in, and the last 100 connections and failed sign-ins.
    shot:
      name: users
      alt: The VPN users page with a search, and for each user the status, the data used, the authenticator key and the number of connections
      height: 1815
    limits:
      - The panel shows a password and a QR code only once, because it does not save them in a readable form. If a user loses them, you create new ones.
    docs:
      - page: users-and-groups/manage-users/
        text: Manage users
  - id: groups
    title: Groups with their own settings
    text: |
      A group contains users who need the same settings: the networks that they can use, their DNS servers, their speed, the number of their devices, and how long they can stay connected. You can also use a group in firewall rules and for apps, so that you do not have to select each user.

      If one user needs something else, you change it only for this user. For a setting with one value, such as a speed limit, the server uses the value of the user first, then the value of the group, and then its own value.

      If a user is in several groups, the VPN client can show a list of groups at the sign-in. The user chooses one, for example the networks of a certain project.
    shot:
      name: groups
      alt: Three groups with their networks, DNS servers and speed limits
    docs:
      - page: users-and-groups/change-settings-for-a-group-or-user/
        text: Change settings for a group or user
      - page: users-and-groups/offer-groups-at-sign-in/
        text: Offer groups at sign-in
  - id: invitations
    title: Invitations by email
    text: |
      You enter a name and an email address, and the user gets a link. The user opens the link, chooses a password, and sets up the authenticator app if your VPN needs one. You never see this password, and you do not have to send one.

      A link works once. You choose for how many hours it works, from one hour to seven days.
    shot:
      name: onboard-add-user
      alt: The form for a new user with a name, an email address and the option to send a link by email
      small: true
    needs:
      - The user portal must be on, and your users must be able to open it.
      - You need a mail server that sends the message.
    docs:
      - page: users-and-groups/onboard-users-by-email/
        text: Onboard users by email
  - id: directories
    title: Users from your directory
    text: |
      If your company already has a directory of its employees, you do not have to add them to the VPN by hand:

      - **When a person joins the company**, ocpanel creates the VPN user and sends a link for the first sign-in.
      - **When the person changes to another team**, the VPN groups of the user change too.
      - **When the person leaves**, ocpanel locks or deletes the user and ends all connections.

      Microsoft Entra ID, Okta, OneLogin and JumpCloud send their users to ocpanel with the standard SCIM 2.0, and so do other directories that support this standard. For Google Workspace, ocpanel gets the users itself.
    needs:
      - If new users should get a link by email, the user portal must be on, and you need a mail server.
    limits:
      - Change these users only in the directory. If you change their groups or their email address in the panel, or if you lock them there, the directory undoes your change the next time it sends the user.
    docs:
      - page: users-and-groups/provision-users-from-a-directory/
        text: Provision users from a directory
  - id: allowances
    title: Data allowances and last days
    text: |
      You can limit how much data a user can use in a day or in a month. You can also set the last day on which a user can connect, for example for a guest or for an employee who leaves. Both also work for a whole group.

      When a user has used 80 percent of the allowance, the admins get a message. When the allowance is used up, the connections of the user end. The user can connect again when the next day or month begins.
    shot:
      name: data-allowance
      alt: The data allowance of a user, with two limits from groups, the data used so far, and a field for the last day
    limits:
      - The VPN server reports the data once a minute. A user can therefore use slightly more than the allowance.
    docs:
      - page: users-and-groups/set-data-allowances-and-last-days/
        text: Set data allowances and last days
  - id: admins
    title: Admins and roles
    text: |
      Each admin has their own account, so the audit log shows who made which change. There are three roles:

      - **Owners** can do everything.
      - **Operators** do the daily work. They manage users, groups, firewall rules and apps, but they cannot change the settings of the server.
      - **Viewers** can look at most pages, but they cannot change anything on the server.

      Admins sign in with a password and a [second factor](/features/sign-in/#one-time-codes), or with their [company account](/features/sign-in/#company-accounts). The groups at your identity provider can give them their role.
    shot:
      name: admins
      alt: The Admins page with an owner and a viewer, their status, their second factor and their last sign-in
      height: 560
    limits:
      - The account of an admin does not work for the VPN, and the account of a VPN user does not work for the panel. A person who needs both has two accounts.
    docs:
      - page: server/add-admins/
        text: Add admins
      - page: sign-in/sign-in-to-the-panel-with-an-identity-provider/
        text: Sign in with an identity provider
---
