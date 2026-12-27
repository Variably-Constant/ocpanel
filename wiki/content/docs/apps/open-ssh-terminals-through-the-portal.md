---
title: Open SSH Terminals Through The Portal
weight: 2
---

Users can open a terminal on an internal server in the browser, through the user portal. They need no VPN client and no SSH program. They sign in to the server with their own account there.

You need the [user portal](../turn-on-the-user-portal/) for this.

## 1. Add the server

1. In the panel, open **Apps**. Select {{< ui "Add" >}} at the top right of the page, and then **SSH host**.
2. Fill in the fields:

   | Field | What to enter |
   |---|---|
   | **Name** | A short name of lowercase letters, digits and hyphens, such as `build`. It becomes a part of the address, `/ssh/build/`. |
   | **Title** | The name that users see in the portal. |
   | **Host** | The name or the address of the server. |
   | **Port** | The port of the SSH server. If you leave it empty, the portal uses 22. |
   | **Users** and **Groups** | Who can open the terminal. Separate several names with commas. |
   | **Extra checks** | [More conditions](../add-extra-checks-to-an-app/), such as a passkey. A new terminal has none. |

3. Select **Add** at the bottom of the form.
4. If the card **Access** shows a warning, [allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall).

## 2. Open the terminal

This is what a user does:

1. In the portal, open the tab **Apps** and select the server under **Terminals**.
2. Enter the user name of the account on the server, and the password. To use a key, select a **Key file** and enter its passphrase.
3. The first time, the portal shows the fingerprint of the server's key with the label **New**. Compare it with the fingerprint that the admin of the server gave you, and accept it. The portal sends your password only after that.

![The host key dialog for Build server: a new ssh-ed25519 key with its SHA-256 fingerprint, to compare with the key the host's admin gives, and the buttons that decline or accept it](/images/panel/ssh-host-key.png)

The portal saves the accepted key for this user and does not ask again. If the server later has another key, the portal shows it with the label **Changed**. This happens when the server was installed again. It can also mean that someone redirects the connection, so ask the admin of the server before you accept the new key.

If the server asks for more, such as a one-time code, the portal shows a dialog for it.

![The terminal page for Build server, connected to build.example.com:2224, after echo $TERM printed xterm-256color and stty size printed 28 117](/images/panel/ssh-terminal.png)

## Which key files work

The portal accepts private keys in the formats of OpenSSH, PuTTY and PKCS#8, and RSA and elliptic-curve keys in their PEM format. A key file can have at most 16 KB.

A key file with a very strong passphrase setting would use too much of the server's processor or memory. The portal refuses a key file above these limits:

- **OpenSSH**: 1,000 bcrypt rounds.
- **PKCS#8**: 10,000,000 PBKDF2 iterations.
- **PuTTY (Argon2) and PKCS#8 with scrypt**: 64 MB of memory, or 8 GB over all passes.

If the portal refuses an OpenSSH key for this reason, change the number of rounds on your computer:

```bash
ssh-keygen -p -a 100 -f <file>
```

## Good to know

- The SSH connection runs on the VPN server, and the browser shows only the terminal. The password, the key file and the passphrase therefore pass through the VPN server. ocpanel does not save them.
- If you rename or remove the entry, or change its host or port, the portal deletes the server keys that users accepted. They have to accept the key again.
- The audit log records the start and the end of each terminal with the account on the server, and each accepted key. It does not record what the user types.

[What applies to all apps](../apps/#what-applies-to-all-apps) explains when an open terminal closes.
