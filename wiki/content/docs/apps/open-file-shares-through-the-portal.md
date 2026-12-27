---
title: Open File Shares Through The Portal
weight: 7
---

Users can open, download and upload files on an internal file server in the browser, through the user portal. They need no VPN client. They sign in to the file server with their own account there, and can do what this account is allowed to do.

The portal supports two kinds of file servers:

- **SMB**: Shared folders of Windows, of Samba and of most NAS devices.
- **SFTP**: Folders on a server with SSH.

You need the [user portal](../turn-on-the-user-portal/) for this.

## 1. Add the file share

1. In the panel, open **Apps**. Select {{< ui "Add" >}} at the top right of the page, and then **File share**.
2. Fill in the fields:

   | Field | What to enter |
   |---|---|
   | **Name** | A short name of lowercase letters, digits and hyphens, such as `team`. It becomes a part of the address, `/files/team/`. |
   | **Title** | The name that users see in the portal. |
   | **Opens over** | `SMB` or `SFTP`. |
   | **Host** | The name or the address of the file server. |
   | **Port** | If you leave it empty, the portal uses 445 for SMB and 22 for SFTP. |
   | **Share** | Only for SMB: the name of the share on the file server, such as `team`. |
   | **Folder** | The folder that users see first. They cannot open folders above it. For SMB, enter a folder in the share, such as `plans/2026`, or leave the field empty for the whole share. For SFTP, enter a folder such as `/srv/files`, or leave the field empty for the home folder of the account. |
   | **Users can** | Select **Only open and download files** if users must not change anything. |
   | **Encryption** | Only for SMB: leave **Required** selected. Clear it only for an old file server without SMB 3.0. Someone in the network between the two servers can then read the files, but cannot change them. |
   | **Users** and **Groups** | Who can open the share. Separate several names with commas. |
   | **Extra checks** | [More conditions](../add-extra-checks-to-an-app/), such as a passkey. A new share has none. |

3. Select **Add** at the bottom of the form.
4. If the card **Access** shows a warning, [allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall).

## 2. Work with the files

In the portal, the share is on the tab **Apps** under **Files**. The user enters the user name and the password of their account on the file server. For an account of a Windows domain, the user name is `DOMAIN\name`. For SFTP, the user can also use a [key file](../open-ssh-terminals-through-the-portal/#which-key-files-work), and has to accept the key of the server the first time, as for a [terminal](../open-ssh-terminals-through-the-portal/#2-open-the-terminal).

![A file share in the portal: three folders and five files with their sizes, their dates and the buttons for each](/images/panel/file-share.png)

- **Open and download**: Select a file to open it. Pictures, PDF files, text, sound and video open in a new tab. The browser downloads all other files. Each file also has the button {{< ui "Download" >}}.
- **Upload**: Select **Upload files**, or drag files onto the page. If a file with the same name exists, the page asks whether to replace it. You cannot upload a folder. Create the folder first and then upload its files.
- **Change**: Use **New folder**, **Rename** and {{< ui "Delete" >}}. If you delete a folder, everything in it is deleted too. The portal cannot restore deleted files.
- **Find**: **Search this folder** finds names in the open folder. Select the title of a column to sort the list.

If the connection to the file server ends during an upload, sign in again on the same page. The page then uploads the files that are left.

## 3. Change the size limit for uploads

A user can upload files of up to 1 GB each. To change this, open **Settings** in the panel, select the tab **User portal**, and change `PORTAL_UPLOAD_MAX_MB`. Enter the size in megabytes, for example `4096` for 4 GB. If you enter `0`, there is no limit. Pages that are already open use the new limit within 30 seconds.

## If a file or a share does not open

| Problem | Reason |
|---|---|
| The file server accepts only Kerberos. | The portal signs in to SMB servers with NTLMv2. It cannot use Kerberos. |
| The file server signs the user in as a guest. | The portal refuses this, because the connection of a guest is not protected against changes. |
| A DFS link does not open. | The portal does not follow DFS links to other servers. Add the other server as a separate file share. |
| A symbolic link on Windows Server does not open. | The portal cannot follow symbolic links there. Junctions work. |
| A link over SFTP does not open. | The link leads out of the folder that you entered in **Folder**. |
| A file on Samba has a strange short name and does not open. | Its name contains a character that Windows does not allow, such as `what?.txt`. Rename the file on the file server. |
| A name is refused over SMB. | Windows does not allow names such as `a:b` or `aux.txt`. |
| An upload does not start behind a reverse proxy. | The proxy must allow WebSockets. The proxy's size limit for requests does not matter, because uploads do not use normal requests. |

## Good to know

- **Links out of the share**: Over SMB, the file server follows the links, not the portal. Windows Server follows a junction even if it leads to a folder outside the share. Samba does this only if you allow it with [`wide links`](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html).
- **Files that begin with `.ocpanel-`**: The portal first writes an upload to a temporary file in the same folder. Its name begins with `.ocpanel-` and ends with `.part`. The file gets its real name when the upload is complete, so nobody opens half a file. If the upload stops, the portal deletes the temporary file. It cannot do this if the connection to the file server ended or if the account is not allowed to delete files. The page and the audit log then show the name of the file that remained.
- **Replaced files**: If an upload replaces a file, the owner and the permissions of the old file stay the same.
- **Read-only files over SMB**: An upload does not replace a file that is marked as read-only. If you delete a folder, files that are marked as read-only are deleted too.
- **Web pages and SVG pictures**: The browser always downloads them and does not open them, because they can contain scripts.
- **Open pages**: A running upload or download counts as activity, so the portal does not sign the user out. If the user closes the page, uploads stop, but downloads and deletions continue to the end.
- **Audit log**: The audit log records each sign-in to a share, each file that a user opened, downloaded, uploaded or replaced, and each new folder, new name and deletion. It does not record which folders a user looked at.

We tested file shares with Samba 4.22 and OpenSSH 10.0 on Debian 13 and with Windows Server 2019, in Microsoft Edge.

[What applies to all apps](../apps/#what-applies-to-all-apps) explains when an open page closes.
