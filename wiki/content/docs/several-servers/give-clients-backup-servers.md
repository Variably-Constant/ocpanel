---
title: Give Clients Backup Servers
weight: 4
---

If you have more than one VPN server, a VPN client can connect to another server when its own server does not respond. The way to set this up depends on the VPN client:

- **Cisco Secure Client and Cisco AnyConnect** can store a list of your servers. Your VPN server [sends them this list](#send-cisco-clients-a-list-of-your-servers).
- **OpenConnect, NetworkManager and most other VPN clients** cannot store such a list. For them, [use one DNS name for all servers](#use-one-dns-name-for-all-servers).

## Send Cisco clients a list of your servers

Cisco's clients read the list from a file that is called a profile. The VPN server sends the profile to the client when a user signs in. The next time the user connects, the client shows the names of all servers in the list. If the selected server does not respond, the client tries the other ones.

{{< tabs >}}
{{< tab name="Docker" >}}
1. In the panel, open **Settings** and select the tab **Cisco clients**.
2. Enter your servers in the field **Backup servers**, with a comma between them. After each address, write in square brackets the name that your users will see:

   ```text
   vpn1.example.com[Main office], vpn2.example.com:4443[Second office]
   ```

   If a server does not use port 443, add its port to the address, as for the second server in this example.

   ![The tab Cisco clients. The field Backup servers is marked](/images/panel/settings-backup-servers.png?box=15,15,2000,640&mark=69,227,677,307,2)

3. Select **Save settings**. Users who are connected stay connected.

You can also enter the list in `docker-compose.yml`:

```yaml
    environment:
      BACKUP_SERVERS: "vpn1.example.com[Main office], vpn2.example.com:4443[Second office]"
```
{{< /tab >}}
{{< tab name="Linux host" >}}
On a Linux host, you create the profile with a command. Do these steps on every server:

1. Create the profile. `BACKUP_SERVERS` is the list of all your servers. `VPN_ADDRESS` is the address of the server on which you run the command:

   ```bash
   sudo env BACKUP_SERVERS="vpn1.example.com[Main office], vpn2.example.com[Second office]" \
       VPN_ADDRESS=vpn1.example.com ocpanel anyconnect-profile /etc/ocserv/vpn.example.com.xml
   ```

   After each address, write in square brackets the name that your users will see. Use the same file name on every server, because the clients store the profile under this name.

   If the servers use [camouflage](../hide-the-server-with-camouflage/), they all need the same secret. Add the secret to the command as `CAMOUFLAGE_SECRET=`, before `ocpanel`.

2. Add this line to `/etc/ocserv/ocserv.conf`:

   ```text
   user-profile = /etc/ocserv/vpn.example.com.xml
   ```

3. Run `sudo occtl reload`, so that ocserv reads its configuration again. Users who are connected stay connected.

To change the list later, run the first command again.
{{< /tab >}}
{{< /tabs >}}

- Enter the server itself in the list too, with the address that your users connect to. If you leave it out, ocpanel adds it as the first entry.
- In a [failover cluster](../set-up-failover/), enter both servers. In Docker, the second server copies the list from the **Settings** page of the first one. On Linux hosts, create the profile on both servers.
- The profile contains only the addresses and names of your servers. Only users who have signed in receive it.

## Use one DNS name for all servers

1. Create a DNS name for the VPN, such as `vpn.example.com`, with the address of the server that your users normally use. Set the time to live (TTL) of this DNS record to 60 seconds. The TTL is the time for which other computers store the address.
2. Make sure that the certificate of every server contains this name.
3. Turn on [Look up the server's name on every reconnect](../use-a-dynamic-dns-name/#have-clients-look-the-name-up-again) on every server.
4. When the server fails, enter the address of another server in the DNS record. The VPN clients find the new address the next time they try to connect.

If your servers have a [floating address](../set-up-failover/), you do not have to change the DNS record, because the floating address moves to the second server.

## When users have to sign in again

A VPN client that connects to another server has to sign in again, because the other server does not have the session of the client. The servers of a [failover cluster](../set-up-failover/) are the exception. They copy the [open sessions](../keep-users-signed-in-through-a-restart/) from each other.
