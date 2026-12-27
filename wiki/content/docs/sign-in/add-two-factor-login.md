---
title: Add Two-Factor Login
weight: 1
---

With two-factor login, a user enters the password first and then a six-digit code. The code comes from an authenticator app on the user's phone and changes every 30 seconds. An attacker who knows only the password can therefore not connect.

You turn this on for all VPN users together. After that, every user needs an authenticator app. A user who has not set one up yet cannot connect.

## 1. Turn on two-factor login

The server stores the keys of the authenticator apps in a file. If this file exists, the server asks for codes.

{{< tabs >}}
{{< tab name="Docker" >}}
Create the file, and restart the container:

```bash
docker exec openconnect touch /config/users.oath
docker restart openconnect
```

If you want to use a file in a different place, enter its path in the variable `OTP_FILE`.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Create the file. Only root may be able to read it:

   ```bash
   sudo install -m 600 /dev/null /etc/ocserv/users.oath
   ```

2. Add the file to the line `auth` in `/etc/ocserv/ocserv.conf`:

   ```text
   auth = "plain[passwd=/etc/ocserv/ocpasswd,otp=/etc/ocserv/users.oath]"
   ```

3. Add the file to `/etc/ocpanel/ocpanel.env`, so that the panel can add keys to it. If this line already exists, you do not have to change anything:

   ```text
   OTP_FILE='/etc/ocserv/users.oath'
   ```

4. Restart both programs:

   ```bash
   sudo systemctl restart ocserv ocpanel
   ```

   On Alpine, use `rc-service ocserv restart` and `rc-service ocpanel restart`.
{{< /tab >}}
{{< /tabs >}}

## 2. Set up the app for each user

There are three ways to do this.

### Let your users set up the app themselves

This is the easiest way if the [user portal](../turn-on-the-user-portal/) is on. A user who has no authenticator app yet can sign in to the portal with only the password. The portal then shows a QR code. The user scans it with the app and enters the first code. After that, the user can connect to the VPN.

### Set up the app in the panel

The page **VPN users** shows which users cannot sign in because they have no key yet.

- For a user who already exists, select **Set up authenticator** in the row of the user.
- For a new user, the panel creates the key together with the password.
- For a user who has lost the phone, select **Reset authenticator**. The old key then stops working.

In each case, the panel shows the onboarding kit with a QR code. The user scans the code with an authenticator app. The panel shows it only once.

![The card Authenticator of the onboarding kit, with the key for the authenticator app as a QR code and as text](/images/panel/kit.png?box=1005,20,1995,545)

### Set up the app without the panel

You can also create a key with a command, on any computer with OpenSSL and Python:

1. Create the key:

   ```bash
   secret=$(openssl rand -hex 20)
   echo "$secret"
   python3 -c "import base64,binascii,sys; print(base64.b32encode(binascii.unhexlify(sys.argv[1])).decode())" "$secret"
   ```

   The command prints the same key in two forms. The server needs the first line, and the app needs the second line.
2. Add a line for each user to the file with the keys. It contains the name of the user and the first form of the key:

   ```text
   HOTP/T30 alice - 3a5f0c...the first line...
   HOTP/T30 bob - 91d2e7...
   ```

   `HOTP/T30` means that the code changes every 30 seconds. You do not have to restart the server.
3. Give the second form of the key to the user. The user adds it to the app as a new account of the type "time-based".

ocserv writes the last code of each user to this file, so that nobody can use the same code twice. The file must therefore not be read-only. The [description of the file format](https://github.com/archiecobbs/mod-authn-otp/wiki/UsersFile) explains all fields.

## 3. Connect with a code

The VPN client asks for the password first and for the code after that. The user opens the app and enters the code that it shows.

OpenConnect on the command line can create the code itself, if you give it the key. This is useful for a device without a user, such as a server:

```bash
sudo openconnect --user=alice --token-mode=totp --token-secret=0x3a5f0c... https://vpn.example.com:4443/
```
