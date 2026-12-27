---
title: When It Does Not Connect
weight: 7
---

This page explains the most common messages of VPN clients and what you can do. The messages in the tables come from OpenConnect. Other clients, such as Cisco Secure Client, use other words for the same problems.

If nothing here helps, tell your administrator the message, your user name and the time. Never tell anyone your password.

## Try this first

1. Check whether other websites open on your device. If they do not, the problem is your internet connection.
2. Compare the address of the server with the address that your administrator gave you, letter by letter. Enter the whole address. A port at the end, such as `:4443`, and a secret, such as `/?a1b2c3`, belong to it.
3. Try another network, for example the mobile network of your phone. Some hotels, companies and schools block VPN connections.

## The client does not find the server

| Message | Meaning | What you can do |
|---|---|---|
| `getaddrinfo failed for host ...: Name or service not known` | Your device cannot find a server with this name. | Check the name of the server for typing mistakes. |
| `Connection refused` | The server responds, but not on this port. | Check the port at the end of the address. If it is correct, the VPN server may be stopped. Tell your administrator. |
| `Connection timed out` | The server does not respond at all. The message can take two minutes to appear. | Try another network. If this does not help, the server may be blocking your address or your country, or it does not accept new networks at the moment because of an attack. Tell your administrator from where you are trying to connect. |
| `The TLS connection was non-properly terminated` | The server ended the connection immediately. Often it has banned your address for a few minutes, because someone entered too many wrong passwords from it. | Wait 5 minutes and try again. In an office, the wrong passwords can also come from another person, because you use the same address. |
| `HTTP/1.1 404 Not Found` or `Unexpected 404 result from server` | The address is not complete. The server hides from everyone who does not know its secret. | Copy the complete address from the portal or from the instructions of your administrator. |

## The client does not trust the server

| Message | Meaning | What you can do |
|---|---|---|
| `Certificate from VPN server ... failed verification` and `signer not found` | Your device does not trust the certificate of the server yet. This is normal when you connect for the first time. | Compare the text that begins with `pin-sha256:` with the key pin from your administrator or the portal. If both are the same, enter `yes`. If they are different, do not connect. |
| `None of the 1 fingerprint(s) specified via --servercert match server's certificate` | The server has another key than the one in your command. | Do not connect. The server may have a new key, or someone may be trying to intercept your connection. Copy the command from the portal again, or ask your administrator for the new pin. |

## The server refuses your sign-in

| Message | Meaning | What you can do |
|---|---|---|
| `Login failed` | The user name or the password is wrong, or your account is locked. The server does not show which one it is. | Check whether Caps Lock is on, and try again. After three wrong passwords, the client stops. If you are sure that the password is correct, ask your administrator whether your account is locked. |
| `401 Authentication failed` after the password | You entered a wrong password three times. | See the row above. |
| `401 Authentication failed` after the code | The six-digit code was wrong or too old. | Wait for the next code in your authenticator app. If the codes never work, check whether your phone sets its time automatically. |
| `Cookie was rejected by server` or `Cookie is not acceptable` | Your password was correct, but the server did not let you in. | See the next section. |

### The password is correct, but the server does not let you in

After the sign-in, the server checks more than your password. It can refuse the connection for these reasons:

- You are in an unusual place, such as another country.
- Your data allowance is used up.
- Your access has ended.
- Your device does not meet the rules of your organization, for example because an update is missing.
- Someone is attacking the server or your account, and you are in a network that you have not used before.

The VPN client does not show which reason applies. If your server has a user portal, sign in there first. The portal shows some of these reasons, and it also shows your data allowance. If you can sign in to the portal with a passkey or your company account, the server knows your new network afterward, and you can try the VPN again.

If this does not help, tell your administrator. The administrator can see the exact reason.

## The connection ends

| Message | Meaning | What you can do |
|---|---|---|
| `Session terminated by server` | The server ended your session. An administrator can do this, or the time for one session is over. | Connect again. If the message comes back, ask your administrator. |
| `Read error on SSL session` and `sleep 10s, remaining timeout 300s` | The connection to the server is lost. The client tries again by itself for 5 minutes. | Wait. If your internet connection works and the client stops trying, connect again. |

## The VPN is connected, but something does not open

- **No website opens**: Disconnect the VPN. If websites open now, tell your administrator that you have no internet access through the VPN.
- **One internal website or computer does not open**: You may not have the rights for it. Tell your administrator the name of the website or computer.
- **Names do not work, but addresses do**: For example, `http://10.0.0.5` opens, but `http://files.example.com` does not. Tell your administrator that the DNS server does not work.
