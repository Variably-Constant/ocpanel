---
title: Security
description: How ocpanel grades keys for the move to post-quantum cryptography, signs its packages and checks every change.
lede: Keys graded for the move to post-quantum cryptography, signed packages and repositories, and every change checked before it ships.
---

## Keys graded for the move to post-quantum

The Keys and certificates page grades every key, signature and key exchange the server uses, as Post-quantum, Interim or Advisory, and each Interim or Advisory grade opens the step that moves it on.

- **Post-quantum:** ML-DSA keys, and key exchange with ML-KEM.
- **Interim:** P-384, P-521, RSA and finite-field groups of 3072 bits or more.
- **Advisory:** P-256, X25519, X448, EdDSA, RSA below 3072 bits, SHA-1 and MD5 signatures, and keys it does not recognize.

The page moves VPN users to a new CA, with ML-DSA among its kinds behind a warning that names the clients that cannot follow. ocpanel's ocserv packages for Debian 13 and Alpine come with ML-KEM key exchange and ML-DSA keys.

[Move to post-quantum keys](https://docs.ocpanel.app/docs/how-to/move-to-post-quantum-keys/) in the docs lists which OpenConnect clients connect with each.

## Signed packages and repositories

Packages and repository indexes are signed, and apt, dnf and apk check them before they install. The [install page](/install/) adds each repository with its signing key.

## Checked on every change

- Every change is checked against the RustSec advisories.
- A newly locked crate must be at least 14 days old unless it fixes a vulnerability.
- The compiler refuses unsafe code anywhere in ocpanel's own source.

## How the panel protects itself

The [security model](https://docs.ocpanel.app/docs/explanation/security-model/) in the docs covers who can reach the panel, how admins and VPN users sign in, and what each part of ocpanel may do.
