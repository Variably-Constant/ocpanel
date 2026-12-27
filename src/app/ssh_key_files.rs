//! The key files users sign in to SSH hosts with. Whoever makes a file sets
//! how much work its passphrase takes to check, so a file is read only within
//! the limits here. Files are read, and their keys used, on one thread of
//! their own, one after another: no page waits for a file, and many at once
//! take no more memory than one.

use std::sync::{Arc, OnceLock};

use data_encoding::BASE64;
use pkcs8::EncryptedPrivateKeyInfoRef;
use russh::keys::agent::AgentIdentity;
use russh::keys::pkcs8::decode_pkcs8;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::ssh_key::{Kdf, Signature};
use russh::keys::{HashAlg, PrivateKey, decode_secret_key};
use tokio::runtime::{Builder, Runtime};
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

/// The largest key file in bytes, which the terminal's page also checks.
const MAX_FILE: usize = 16 * 1024;

/// The most bcrypt rounds in OpenSSH's format, which `ssh-keygen -a` sets and
/// which are 24 without it.
const MAX_ROUNDS: u32 = 1_000;

/// The most PBKDF2 iterations in an encrypted PKCS#8 file, where OpenSSL uses
/// 2,048 unless told otherwise.
const MAX_ITERATIONS: u32 = 10_000_000;

/// The most memory in KiB for Argon2 in PuTTY's format, where puttygen uses
/// 8,192, and for scrypt in an encrypted PKCS#8 file, where OpenSSL uses
/// 16,384.
const MAX_MEMORY: u64 = 64 * 1024;

/// The most memory in KiB that either goes through in all its passes.
const MAX_PASSED: u64 = 8 * 1024 * 1024;

const OPENSSH: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PKCS1: &str = "-----BEGIN RSA PRIVATE KEY-----";
const PKCS8: &str = "-----BEGIN PRIVATE KEY-----";
const PKCS8_ENCRYPTED: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----";

const NEEDS_PASSPHRASE: &str = "it needs its passphrase";
const NOT_OPENED: &str = "the passphrase does not open it, or it is damaged";
const TOO_MUCH_WORK: &str = "its passphrase takes more work to check than the portal allows";

/// Reads the key in `file`, whose `passphrase` is empty when it has none; an
/// error is what the user is told.
pub(super) async fn read(
    file: Zeroizing<String>,
    passphrase: Zeroizing<String>,
) -> Result<KeySigner, String> {
    let key = on_key_thread(move || key_in(&file, &passphrase)).await??;
    Ok(KeySigner(Arc::new(key)))
}

/// Signs SSH sign-ins with a user's key.
pub(super) struct KeySigner(Arc<PrivateKey>);

impl KeySigner {
    /// The public key the host is offered.
    pub(super) fn public_key(&self) -> russh::keys::PublicKey {
        self.0.public_key().clone()
    }
}

/// Why a sign-in was not signed.
pub(super) enum Unsigned {
    /// The SSH session ended first.
    SessionEnded(russh::SendError),
    /// The key made no signature, for the reason given.
    KeyFailed(String),
}

impl From<russh::SendError> for Unsigned {
    fn from(error: russh::SendError) -> Self {
        Unsigned::SessionEnded(error)
    }
}

impl russh::Signer for KeySigner {
    type Error = Unsigned;

    async fn auth_sign(
        &mut self,
        _identity: &AgentIdentity,
        hash: Option<HashAlg>,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, Unsigned> {
        let key = Arc::clone(&self.0);
        match on_key_thread(move || signed(&key, hash, request)).await {
            Ok(Ok(signed)) => Ok(signed),
            Ok(Err(error)) | Err(error) => Err(Unsigned::KeyFailed(error)),
        }
    }
}

/// `request` followed by the signature of `key` over it, as SSH sends them.
fn signed(
    key: &PrivateKey,
    hash: Option<HashAlg>,
    mut request: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let signature: Signature = match key.key_data() {
        KeypairData::Rsa(pair) => (pair, hash).try_sign(&request),
        other => other.try_sign(&request),
    }
    .map_err(|error| error.to_string())?;
    signature
        .encode_prefixed(&mut request)
        .map_err(|error| error.to_string())?;
    Ok(request)
}

/// What `work` returns, done on the one thread for keys after the work already
/// waiting there. Work whose terminal ends before its turn is never begun.
async fn on_key_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    static THREAD: OnceLock<std::io::Result<Runtime>> = OnceLock::new();
    let thread = THREAD.get_or_init(|| {
        Builder::new_current_thread()
            .thread_name("ssh-keys")
            .max_blocking_threads(1)
            .build()
    });
    let task = match thread {
        Ok(thread) => thread.spawn_blocking(work),
        Err(error) => return Err(format!("the thread for keys did not start: {error}")),
    };
    let _unless_begun = Withdraw(task.abort_handle());
    task.await
        .map_err(|error| format!("the thread for keys stopped: {error}"))
}

/// Withdraws a task that has not begun when this goes.
struct Withdraw(AbortHandle);

impl Drop for Withdraw {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The key in `file`, read within the limits.
fn key_in(file: &str, passphrase: &str) -> Result<PrivateKey, String> {
    if file.len() > MAX_FILE {
        return Err(format!("a key file is at most {} KB", MAX_FILE / 1024));
    }
    let file = file.trim();
    match file.starts_with("PuTTY-User-Key-File-") {
        true => putty_key(file, passphrase),
        false => pem_key(file, passphrase),
    }
}

/// Whether checking a passphrase may use `memory` KiB, gone through `passes`
/// times.
fn affordable(memory: u64, passes: u64) -> bool {
    memory <= MAX_MEMORY && memory.saturating_mul(passes) <= MAX_PASSED
}

/// The key in a file in PuTTY's format.
fn putty_key(file: &str, passphrase: &str) -> Result<PrivateKey, String> {
    let fields = || file.lines().filter_map(|line| line.split_once(": "));
    // The library uses the last of a field that comes twice, so the largest
    // is what counts here.
    let largest = |name: &str| {
        fields()
            .filter(|(field, _value)| *field == name)
            .map(|(_field, value)| value.parse::<u32>())
            .try_fold(0, |largest, value| value.map(|value| largest.max(value)))
            .map(u64::from)
            .map_err(|error| format!("its {name} is not a number: {error}"))
    };
    if !affordable(largest("Argon2-Memory")?, largest("Argon2-Passes")?) {
        return Err(TOO_MUCH_WORK.to_owned());
    }
    let encrypted = fields().any(|(field, value)| field == "Encryption" && value != "none");
    match (encrypted, passphrase) {
        (false, _) => PrivateKey::from_ppk(file, None).map_err(|error| error.to_string()),
        (true, "") => Err(NEEDS_PASSPHRASE.to_owned()),
        (true, passphrase) => PrivateKey::from_ppk(file, Some(passphrase.to_owned()))
            .map_err(|error| format!("{NOT_OPENED}: {error}")),
    }
}

/// The key in a file in PEM, in the format its BEGIN line names.
fn pem_key(file: &str, passphrase: &str) -> Result<PrivateKey, String> {
    let mut lines = file.lines().map(str::trim);
    let Some(begin) =
        lines.find(|line| [OPENSSH, PKCS1, PKCS8, PKCS8_ENCRYPTED, SEC1].contains(line))
    else {
        return Err("it has no private key in a format the portal reads".to_owned());
    };
    let body: Vec<&str> = lines
        .take_while(|line| !line.starts_with("-----"))
        .collect();
    if begin == PKCS1 {
        // This format hashes a passphrase once, so there is no work to check.
        let block = Zeroizing::new(format!(
            "{PKCS1}\n{}\n-----END RSA PRIVATE KEY-----\n",
            Zeroizing::new(body.join("\n")).as_str()
        ));
        let passphrase = (!passphrase.is_empty()).then_some(passphrase);
        return decode_secret_key(&block, passphrase).map_err(|error| error.to_string());
    }
    let der = BASE64
        .decode(Zeroizing::new(body.concat()).as_bytes())
        .map(Zeroizing::new)
        .map_err(|error| format!("it is not in base64: {error}"))?;
    match begin {
        OPENSSH => openssh_key(&der, passphrase),
        PKCS8_ENCRYPTED => encrypted_pkcs8_key(&der, passphrase),
        _plain => decode_pkcs8(&der, None).map_err(|error| error.to_string()),
    }
}

/// The key in OpenSSH's own format.
fn openssh_key(der: &[u8], passphrase: &str) -> Result<PrivateKey, String> {
    let key = PrivateKey::from_bytes(der).map_err(|error| error.to_string())?;
    match key.kdf() {
        Kdf::None
        | Kdf::Bcrypt {
            rounds: ..=MAX_ROUNDS,
            ..
        } => {}
        _costlier => return Err(TOO_MUCH_WORK.to_owned()),
    }
    match (key.is_encrypted(), passphrase) {
        (false, _) => Ok(key),
        (true, "") => Err(NEEDS_PASSPHRASE.to_owned()),
        (true, passphrase) => key
            .decrypt(passphrase)
            .map_err(|error| format!("{NOT_OPENED}: {error}")),
    }
}

/// The key in an encrypted PKCS#8 file.
fn encrypted_pkcs8_key(der: &[u8], passphrase: &str) -> Result<PrivateKey, String> {
    let file = EncryptedPrivateKeyInfoRef::try_from(der).map_err(|error| error.to_string())?;
    let Some(encryption) = file.encryption_algorithm.pbes2() else {
        return Err("its encryption is one the portal does not read".to_owned());
    };
    let within = match (encryption.kdf.pbkdf2(), encryption.kdf.scrypt()) {
        (Some(hash), _) => hash.iteration_count <= MAX_ITERATIONS,
        (_, Some(hash)) => {
            // scrypt fills N blocks of 128 * r bytes and then reads them all
            // again. Its N is a power of two, which zero is not.
            let memory = hash
                .cost_parameter
                .saturating_mul(u64::from(hash.block_size))
                / 8;
            hash.cost_parameter.is_power_of_two()
                && affordable(memory, 2 * u64::from(hash.parallelization))
        }
        (None, None) => false,
    };
    match (within, passphrase) {
        (false, _) => Err(TOO_MUCH_WORK.to_owned()),
        (true, "") => Err(NEEDS_PASSPHRASE.to_owned()),
        (true, passphrase) => {
            let key = file
                .decrypt(passphrase)
                .map_err(|error| format!("{NOT_OPENED}: {error}"))?;
            decode_pkcs8(key.as_bytes(), None).map_err(|error| error.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use data_encoding::HEXLOWER;
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use pkcs8::der::Encode as _;
    use pkcs8::der::asn1::OctetStringRef;
    use pkcs8::pkcs5::{pbes2, scrypt};
    use russh::keys::pkcs8::{encode_pkcs8, encode_pkcs8_encrypted};
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::ssh_key::{Cipher, LineEnding};
    use sha2::Sha256;

    use super::*;

    fn new_key() -> PrivateKey {
        let seed = crate::secret::random_bytes().unwrap();
        PrivateKey::from(Ed25519Keypair::from_seed(&seed))
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let body = BASE64.encode(der);
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    /// `key` in OpenSSH's format with the passphrase "right": encrypted after
    /// one bcrypt round, in a file that states `rounds`.
    fn openssh_file(key: &PrivateKey, rounds: u32) -> String {
        let salt = [7; 16];
        let kdf = Kdf::Bcrypt {
            salt: salt.to_vec(),
            rounds: 1,
        };
        let encrypted = key
            .encrypt_with(Cipher::Aes256Ctr, kdf, 1, "right")
            .unwrap();
        let mut der = encrypted.to_bytes().unwrap().to_vec();
        let options = [&salt[..], &1u32.to_be_bytes()].concat();
        let found = der
            .windows(options.len())
            .position(|bytes| bytes == options)
            .unwrap();
        let at = found + salt.len();
        der[at..at + 4].copy_from_slice(&rounds.to_be_bytes());
        pem("OPENSSH PRIVATE KEY", &der)
    }

    /// `key`, an Ed25519 one, in PuTTY's format without a passphrase.
    fn putty_file(key: &PrivateKey) -> String {
        let public = key.public_key().to_bytes().unwrap();
        let seed = key.key_data().ed25519().unwrap().private.to_bytes();
        let private = [&32u32.to_be_bytes()[..], &seed].concat();
        let mut mac = Hmac::<Sha256>::new_from_slice(&[]).unwrap();
        for part in [&b"ssh-ed25519"[..], b"none", b"", &public, &private] {
            mac.update(&u32::try_from(part.len()).unwrap().to_be_bytes());
            mac.update(part);
        }
        format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\nComment: \r\n\
             Public-Lines: 1\r\n{}\r\nPrivate-Lines: 1\r\n{}\r\nPrivate-MAC: {}\r\n",
            BASE64.encode(&public),
            BASE64.encode(&private),
            HEXLOWER.encode(&mac.finalize().into_bytes())
        )
    }

    /// An encrypted PKCS#8 file that states `parameters` and has no key.
    fn encrypted_file(parameters: pbes2::Parameters) -> String {
        let file = EncryptedPrivateKeyInfoRef {
            encryption_algorithm: parameters.into(),
            encrypted_data: OctetStringRef::new(&[0; 48]).unwrap(),
        };
        pem("ENCRYPTED PRIVATE KEY", &file.to_der().unwrap())
    }

    #[test]
    fn keys_open_in_openssh_putty_and_pkcs8_format() {
        let key = new_key();
        let plain = encode_pkcs8(&key).unwrap();
        let encrypted = encode_pkcs8_encrypted(b"right", 2, &key).unwrap();
        for (file, passphrase) in [
            (key.to_openssh(LineEnding::CRLF).unwrap().to_string(), ""),
            (openssh_file(&key, 1), "right"),
            (format!("\n{}\n", putty_file(&key)), ""),
            (pem("PRIVATE KEY", &plain), ""),
            (pem("ENCRYPTED PRIVATE KEY", &encrypted), "right"),
        ] {
            let read = key_in(&file, passphrase).unwrap();
            assert_eq!(
                read.public_key().key_data(),
                key.public_key().key_data(),
                "{file}"
            );
        }
    }

    #[test]
    fn an_elliptic_curve_key_opens_in_its_own_pem_format() {
        let mut scalar: [u8; 32] = crate::secret::random_bytes().unwrap();
        scalar[0] = 1;
        let named_curve_p256 = b"\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
        let der = [
            &b"\x30\x31\x02\x01\x01\x04\x20"[..],
            &scalar,
            named_curve_p256,
        ]
        .concat();
        let key = key_in(&pem("EC PRIVATE KEY", &der), "").unwrap();
        assert_eq!(key.algorithm().as_str(), "ecdsa-sha2-nistp256");
    }

    #[test]
    fn a_missing_or_wrong_passphrase_is_told_apart() {
        let key = new_key();
        let encrypted = encode_pkcs8_encrypted(b"right", 2, &key).unwrap();
        for file in [
            openssh_file(&key, 1),
            pem("ENCRYPTED PRIVATE KEY", &encrypted),
        ] {
            assert_eq!(key_in(&file, "").unwrap_err(), NEEDS_PASSPHRASE);
            let wrong = key_in(&file, "wrong").unwrap_err();
            assert!(wrong.starts_with(NOT_OPENED), "{wrong}");
        }
        let text = key_in("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 alex", "").unwrap_err();
        assert_eq!(text, "it has no private key in a format the portal reads");
    }

    #[test]
    fn a_passphrase_that_takes_too_much_work_is_not_checked() {
        let key = new_key();
        let salt = [7; 16];
        let pbkdf2 = |iterations| {
            encrypted_file(
                pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(iterations, &salt, salt)
                    .unwrap(),
            )
        };
        let scrypt = |log_n, r, p| {
            let cost = scrypt::Params::new(log_n, r, p).unwrap();
            encrypted_file(pbes2::Parameters::generate_scrypt_aes256cbc(cost, &salt, salt).unwrap())
        };
        let putty = |memory: &str, passes: u32| {
            format!(
                "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n\
                 Argon2-Memory: {memory}\nArgon2-Passes: {passes}\n"
            )
        };
        for file in [
            openssh_file(&key, MAX_ROUNDS),
            pbkdf2(MAX_ITERATIONS),
            scrypt(16, 8, 1),
            putty("65536", 128),
        ] {
            assert_eq!(key_in(&file, "").unwrap_err(), NEEDS_PASSPHRASE);
        }
        for file in [
            openssh_file(&key, MAX_ROUNDS + 1),
            pbkdf2(MAX_ITERATIONS + 1),
            scrypt(17, 8, 1),
            scrypt(21, 8, 1),
            scrypt(14, 8, 300),
            putty("65537", 1),
            putty("65536", 129),
            putty("65537\nArgon2-Memory: 8192", 13),
        ] {
            assert_eq!(key_in(&file, "right").unwrap_err(), TOO_MUCH_WORK, "{file}");
        }
    }

    #[test]
    fn a_file_is_read_up_to_its_largest_size() {
        let key = new_key().to_openssh(LineEnding::LF).unwrap();
        let padded = |size| format!("{}{}", key.as_str(), " ".repeat(size - key.len()));
        assert!(key_in(&padded(MAX_FILE), "").is_ok());
        assert_eq!(
            key_in(&padded(MAX_FILE + 1), "").unwrap_err(),
            "a key file is at most 16 KB"
        );
    }

    #[test]
    fn work_whose_terminal_ended_is_never_begun() {
        let (release, released) = mpsc::channel::<()>();
        let (begun, beginnings) = mpsc::channel::<()>();
        Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                let first = tokio::spawn(on_key_thread(move || released.recv()));
                tokio::task::yield_now().await;
                let second = on_key_thread(move || begun.send(()));
                let ended = tokio::time::timeout(Duration::ZERO, second).await;
                assert!(ended.is_err());
                release.send(()).unwrap();
                assert_eq!(first.await.unwrap(), Ok(Ok(())));
                assert_eq!(on_key_thread(|| 3).await, Ok(3));
            });
        assert!(beginnings.recv().is_err());
    }
}
