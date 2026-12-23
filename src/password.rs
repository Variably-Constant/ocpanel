//! Argon2id password hashes in PHC string form.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{Error as HashError, PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::secret;

/// Random bytes in each salt.
const SALT_BYTES: usize = 16;

/// Argon2id with the configured memory cost and passes, in one lane.
#[derive(Clone)]
pub struct Hasher {
    argon2: Argon2<'static>,
    /// A hash of a random password, checked instead of a real one when the
    /// named admin does not exist, so that the reply takes as long as a real
    /// check and its timing does not tell which names exist.
    decoy: String,
}

impl Hasher {
    /// A hasher that writes new hashes with `memory_kib` KiB and `passes`
    /// passes. Verification always follows the parameters stored in the hash
    /// being checked.
    pub fn new(memory_kib: u32, passes: u32) -> Result<Hasher, String> {
        let params = Params::new(memory_kib, passes, 1, None)
            .map_err(|error| format!("invalid Argon2 parameters: {error}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let decoy = hash_with(&argon2, &secret::token()?)?;
        Ok(Hasher { argon2, decoy })
    }

    /// Hashes a password with a new random salt.
    pub fn hash(&self, password: &str) -> Result<String, String> {
        hash_with(&self.argon2, password)
    }

    /// The decoy hash, checked in place of a real one for a name that is no
    /// admin's: the cost of a real check, and never a match.
    pub fn decoy(&self) -> &str {
        &self.decoy
    }
}

/// Whether `password` matches the stored hash `phc`, checked with the
/// parameters the hash names, so no hasher is needed and the check can run
/// where the service is not held. A malformed stored hash, one without its
/// salt or digest, or one of another algorithm than Argon2id is an error,
/// never a mismatch.
pub fn verify(password: &str, phc: &str) -> Result<bool, String> {
    let parsed = PasswordHash::new(phc)
        .map_err(|error| format!("a stored password hash is malformed: {error}"))?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(format!(
            "a stored password hash uses {}, not argon2id",
            parsed.algorithm
        ));
    }
    if parsed.salt.is_none() || parsed.hash.is_none() {
        return Err("a stored password hash has no salt or no digest".to_owned());
    }
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(HashError::PasswordInvalid) => Ok(false),
        Err(error) => Err(format!("a password could not be checked: {error}")),
    }
}

fn hash_with(argon2: &Argon2<'static>, password: &str) -> Result<String, String> {
    let salt = secret::random_bytes::<SALT_BYTES>()?;
    PasswordHasher::<PasswordHash>::hash_password_with_salt(argon2, password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| format!("a password could not be hashed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small parameters keep the tests fast; the floor for real use is
    /// enforced where the settings are read.
    fn hasher() -> Hasher {
        Hasher::new(64, 1).unwrap()
    }

    #[test]
    fn hashes_verify() {
        let hasher = hasher();
        let phc = hasher.hash("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=64,t=1,p=1$"), "{phc}");
        assert!(verify("correct horse battery staple", &phc).unwrap());
        assert!(!verify("correct horse battery stapler", &phc).unwrap());
    }

    #[test]
    fn salts_differ() {
        let hasher = hasher();
        assert_ne!(hasher.hash("same").unwrap(), hasher.hash("same").unwrap());
    }

    #[test]
    fn verification_follows_the_stored_parameters() {
        let old = Hasher::new(128, 2).unwrap().hash("password one").unwrap();
        assert!(verify("password one", &old).unwrap());
    }

    #[test]
    fn a_malformed_hash_is_an_error() {
        assert!(verify("anything", "not a hash").is_err());
        assert!(verify("anything", "$argon2id$v=19$m=64").is_err());
        let weaker = hasher()
            .hash("anything")
            .unwrap()
            .replacen("argon2id", "argon2i", 1);
        assert!(verify("anything", &weaker).is_err());
    }

    /// The Argon2 reference implementation's test vector for "password"
    /// with salt "somesalt" at m=256, t=2, p=1 verifies, and a wrong
    /// password does not: stored hashes are read in the standard PHC form,
    /// not only in the form this crate writes.
    #[test]
    fn a_reference_argon2id_hash_verifies() {
        const REFERENCE: &str =
            "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4";
        assert!(verify("password", REFERENCE).unwrap());
        assert!(!verify("passwore", REFERENCE).unwrap());
    }

    #[test]
    fn the_decoy_never_matches() {
        let hasher = hasher();
        assert!(!verify("", hasher.decoy()).unwrap());
        assert!(!verify("password", hasher.decoy()).unwrap());
    }

    #[test]
    fn the_free_check_reads_the_parameters_the_hash_names() {
        let phc = Hasher::new(256, 2).unwrap().hash("ocpanel").unwrap();
        assert!(verify("ocpanel", &phc).unwrap());
        assert!(!verify("ocpanel ", &phc).unwrap());
    }

    #[test]
    fn parameters_below_argon2s_minimum_are_refused() {
        assert!(Hasher::new(1, 1).is_err());
        assert!(Hasher::new(64, 0).is_err());
    }
}
