use ssh_key::PrivateKey;

use crate::keys::Error;

/// Decode a secret key given in the OpenSSH format, deciphering it if
/// needed using the supplied password.
pub fn decode_openssh(secret: &[u8], password: Option<&str>) -> Result<PrivateKey, Error> {
    let pk = PrivateKey::from_bytes(secret)?;

    #[cfg(feature = "openssl")]
    if pk.is_encrypted() {
        let _ = password;
        return Err(Error::EncryptedKeyUnsupportedOnThisBackend);
    }

    #[cfg(not(feature = "openssl"))]
    if pk.is_encrypted() {
        return match password {
            Some(password) => Ok(pk.decrypt(password)?),
            None => Err(Error::KeyIsEncrypted),
        };
    }

    Ok(pk)
}
