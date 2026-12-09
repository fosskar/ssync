//! age encryption at rest (DECISIONS §7), in-process via the `age` crate
//! (issue #16). New identities are post-quantum hybrid (`age1pq1…`,
//! ML-KEM-768 + X25519); classical (`age1…`, X25519) keys remain supported.

use std::io::Write;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, anyhow};

#[derive(Clone)]
enum SecretKey {
    Pq(age::pq::Identity),
    X25519(age::x25519::Identity),
}

/// An age identity: the secret key plus its recipient (public key), optionally
/// extended with peer recipients for multi-recipient encryption.
/// New identities are post-quantum hybrid (`AGE-SECRET-KEY-PQ-1…` / `age1pq1…`);
/// classical (`AGE-SECRET-KEY-1…` / `age1…`) keys are still accepted.
#[derive(Clone)]
pub struct AgeIdentity {
    key: SecretKey,
    recipient: String,
    extra_recipients: Vec<String>,
}

impl AgeIdentity {
    /// Generate a fresh post-quantum hybrid identity (ML-KEM-768 + X25519).
    pub fn generate() -> Self {
        let key = age::pq::Identity::generate();
        let recipient = key.to_public().to_string();
        Self {
            key: SecretKey::Pq(key),
            recipient,
            extra_recipients: Vec::new(),
        }
    }

    /// Build from an age identity: either a bare `AGE-SECRET-KEY[-PQ]-1…` line or
    /// a full `age-keygen` file (comment lines are ignored).
    pub fn from_secret_string(s: &str) -> Result<Self> {
        let line = s
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("AGE-SECRET-KEY-"))
            .ok_or_else(|| anyhow!("no age secret key found"))?;
        let (key, recipient) = if let Ok(id) = line.parse::<age::pq::Identity>() {
            let recipient = id.to_public().to_string();
            (SecretKey::Pq(id), recipient)
        } else if let Ok(id) = line.parse::<age::x25519::Identity>() {
            let recipient = id.to_public().to_string();
            (SecretKey::X25519(id), recipient)
        } else {
            return Err(anyhow!("invalid age secret key"));
        };
        Ok(Self {
            key,
            recipient,
            extra_recipients: Vec::new(),
        })
    }

    /// The secret key string. Handle as a secret; persist `0600`.
    pub fn to_secret_string(&self) -> String {
        match &self.key {
            SecretKey::Pq(id) => id.to_string().expose_secret().to_owned(),
            SecretKey::X25519(id) => id.to_string().expose_secret().to_owned(),
        }
    }

    /// The recipient (public key) string.
    pub fn recipient_string(&self) -> String {
        self.recipient.clone()
    }

    /// Every recipient this identity encrypts to (own plus extras), sorted —
    /// the canonical form for detecting recipient-set changes.
    pub fn recipients(&self) -> Vec<String> {
        let mut all = self.extra_recipients.clone();
        all.push(self.recipient.clone());
        all.sort_unstable();
        all
    }

    /// Extend the encryption recipient set with peer recipients (their machines
    /// can then decrypt what this one publishes). Own recipient stays included;
    /// duplicates are dropped.
    pub fn add_recipients<I: IntoIterator<Item = String>>(&mut self, recipients: I) {
        for r in recipients {
            if r != self.recipient && !self.extra_recipients.contains(&r) {
                self.extra_recipients.push(r);
            }
        }
    }

    /// Encrypt `plaintext` to this identity's recipient plus any added peer
    /// recipients (binary age output).
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let parsed: Vec<Box<dyn age::Recipient>> = std::iter::once(&self.recipient)
            .chain(&self.extra_recipients)
            .map(|r| parse_recipient(r))
            .collect::<Result<_>>()?;
        let encryptor = age::Encryptor::with_recipients(parsed.iter().map(|r| r.as_ref()))
            .context("age encrypt")?;
        let mut out = Vec::new();
        let mut writer = encryptor.wrap_output(&mut out).context("age encrypt")?;
        writer.write_all(plaintext).context("age encrypt")?;
        writer.finish().context("age encrypt")?;
        Ok(out)
    }

    /// Decrypt age `ciphertext` with this identity.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        match &self.key {
            SecretKey::Pq(id) => age::decrypt(id, ciphertext),
            SecretKey::X25519(id) => age::decrypt(id, ciphertext),
        }
        .context("age decrypt (wrong identity?)")
    }
}

#[allow(deprecated)] // keep existing classical X25519 recipients supported
fn parse_recipient(s: &str) -> Result<Box<dyn age::Recipient>> {
    if let Ok(r) = s.parse::<age::pq::Recipient>() {
        Ok(Box::new(r))
    } else if let Ok(r) = s.parse::<age::x25519::Recipient>() {
        Ok(Box::new(r))
    } else {
        Err(anyhow!("invalid age recipient {s:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_is_byte_identical() {
        let id = AgeIdentity::generate();
        assert!(
            id.recipient_string().starts_with("age1pq1"),
            "new identities must be post-quantum hybrid, got {}",
            id.recipient_string()
        );
        let plaintext = b"{\"type\":\"session\",\"version\":3}\nhello world\n";
        let ct = id.encrypt(plaintext).unwrap();
        assert_ne!(ct, plaintext);
        let pt = id.decrypt(&ct).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn secret_string_round_trips() {
        let id = AgeIdentity::generate();
        let id2 = AgeIdentity::from_secret_string(&id.to_secret_string()).unwrap();
        assert_eq!(id.recipient_string(), id2.recipient_string());
        assert_eq!(id.to_secret_string(), id2.to_secret_string());
    }

    #[test]
    fn parses_full_age_keygen_file() {
        let id = AgeIdentity::generate();
        let file = format!(
            "# created: 2026-01-01T00:00:00Z\n# public key: {}\n{}\n",
            id.recipient_string(),
            id.to_secret_string()
        );
        let id2 = AgeIdentity::from_secret_string(&file).unwrap();
        assert_eq!(id.recipient_string(), id2.recipient_string());
    }

    #[test]
    fn classical_x25519_identity_still_round_trips() {
        #[allow(deprecated)]
        let classic = age::x25519::Identity::generate();
        let id = AgeIdentity::from_secret_string(classic.to_string().expose_secret()).unwrap();
        assert!(id.recipient_string().starts_with("age1"));
        assert!(!id.recipient_string().starts_with("age1pq1"));
        let ct = id.encrypt(b"classic session").unwrap();
        assert_eq!(id.decrypt(&ct).unwrap(), b"classic session");
    }

    #[test]
    fn wrong_identity_cannot_decrypt() {
        let a = AgeIdentity::generate();
        let b = AgeIdentity::generate();
        let ct = a.encrypt(b"hello").unwrap();
        assert!(b.decrypt(&ct).is_err());
    }

    #[test]
    fn extra_recipients_can_decrypt_and_self_stays_included() {
        let a = AgeIdentity::generate();
        let b = AgeIdentity::generate();
        let c = AgeIdentity::generate();
        let mut sender = a.clone();
        // self + duplicate should both dedup cleanly
        sender.add_recipients([
            a.recipient_string(),
            b.recipient_string(),
            b.recipient_string(),
        ]);
        let ct = sender.encrypt(b"shared session").unwrap();
        assert_eq!(a.decrypt(&ct).unwrap(), b"shared session");
        assert_eq!(b.decrypt(&ct).unwrap(), b"shared session");
        assert!(
            c.decrypt(&ct).is_err(),
            "non-recipient must not be able to decrypt"
        );
    }
}
