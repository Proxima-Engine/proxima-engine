//! Local Ed25519 identity for attestation signatures.
//! The PKCS#8 private key remains on the Engine host; only the public key is exported.
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicAttestationIdentity {
    pub key_id: String,
    pub fingerprint_sha256: String,
    pub public_key_hex: String,
}

pub struct LocalAttestationIdentity {
    key_pair: Ed25519KeyPair,
    pkcs8_path: PathBuf,
    public: PublicAttestationIdentity,
}

impl LocalAttestationIdentity {
    pub fn load_or_create(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let pkcs8 = if path.exists() {
            fs::read(&path)?
        } else {
            let rng = SystemRandom::new();
            let generated = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| io::Error::other("Ed25519 key generation failed"))?;
            let bytes = generated.as_ref();
            let temporary = path.with_extension("pk8.tmp");
            fs::write(&temporary, bytes)?;
            set_private_file_permissions(&temporary)?;
            fs::rename(&temporary, &path)?;
            bytes.to_vec()
        };
        set_private_file_permissions(&path)?;
        let key_pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid local Ed25519 private key",
            )
        })?;
        let public_bytes = key_pair.public_key().as_ref();
        let fingerprint = hex::encode(Sha256::digest(public_bytes));
        let public = PublicAttestationIdentity {
            key_id: format!("ed25519-{}", &fingerprint[..24]),
            fingerprint_sha256: fingerprint,
            public_key_hex: hex::encode(public_bytes),
        };
        Ok(Self {
            key_pair,
            pkcs8_path: path,
            public,
        })
    }

    pub fn public_identity(&self) -> &PublicAttestationIdentity {
        &self.public
    }

    pub fn private_key_path(&self) -> &Path {
        &self.pkcs8_path
    }

    /// Sign a domain-separated v2 attestation digest.
    pub fn sign_block_hash(
        &self,
        organization_id: &str,
        node_id: &str,
        block_hash: &str,
    ) -> Vec<u8> {
        let message = format!(
            "AGATA-PROXIMA-ATTESTATION-V2\nEd25519\n{}\n{}\n{}\n{}",
            organization_id, node_id, self.public.key_id, block_hash
        );
        self.key_pair.sign(message.as_bytes()).as_ref().to_vec()
    }
}

pub fn key_registration_signature(
    node_signing_key: &[u8],
    organization_id: &str,
    node_id: &str,
    key_id: &str,
    fingerprint_sha256: &str,
) -> io::Result<String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let payload = format!(
        "AGATA-PROXIMA-ATTESTATION-KEY-REGISTRATION-V1\n{}\n{}\n{}\n{}",
        organization_id, node_id, key_id, fingerprint_sha256
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(node_signing_key).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid node enrollment credential",
        )
    })?;
    mac.update(payload.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn verify_block_hash(
    public_key: &[u8],
    organization_id: &str,
    node_id: &str,
    key_id: &str,
    block_hash: &str,
    signature: &[u8],
) -> bool {
    let message = format!(
        "AGATA-PROXIMA-ATTESTATION-V2\nEd25519\n{}\n{}\n{}\n{}",
        organization_id, node_id, key_id, block_hash
    );
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message.as_bytes(), signature)
        .is_ok()
}

#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_file_permissions(_path: &Path) -> io::Result<()> {
    // Windows inherits the parent directory ACL; deployments should restrict that directory
    // to the Engine service identity.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_signature_verifies_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let identity =
            LocalAttestationIdentity::load_or_create(dir.path().join("attestation.pk8")).unwrap();
        let public = hex::decode(&identity.public_identity().public_key_hex).unwrap();
        let signature = identity.sign_block_hash("org-1", "node-1", &"a".repeat(64));
        assert_eq!(signature.len(), 64);
        assert!(verify_block_hash(
            &public,
            "org-1",
            "node-1",
            &identity.public_identity().key_id,
            &"a".repeat(64),
            &signature
        ));
        assert!(!verify_block_hash(
            &public,
            "org-1",
            "node-1",
            &identity.public_identity().key_id,
            &"b".repeat(64),
            &signature
        ));
        assert!(!verify_block_hash(
            &public,
            "org-2",
            "node-1",
            &identity.public_identity().key_id,
            &"a".repeat(64),
            &signature
        ));
    }

    #[test]
    fn registration_proof_binds_organization_node_and_key() {
        use hmac::{Hmac, Mac};
        let credential = b"01234567890123456789012345678901";
        let proof = key_registration_signature(
            credential,
            "org-1",
            "node-1",
            "ed25519-key-1",
            &"a".repeat(64),
        )
        .unwrap();
        let payload =
            "AGATA-PROXIMA-ATTESTATION-KEY-REGISTRATION-V1\norg-1\nnode-1\ned25519-key-1\n"
                .to_string()
                + &"a".repeat(64);
        let mut mac = Hmac::<Sha256>::new_from_slice(credential).unwrap();
        mac.update(payload.as_bytes());
        mac.verify_slice(&hex::decode(&proof).unwrap()).unwrap();

        let altered = payload.replace("node-1", "node-2");
        let mut altered_mac = Hmac::<Sha256>::new_from_slice(credential).unwrap();
        altered_mac.update(altered.as_bytes());
        assert!(altered_mac
            .verify_slice(&hex::decode(&proof).unwrap())
            .is_err());
    }

    #[test]
    fn key_is_stable_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attestation.pk8");
        let first = LocalAttestationIdentity::load_or_create(&path)
            .unwrap()
            .public_identity()
            .clone();
        let second = LocalAttestationIdentity::load_or_create(&path)
            .unwrap()
            .public_identity()
            .clone();
        assert_eq!(first, second);
    }
}
