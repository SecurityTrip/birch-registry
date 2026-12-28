//! Sign the exact UTF-8 payload and verify the envelope with the same client as Hub.
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use birch_feed::{Catalog, CatalogVerifier, MAX_ENVELOPE_BYTES};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::json;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::snapshot;

pub(crate) fn test_key() -> Result<SigningKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| anyhow::anyhow!("no OS randomness"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// One seed per line. Two distinct keys are supported during a publisher key rotation.
pub(crate) fn read_keys(reader: impl Read) -> Result<Vec<SigningKey>> {
    let mut encoded = Zeroizing::new(String::new());
    reader
        .take(257)
        .read_to_string(&mut encoded)
        .context("cannot read signing material")?;
    ensure!(encoded.len() <= 256, "key input too long");
    let mut keys = Vec::new();
    for line in encoded
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        ensure!(keys.len() < 2, "at most two signing keys are supported");
        let seed = Zeroizing::new(
            STANDARD
                .decode(line)
                .map_err(|_| anyhow::anyhow!("expected a base64 signing key"))?,
        );
        let raw: &[u8; 32] = seed
            .as_slice()
            .try_into()
            .context("expected exactly 32 key bytes")?;
        let key = SigningKey::from_bytes(raw);
        ensure!(
            keys.iter()
                .all(|k: &SigningKey| k.verifying_key() != key.verifying_key()),
            "duplicate signing key"
        );
        keys.push(key);
    }
    ensure!(!keys.is_empty(), "missing signing key");
    Ok(keys)
}

pub(crate) fn public_key(key: &SigningKey) -> String {
    STANDARD.encode(key.verifying_key().as_bytes())
}

pub(crate) fn verifier(path: &Path) -> Result<CatalogVerifier> {
    let text = snapshot::read_limited(path, 65536)?;
    Ok(CatalogVerifier::new(std::str::from_utf8(&text)?)?)
}

pub(crate) fn read_catalog(path: &Path) -> Result<Vec<u8>> {
    snapshot::read_limited(path, MAX_ENVELOPE_BYTES as u64)
        .with_context(|| format!("cannot read catalog {}", path.display()))
}

#[derive(Deserialize)]
struct Envelope {
    manifest: String,
}

#[derive(Deserialize)]
struct Header {
    timestamp: u64,
}

/// The last published catalog can already be expired. Authenticate it at its own signed
/// timestamp solely to recover the publication floor. Never offer that document for installation.
fn publication_floor(trust: &CatalogVerifier, path: &Path) -> Result<u64> {
    let bytes = read_catalog(path)?;
    let envelope: Envelope = serde_json::from_slice(&bytes)?;
    let header: Header = serde_json::from_str(&envelope.manifest)?;
    Ok(trust
        .verify(&bytes, header.timestamp, None)?
        .document
        .timestamp)
}

pub(crate) fn verify(
    bytes: &[u8],
    trust: &CatalogVerifier,
    now: u64,
    previous: Option<&Path>,
) -> Result<Catalog> {
    let verified = trust.verify(bytes, now, None)?;
    if let Some(path) = previous {
        ensure!(
            verified.document.timestamp > publication_floor(trust, path)?,
            "timestamp must be newer than the previous publication"
        );
    }
    Ok(verified.document)
}

pub(crate) fn sign(
    catalog: &Catalog,
    keys: &[SigningKey],
    trust: &CatalogVerifier,
    now: u64,
    previous: Option<&Path>,
) -> Result<Vec<u8>> {
    let manifest = serde_json::to_string(catalog)?;
    let mut signatures = Vec::new();
    for key in keys {
        let sig = json!({"key":public_key(key),"signature":STANDARD.encode(key.sign(manifest.as_bytes()).to_bytes())});
        // During rotation every supplied signer must be trusted, even when a second one is valid.
        if keys.len() > 1 {
            let single = serde_json::to_vec(&json!({"manifest":manifest,"signatures":[sig]}))?;
            trust
                .verify(&single, now, None)
                .context("untrusted rotation key")?;
        }
        signatures.push(sig);
    }
    let envelope = serde_json::to_vec(&json!({"manifest":manifest,"signatures":signatures}))?;
    verify(&envelope, trust, now, previous).context("generated catalog rejected by Birch Kit")?;
    Ok(envelope)
}

pub(crate) fn check_snapshot(catalog: &Catalog, root: &Path) -> Result<()> {
    let expected = snapshot::assemble(root, catalog.timestamp, catalog.expires)?;
    ensure!(
        serde_json::to_value(&expected)? == serde_json::to_value(catalog)?,
        "catalog does not match the reviewed release snapshot"
    );
    Ok(())
}

/// The creation of the final path is atomic. Neither an old release nor an input can be overwritten.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .with_context(|| format!("refusing to overwrite or cannot create {}", path.display()))?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use birch_feed::{CATALOG_ID, SCHEMA};

    #[test]
    fn rejects_invalid_incomplete_and_duplicate_signing_inputs() {
        let seed = STANDARD.encode([1; 32]);
        for bad in [
            String::new(),
            "not a key".to_owned(),
            STANDARD.encode([2; 31]),
            format!("{seed}\n{seed}"),
            "z".repeat(257),
        ] {
            assert!(read_keys(bad.as_bytes()).is_err());
        }
        assert_eq!(read_keys(seed.as_bytes()).unwrap().len(), 1);
    }

    #[test]
    fn rotation_requires_two_trusted_signers_and_supports_both_clients() {
        let old = STANDARD.encode([1; 32]);
        let new = STANDARD.encode([2; 32]);
        let keys = read_keys(format!("{old}\r\n{new}\r\n").as_bytes()).unwrap();
        let a = public_key(&keys[0]);
        let b = public_key(&keys[1]);
        let both = CatalogVerifier::new(&format!("{a},{b}")).unwrap();
        let old_client = CatalogVerifier::new(&a).unwrap();
        let new_client = CatalogVerifier::new(&b).unwrap();
        let doc = Catalog {
            schema: SCHEMA,
            product: CATALOG_ID.to_owned(),
            timestamp: 5,
            expires: 10,
            products: Vec::new(),
        };
        let bytes = sign(&doc, &keys, &both, 5, None).unwrap();
        old_client.verify(&bytes, 5, None).unwrap();
        new_client.verify(&bytes, 9, None).unwrap();
        assert!(sign(&doc, &keys, &old_client, 5, None).is_err());
        assert!(sign(&doc, &keys, &both, 10, None).is_err());
    }
}
