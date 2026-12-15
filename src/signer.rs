use anyhow::{Context, Result, bail, ensure};
use aws_sdk_kms::{
    Client,
    primitives::Blob,
    types::{KeySpec, KeyUsageType, MessageType, SigningAlgorithmSpec},
};
use ed25519_dalek::{
    Signer as _, SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey},
};
use p256::ecdsa::{Signature, VerifyingKey as P256Key, signature::Verifier};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Write, path::Path};
pub trait Signer {
    fn keyid(&self) -> String;
    fn sign(&self, input: &[u8]) -> impl std::future::Future<Output = Result<Vec<u8>>>;
}
pub enum Key {
    Ed25519(SigningKey),
    Kms {
        client: Client,
        arn: String,
        der: Vec<u8>,
    },
}
impl Key {
    pub async fn load(spec: &str, config: Option<&aws_config::SdkConfig>) -> Result<Self> {
        if let Some(path) = spec.strip_prefix("ed25519:") {
            let bytes = std::fs::read(path)?;
            let key = if bytes.len() == 32 {
                SigningKey::from_bytes(bytes.as_slice().try_into()?)
            } else {
                SigningKey::from_pkcs8_pem(std::str::from_utf8(&bytes)?)?
            };
            return Ok(Self::Ed25519(key));
        }
        if let Some(id) = spec.strip_prefix("kms:") {
            let config = config.context("KMS requires AWS configuration")?;
            let client = Client::new(config);
            let response = client.get_public_key().key_id(id).send().await?;
            ensure!(
                response.key_spec() == Some(&KeySpec::EccNistP256)
                    && response.key_usage() == Some(&KeyUsageType::SignVerify),
                "KMS key must be ECC_NIST_P256 SIGN_VERIFY"
            );
            let arn = response
                .key_id()
                .context("KMS returned no canonical key ARN")?
                .to_owned();
            let der = response
                .public_key()
                .context("KMS returned no public key")?
                .as_ref()
                .to_vec();
            return Ok(Self::Kms { client, arn, der });
        }
        bail!("signer must be ed25519:<path> or kms:<key ARN>")
    }
    pub fn public_key(&self, pem: bool) -> Result<String> {
        match self {
            Self::Ed25519(key) => {
                if pem {
                    Ok(key.verifying_key().to_public_key_pem(Default::default())?)
                } else {
                    Ok(hex::encode(key.verifying_key().as_bytes()))
                }
            }
            Self::Kms { der, .. } => {
                Ok(P256Key::from_public_key_der(der)?.to_public_key_pem(Default::default())?)
            }
        }
    }
}
impl Signer for Key {
    fn keyid(&self) -> String {
        match self {
            Self::Ed25519(key) => format!(
                "ed25519:{}",
                crate::digest::sha256(key.verifying_key().as_bytes())
            ),
            Self::Kms { arn, .. } => arn.clone(),
        }
    }
    async fn sign(&self, input: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Ed25519(key) => Ok(key.sign(input).to_bytes().to_vec()),
            Self::Kms { client, arn, .. } => Ok(client
                .sign()
                .key_id(arn)
                .message(Blob::new(Sha256::digest(input).to_vec()))
                .message_type(MessageType::Digest)
                .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
                .send()
                .await?
                .signature()
                .context("KMS returned no signature")?
                .as_ref()
                .to_vec()),
        }
    }
}
fn ed25519_key(public: &str) -> Result<VerifyingKey> {
    if public.contains("BEGIN PUBLIC KEY") {
        return Ok(VerifyingKey::from_public_key_pem(public.trim())?);
    }
    Ok(VerifyingKey::from_bytes(
        hex::decode(public.trim())?.as_slice().try_into()?,
    )?)
}
/// Workpapers use the SHA-256 of the DER SubjectPublicKeyInfo for either key type.
pub(crate) fn fingerprint(public: &str) -> Result<String> {
    let der = if let Ok(key) = ed25519_key(public) {
        key.to_public_key_der()?
    } else {
        P256Key::from_public_key_pem(public.trim())?.to_public_key_der()?
    };
    Ok(crate::digest::sha256(der.as_bytes()))
}
pub fn verify(public: &str, input: &[u8], sig: &[u8]) -> Result<()> {
    if let Ok(key) = ed25519_key(public) {
        key.verify_strict(input, &ed25519_dalek::Signature::from_slice(sig)?)?;
    } else {
        verify_p256(public.as_bytes(), input, sig)?;
    }
    Ok(())
}
pub fn verify_p256(public: &[u8], input: &[u8], sig: &[u8]) -> Result<()> {
    let pem = std::str::from_utf8(public).ok().map(str::trim);
    let key = if let Some(pem) = pem.filter(|text| text.starts_with("-----BEGIN PUBLIC KEY-----")) {
        P256Key::from_public_key_pem(pem)?
    } else {
        P256Key::from_public_key_der(public)?
    };
    key.verify(input, &Signature::from_der(sig)?)?;
    Ok(())
}
pub fn keygen(path: &Path) -> Result<String> {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    {
        bail!("keygen requires Unix file permission support");
    }
    options.open(path)?.write_all(&seed)?;
    Ok(hex::encode(
        SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
    ))
}
