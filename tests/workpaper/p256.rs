use super::workpaper_support::example;
use ed25519_dalek::pkcs8::EncodePublicKey;
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use witness::signer::Signer;
use zip::CompressionMethod;

struct LocalP256(SigningKey);
impl Signer for LocalP256 {
    fn keyid(&self) -> String {
        "test-key".into()
    }
    async fn sign(&self, input: &[u8]) -> anyhow::Result<Vec<u8>> {
        let signature: Signature = self.0.sign_prehash(&Sha256::digest(input))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

#[tokio::test]
async fn accepts_the_p256_spki_fingerprint_and_der_signature() {
    let key = LocalP256(SigningKey::from_slice(&[9; 32]).unwrap());
    let pem = key
        .0
        .verifying_key()
        .to_public_key_pem(Default::default())
        .unwrap();
    let sample = example(&key, &pem, "Total supplied", true, false).await;
    sample.zip(CompressionMethod::Stored, |_| {});
    sample.replay(0);
}
