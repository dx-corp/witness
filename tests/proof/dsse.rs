use super::proof_support::{census, key};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use witness::{
    dsse::{self, Envelope},
    signer,
    statement::Statement,
};

#[tokio::test]
async fn ed25519_round_trip_payload_and_type_tamper() {
    let data = census(&[], true, "2026-01-01T00:00:00Z");
    let statement = Statement::new(data.predicate);
    let mut envelope = Envelope::sign(&statement, &key()).await.unwrap();
    let public = key().public_key(false).unwrap();
    envelope.verify(&public).unwrap();
    let original = envelope.payload.clone();
    let mut bytes = STANDARD.decode(&original).unwrap();
    let at = bytes.iter().position(|b| *b == b'g').unwrap();
    bytes[at] = b'h';
    envelope.payload = STANDARD.encode(bytes);
    assert!(envelope.verify(&public).is_err());
    envelope.payload = original;
    envelope.payload_type.push('x');
    assert!(envelope.verify(&public).is_err());
}

#[test]
fn kms_digest_mode_der_signature_offline() {
    use p256::{
        ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
        pkcs8::EncodePublicKey,
    };
    let key = SigningKey::from_slice(&[9; 32]).unwrap();
    let pae = dsse::pae(dsse::PAYLOAD_TYPE, b"synthetic statement");
    let sig: Signature = key.sign_prehash(&Sha256::digest(&pae)).unwrap();
    let public = key
        .verifying_key()
        .to_public_key_pem(Default::default())
        .unwrap();
    signer::verify(&public, &pae, sig.to_der().as_bytes()).unwrap();
    assert!(signer::verify(&public, b"changed", sig.to_der().as_bytes()).is_err());
}

#[tokio::test]
async fn dsse_accepts_url_safe_unpadded_base64() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let statement = Statement::new(census(&[], true, "2026-01-01T00:00:00Z").predicate);
    let mut envelope = Envelope::sign(&statement, &key()).await.unwrap();
    envelope.payload = URL_SAFE_NO_PAD.encode(STANDARD.decode(&envelope.payload).unwrap());
    envelope.signatures[0].sig =
        URL_SAFE_NO_PAD.encode(STANDARD.decode(&envelope.signatures[0].sig).unwrap());
    envelope.verify(&key().public_key(false).unwrap()).unwrap();
}
