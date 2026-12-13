use crate::{signer::Signer, statement::Statement};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
#[derive(Serialize, Deserialize)]
pub struct Signature {
    #[serde(default)]
    pub keyid: String,
    pub sig: String,
}
#[derive(Serialize, Deserialize)]
pub struct Envelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<Signature>,
}
pub fn pae(kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!("DSSEv1 {} {} {} ", kind.len(), kind, payload.len()).into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}
fn decode(input: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    Ok(STANDARD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))?)
}
impl Envelope {
    pub async fn sign(statement: &impl Serialize, signer: &impl Signer) -> Result<Self> {
        let payload = serde_jcs::to_vec(statement)?;
        let sig = signer.sign(&pae(PAYLOAD_TYPE, &payload)).await?;
        Ok(Self {
            payload_type: PAYLOAD_TYPE.into(),
            payload: STANDARD.encode(payload),
            signatures: vec![Signature {
                keyid: signer.keyid(),
                sig: STANDARD.encode(sig),
            }],
        })
    }
    pub fn observation(&self) -> Result<crate::access::Observation> {
        ensure!(self.payload_type == PAYLOAD_TYPE, "unexpected payloadType");
        let payload = decode(&self.payload)?;
        let statement: crate::access::Observation = serde_json::from_slice(&payload)?;
        ensure!(
            serde_jcs::to_vec(&statement)? == payload,
            "payload is not the supported canonical statement"
        );
        statement.validate()?;
        Ok(statement)
    }
    pub fn statement(&self) -> Result<Statement> {
        match self.observation()? {
            crate::access::Observation::Census(s) => Ok(s),
            _ => anyhow::bail!("command requires a census statement"),
        }
    }
    pub fn verify_observation(&self, public_key: &str) -> Result<crate::access::Observation> {
        let statement = self.observation()?;
        let bytes = decode(&self.payload)?;
        let input = pae(&self.payload_type, &bytes);
        ensure!(
            self.signatures.iter().any(|sig| decode(&sig.sig)
                .ok()
                .is_some_and(|s| crate::signer::verify(public_key, &input, &s).is_ok())),
            "no valid signature for supplied public key"
        );
        Ok(statement)
    }
    pub fn verify(&self, public_key: &str) -> Result<Statement> {
        match self.verify_observation(public_key)? {
            crate::access::Observation::Census(s) => Ok(s),
            _ => anyhow::bail!("command requires a census statement"),
        }
    }
}
