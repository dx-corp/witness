use witness::{signer::Key, statement::Collected};

pub(crate) fn key() -> Key {
    Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[7; 32]))
}
pub(crate) fn census(ids: &[&str], complete: bool, time: &str) -> Collected {
    let mut data = Collected::new("github", "org:example".into(), "repositories", "mock").unwrap();
    data.ids = ids.iter().map(|s| (*s).to_owned()).collect();
    data.predicate.complete = complete;
    data.predicate.traversal_complete = complete;
    data.predicate.observed_at = time.into();
    data
}
