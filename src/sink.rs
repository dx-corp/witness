//! Explicit output delivery only; no changes to bucket settings, ACLs, grants, or existing objects.
use crate::{access::Observation, output};
use anyhow::{Context, Result, ensure};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Destination {
    pub bucket: String,
    pub prefix: String,
}
impl Destination {
    pub fn parse(input: &str) -> Result<Self> {
        let rest = input
            .strip_prefix("s3://")
            .context("destination must be s3://bucket/prefix")?;
        let (bucket, prefix) = rest
            .split_once('/')
            .context("destination requires an explicit prefix")?;
        ensure!(
            (3..=63).contains(&bucket.len())
                && bucket.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'.')
                && bucket.starts_with(|c: char| c.is_ascii_alphanumeric())
                && bucket.ends_with(|c: char| c.is_ascii_alphanumeric())
                && !bucket.contains("..")
                && !bucket.ends_with("--x-s3")
                && !bucket.ends_with("--xa-s3")
                && bucket.parse::<std::net::IpAddr>().is_err(),
            "invalid S3 bucket name"
        );
        let prefix = prefix.trim_end_matches('/');
        ensure!(
            !prefix.is_empty()
                && prefix
                    .split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..")
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b)),
            "prefix must contain nonempty path segments using letters, digits, slash, dash, underscore or dot"
        );
        Ok(Self {
            bucket: bucket.into(),
            prefix: prefix.into(),
        })
    }
}
pub trait Sink {
    fn retention(&self, bucket: &str) -> impl std::future::Future<Output = String>;
    fn put(
        &self,
        bucket: &str,
        key: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> impl std::future::Future<Output = Result<()>>;
}
pub struct S3(pub aws_sdk_s3::Client);
impl S3 {
    pub fn new(config: &aws_config::SdkConfig) -> Self {
        // The sink supports ordinary buckets only and must never acquire S3 Express sessions.
        Self(aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::config::Builder::from(config)
                .disable_s3_express_session_auth(true)
                .build(),
        ))
    }
}
impl Sink for S3 {
    async fn retention(&self, bucket: &str) -> String {
        match self.0.get_object_lock_configuration().bucket(bucket).send().await {
            Ok(response) => {
                let retention = response.object_lock_configuration().filter(|c| c.object_lock_enabled().is_some_and(|v| v.as_str() == "Enabled")).and_then(|c| c.rule()).and_then(|r| r.default_retention());
                if let Some(retention) = retention {
                    format!("bucket reports Object Lock default retention: mode={}, days={:?}, years={:?}; per-object retention not independently verified", retention.mode().map(|v| v.as_str()).unwrap_or("unknown"), retention.days(), retention.years())
                } else { "bucket reports no Object Lock default retention".into() }
            }
            Err(_) => "Object Lock default retention unknown (configuration read unavailable); no settings changed".into(),
        }
    }
    async fn put(&self, bucket: &str, key: &str, bytes: Vec<u8>, content_type: &str) -> Result<()> {
        self.0
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(aws_sdk_s3::primitives::ByteStream::from(bytes))
            .content_type(content_type)
            .if_none_match("*")
            .send()
            .await
            .context("S3 output upload failed; local files retained; no overwrite attempted")?;
        Ok(())
    }
}
/// Members first, envelope last. Partial delivery is possible; errors never remove local or remote output.
pub async fn deliver(
    sink: &impl Sink,
    destination: &Destination,
    envelope: &Path,
) -> Result<String> {
    let observation = output::read(envelope)?.observation()?;
    let mut files = vec![];
    if let Observation::Census(statement) = observation {
        let members = output::local_member(envelope, &statement.predicate.members_ref)?;
        let bytes = output::check_members(&statement, &members)?;
        files.push((
            statement.predicate.members_ref,
            bytes,
            "text/plain; charset=utf-8",
        ));
    }
    let name = envelope
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid envelope filename")?;
    files.push((name.into(), std::fs::read(envelope)?, "application/json"));
    let retention = sink.retention(&destination.bucket).await;
    for (name, bytes, content_type) in files {
        sink.put(
            &destination.bucket,
            &format!("{}/{name}", destination.prefix),
            bytes,
            content_type,
        )
        .await?;
    }
    Ok(retention)
}
