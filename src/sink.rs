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

fn retention_whole_second(value: time::OffsetDateTime) -> Result<time::OffsetDateTime> {
    if value.nanosecond() == 0 {
        return Ok(value);
    }
    value
        .replace_nanosecond(0)?
        .checked_add(time::Duration::seconds(1))
        .context("S3 retention date overflow")
}

impl S3 {
    pub fn new(config: &aws_config::SdkConfig) -> Self {
        // The sink supports ordinary buckets only and must never acquire S3 Express sessions.
        Self(aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::config::Builder::from(config)
                .disable_s3_express_session_auth(true)
                .build(),
        ))
    }

    pub async fn managed_retention(
        &self,
        destination: &Destination,
        object_key: &str,
    ) -> Result<crate::managed::ObjectRetention> {
        let configuration = self
            .0
            .get_object_lock_configuration()
            .bucket(&destination.bucket)
            .send()
            .await?
            .object_lock_configuration()
            .cloned()
            .context("S3 bucket has no Object Lock configuration")?;
        ensure!(
            configuration
                .object_lock_enabled()
                .is_some_and(|mode| mode.as_str() == "Enabled"),
            "S3 Object Lock is not enabled"
        );
        let default = configuration
            .rule()
            .and_then(|rule| rule.default_retention())
            .context("S3 bucket has no default retention rule")?;
        ensure!(
            default
                .mode()
                .is_some_and(|mode| mode.as_str() == "COMPLIANCE"),
            "S3 default retention must use compliance mode"
        );
        let days = default
            .days()
            .filter(|days| *days > 0)
            .context("managed output requires a positive day-based retention period")?;
        ensure!(
            default.years().is_none(),
            "use day-based S3 retention for managed output"
        );
        let until = retention_whole_second(
            time::OffsetDateTime::now_utc()
                .checked_add(time::Duration::days(i64::from(days)) + time::Duration::minutes(1))
                .context("S3 retention date overflow")?,
        )?;
        Ok(crate::managed::ObjectRetention {
            mode: "COMPLIANCE".into(),
            retain_until: until.format(&time::format_description::well_known::Rfc3339)?,
            bucket: destination.bucket.clone(),
            object_key: format!("{}/{object_key}", destination.prefix),
        })
    }

    pub async fn put_managed(
        &self,
        destination: &Destination,
        retention: &crate::managed::ObjectRetention,
        bytes: Vec<u8>,
    ) -> Result<()> {
        ensure!(
            retention.mode == "COMPLIANCE",
            "managed output requires compliance retention"
        );
        ensure!(
            retention.bucket == destination.bucket,
            "managed output bucket changed after signing"
        );
        ensure!(
            retention
                .object_key
                .starts_with(&format!("{}/", destination.prefix)),
            "managed output key is outside the configured prefix"
        );
        let until = time::OffsetDateTime::parse(
            &retention.retain_until,
            &time::format_description::well_known::Rfc3339,
        )?;
        let response = self
            .0
            .put_object()
            .bucket(&destination.bucket)
            .key(&retention.object_key)
            .body(aws_sdk_s3::primitives::ByteStream::from(bytes))
            .content_type("application/json")
            .if_none_match("*")
            .object_lock_mode(aws_sdk_s3::types::ObjectLockMode::Compliance)
            .object_lock_retain_until_date(aws_sdk_s3::primitives::DateTime::from_secs(
                until.unix_timestamp(),
            ))
            .send()
            .await
            .context("locked S3 output upload failed; no overwrite attempted")?;
        let version_id = response
            .version_id()
            .context("S3 did not return an object version for the locked output")?;
        let actual = self
            .0
            .get_object_retention()
            .bucket(&destination.bucket)
            .key(&retention.object_key)
            .version_id(version_id)
            .send()
            .await
            .context("could not verify retention on the stored output")?;
        ensure!(
            actual
                .retention()
                .and_then(|retention| retention.mode())
                .is_some_and(|mode| mode.as_str() == "COMPLIANCE"),
            "stored output does not have compliance retention"
        );
        let actual_until = actual
            .retention()
            .and_then(|retention| retention.retain_until_date())
            .context("stored output has no retain-until date")?;
        ensure!(
            actual_until.secs() == until.unix_timestamp(),
            "stored output retention does not match the signed retention date"
        );
        Ok(())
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

#[cfg(test)]
mod tests {
    #[test]
    fn managed_retention_rounds_up_before_signing() {
        let fractional = time::OffsetDateTime::parse(
            "2026-12-14T12:00:00.900Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let rounded = super::retention_whole_second(fractional).unwrap();
        assert_eq!(rounded.nanosecond(), 0);
        assert_eq!(
            rounded
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
            "2026-12-14T12:00:01Z"
        );
        assert_eq!(super::retention_whole_second(rounded).unwrap(), rounded);
    }
}
