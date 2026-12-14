use super::Write;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub(super) async fn deliver(
    write: &Write,
    path: &Path,
    config: Option<&aws_config::SdkConfig>,
) -> Result<()> {
    if let Some(destination) = &write.s3 {
        let destination = crate::sink::Destination::parse(destination)?;
        let fallback;
        let config = if let Some(config) = config {
            config
        } else {
            fallback = crate::aws::config(None, None).await;
            &fallback
        };
        let result =
            crate::sink::deliver(&crate::sink::S3::new(config), &destination, path).await?;
        println!("S3 output uploaded without overwrite; {result}");
    }
    Ok(())
}

pub(super) fn validate_destination(write: &Write) -> Result<()> {
    if let Some(destination) = &write.s3 {
        crate::sink::Destination::parse(destination)?;
    }
    Ok(())
}

pub(super) async fn key(spec: &str) -> Result<crate::signer::Key> {
    let config = if spec.starts_with("kms:") {
        Some(crate::aws::config(None, None).await)
    } else {
        None
    };
    crate::signer::Key::load(spec, config.as_ref()).await
}

pub(super) fn public_key_text(input: String) -> Result<String> {
    // A file beside a download cannot shadow a trusted key pasted as hex.
    let literal = input.trim().len() == 64 && input.trim().bytes().all(|b| b.is_ascii_hexdigit());
    if !literal && !input.contains("BEGIN PUBLIC KEY") && Path::new(&input).is_file() {
        return Ok(String::from_utf8(crate::output::read_limited(
            Path::new(&input),
            2048,
        )?)?);
    }
    Ok(input)
}

/// An envelope path as given, or for a folder its newest census envelope.
/// Census filenames start with their UTC observation time, so the last name
/// in sorted order is the newest list. The choice goes to stderr so the
/// person sees which list was checked.
pub(super) fn envelope_in(path: PathBuf) -> Result<PathBuf> {
    if !path.is_dir() {
        return Ok(path);
    }
    let mut lists = std::fs::read_dir(&path)
        .with_context(|| format!("read folder {}", path.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|file| {
            file.is_file()
                && file
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".dsse.json") && name.contains("-census-"))
        })
        .collect::<Vec<_>>();
    lists.sort();
    let newest = lists.pop().with_context(|| {
        format!(
            "no signed list (*-census-*.dsse.json) in {}",
            path.display()
        )
    })?;
    eprintln!("checking {}", newest.display());
    Ok(newest)
}
