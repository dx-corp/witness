use anyhow::{Result, bail, ensure};
use reqwest::{Client, Url, header::LINK};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn client() -> Result<Client> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("witness/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

pub(super) async fn get(
    client: &Client,
    url: Url,
    token: &str,
    calls: &mut usize,
) -> Result<reqwest::Response> {
    for attempt in 0..2 {
        *calls += 1;
        let response = client
            .get(url.clone())
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if matches!(response.status().as_u16(), 403 | 429) && attempt == 0 {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let seconds = response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| {
                    response
                        .headers()
                        .get("x-ratelimit-reset")
                        .and_then(|h| h.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|t| t.saturating_sub(now))
                });
            if let Some(seconds) = seconds.filter(|s| *s < 60) {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                continue;
            }
        }
        return Ok(response.error_for_status()?);
    }
    bail!("rate limit retry exhausted")
}

pub(super) fn next_link(response: &reqwest::Response, url: &Url) -> Result<Option<Url>> {
    let mut following = None;
    for value in response.headers().get_all(LINK) {
        for part in value.to_str()?.split(',') {
            let (target, params) = part
                .trim()
                .split_once('>')
                .ok_or_else(|| anyhow::anyhow!("malformed Link header"))?;
            if params
                .split(';')
                .any(|p| p.trim() == "rel=\"next\"" || p.trim() == "rel=next")
            {
                ensure!(following.is_none(), "multiple next links");
                following = Some(
                    url.join(
                        target
                            .strip_prefix('<')
                            .ok_or_else(|| anyhow::anyhow!("malformed Link target"))?,
                    )?,
                );
            }
        }
    }
    Ok(following)
}
