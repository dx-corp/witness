use crate::statement::Collected;
use anyhow::{Result, bail, ensure};
use reqwest::{Client, Url, header::LINK};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[derive(Deserialize)]
struct Repo {
    full_name: String,
    archived: bool,
    private: bool,
    fork: bool,
}
#[derive(Deserialize)]
struct Org {
    public_repos: Option<usize>,
    total_private_repos: Option<usize>,
}
pub fn client() -> Result<Client> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("witness/", env!("CARGO_PKG_VERSION")))
        .build()?)
}
async fn get(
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
/// The CLI always supplies <https://api.github.com/>. Tests can supply a local server.
/// All authenticated next-page URLs must retain this exact origin; redirects are disabled.
pub async fn census(base: Url, org: &str, token: &str) -> Result<Collected> {
    ensure!(
        !org.is_empty() && org.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid organization name"
    );
    let client = client()?;
    let mut out = Collected::new(
        "github",
        format!("org:{org}"),
        "repositories",
        "GET /orgs/{org}/repos?type=all",
    )?;
    out.predicate.attributes = [
        ("archived".into(), 0),
        ("private".into(), 0),
        ("fork".into(), 0),
    ]
    .into();
    let mut next = Some(base.join(&format!("orgs/{org}/repos?type=all&per_page=100"))?);
    let mut visited = BTreeSet::new();
    let mut seen = BTreeSet::new();
    while let Some(url) = next.take() {
        let page: Result<(Vec<Repo>, Option<Url>)> = async {
            ensure!(
                url.origin() == base.origin()
                    && url.username().is_empty()
                    && url.password().is_none(),
                "pagination URL has untrusted origin or credentials"
            );
            ensure!(visited.insert(url.to_string()), "pagination cycle");
            let response = get(&client, url.clone(), token, &mut out.predicate.api.calls).await?;
            let following = next_link(&response, &url)?;
            Ok((response.json().await?, following))
        }
        .await;
        match page {
            Ok((repos, following)) => {
                out.predicate.api.pages += 1;
                for repo in repos {
                    let id = repo.full_name.to_ascii_lowercase();
                    if seen.insert(id.clone()) {
                        out.ids.push(id);
                        for (name, yes) in [
                            ("archived", repo.archived),
                            ("private", repo.private),
                            ("fork", repo.fork),
                        ] {
                            *out.predicate.attributes.entry(name.into()).or_default() +=
                                usize::from(yes);
                        }
                    }
                }
                next = following;
                if next.is_none() {
                    out.predicate.traversal_complete = true;
                    out.predicate.complete = true;
                }
            }
            Err(error) => {
                out.fail(format!("repository traversal failed: {error}"));
                break;
            }
        }
    }
    let org_read: Result<Org> = async {
        Ok(get(
            &client,
            base.join(&format!("orgs/{org}"))?,
            token,
            &mut out.predicate.api.calls,
        )
        .await?
        .json()
        .await?)
    }
    .await;
    match org_read {
        Ok(Org {
            public_repos: Some(public),
            total_private_repos: Some(private),
        }) => {
            let total = public
                .checked_add(private)
                .ok_or_else(|| anyhow::anyhow!("organization total overflow"))?;
            if total > out.ids.len() {
                out.predicate.coverage = "shortfall".into();
                out.fail(format!(
                    "token cannot see {} repositories",
                    total - out.ids.len()
                ));
            } else {
                out.predicate.coverage = "known_total".into();
            }
        }
        Ok(_) => {
            if out.predicate.complete {
                out.predicate.incomplete_reason = Some("visibility totals absent; complete describes pagination only; coverage unknown".into());
            }
        }
        Err(error) => {
            out.fail(format!("visibility metadata unavailable: {error}"));
        }
    }
    Ok(out)
}

fn next_link(response: &reqwest::Response, url: &Url) -> Result<Option<Url>> {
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

async fn listing(
    base: &Url,
    path: &str,
    field: &str,
    token: &str,
    api: &mut crate::statement::Api,
) -> (Vec<serde_json::Value>, Option<String>) {
    let result: Result<Vec<serde_json::Value>> = async {
        let client = client()?;
        let mut rows = vec![];
        let mut next = Some(base.join(path)?);
        let mut visited = BTreeSet::new();
        let mut total = None;
        while let Some(url) = next.take() {
            ensure!(
                url.origin() == base.origin()
                    && url.username().is_empty()
                    && url.password().is_none(),
                "untrusted pagination origin"
            );
            ensure!(visited.insert(url.to_string()), "pagination cycle");
            let response = get(&client, url.clone(), token, &mut api.calls).await?;
            next = next_link(&response, &url)?;
            let page: serde_json::Value = response.json().await?;
            let items = page
                .get(field)
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow::anyhow!("missing list"))?;
            if let Some(n) = page.get("total_count").and_then(|v| v.as_u64()) {
                total = Some(n);
            }
            rows.extend(items.iter().cloned());
            api.pages += 1;
        }
        if let Some(total) = total {
            ensure!(
                total == rows.len() as u64,
                "list total differs from traversed rows"
            );
        }
        Ok(rows)
    }
    .await;
    // Failed listings are unknown, never a smaller successful population.
    match result {
        Ok(rows) => (rows, None),
        Err(_) => (
            vec![],
            Some("listing unavailable, inconsistent, or pagination incomplete".into()),
        ),
    }
}

pub async fn access(
    base: Url,
    org: &str,
    token: &str,
    app_slug: Option<&str>,
) -> Result<Vec<crate::access::Access>> {
    use crate::access::{Access, Installation};
    ensure!(
        !org.is_empty() && org.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid organization name"
    );
    let mut report = Access::new(
        "github",
        format!("org:{org}"),
        format!("github:org/{org}/installations"),
        "GET /orgs/{org}/installations; GET /user/installations/{id}/repositories",
        "Installation selection is metadata. Repository counts cover only repositories this token could list for the installation, not all repositories the app can access. No repository operation or permission probe is performed. Unknown visibility is not full coverage.",
    )?;
    report.requested_app_slug = app_slug.map(str::to_owned);
    let (rows, failure) = listing(
        &base,
        &format!("orgs/{org}/installations?per_page=100"),
        "installations",
        token,
        &mut report.api,
    )
    .await;
    if let Some(reason) = failure {
        report.fail(reason);
        return Ok(vec![report]);
    }
    let mut reports = vec![];
    let mut ids = BTreeSet::new();
    for row in rows {
        let id = row.get("id").and_then(|v| v.as_u64()).filter(|id| *id > 0);
        let slug = row.get("app_slug").and_then(|v| v.as_str());
        let selection = row.get("repository_selection").and_then(|v| v.as_str());
        let (Some(id), Some(slug), Some(selection @ ("all" | "selected"))) = (id, slug, selection)
        else {
            report.fail("installation metadata missing or unsupported");
            return Ok(vec![report]);
        };
        ensure!(ids.insert(id), "duplicate installation ID");
        if app_slug.is_some_and(|wanted| wanted != slug) {
            continue;
        }
        let mut item = report.clone();
        item.principal = format!("github:installation/{id}");
        let (repos, error) = listing(
            &base,
            &format!("user/installations/{id}/repositories?per_page=100"),
            "repositories",
            token,
            &mut item.api,
        )
        .await;
        let repo_ids: Option<BTreeSet<_>> = repos
            .iter()
            .map(|v| v.get("id").and_then(|v| v.as_u64()))
            .collect();
        let count = repo_ids
            .filter(|ids| ids.len() == repos.len())
            .map(|ids| ids.len());
        item.complete = error.is_none() && count.is_some();
        item.incomplete_reason = error.or_else(|| {
            count
                .is_none()
                .then(|| "repository identifiers missing or duplicated".into())
        });
        item.github_installation = Some(Installation {
            app_slug: slug.into(),
            repository_selection: selection.into(),
            repositories_visible: if item.complete { count } else { None },
        });
        reports.push(item);
    }
    if reports.is_empty() {
        report.fail("no matching installation visible; this does not establish absence");
        reports.push(report);
    }
    Ok(reports)
}
