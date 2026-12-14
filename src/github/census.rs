use super::http::{client, get, next_link};
use crate::statement::Collected;
use anyhow::{Result, ensure};
use reqwest::Url;
use serde::Deserialize;
use std::collections::BTreeSet;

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
