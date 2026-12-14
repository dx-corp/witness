use super::http::{client, get, next_link};
use anyhow::Result;
use reqwest::Url;
use serde_json::Value;
use std::collections::BTreeSet;

async fn listing(
    base: &Url,
    path: &str,
    field: &str,
    token: &str,
    api: &mut crate::statement::Api,
) -> (Vec<Value>, Option<String>) {
    let result: Result<Vec<Value>> = async {
        let client = client()?;
        let mut rows = vec![];
        let mut next = Some(base.join(path)?);
        let mut visited = BTreeSet::new();
        let mut total = None;
        while let Some(url) = next.take() {
            anyhow::ensure!(
                url.origin() == base.origin()
                    && url.username().is_empty()
                    && url.password().is_none(),
                "untrusted pagination origin"
            );
            anyhow::ensure!(visited.insert(url.to_string()), "pagination cycle");
            let response = get(&client, url.clone(), token, &mut api.calls).await?;
            next = next_link(&response, &url)?;
            let page: Value = response.json().await?;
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
            anyhow::ensure!(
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
    anyhow::ensure!(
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
        anyhow::ensure!(ids.insert(id), "duplicate installation ID");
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
