use crate::statement::Collected;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, time::Duration};
pub async fn config(profile: Option<String>, region: Option<String>) -> aws_config::SdkConfig {
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest()).timeout_config(
        aws_config::timeout::TimeoutConfig::builder()
            .operation_timeout(Duration::from_secs(30))
            .build(),
    );
    if let Some(profile) = profile {
        loader = loader.profile_name(profile);
    }
    if let Some(region) = region {
        loader = loader.region(aws_types::region::Region::new(region));
    }
    loader.load().await
}
pub struct Page {
    pub ids: Vec<String>,
    pub names: Vec<String>,
    pub states: Vec<String>,
    pub next: Option<String>,
}
pub trait Inventory {
    fn page(
        &self,
        population: &str,
        token: Option<String>,
    ) -> impl std::future::Future<Output = Result<Page>>;

    fn total(&self, population: &str) -> impl std::future::Future<Output = Result<Option<usize>>> {
        async move {
            let _ = population;
            Ok(None)
        }
    }
}
pub struct Aws {
    pub iam: aws_sdk_iam::Client,
    pub organizations: aws_sdk_organizations::Client,
}
impl Inventory for Aws {
    async fn page(&self, population: &str, token: Option<String>) -> Result<Page> {
        if population == "iam_users" {
            let response = self.iam.list_users().set_marker(token).send().await?;
            ensure!(
                !response.is_truncated() || response.marker().is_some_and(|m| !m.is_empty()),
                "truncated IAM page has no marker"
            );
            Ok(Page {
                ids: response
                    .users()
                    .iter()
                    .map(|u| u.arn().to_owned())
                    .collect(),
                names: response
                    .users()
                    .iter()
                    .map(|u| u.user_name().to_owned())
                    .collect(),
                states: vec![],
                next: if response.is_truncated() {
                    response.marker().map(str::to_owned)
                } else {
                    None
                },
            })
        } else {
            let response = self
                .organizations
                .list_accounts()
                .set_next_token(token)
                .send()
                .await?;
            let ids = response
                .accounts()
                .iter()
                .map(|a| a.id().map(str::to_owned).context("account missing ID"))
                .collect::<Result<Vec<_>>>()?;
            let states = response
                .accounts()
                .iter()
                .map(|a| {
                    a.state()
                        .map(|s| s.as_str().to_ascii_lowercase())
                        .unwrap_or_else(|| "unknown".into())
                })
                .collect();
            let names = response
                .accounts()
                .iter()
                .map(|a| a.name().unwrap_or_default().to_owned())
                .collect();
            Ok(Page {
                ids,
                names,
                states,
                next: response
                    .next_token()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            })
        }
    }

    async fn total(&self, population: &str) -> Result<Option<usize>> {
        if population != "iam_users" {
            return Ok(None);
        }
        let response = self.iam.get_account_summary().send().await?;
        Ok(response
            .summary_map()
            .and_then(|summary| summary.get(&aws_sdk_iam::types::SummaryKeyType::Users))
            .and_then(|count| usize::try_from(*count).ok()))
    }
}
pub async fn collect(
    source: &impl Inventory,
    account: &str,
    population: &str,
) -> Result<Collected> {
    ensure!(
        matches!(population, "iam_users" | "org_accounts"),
        "unsupported AWS population"
    );
    let mut out = Collected::new(
        "aws",
        format!("account:{account}"),
        population,
        if population == "iam_users" {
            "iam:ListUsers"
        } else {
            "organizations:ListAccounts"
        },
    )?;
    if population == "org_accounts" {
        out.predicate.attributes = [("active".into(), 0), ("suspended".into(), 0)].into();
    }
    let mut token = None;
    let mut tokens = BTreeSet::new();
    let mut seen = BTreeSet::new();
    loop {
        out.predicate.api.calls += 1;
        match source.page(population, token).await {
            Ok(page) => {
                out.predicate.api.pages += 1;
                for (index, id) in page.ids.into_iter().enumerate() {
                    if seen.insert(id.clone()) {
                        if let Some(name) = page.names.get(index).filter(|name| !name.is_empty()) {
                            out.names.insert(id.clone(), name.clone());
                        } else {
                            out.fail("AWS population member is missing its provider name");
                            out.names.insert(id.clone(), id.clone());
                        }
                        if let Some(state) = page.states.get(index) {
                            out.states.insert(id.clone(), state.clone());
                        }
                        out.ids.push(id);
                        if let Some(state) = page.states.get(index) {
                            *out.predicate.attributes.entry(state.clone()).or_default() += 1;
                        }
                    }
                }
                token = page.next;
                if let Some(t) = &token {
                    if !tokens.insert(t.clone()) {
                        out.fail("pagination cycle");
                        break;
                    }
                } else {
                    out.predicate.traversal_complete = true;
                    if out.predicate.incomplete_reason.is_none() {
                        out.predicate.complete = true;
                        out.predicate.incomplete_reason = Some("complete describes API traversal in this credential scope; no independent visibility total".into());
                    }
                    break;
                }
            }
            Err(error) => {
                out.fail(format!("AWS page failed: {error}"));
                break;
            }
        }
    }
    Ok(out)
}
pub async fn census(config: &aws_config::SdkConfig, population: &str) -> Result<Collected> {
    let identity = aws_sdk_sts::Client::new(config)
        .get_caller_identity()
        .send()
        .await?;
    let account = identity.account().context("STS returned no account ID")?;
    collect(
        &Aws {
            iam: aws_sdk_iam::Client::new(config),
            organizations: aws_sdk_organizations::Client::new(config),
        },
        account,
        population,
    )
    .await
}

pub async fn census_with_total(
    config: &aws_config::SdkConfig,
    population: &str,
) -> Result<(Collected, Option<usize>, Option<String>)> {
    let identity = aws_sdk_sts::Client::new(config)
        .get_caller_identity()
        .send()
        .await?;
    let account = identity.account().context("STS returned no account ID")?;
    let source = Aws {
        iam: aws_sdk_iam::Client::new(config),
        organizations: aws_sdk_organizations::Client::new(config),
    };
    let collected = collect(&source, account, population).await?;
    let (total, total_error) = match source.total(population).await {
        Ok(total) => (total, None),
        Err(error) => (None, Some(format!("GetAccountSummary failed: {error}"))),
    };
    Ok((collected, total, total_error))
}
