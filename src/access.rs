//! Read-only scope observations. Simulation results are not evidence of successful live operations.
use crate::statement::{Api, NAMESPACE, STATEMENT_TYPE, Source, Statement, Tool};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Decision {
    #[serde(rename = "allowed")]
    Allowed,
    #[serde(rename = "implicitDeny")]
    ImplicitDeny,
    #[serde(rename = "explicitDeny")]
    ExplicitDeny,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub action: String,
    pub decision: Decision,
    pub missing_context: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Installation {
    pub app_slug: String,
    pub repository_selection: String,
    /// Only repositories visible to this token; null means the read failed.
    pub repositories_visible: Option<usize>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Access {
    pub source: Source,
    pub principal: String,
    pub observed_at: String,
    pub checks: Vec<Check>,
    pub requested_actions: Vec<String>,
    pub resource_arns: Vec<String>,
    pub requested_app_slug: Option<String>,
    pub github_installation: Option<Installation>,
    pub previous: Option<String>,
    pub tool: Tool,
    pub complete: bool,
    pub incomplete_reason: Option<String>,
    pub api: Api,
    pub limitations: String,
}
impl Access {
    pub fn new(
        kind: &str,
        scope: String,
        principal: String,
        endpoint: &str,
        limitations: &str,
    ) -> Result<Self> {
        Ok(Self {
            source: Source {
                kind: kind.into(),
                scope,
            },
            principal,
            observed_at: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)?,
            checks: vec![],
            requested_actions: vec![],
            resource_arns: vec![],
            requested_app_slug: None,
            github_installation: None,
            previous: None,
            tool: Tool::default(),
            complete: false,
            incomplete_reason: None,
            api: Api {
                endpoint: endpoint.into(),
                ..Api::default()
            },
            limitations: limitations.into(),
        })
    }
    pub fn fail(&mut self, reason: impl Into<String>) {
        self.complete = false;
        self.incomplete_reason = Some(reason.into());
    }
}
impl Statement<Access> {
    pub fn access(predicate: Access) -> Self {
        Self {
            statement_type: STATEMENT_TYPE.into(),
            subject: vec![],
            predicate_type: format!("{NAMESPACE}/access/v1"),
            predicate,
        }
    }
    pub fn validate_access(&self) -> Result<()> {
        ensure!(
            self.statement_type == STATEMENT_TYPE
                && self.predicate_type == format!("{NAMESPACE}/access/v1")
                && self.subject.is_empty(),
            "unsupported access statement"
        );
        ensure!(
            !self.predicate.principal.is_empty(),
            "access principal absent"
        );
        Ok(())
    }
}
/// Both predicates use the same DSSE, file-chain and offline verification machinery.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Observation {
    Census(Statement),
    Access(Statement<Access>),
    Managed(Box<Statement<crate::managed::ManagedRun>>),
}
impl Observation {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Census(s) => s.validate(),
            Self::Access(s) => s.validate_access(),
            Self::Managed(s) => s.validate_managed(),
        }
    }
    pub fn source(&self) -> &Source {
        match self {
            Self::Census(s) => &s.predicate.source,
            Self::Access(s) => &s.predicate.source,
            Self::Managed(s) => &s.predicate.population.source,
        }
    }
    pub fn observed_at(&self) -> &str {
        match self {
            Self::Census(s) => &s.predicate.observed_at,
            Self::Access(s) => &s.predicate.observed_at,
            Self::Managed(s) => &s.predicate.observed_at,
        }
    }
    pub fn previous(&self) -> &Option<String> {
        match self {
            Self::Census(s) => &s.predicate.previous,
            Self::Access(s) => &s.predicate.previous,
            Self::Managed(s) => &s.predicate.previous,
        }
    }
    pub fn chain_key(&self) -> (String, Source, String) {
        match self {
            Self::Census(s) => (
                s.predicate_type.clone(),
                s.predicate.source.clone(),
                s.predicate.population.clone(),
            ),
            Self::Access(s) => (
                s.predicate_type.clone(),
                s.predicate.source.clone(),
                s.predicate.principal.clone(),
            ),
            Self::Managed(s) => (
                s.predicate_type.clone(),
                s.predicate.population.source.clone(),
                s.predicate.population.name.clone(),
            ),
        }
    }
}

pub fn actions(input: &str) -> Result<Vec<String>> {
    let text = if std::path::Path::new(input).is_file() {
        std::fs::read_to_string(input)?
    } else {
        input.into()
    };
    let names: BTreeSet<String> = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    ensure!(
        !names.is_empty() && names.len() <= 100,
        "supply 1 to 100 explicit action names"
    );
    for name in &names {
        let (service, action) = name
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("action must be service:Action"))?;
        ensure!(
            !service.is_empty()
                && !action.is_empty()
                && service
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && action.bytes().all(|b| b.is_ascii_alphanumeric()),
            "action must be an explicit service:Action, without wildcards"
        );
    }
    Ok(names.into_iter().collect())
}
pub fn role_account(principal: &str) -> Result<&str> {
    let fields: Vec<_> = principal.splitn(6, ':').collect();
    ensure!(
        fields.len() == 6
            && fields[0] == "arn"
            && matches!(fields[1], "aws" | "aws-us-gov" | "aws-cn")
            && fields[2] == "iam"
            && fields[3].is_empty()
            && fields[4].len() == 12
            && fields[4].bytes().all(|b| b.is_ascii_digit())
            && fields[5].starts_with("role/")
            && fields[5].len() > 5,
        "principal must be an IAM role ARN"
    );
    Ok(fields[4])
}
pub async fn aws(
    config: &aws_config::SdkConfig,
    principal: &str,
    actions: Vec<String>,
) -> Result<Access> {
    let account = role_account(principal)?;
    let mut out = Access::new(
        "aws",
        format!("account:{account}"),
        principal.into(),
        "iam:SimulatePrincipalPolicy",
        "Policy simulation for the supplied role and explicit actions with ResourceArns=* and no context entries. No target action is executed; the supplied principal is only simulated. Authentication follows the configured credential chain. Results do not establish actual access, trust-policy permission, resource-policy access, or complete organization/session policy evaluation.",
    )?;
    out.requested_actions = actions.clone();
    out.resource_arns = vec!["*".into()];
    let client = aws_sdk_iam::Client::new(config);
    let mut marker = None;
    let mut markers = BTreeSet::new();
    let requested: BTreeSet<_> = actions.iter().map(|a| a.to_ascii_lowercase()).collect();
    let mut seen = BTreeSet::new();
    loop {
        out.api.calls += 1;
        let page = client
            .simulate_principal_policy()
            .policy_source_arn(principal)
            .set_action_names(Some(actions.clone()))
            .resource_arns("*")
            .set_marker(marker)
            .send()
            .await;
        match page {
            Ok(page) => {
                out.api.pages += 1;
                for result in page.evaluation_results() {
                    let name = result.eval_action_name();
                    if !requested.contains(&name.to_ascii_lowercase())
                        || seen.contains(&name.to_ascii_lowercase())
                    {
                        out.fail("simulation returned unexpected or duplicate action");
                        return Ok(out);
                    }
                    let decision = match result.eval_decision().as_str() {
                        "allowed" => Decision::Allowed,
                        "implicitDeny" => Decision::ImplicitDeny,
                        "explicitDeny" => Decision::ExplicitDeny,
                        _ => {
                            out.fail("simulation returned unknown decision");
                            return Ok(out);
                        }
                    };
                    seen.insert(name.to_ascii_lowercase());
                    out.checks.push(Check {
                        action: name.into(),
                        decision,
                        missing_context: result.missing_context_values().to_vec(),
                    });
                }
                if !page.is_truncated() {
                    out.complete = seen == requested;
                    if !out.complete {
                        out.fail("simulation omitted requested actions");
                    }
                    break;
                }
                marker = page.marker().filter(|s| !s.is_empty()).map(str::to_owned);
                if !marker.as_ref().is_some_and(|m| markers.insert(m.clone())) {
                    out.fail("simulation pagination marker missing or repeated");
                    break;
                }
            }
            Err(_) => {
                out.fail("simulation page unavailable; no access decision inferred from the error");
                break;
            }
        }
    }
    out.checks.sort_by(|a, b| a.action.cmp(&b.action));
    Ok(out)
}
