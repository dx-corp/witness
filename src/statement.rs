use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub const NAMESPACE: &str = "https://witness.dev";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    pub kind: String,
    pub scope: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub version: String,
    pub source_tree: Option<String>,
}
impl Default for Tool {
    fn default() -> Self {
        Self {
            name: "witness".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            source_tree: None,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Api {
    pub calls: usize,
    pub pages: usize,
    pub endpoint: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Census {
    pub source: Source,
    pub population: String,
    pub observed_at: String,
    /// Optional auditor request nonce. Omitted for existing historical censuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// Traversal finished and no known visibility shortfall. Not proof of global coverage.
    pub complete: bool,
    pub incomplete_reason: Option<String>,
    pub traversal_complete: bool,
    /// known_total, unknown, or shortfall; separate from successful pagination.
    pub coverage: String,
    pub count: usize,
    pub members_digest: String,
    pub members_ref: String,
    pub attributes: BTreeMap<String, usize>,
    pub api: Api,
    pub previous: Option<String>,
    pub tool: Tool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Statement<P = Census> {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<Subject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: P,
}
/// A public, unpredictable 32-byte code from the auditor's original request.
pub(crate) fn parse_challenge(value: &str) -> Result<String, &'static str> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(value.to_string())
    } else {
        Err("use the 64 lowercase hexadecimal characters from the original audit request")
    }
}

impl Statement {
    pub(crate) fn check_challenge(
        &self,
        expected: Option<&str>,
    ) -> anyhow::Result<Option<&'static str>> {
        if let Some(code) = expected {
            anyhow::ensure!(
                self.predicate.challenge.as_deref() == Some(code),
                "signed census does not match the original request code"
            );
            Ok(Some(
                "Signed request code matches. This does not establish when the source was read.",
            ))
        } else {
            Ok(self.predicate.challenge.as_ref().map(
                |_| "Signed request code unchecked. Supply --challenge from the original request.",
            ))
        }
    }

    pub fn new(predicate: Census) -> Self {
        Self {
            statement_type: STATEMENT_TYPE.into(),
            predicate_type: format!("{NAMESPACE}/census/v1"),
            subject: vec![Subject {
                name: format!(
                    "{}:{}/{}",
                    predicate.source.kind,
                    predicate.source.scope.replace(':', "/"),
                    predicate.population
                ),
                digest: BTreeMap::from([("sha256".into(), predicate.members_digest.clone())]),
            }],
            predicate,
        }
    }
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.statement_type == STATEMENT_TYPE
                && self.predicate_type == format!("{NAMESPACE}/census/v1"),
            "unsupported statement or predicate type"
        );
        anyhow::ensure!(
            self.subject.len() == 1
                && self.subject[0].digest.get("sha256") == Some(&self.predicate.members_digest),
            "subject and predicate digests disagree"
        );
        anyhow::ensure!(
            !self.predicate.complete || self.predicate.traversal_complete,
            "complete census has incomplete traversal"
        );
        if let Some(code) = &self.predicate.challenge {
            anyhow::ensure!(
                self.predicate.source.kind == "github"
                    && self.predicate.population == "repositories"
                    && parse_challenge(code).is_ok(),
                "invalid signed GitHub request code"
            );
        }
        Ok(())
    }
}
pub struct Collected {
    pub predicate: Census,
    pub ids: Vec<String>,
    pub names: BTreeMap<String, String>,
    pub states: BTreeMap<String, String>,
}
impl Collected {
    pub fn new(
        kind: &str,
        scope: String,
        population: &str,
        endpoint: &str,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            ids: vec![],
            names: BTreeMap::new(),
            states: BTreeMap::new(),
            predicate: Census {
                challenge: None,
                source: Source {
                    kind: kind.into(),
                    scope,
                },
                population: population.into(),
                observed_at: time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)?,
                complete: false,
                traversal_complete: false,
                coverage: "unknown".into(),
                incomplete_reason: None,
                count: 0,
                members_digest: String::new(),
                members_ref: String::new(),
                attributes: BTreeMap::new(),
                api: Api {
                    endpoint: endpoint.into(),
                    ..Api::default()
                },
                previous: None,
                tool: Tool::default(),
            },
        })
    }
    pub fn fail(&mut self, reason: impl Into<String>) {
        self.predicate.complete = false;
        self.predicate.incomplete_reason = Some(reason.into());
    }
}
