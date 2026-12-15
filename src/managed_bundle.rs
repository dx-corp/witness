use crate::{output::read_limited, signer};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Number, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fmt::Write as _,
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_RECEIPT_BYTES: usize = 32 * 1024 * 1024;
const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_PUBLIC_KEY_BYTES: usize = 4096;
const MAX_SIDECAR_BYTES: usize = 64 * 1024;
const PROCEDURE: &str = "aws.organizations.accounts/v1";
const TEST_ID: &str = "all_accounts_active";
const SIDECAR_SUFFIX: &str = ".s3.json";
const NOT_PROVEN: &str = "The signature alone proves only that a holder of Sign on this key produced the body. The key lets any version of this function sign, so the signature does not prove which code version ran, that the collection happened at the signed time, that AWS returned what the body reports, or that CloudTrail was recording.";

pub struct Verified {
    pub report: String,
    pub passed: bool,
}

struct StoredCopy {
    bucket: String,
    key: String,
    version_id: String,
}

pub fn parse_sha256(value: &str) -> Result<String, &'static str> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(value.to_owned())
    } else {
        Err("expected a lowercase SHA-256 digest")
    }
}

pub fn verify(
    receipt_path: &Path,
    policy_path: &Path,
    public_key_path: &Path,
    challenge: &str,
    source_sha256: &str,
    verbose: bool,
) -> Result<Verified> {
    let receipt_bytes = read_limited(receipt_path, MAX_RECEIPT_BYTES)?;
    let receipt = parse_unique_json(&receipt_bytes)?;
    let receipt = receipt
        .as_object()
        .context("managed receipt must be a JSON object")?;
    ensure!(
        receipt.contains_key("body") && receipt.contains_key("signature"),
        "receipt must contain body and signature"
    );
    let body = receipt.get("body").context("missing signed body")?;
    ensure!(body.is_object(), "signed body must be a JSON object");
    let signature = receipt
        .get("signature")
        .and_then(Value::as_str)
        .context("receipt signature must be a base64 string")?;
    let signature = STANDARD
        .decode(signature)
        .context("receipt signature is not valid base64")?;
    let body_bytes = python_json_encode(body)?;
    let public_key = read_limited(public_key_path, MAX_PUBLIC_KEY_BYTES)?;
    signer::verify_p256(&public_key, &body_bytes, &signature).context("invalid signature")?;

    let policy_bytes = read_limited(policy_path, MAX_POLICY_BYTES)?;
    let policy = parse_unique_json(&policy_bytes)?;
    let policy = policy.as_object().context("policy must be a JSON object")?;
    let account = required_text_in(policy, "account")?;
    for field in ["account", "function", "key"] {
        ensure!(
            required_text(body, field)? == required_text_in(policy, field)?,
            "unexpected {field}"
        );
    }
    ensure!(
        required_text(body, "invoked_function_arn")? == required_text(body, "function")?
            && required_text(body, "aws_request_id")? == required_text(body, "request")?,
        "invocation fields differ"
    );

    let source = required_text(body, "source")?;
    parse_sha256(source).map_err(anyhow::Error::msg)?;
    parse_sha256(source_sha256).map_err(anyhow::Error::msg)?;
    ensure!(
        source == source_sha256,
        "collector source digest does not match the pin"
    );
    ensure!(
        required_text(body, "procedure")? == PROCEDURE,
        "unreviewed procedure"
    );
    let organization_id = required_text_in(policy, "organization_id")?;
    let signed_organization = body
        .get("organization")
        .and_then(Value::as_object)
        .context("signed body has no organization object")?;
    ensure!(
        signed_organization.get("id").and_then(Value::as_str) == Some(organization_id),
        "unexpected organization"
    );

    let slots = policy
        .get("slots")
        .and_then(Value::as_array)
        .context("policy slots must be an array")?;
    ensure!(!slots.is_empty(), "empty or repeated challenges");
    let mut nonces = BTreeSet::new();
    for slot in slots {
        let nonce = required_text(slot, "nonce")?;
        validate_challenge(nonce)?;
        ensure!(nonces.insert(nonce), "empty or repeated challenges");
    }
    validate_challenge(challenge)?;
    let slot = slots
        .iter()
        .find(|slot| required_text(slot, "nonce").is_ok_and(|nonce| nonce == challenge))
        .context("challenge is not scheduled in policy")?;
    ensure!(
        required_text(body, "nonce")? == challenge,
        "challenge mismatch"
    );
    let slot_procedure = slot
        .get("procedure")
        .map(|value| value.as_str().context("policy procedure must be a string"))
        .transpose()?
        .unwrap_or("default_group");
    ensure!(
        slot_procedure == "organizations_accounts",
        "unreviewed procedure"
    );

    let from = parse_time(required_text(slot, "from")?, "policy window start")?;
    let start_text = required_text(body, "start")?;
    let start = parse_time(start_text, "receipt start")?;
    let end_text = required_text(body, "end")?;
    let end = parse_time(end_text, "receipt end")?;
    let until = parse_time(required_text(slot, "until")?, "policy window end")?;
    ensure!(
        from <= start && start <= end && end <= until,
        "outside expected window"
    );

    let body = body
        .as_object()
        .context("signed body must be a JSON object")?;
    let pages = body
        .get("pages")
        .and_then(Value::as_array)
        .context("signed body pages must be an array")?;
    let census = body
        .get("census")
        .and_then(Value::as_object)
        .context("signed body has no census object")?;
    let complete = census
        .get("complete")
        .and_then(Value::as_bool)
        .context("census complete must be a boolean")?;
    let members = census
        .get("members")
        .and_then(Value::as_array)
        .context("census members must be an array")?;
    let input_gaps = string_array(body.get("gaps").context("signed body has no gaps")?, "gaps")?;
    let mut enumeration_gaps = Vec::with_capacity(input_gaps.len());
    let mut known_enumeration_gaps = BTreeSet::new();
    for gap in input_gaps {
        push_gap(&mut enumeration_gaps, &mut known_enumeration_gaps, gap);
    }
    let mut reconciliation_gaps = Vec::new();

    let mut page_members = Vec::new();
    let mut page_reports = Vec::with_capacity(pages.len());
    for (index, page) in pages.iter().enumerate() {
        let page = page
            .as_object()
            .with_context(|| format!("page {} must be an object", index + 1))?;
        let request = required_text_in(page, "request")?;
        let response_body_sha256 = required_text_in(page, "response_body_sha256")?;
        parse_sha256(response_body_sha256).map_err(anyhow::Error::msg)?;
        let accounts = page
            .get("accounts")
            .and_then(Value::as_array)
            .context("page accounts must be an array")?;
        let next_token = page
            .get("next_token")
            .and_then(Value::as_bool)
            .context("page next_token must be a boolean")?;
        page_members.extend(accounts.iter().cloned());
        page_reports.push((
            request.to_owned(),
            response_body_sha256.to_owned(),
            accounts.len(),
            next_token,
        ));
    }
    if page_members != *members {
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            "page members differ from the census".to_owned(),
        );
    }

    let mut ids = Vec::with_capacity(members.len());
    let mut names = BTreeMap::new();
    let mut failing = Vec::new();
    let mut failing_labels = BTreeSet::new();
    for member in members {
        let id = required_text(member, "id")?;
        let name = required_text(member, "name")?;
        let status = required_text(member, "status")?;
        ids.push(id.to_owned());
        names.insert(id.to_owned(), name.to_owned());
        if status != "ACTIVE" {
            failing.push(member.clone());
            failing_labels.insert(format!("{name} {id} {status}"));
        }
    }
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            "duplicate account in the census".to_owned(),
        );
    }

    let terminal = !pages.is_empty()
        && !page_reports.last().is_some_and(|page| page.3)
        && page_reports[..page_reports.len().saturating_sub(1)]
            .iter()
            .all(|page| page.3);
    if !complete {
        let detail = census
            .get("error")
            .map(|value| value.as_str().context("census error must be a string"))
            .transpose()?
            .unwrap_or("no terminal page");
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            format!("census incomplete: {detail}"),
        );
    } else if !terminal || census.contains_key("error") {
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            "census marked complete without reaching the terminal page".to_owned(),
        );
    }

    let organization = body
        .get("organization")
        .and_then(Value::as_object)
        .context("signed body has no organization object")?;
    let organization_id = required_text_in(organization, "id")?;
    let management_account = display_optional(
        organization
            .get("management_account")
            .context("organization has no management_account field")?,
        "organization management account",
    )?;
    let caller_role = required_text_in(organization, "caller_role")?;
    if !matches!(caller_role, "management" | "delegated_administrator") {
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            "caller is not the organization management account or a delegated administrator"
                .to_owned(),
        );
    }
    if complete && members.is_empty() {
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            "census is empty".to_owned(),
        );
    }

    let scope = slot.get("scope").and_then(Value::as_array);
    let has_scope = scope.is_some_and(|scope| !scope.is_empty());
    if !has_scope {
        reconciliation_gaps.push("no independent inventory supplied".to_owned());
    } else {
        let scope = scope
            .unwrap()
            .iter()
            .map(|id| {
                id.as_str()
                    .map(str::to_owned)
                    .context("organization scope account IDs must be strings")
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let census_ids: BTreeSet<_> = ids.iter().cloned().collect();
        for id in census_ids.difference(&scope) {
            let name = names.get(id).context("census account has no name")?;
            reconciliation_gaps.push(format!(
                "in census, not in independent inventory: {name} {id}"
            ));
        }
        for id in scope.difference(&census_ids) {
            reconciliation_gaps.push(format!("in independent inventory, not in census: {id}"));
        }
    }

    let test = body
        .get("test")
        .and_then(Value::as_object)
        .context("signed body has no test object")?;
    let test_id = required_text_in(test, "id")?;
    ensure!(test_id == TEST_ID, "unreviewed test");
    let test_result = required_text_in(test, "result")?;
    let signed_failing = test
        .get("failing")
        .and_then(Value::as_array)
        .context("test failing must be an array")?;
    if signed_failing != &failing {
        push_gap(
            &mut enumeration_gaps,
            &mut known_enumeration_gaps,
            "signed failing list differs from the census".to_owned(),
        );
    }
    let mut gaps = enumeration_gaps.clone();
    gaps.extend(reconciliation_gaps.iter().cloned());
    let mut status = if !gaps.is_empty() {
        "INCOMPLETE"
    } else if failing.is_empty() {
        "PASS"
    } else {
        "FAIL"
    };
    if test_result != status && gaps.is_empty() {
        enumeration_gaps.push(format!(
            "signed result {test_result} differs from recomputed {status}"
        ));
        gaps = enumeration_gaps.clone();
        status = "INCOMPLETE";
    }
    let enumeration_complete = enumeration_gaps.is_empty();
    let reconciliation_state = if !has_scope {
        "UNRECONCILED"
    } else if reconciliation_gaps.is_empty() {
        "VERIFIED"
    } else {
        "DIFFERS"
    };
    let control_state = if !enumeration_complete {
        "NOT_EVALUATED"
    } else if failing.is_empty() {
        "PASS"
    } else {
        "FAIL"
    };
    let population_assurance_state =
        if enumeration_complete && has_scope && reconciliation_gaps.is_empty() {
            "ESTABLISHED"
        } else {
            "NOT_ESTABLISHED"
        };

    let (stored, mut external_gaps) = stored_copy(receipt_path, challenge, body)?;
    external_gaps.extend(trail_gaps(policy, slot)?);
    if !external_gaps.is_empty() {
        gaps.extend(external_gaps);
        status = "INCOMPLETE";
    }
    let log_integrity = log_integrity(policy, body)?;

    let mut report = String::new();
    writeln!(
        report,
        "SIGNATURE VALID {PROCEDURE} {start_text} {end_text}"
    )?;
    if verbose {
        writeln!(report, "COLLECTOR SOURCE SHA-256 {source}")?;
        writeln!(
            report,
            "REQUEST {} NONCE {challenge}",
            required_text_in(body, "request")?
        )?;
    }
    writeln!(report, "NOT PROVEN BY SIGNATURE {NOT_PROVEN}")?;
    writeln!(
        report,
        "Page response body hashes are signature-bound; raw AWS responses are not retained because they can contain account email addresses, so hashes cannot be recomputed offline."
    )?;
    writeln!(
        report,
        "TEST {test_id} {status} - {} accounts, {} not ACTIVE, census {}",
        members.len(),
        failing.len(),
        if complete { "complete" } else { "INCOMPLETE" },
    )?;
    writeln!(
        report,
        "ORGANIZATION {organization_id} management {management_account} caller {account} {caller_role}"
    )?;
    writeln!(
        report,
        "STATES enumeration={} reconciliation={} control={control_state} population_assurance={population_assurance_state}",
        if enumeration_complete {
            "COMPLETE"
        } else {
            "INCOMPLETE"
        },
        reconciliation_state
    )?;
    writeln!(report, "{log_integrity}")?;
    writeln!(
        report,
        "CORROBORATE CloudTrail Invoke data event and function-change history through {end_text}; verify independently."
    )?;
    for gap in &gaps {
        writeln!(report, "GAP {gap}")?;
    }

    let mut rows = members.iter().collect::<Vec<_>>();
    rows.sort_by_key(|member| {
        required_text(member, "name")
            .unwrap_or_default()
            .to_lowercase()
    });
    for member in rows {
        let row = account_label(member)?;
        let kind = if failing_labels.contains(&row) {
            "EXCEPTION"
        } else {
            "ACCOUNT"
        };
        writeln!(report, "{kind} {row}")?;
    }
    if verbose {
        writeln!(
            report,
            "CORROBORATE Invoke data event with requestID {} on {}",
            required_text_in(body, "aws_request_id")?,
            required_text_in(body, "invoked_function_arn")?
        )?;
        for (index, (request, response_sha256, count, next_token)) in
            page_reports.iter().enumerate()
        {
            writeln!(
                report,
                "PAGE {} request {request} response_body_sha256 {response_sha256} {count} accounts {}",
                index + 1,
                if *next_token {
                    "next_token"
                } else {
                    "terminal"
                }
            )?;
        }
        if let Some(stored) = stored {
            writeln!(
                report,
                "RETAINED s3://{}/{} version {}; verify it is the only version with no delete markers.",
                stored.bucket, stored.key, stored.version_id
            )?;
        }
    } else if stored.is_some() {
        writeln!(
            report,
            "RETAINED S3 receipt version recorded; verify it is the only version with no delete markers."
        )?;
    }

    Ok(Verified {
        report,
        passed: status == "PASS",
    })
}

fn validate_challenge(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid challenge"
    );
    Ok(())
}

fn parse_time(value: &str, name: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).with_context(|| format!("invalid {name}"))
}

fn push_gap(gaps: &mut Vec<String>, known: &mut BTreeSet<String>, gap: String) {
    if known.insert(gap.clone()) {
        gaps.push(gap);
    }
}

fn trail_gaps(policy: &Map<String, Value>, slot: &Value) -> Result<Vec<String>> {
    let Some(since) = policy
        .get("trail_logging_since")
        .filter(|value| !value.is_null())
    else {
        return Ok(vec!["CloudTrail start not checked".to_owned()]);
    };
    let since = since
        .as_str()
        .context("trail_logging_since must be a string")?;
    let started = parse_time(since, "CloudTrail logging start")?;
    let opened_text = required_text(slot, "from")?;
    let opened = parse_time(opened_text, "policy window start")?;
    if started >= opened {
        return Ok(vec![format!(
            "CloudTrail logging began {since}, not before the window opened {opened_text}"
        )]);
    }
    Ok(Vec::new())
}

fn log_integrity(policy: &Map<String, Value>, body: &Map<String, Value>) -> Result<String> {
    if let Some(record) = policy.get("log_validation").and_then(Value::as_object)
        && record.get("result").and_then(Value::as_str) == Some("valid")
        && let Some(through) = record.get("through").filter(|value| !value.is_null())
    {
        let through = through
            .as_str()
            .context("log_validation.through must be a string")?;
        if !through.is_empty()
            && parse_time(through, "log validation time")?
                >= parse_time(required_text_in(body, "end")?, "receipt end")?
        {
            return Ok(format!(
                "log integrity: validate-logs recorded valid through {through} (auditor-supplied; not rerun by this tool)"
            ));
        }
    }
    Ok("log integrity: pending until digest delivered".to_owned())
}

fn stored_copy(
    receipt_path: &Path,
    challenge: &str,
    body: &Map<String, Value>,
) -> Result<(Option<StoredCopy>, Vec<String>)> {
    let Some(output) = body.get("output") else {
        return Ok((None, Vec::new()));
    };
    let output = output
        .as_str()
        .context("receipt output must be an S3 URI")?;
    let sidecar_path = receipt_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{challenge}{SIDECAR_SUFFIX}"));
    if !sidecar_path.exists() {
        return Ok((
            None,
            vec!["receipt bucket object version not recorded".to_owned()],
        ));
    }
    let sidecar_bytes = read_limited(&sidecar_path, MAX_SIDECAR_BYTES)?;
    let sidecar = parse_unique_json(&sidecar_bytes)?;
    let sidecar = sidecar
        .as_object()
        .context("receipt storage sidecar must be a JSON object")?;
    let keys: BTreeSet<_> = sidecar.keys().map(String::as_str).collect();
    ensure!(
        keys == BTreeSet::from(["bucket", "key", "version_id"]),
        "sidecar differs from the signed output location"
    );
    let bucket = required_text_in(sidecar, "bucket")?;
    let key = required_text_in(sidecar, "key")?;
    let version_id = required_text_in(sidecar, "version_id")?;
    ensure!(
        format!("s3://{bucket}/{key}") == output,
        "sidecar differs from the signed output location"
    );
    Ok((
        Some(StoredCopy {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            version_id: version_id.to_owned(),
        }),
        Vec::new(),
    ))
}

fn string_array(value: &Value, name: &str) -> Result<Vec<String>> {
    value
        .as_array()
        .with_context(|| format!("{name} must be an array"))?
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("{name} entries must be strings"))
        })
        .collect()
}

fn display_optional(value: &Value, name: &str) -> Result<String> {
    match value {
        Value::Null => Ok("None".to_owned()),
        Value::String(value) => Ok(value.clone()),
        _ => anyhow::bail!("{name} must be a string or null"),
    }
}

fn account_label(value: &Value) -> Result<String> {
    Ok(format!(
        "{} {} {}",
        required_text(value, "name")?,
        required_text(value, "id")?,
        required_text(value, "status")?
    ))
}

fn required_text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    let object = value
        .as_object()
        .with_context(|| format!("object must contain {name}"))?;
    required_text_in(object, name)
}

fn required_text_in<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    let value = object
        .get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string field {name}"))?;
    ensure!(!value.is_empty(), "field {name} must not be empty");
    Ok(value)
}

fn python_json_encode(value: &Value) -> Result<Vec<u8>> {
    let mut output = String::new();
    write_python_value(&mut output, value)?;
    Ok(output.into_bytes())
}

fn write_python_value(output: &mut String, value: &Value) -> Result<()> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        Value::Number(value) => {
            ensure!(
                value.is_i64() || value.is_u64(),
                "managed receipt numbers must be integers"
            );
            output.push_str(&value.to_string());
        }
        Value::String(value) => write_python_string(output, value),
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_python_value(output, value)?;
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            for (index, (key, value)) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_python_string(output, key);
                output.push(':');
                write_python_value(output, value)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

fn write_python_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(output, "\\u{:04x}", c as u32);
            }
            c if !c.is_ascii() => {
                let code = c as u32;
                if code <= 0xffff {
                    let _ = write!(output, "\\u{code:04x}");
                } else {
                    let code = code - 0x1_0000;
                    let high = 0xd800 + (code >> 10);
                    let low = 0xdc00 + (code & 0x3ff);
                    let _ = write!(output, "\\u{high:04x}\\u{low:04x}");
                }
            }
            c => output.push(c),
        }
    }
    output.push('"');
}

fn parse_unique_json(bytes: &[u8]) -> Result<Value> {
    let UniqueValue(value) = serde_json::from_slice(bytes)?;
    Ok(value)
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object fields")
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(UniqueValue)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(UniqueValue(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some((key, UniqueValue(value))) = map.next_entry()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate JSON field {key}")));
            }
            values.insert(key, value);
        }
        Ok(UniqueValue(Value::Object(values)))
    }
}

#[cfg(test)]
mod tests {
    use super::python_json_encode;
    use serde_json::json;

    #[test]
    fn canonical_encoding_matches_python_ascii_escaping_and_key_order() {
        let value = json!({"é": "😀", "a": [1, true, null]});
        assert_eq!(
            python_json_encode(&value).unwrap(),
            br#"{"a":[1,true,null],"\u00e9":"\ud83d\ude00"}"#
        );
    }
}
