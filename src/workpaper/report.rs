use crate::reconcile::Comparison;
use anyhow::Result;
use std::fmt::Write;

pub(super) struct Inputs<'a> {
    pub(super) audit_id: &'a str,
    pub(super) control_id: &'a str,
    pub(super) test_id: &'a str,
    pub(super) organization: &'a str,
    pub(super) observed: &'a str,
    pub(super) cutoff: &'a str,
    pub(super) fingerprint: &'a str,
    pub(super) file_hash: &'a str,
    pub(super) members_hash: &'a str,
    pub(super) list_hash: &'a str,
    pub(super) comparison: &'a Comparison,
    pub(super) status: &'a str,
    pub(super) finished: &'a str,
    pub(super) platform: &'a str,
    pub(super) request: Option<&'a str>,
    pub(super) record_authenticated: bool,
    pub(super) complete: bool,
}

pub(super) fn build(input: Inputs<'_>) -> Result<String> {
    let Inputs {
        audit_id,
        control_id,
        test_id,
        organization,
        observed,
        cutoff,
        fingerprint,
        file_hash,
        members_hash,
        list_hash,
        comparison,
        status,
        finished,
        platform,
        request,
        record_authenticated,
        complete,
    } = input;
    let mut summary = format!(
        "Audit {audit_id} · Control {control_id} · Test {test_id}\n\
         Census signature and members verified with the supplied key.\n\
         Workpaper checksums match. Repository comparison reproduced.\n\
         {} in Witness, {} in the test, {} matched\n\
         Listing finished {finished} · {status}\n",
        comparison.witnessed, comparison.population, comparison.matched
    );
    summary.push_str(platform);
    if let Some(status) = request {
        writeln!(summary, "{status}")?;
    }
    if record_authenticated {
        summary.push_str("Both signed records match the separately supplied fingerprints.\n");
    }
    if !complete {
        summary.push_str("The signer marked the census incomplete.\n");
    }
    if comparison.missing.is_empty() && comparison.extra.is_empty() {
        summary.push_str("Repository names match.\n");
    }
    for (label, names) in [
        ("Only in Witness", &comparison.missing),
        ("Only in the test", &comparison.extra),
    ] {
        if !names.is_empty() {
            writeln!(summary, "\n{label}")?;
            for name in names {
                writeln!(summary, "{name}")?;
            }
        }
    }
    write!(
        summary,
        "\n\
         GitHub organization {organization} · Reported observation {observed}\n\
         Test records as of {cutoff}\n\
         The company attests to the source and time. GitHub did not sign these observations.\n\
         Workpaper checksums do not authenticate the audit or prove full coverage.\n\n\
         Public key SHA-256 (SPKI) {fingerprint}\n\
         Signed file SHA-256 {file_hash}\n\
         Members SHA-256 {members_hash}\n\
         Test repositories SHA-256 {list_hash}"
    )?;
    Ok(summary)
}
