use super::p1_support::{Reply, cli, envelope, server};
use witness::output;

#[test]
fn census_cli_uploads_exact_members_before_envelope() {
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    let public = witness::signer::keygen(&seed).unwrap();
    let replies = vec![
        Reply::xml(
            "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/auditor</Arn><UserId>mock</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>",
        ),
        Reply::xml(
            "<ListUsersResponse xmlns=\"https://iam.amazonaws.com/doc/2010-05-08/\"><ListUsersResult><Users><member><Path>/</Path><UserName>example</UserName><UserId>mock-user</UserId><Arn>arn:aws:iam::123456789012:user/example</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate></member></Users><IsTruncated>false</IsTruncated></ListUsersResult></ListUsersResponse>",
        ),
        Reply {
            status: 403,
            body: String::new(),
            headers: String::new(),
        },
        Reply::xml(""),
        Reply::xml(""),
    ];
    let (endpoint, requests, thread) = server(replies);
    let out = temp.path().join("out");
    let result = cli(&endpoint, temp.path())
        .args(["census", "aws", "--population", "iam_users", "--signer"])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .args(["--s3", "s3://example-output/census"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    thread.join().unwrap();
    let path = envelope(&out);
    let statement = output::read(&path).unwrap().verify(&public).unwrap();
    let members =
        output::check_members(&statement, &out.join(&statement.predicate.members_ref)).unwrap();
    let requests = requests.lock().unwrap();
    let put: Vec<_> = requests.iter().filter(|r| r.starts_with("PUT ")).collect();
    assert!(put[0].contains(".members.txt"));
    assert!(put[0].ends_with(std::str::from_utf8(&members).unwrap()));
    assert!(put[1].ends_with(&std::fs::read_to_string(path).unwrap()));
    assert!(
        put.iter()
            .all(|r| r.to_lowercase().contains("if-none-match: *"))
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("retention unknown"));
}
