mod support;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use witness::{
    access::{Access, Observation},
    dsse::Envelope,
    output,
    signer::Key,
    statement::Statement,
};

struct Reply {
    status: u16,
    body: String,
    headers: String,
}
impl Reply {
    fn json(body: serde_json::Value) -> Self {
        Self {
            status: 200,
            body: body.to_string(),
            headers: "Content-Type: application/json\r\n".into(),
        }
    }
    fn xml(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            headers: "Content-Type: application/xml\r\n".into(),
        }
    }
}
fn server(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let requests = Arc::new(Mutex::new(vec![]));
    let capture = requests.clone();
    let thread = std::thread::spawn(move || {
        for reply in replies {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("mock request missing: {e}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut bytes = vec![];
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&buf[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&bytes[..end]);
                    let length = header
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if bytes.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            capture
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&bytes).into_owned());
            write!(
                stream,
                "HTTP/1.1 {} Mock\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.status,
                reply.headers,
                reply.body.len(),
                reply.body
            )
            .unwrap();
        }
    });
    (address, requests, thread)
}
fn simulation(action: &str, decision: &str, next: bool) -> Reply {
    Reply::xml(format!(
        "<SimulatePrincipalPolicyResponse xmlns=\"https://iam.amazonaws.com/doc/2010-05-08/\"><SimulatePrincipalPolicyResult><EvaluationResults><member><EvalActionName>{action}</EvalActionName><EvalDecision>{decision}</EvalDecision><MissingContextValues><member>aws:SourceIp</member></MissingContextValues></member></EvaluationResults><IsTruncated>{next}</IsTruncated>{}</SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>",
        if next { "<Marker>next</Marker>" } else { "" }
    ))
}
fn cli(endpoint: &str, dir: &std::path::Path) -> std::process::Command {
    let mut command = support::witness();
    command
        .env_clear()
        .env("AWS_ACCESS_KEY_ID", "mock-access")
        .env("AWS_SECRET_ACCESS_KEY", "mock-secret")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_ENDPOINT_URL", endpoint)
        .env("AWS_MAX_ATTEMPTS", "1")
        .env("AWS_CONFIG_FILE", dir.join("absent-config"))
        .env(
            "AWS_SHARED_CREDENTIALS_FILE",
            dir.join("absent-credentials"),
        );
    command
}
fn envelope(dir: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".dsse.json"))
        .unwrap()
}
#[test]
fn aws_access_and_s3_through_actual_cli() {
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    let public = witness::signer::keygen(&seed).unwrap();
    let replies = vec![
        simulation("s3:ListAllMyBuckets", "allowed", true),
        simulation("iam:ListUsers", "implicitDeny", false),
        Reply::xml(
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
        ),
        Reply::xml(""),
    ];
    let (endpoint, requests, thread) = server(replies);
    let out = temp.path().join("out");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "s3:ListAllMyBuckets,iam:ListUsers",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .args(["--s3", "s3://example-output/auditor"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    thread.join().unwrap();
    let path = envelope(&out);
    let Observation::Access(s) = output::read(&path)
        .unwrap()
        .verify_observation(&public)
        .unwrap()
    else {
        panic!("wrong predicate")
    };
    assert!(s.predicate.complete);
    assert!(
        s.predicate
            .checks
            .iter()
            .all(|c| c.missing_context == ["aws:SourceIp"])
    );
    assert!(
        s.predicate
            .limitations
            .contains("supplied principal is only simulated")
    );
    let requests = requests.lock().unwrap();
    assert!(requests[0].contains("Action=SimulatePrincipalPolicy"));
    assert!(requests[1].contains("Marker=next"));
    assert!(requests[2].starts_with("GET ") && requests[2].contains("object-lock"));
    assert!(requests[3].starts_with("PUT ") && requests[3].contains("/example-output/auditor/"));
    assert!(requests[3].to_lowercase().contains("if-none-match: *"));
    assert!(String::from_utf8_lossy(&result.stdout).contains("Object Lock default retention"));
    let verify = cli(&endpoint, temp.path())
        .arg("verify")
        .arg(&path)
        .args(["--public-key", &public])
        .output()
        .unwrap();
    assert!(verify.status.success());
    println!(
        "Synthetic CLI: access aws + explicit S3 sink exit=0; offline verify exit=0; two simulation pages; mock-only output PUT with If-None-Match=*; no live permissions exercised."
    );
}
#[test]
fn aws_page_error_is_signed_incomplete_and_sink_collision_fails() {
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    witness::signer::keygen(&seed).unwrap();
    let (endpoint, _, thread) = server(vec![
        simulation("iam:ListUsers", "explicitDeny", true),
        Reply {
            status: 403,
            body: "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>".into(),
            headers: String::new(),
        },
    ]);
    let out = temp.path().join("partial");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "iam:ListUsers,s3:ListAllMyBuckets",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    thread.join().unwrap();
    let Observation::Access(s) = output::read(&envelope(&out))
        .unwrap()
        .observation()
        .unwrap()
    else {
        panic!()
    };
    assert!(!s.predicate.complete);
    assert!(
        s.predicate
            .incomplete_reason
            .unwrap()
            .contains("no access decision inferred")
    );
    assert!(matches!(
        s.predicate.checks[0].decision,
        witness::access::Decision::ExplicitDeny
    ));
    let (endpoint, requests, thread) = server(vec![
        simulation("iam:ListUsers", "allowed", false),
        Reply {
            status: 403,
            body: String::new(),
            headers: String::new(),
        },
        Reply {
            status: 412,
            body: String::new(),
            headers: String::new(),
        },
    ]);
    let out = temp.path().join("collision");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "iam:ListUsers",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .args(["--s3", "s3://example-output/auditor"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    thread.join().unwrap();
    assert!(envelope(&out).is_file());
    assert!(
        requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .to_lowercase()
            .contains("if-none-match: *")
    );
}
#[tokio::test]
async fn github_selection_visible_counts_and_unknown_reads() {
    use serde_json::json;
    let replies = vec![
        Reply::json(
            json!({"total_count":2,"installations":[{"id":1,"app_slug":"example-app","repository_selection":"selected"},{"id":2,"app_slug":"second-app","repository_selection":"all"}]}),
        ),
        Reply::json(json!({"total_count":2,"repositories":[{"id":10},{"id":11}]})),
        Reply {
            status: 403,
            body: String::new(),
            headers: String::new(),
        },
    ];
    let (base, requests, thread) = server(replies);
    let rows = witness::github::access(
        format!("{base}/").parse().unwrap(),
        "example",
        "mock-token",
        None,
    )
    .await
    .unwrap();
    thread.join().unwrap();
    assert!(rows[0].complete);
    assert_eq!(
        rows[0]
            .github_installation
            .as_ref()
            .unwrap()
            .repositories_visible,
        Some(2)
    );
    assert_eq!(
        rows[0]
            .github_installation
            .as_ref()
            .unwrap()
            .repository_selection,
        "selected"
    );
    assert!(!rows[1].complete);
    assert_eq!(
        rows[1]
            .github_installation
            .as_ref()
            .unwrap()
            .repositories_visible,
        None
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.starts_with("GET "))
    );
    let (base, _, thread) = server(vec![Reply::json(
        json!({"installations":[{"id":1,"app_slug":"example-app","repository_selection":"all"}]}),
    )]);
    let rows = witness::github::access(
        format!("{base}/").parse().unwrap(),
        "example",
        "mock-token",
        Some("not-visible"),
    )
    .await
    .unwrap();
    thread.join().unwrap();
    assert!(!rows[0].complete);
}
#[tokio::test]
async fn github_access_rejects_foreign_pagination_without_sending_token() {
    let foreign = TcpListener::bind("127.0.0.1:0").unwrap();
    foreign.set_nonblocking(true).unwrap();
    let mut reply = Reply::json(serde_json::json!({"installations":[]}));
    reply.headers.push_str(&format!(
        "Link: <http://{}/steal>; rel=\"next\"\r\n",
        foreign.local_addr().unwrap()
    ));
    let (base, _, thread) = server(vec![reply]);
    let reports = witness::github::access(
        format!("{base}/").parse().unwrap(),
        "example",
        "mock-token",
        None,
    )
    .await
    .unwrap();
    thread.join().unwrap();
    assert!(!reports[0].complete);
    assert_eq!(
        foreign.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
#[tokio::test]
async fn access_signatures_chains_and_destination_validation() {
    let temp = tempfile::tempdir().unwrap();
    let key = Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[9; 32]));
    let mut data = Access::new(
        "aws",
        "account:123456789012".into(),
        "arn:aws:iam::123456789012:role/auditor".into(),
        "mock",
        "simulation only",
    )
    .unwrap();
    data.observed_at = "2026-01-01T00:00:00Z".into();
    let first = output::write_access(data.clone(), temp.path(), &key)
        .await
        .unwrap();
    data.observed_at = "2026-01-02T00:00:00Z".into();
    let second = output::write_access(data, temp.path(), &key).await.unwrap();
    witness::chain::verify(temp.path(), None).unwrap();
    let public = key.public_key(false).unwrap();
    output::read(&second)
        .unwrap()
        .verify_observation(&public)
        .unwrap();
    std::fs::remove_file(first).unwrap();
    assert!(witness::chain::verify(temp.path(), None).is_err());
    let mut envelope = output::read(&second).unwrap();
    envelope.payload_type.push('x');
    assert!(envelope.verify_observation(&public).is_err());
    for bad in [
        "https://example/a",
        "s3://example-output",
        "s3://example-output/../a",
        "s3://example-output/a?token=x",
        "s3://example-output/a//b",
        "s3://user@example-output/a",
        "s3://example-zone--x-s3/a",
        "s3://example-zone--xa-s3/a",
    ] {
        assert!(witness::sink::Destination::parse(bad).is_err());
    }
    for bad in ["s3:*", "*", "iam:ListUsers,invalid"] {
        assert!(witness::access::actions(bad).is_err());
    }
    assert!(witness::access::role_account("arn:aws:sts::123456789012:assumed-role/a/b").is_err());
    let env = Envelope::sign(
        &Statement::access(
            Access::new(
                "github",
                "org:example".into(),
                "github:installation/1".into(),
                "mock",
                "metadata only",
            )
            .unwrap(),
        ),
        &key,
    )
    .await
    .unwrap();
    assert!(env.statement().is_err());
}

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

#[tokio::test]
async fn github_access_follows_pages_and_filters_app_without_probing_others() {
    use serde_json::json;
    // Relative pagination links retain the original authenticated origin.
    let mut first = Reply::json(
        json!({"total_count":2,"installations":[{"id":1,"app_slug":"other","repository_selection":"all"}]}),
    );
    first
        .headers
        .push_str("Link: </orgs/example/installations?page=2>; rel=\"next\"\r\n");
    let second = Reply::json(
        json!({"total_count":2,"installations":[{"id":2,"app_slug":"wanted","repository_selection":"selected"}]}),
    );
    let mut repos = Reply::json(json!({"total_count":2,"repositories":[{"id":1}]}));
    repos
        .headers
        .push_str("Link: </user/installations/2/repositories?page=2>; rel=\"next\"\r\n");
    let (base, requests, thread) = server(vec![
        first,
        second,
        repos,
        Reply::json(json!({"total_count":2,"repositories":[{"id":2}]})),
    ]);
    let reports = witness::github::access(
        format!("{base}/").parse().unwrap(),
        "example",
        "mock-token",
        Some("wanted"),
    )
    .await
    .unwrap();
    thread.join().unwrap();
    assert!(
        reports
            .iter()
            .all(|r| r.complete && r.principal == "github:installation/2")
    );
    assert_eq!(
        reports[0]
            .github_installation
            .as_ref()
            .unwrap()
            .repositories_visible,
        Some(2)
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| !r.contains("/installations/1/repositories"))
    );
}

#[test]
fn simulation_case_alias_cannot_hide_an_omitted_action() {
    assert!(
        witness::access::actions("s3:GetObject,ec2:DescribeInstances,route53:ListHostedZones")
            .is_ok()
    );
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    witness::signer::keygen(&seed).unwrap();
    let (endpoint, _, thread) = server(vec![
        simulation("s3:GetObject", "allowed", true),
        simulation("s3:getobject", "allowed", false),
    ]);
    let out = temp.path().join("out");
    let result = cli(&endpoint, temp.path())
        .args([
            "access",
            "aws",
            "--principal",
            "arn:aws:iam::123456789012:role/auditor",
            "--actions",
            "s3:GetObject,s3:PutObject",
            "--signer",
        ])
        .arg(format!("ed25519:{}", seed.display()))
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    thread.join().unwrap();
    let Observation::Access(s) = output::read(&envelope(&out))
        .unwrap()
        .observation()
        .unwrap()
    else {
        panic!()
    };
    assert!(!s.predicate.complete);
    assert!(s.predicate.incomplete_reason.unwrap().contains("duplicate"));
}
