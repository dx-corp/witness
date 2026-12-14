mod support;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::Mutex,
};
use witness::{
    aws::{self, Inventory, Page},
    github,
};
fn server(
    fail: bool,
    total: usize,
    absent: bool,
    foreign: bool,
) -> (reqwest::Url, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let server_base = base.clone();
    let handle = std::thread::spawn(move || {
        let requests = if fail || foreign { 3 } else { 4 };
        for _ in 0..requests {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = vec![0; 8192];
            let count = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..count]);
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer mock-token")
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("x-github-api-version: 2022-11-28")
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("user-agent: witness/")
            );
            let org = request.starts_with("GET /orgs/example HTTP");
            let page = if request.contains("page=2 ") {
                2
            } else if request.contains("page=3 ") {
                3
            } else {
                1
            };
            let (status, body, link) = if org {
                (
                    200,
                    if absent {
                        "{}".into()
                    } else {
                        format!("{{\"public_repos\":{total},\"total_private_repos\":0}}")
                    },
                    String::new(),
                )
            } else if fail && page == 2 {
                (500, "{}".into(), String::new())
            } else {
                let link = if foreign && page == 2 {
                    "Link: <http://untrusted.invalid/repos>; rel=\"next\"\r\n".into()
                } else if page < 3 {
                    format!(
                        "Link: <{server_base}orgs/example/repos?page={}>; rel=\"next\"\r\n",
                        page + 1
                    )
                } else {
                    String::new()
                };
                (
                    200,
                    format!(
                        "[{{\"full_name\":\"Example/repo{page}\",\"archived\":{},\"private\":true,\"fork\":false}}]",
                        page == 2
                    ),
                    link,
                )
            };
            write!(stream, "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{link}\r\n{body}", body.len()).unwrap();
        }
    });
    (reqwest::Url::parse(&base).unwrap(), handle)
}
#[tokio::test]
async fn github_pages_errors_visibility_and_origin() {
    for (fail, total, absent, foreign) in [
        (false, 3, false, false),
        (true, 3, false, false),
        (false, 5, false, false),
        (false, 3, true, false),
        (false, 3, false, true),
    ] {
        let (url, thread) = server(fail, total, absent, foreign);
        let result = github::census(url, "example", "mock-token").await.unwrap();
        thread.join().unwrap();
        assert_eq!(result.predicate.complete, !fail && total == 3 && !foreign);
        if !fail && !foreign {
            assert_eq!(result.ids.len(), 3);
            assert_eq!(result.predicate.attributes["archived"], 1);
            assert_eq!(result.predicate.attributes["private"], 3);
            assert_eq!(result.predicate.api.pages, 3);
        }
        if total == 5 {
            assert_eq!(
                result.predicate.incomplete_reason.as_deref(),
                Some("token cannot see 2 repositories")
            );
        }
        if absent {
            assert_eq!(result.predicate.coverage, "unknown");
            assert!(
                result
                    .predicate
                    .incomplete_reason
                    .unwrap()
                    .contains("pagination only")
            );
        }
        if foreign {
            assert!(!result.predicate.traversal_complete);
        }
    }
}
struct Fake {
    pages: Mutex<std::collections::VecDeque<anyhow::Result<Page>>>,
}
impl Inventory for Fake {
    async fn page(&self, _: &str, _: Option<String>) -> anyhow::Result<Page> {
        self.pages.lock().unwrap().pop_front().unwrap()
    }
}
#[tokio::test]
async fn aws_pages_and_error_preserve_partial_population() {
    for population in ["iam_users", "org_accounts"] {
        for failed in [false, true] {
            let first = Page {
                ids: vec!["123456789012".into()],
                names: vec!["first".into()],
                states: vec!["active".into()],
                next: Some("next".into()),
            };
            let last = if failed {
                Err(anyhow::anyhow!("synthetic denial"))
            } else {
                Ok(Page {
                    ids: vec!["234567890123".into()],
                    names: vec!["second".into()],
                    states: vec!["suspended".into()],
                    next: None,
                })
            };
            let fake = Fake {
                pages: Mutex::new([Ok(first), last].into()),
            };
            let result = aws::collect(&fake, "123456789012", population)
                .await
                .unwrap();
            assert_eq!(result.predicate.complete, !failed);
            assert_eq!(result.ids.len(), if failed { 1 } else { 2 });
            assert_eq!(result.predicate.api.calls, 2);
            assert_eq!(result.predicate.coverage, "unknown");
        }
    }
}

#[tokio::test]
async fn aws_missing_provider_name_does_not_become_a_complete_census() {
    let fake = Fake {
        pages: Mutex::new(
            [Ok(Page {
                ids: vec!["123456789012".into()],
                names: vec![],
                states: vec!["active".into()],
                next: None,
            })]
            .into(),
        ),
    };
    let result = aws::collect(&fake, "123456789012", "org_accounts")
        .await
        .unwrap();
    assert!(result.predicate.traversal_complete);
    assert!(!result.predicate.complete);
    assert!(
        result
            .predicate
            .incomplete_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("missing its provider name"))
    );
}

#[tokio::test]
async fn synthetic_demo_transcript() {
    use witness::{
        output,
        signer::{Key, keygen},
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("demo.key");
    let public = keygen(&seed).unwrap();
    println!("1. witness keygen ed25519 --out ./demo.key\npublic key: {public}");
    let signer = Key::load(&format!("ed25519:{}", seed.display()), None)
        .await
        .unwrap();
    let (base, server) = server(false, 3, false, false);
    let census = github::census(base, "example", "mock-token").await.unwrap();
    server.join().unwrap();
    let path = output::write(census, dir.path(), &signer).await.unwrap();
    println!(
        "2. mock GitHub census using the production collector: 3 repositories, 3 pages, complete=true, coverage=known_total\n{}",
        path.file_name().unwrap().to_string_lossy()
    );
    let valid = support::witness()
        .arg("verify")
        .arg(&path)
        .args(["--public-key", &public])
        .output()
        .unwrap();
    println!(
        "3. witness verify ENVELOPE --public-key PUBLIC_KEY\n{}exit={}",
        String::from_utf8_lossy(&valid.stdout),
        valid.status.code().unwrap()
    );
    assert!(valid.status.success());
    let mut envelope = output::read(&path).unwrap();
    use base64::{Engine, engine::general_purpose::STANDARD};
    let payload = String::from_utf8(STANDARD.decode(&envelope.payload).unwrap())
        .unwrap()
        .replace("example/repo1", "example/repo4");
    // Alter a canonical payload field so the signature, not the JSON parser, rejects it.
    envelope.payload = STANDARD.encode(payload.replace("known_total", "known_totaL"));
    let tampered = dir.path().join("tampered.json");
    std::fs::write(&tampered, serde_json::to_vec(&envelope).unwrap()).unwrap();
    let failed = support::witness()
        .arg("verify")
        .arg(tampered)
        .args(["--public-key", &public])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    println!(
        "tampered payload: {}exit={}",
        String::from_utf8_lossy(&failed.stderr),
        failed.status.code().unwrap()
    );
    let population = dir.path().join("population.txt");
    std::fs::write(&population, "example/repo1\n").unwrap();
    let reconciled = support::witness()
        .args(["reconcile", "--census"])
        .arg(&path)
        .arg("--population")
        .arg(population)
        .output()
        .unwrap();
    println!(
        "4. witness reconcile --census ENVELOPE --population population.txt\n{}exit={}",
        String::from_utf8_lossy(&reconciled.stdout),
        reconciled.status.code().unwrap()
    );
    assert_eq!(reconciled.status.code(), Some(1));
}

#[tokio::test]
async fn github_rate_limit_is_bounded_and_redirects_are_not_followed() {
    for (status, wait, expected_calls, complete) in [
        (429, "0", 3, true),
        (403, "600", 2, false),
        (302, "0", 2, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base =
            reqwest::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let handle = std::thread::spawn(move || {
            for index in 0..expected_calls {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut bytes = [0; 8192];
                let count = stream.read(&mut bytes).unwrap();
                let request = String::from_utf8_lossy(&bytes[..count]);
                let (code, body) = if index == 0 {
                    (status, "{}")
                } else if request.starts_with("GET /orgs/example HTTP") {
                    (200, "{\"public_repos\":0,\"total_private_repos\":0}")
                } else {
                    (200, "[]")
                };
                write!(stream, "HTTP/1.1 {code} Response\r\nContent-Length: {}\r\nContent-Type: application/json\r\nRetry-After: {wait}\r\nLocation: https://untrusted.invalid/\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let result = github::census(base, "example", "mock-token").await.unwrap();
        handle.join().unwrap();
        assert_eq!(result.predicate.complete, complete);
        assert_eq!(result.predicate.api.calls, expected_calls);
    }
}
