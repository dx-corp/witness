use super::p1_support::{Reply, server};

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
