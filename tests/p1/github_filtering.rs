use super::p1_support::{Reply, server};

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
