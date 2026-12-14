use super::p1_support::{Reply, server};
use std::net::TcpListener;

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
