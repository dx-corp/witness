#[tokio::main]
async fn main() -> anyhow::Result<()> {
    witness::managed::serve_runtime().await
}
