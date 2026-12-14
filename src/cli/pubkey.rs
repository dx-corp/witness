use anyhow::Result;
use clap::Args;

#[derive(Args)]
pub struct Pubkey {
    pub signer: String,
    #[arg(long)]
    pub pem: bool,
}

pub(super) async fn run(signer: String, pem: bool) -> Result<u8> {
    println!("{}", super::support::key(&signer).await?.public_key(pem)?);
    Ok(0)
}
