use anyhow::Result;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Keygen {
    Ed25519 {
        #[arg(long)]
        out: PathBuf,
    },
}

pub(super) fn run(algorithm: Keygen) -> Result<u8> {
    match algorithm {
        Keygen::Ed25519 { out } => println!("{}", crate::signer::keygen(&out)?),
    }
    Ok(0)
}
