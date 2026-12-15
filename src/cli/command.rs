use super::{
    Access, Census, Chain, Keygen, Pubkey, Reconcile, Verify, VerifyAssurance, VerifyManagedBundle,
};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "Read-only signed censuses and offline proof checks")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    Access {
        #[command(subcommand)]
        source: Access,
    },
    Census {
        #[command(subcommand)]
        source: Census,
    },
    Keygen {
        #[command(subcommand)]
        algorithm: Keygen,
    },
    Pubkey(Pubkey),
    Verify(Verify),
    VerifyAssurance(VerifyAssurance),
    VerifyManagedBundle(VerifyManagedBundle),
    /// Compare a raw population, or verify and replay a control workpaper offline.
    Reconcile(Reconcile),
    Chain {
        #[command(subcommand)]
        command: Chain,
    },
}
