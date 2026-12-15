mod access;
mod arguments;
mod census;
mod chain;
mod command;
mod keygen;
mod pubkey;
mod reconcile;
mod support;
mod verify;
mod verify_assurance;
mod verify_managed_bundle;

pub use access::Access;
pub use arguments::{PlatformTrust, Population, Write};
pub use census::Census;
pub use chain::Chain;
pub use command::{Cli, Command};
pub use keygen::Keygen;
pub use pubkey::Pubkey;
pub use reconcile::Reconcile;
pub use verify::Verify;
pub use verify_assurance::VerifyAssurance;
pub use verify_managed_bundle::VerifyManagedBundle;

use anyhow::Result;

pub async fn run(command: Command) -> Result<u8> {
    match command {
        Command::Access { source } => access::run(source).await,
        Command::Census { source } => census::run(source).await,
        Command::Keygen { algorithm } => keygen::run(algorithm),
        Command::Pubkey(args) => pubkey::run(args.signer, args.pem).await,
        Command::Verify(args) => verify::run(
            args.envelope,
            args.public_key,
            args.members,
            args.challenge,
            args.show_digests,
        ),
        Command::VerifyAssurance(args) => verify_assurance::run(
            args.sidecar,
            args.members,
            args.public_key,
            args.key_version,
            args.organization_id,
            args.workspace_id,
        ),
        Command::VerifyManagedBundle(args) => verify_managed_bundle::run(
            args.receipt,
            args.policy,
            args.public_key,
            args.challenge,
            args.source_sha256,
            args.verbose,
        ),
        Command::Reconcile(args) => reconcile::run(
            args.census,
            args.population,
            args.workpaper,
            args.public_key,
            args.platform,
            args.format,
            args.id_column,
        ),
        Command::Chain { command } => chain::run(command),
    }
}
