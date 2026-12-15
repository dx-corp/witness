use clap::Parser;
use std::process::ExitCode;
use witness::cli::{Cli, Command, run};

#[tokio::main]
async fn main() -> ExitCode {
    let command = Cli::parse().command;
    let input_error = matches!(
        command,
        Command::Reconcile(_) | Command::VerifyManagedBundle(_)
    );
    match run(command).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{}", error.to_string().replace(['\n', '\r'], " "));
            ExitCode::from(if input_error { 2 } else { 1 })
        }
    }
}
