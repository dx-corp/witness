/// The only test process boundary: Cargo's own Witness binary, never a shell or caller-selected executable.
#[allow(
    clippy::disallowed_methods,
    reason = "CLI integration tests execute only the Cargo-built witness binary"
)]
pub fn witness() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_witness"))
}
