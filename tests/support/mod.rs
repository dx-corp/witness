fn witness_bin() -> std::path::PathBuf {
    // Instrumented builds can omit Cargo's compile-time path. Resolve the
    // sibling in the same profile, without trusting PATH or a runtime override.
    option_env!("CARGO_BIN_EXE_witness")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let test = std::env::current_exe().expect("Witness test executable");
            let profile = test
                .parent()
                .filter(|dir| dir.ends_with("deps"))
                .and_then(std::path::Path::parent)
                .expect("integration test under the Cargo profile's deps directory");
            profile.join(format!("witness{}", std::env::consts::EXE_SUFFIX))
        })
}

/// The only test process boundary: Cargo's own Witness binary, never a shell or caller-selected executable.
pub fn witness() -> std::process::Command {
    #[allow(
        clippy::disallowed_methods,
        reason = "CLI integration tests execute only the Cargo-built witness binary"
    )]
    let command = std::process::Command::new(witness_bin());
    command
}
