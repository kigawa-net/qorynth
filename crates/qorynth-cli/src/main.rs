mod ca;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the cluster certificate authorities and certificates.
    Ca(ca::CaArgs),
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Ca(args) => args.run(),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
