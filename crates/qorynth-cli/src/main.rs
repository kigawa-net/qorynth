mod ca;
mod cluster;
mod device;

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
    /// Assemble and inspect the public cluster package.
    Cluster(cluster::ClusterArgs),
    /// Authorize, revoke, and list cluster members.
    Member(cluster::MemberArgs),
    /// Manage the terminal device set for 3-of-5 approvals.
    Device(device::DeviceArgs),
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Ca(args) => args.run(),
        Command::Cluster(args) => args.run(),
        Command::Member(args) => args.run(),
        Command::Device(args) => args.run(),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
