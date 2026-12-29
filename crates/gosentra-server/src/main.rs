//! The `gosentra` manager: enrollment, agent messages and their way to
//! VictoriaLogs, the spike API and the operator commands.

mod cli;
#[cfg(test)]
#[path = "../tests/fake_vlogs/mod.rs"]
mod fake_vlogs;
mod metrics;
mod pipeline;
mod row;
mod serve;
mod spike;
mod status;
#[cfg(test)]
mod testutil;

use std::error::Error;
use std::io;
use std::process::ExitCode;

use clap::Parser;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

use crate::cli::{AgentCommand, Cli, Command, TokenCommand};

fn main() -> ExitCode {
    let command = Cli::parse().command;
    // An operator at a terminal gets plain text, a service writes a log.
    let is_service = matches!(command, Command::Serve(_));
    if is_service {
        init_logging();
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => {
            let result = runtime.block_on(run(command));
            // Dropping it would wait for blocking work that nobody needs any
            // more, such as looking up a host name.
            runtime.shutdown_background();
            result
        }
        Err(err) => Err(err.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if is_service {
                tracing::error!(error = %err, "gosentra failed");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Logs to stderr. stdout is only for what a command was asked to print.
fn init_logging() {
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();
}

async fn run(command: Command) -> Result<(), Box<dyn Error>> {
    match command {
        Command::Serve(args) => serve::serve(*args).await,
        Command::Token(TokenCommand::Create(args)) => cli::create_token(args).await,
        Command::Agent(AgentCommand::List(data)) => cli::list_agents(data).await,
        Command::Agent(AgentCommand::ResetCounter(args)) => cli::reset_counter(args).await,
    }
}
