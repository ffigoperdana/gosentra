//! Simulates agents that send log lines at a steady rate, to see what the
//! server does under load. Run with scripts/load.ps1.
//!
//! Prints what came of it as `name=value` lines, the last of which is
//! `sent=<lines>`. Fails if the lines were not all sent, or not at that rate.

mod agent;
mod enroll;
mod lines;
mod pace;

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, value_parser};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::agent::{Agent, Report};
use crate::pace::Load;

/// How much longer than asked it may take. An agent whose connection fails
/// needs about a minute to notice, and then sends what has come meanwhile.
const GRACE: Duration = Duration::from_secs(120);

#[derive(Parser)]
struct Args {
    /// Where agents enroll.
    #[arg(long, value_name = "HOST:PORT")]
    authd: String,

    /// Where agents send their messages.
    #[arg(long, value_name = "HOST:PORT")]
    remoted: String,

    /// File with one enrollment token per line, at least one for each agent.
    #[arg(long, value_name = "FILE")]
    tokens_file: PathBuf,

    #[arg(long, value_parser = value_parser!(u32).range(1..))]
    agents: u32,

    /// Lines per second, of all agents together.
    #[arg(long, value_parser = value_parser!(u32).range(1..))]
    rate: u32,

    #[arg(long, value_parser = value_parser!(u32).range(1..))]
    seconds: u32,
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("loadgen: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Returns whether the load was as asked.
async fn run(args: Args) -> Result<bool, Box<dyn Error>> {
    let load = Load {
        agents: args.agents,
        rate: args.rate,
        seconds: args.seconds,
    };
    let remoted = args.remoted.clone();
    let open = move || TcpStream::connect(remoted.clone());

    // One after the other: the server allows only a few connections from one
    // address that have not shown yet whose they are.
    let begun = Instant::now();
    let mut agents = Vec::new();
    for mut agent in enroll_all(&args).await? {
        let connection = agent.connect(&open).await;
        agents.push((agent, connection));
    }
    println!(
        "{} agents enrolled and connected in {:.1}s",
        agents.len(),
        begun.elapsed().as_secs_f64()
    );

    let start = Instant::now();
    let give_up = start + Duration::from_secs(load.seconds.into()) + GRACE;
    let mut running = Vec::new();
    for (number, (mut agent, connection)) in (0..).zip(agents) {
        let (open, mut schedule) = (open.clone(), load.schedule(number, start));
        running.push(tokio::spawn(async move {
            // What is not sent by then is in the report.
            let _ = timeout_at(give_up, agent.run(open, connection, &mut schedule)).await;
            agent.into_report(&schedule)
        }));
    }
    let mut reports = Vec::new();
    for agent in running {
        reports.push(agent.await?);
    }
    Ok(print_result(load, &reports))
}

async fn enroll_all(args: &Args) -> Result<Vec<Agent>, Box<dyn Error>> {
    let tokens = fs::read_to_string(&args.tokens_file)
        .map_err(|err| format!("reading {}: {err}", args.tokens_file.display()))?;
    let tokens: Vec<_> = tokens.split_whitespace().collect();
    if tokens.len() < args.agents as usize {
        return Err(format!("{} tokens for {} agents", tokens.len(), args.agents).into());
    }
    let tls = enroll::tls()?;
    let mut agents = Vec::new();
    for (number, token) in (1..=args.agents).zip(tokens) {
        let name = format!("load-{number:03}");
        let key = enroll::enroll(&tls, &args.authd, token, &name)
            .await
            .map_err(|err| format!("enrolling {name}: {err}"))?;
        agents.push(Agent::new(key));
    }
    Ok(agents)
}

/// Returns whether the load was as asked.
fn print_result(load: Load, reports: &[Report]) -> bool {
    let sum = |count: fn(&Report) -> u64| reports.iter().map(count).sum::<u64>();
    let longest = |time: fn(&Report) -> Duration| {
        let longest = reports.iter().map(time).max();
        longest.unwrap_or_default().as_secs_f64()
    };
    let sent = sum(|report| report.sent);
    let took = reports.iter().map(|report| report.took).max();
    let took = took.unwrap_or_default();
    let is_kept = load.is_kept(sent, took);

    println!("rate_asked={}", load.rate);
    println!("rate_reached={:.1}", load.rate_reached(sent, took));
    println!("is_rate_kept={is_kept}");
    println!(
        "line_bytes={:.0}",
        sum(|report| report.bytes) as f64 / sent.max(1) as f64
    );
    println!(
        "longest_delay={:.3}",
        longest(|report| report.longest_delay)
    );
    println!("longest_send={:.3}", longest(|report| report.longest_send));
    println!(
        "longest_ack_wait={:.3}",
        longest(|report| report.longest_ack_wait)
    );
    println!("keepalives={}", sum(|report| report.keepalives));
    println!("unanswered={}", sum(|report| report.unanswered));
    println!("refused={}", sum(|report| report.refused));
    println!(
        "disconnects={}",
        sum(|report| report.disconnects.len() as u64)
    );
    println!("unsent={}", sum(|report| report.unsent));
    let largest_backlog = reports.iter().map(|report| report.largest_backlog).max();
    println!("largest_backlog={}", largest_backlog.unwrap_or_default());
    println!("sent={sent}");
    is_kept
}
