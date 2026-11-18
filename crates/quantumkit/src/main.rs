//! Temporary spike entry point: `quantumkit scan <host>` prints the negotiated
//! post-quantum group. Replaced by the real CLI once the spike gate passes.

use std::process::ExitCode;
use std::time::Duration;

use qk_scan::{probe, Offer, ProbeOptions, ProbeResult, Target};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [command, host] = args.as_slice() else {
        eprintln!("usage: quantumkit scan <host>");
        return ExitCode::from(64);
    };
    if command != "scan" {
        eprintln!("usage: quantumkit scan <host>");
        return ExitCode::from(64);
    }
    let target = Target {
        host: host.clone(),
        port: 443,
    };
    let opts = ProbeOptions {
        timeout: Duration::from_secs(10),
        fetch_server_header: false,
    };
    match probe(&target, Offer::PostQuantumOnly, &opts).await {
        ProbeResult::Connected(connected) => {
            let group = connected
                .group
                .map_or_else(|| "unknown".to_string(), |group| group.name);
            println!("{}:{} {group}", target.host, target.port);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("{}:{} {other:?}", target.host, target.port);
            ExitCode::FAILURE
        }
    }
}
