//! `quantumkit`: see, fix and prove post-quantum protection.

mod ask_cmd;
mod cbom;
mod cbom_cmd;
mod doctor;
mod flags;
mod logging;
mod pki_cmd;
mod proxy_cmd;
mod render;
mod sdk_cmd;

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use qk_scan::{parse_list, scan_targets, ScanOptions, Target};

use crate::flags::ProxyFlags;

/// Exit code for a command line or input QuantumKit could not use. Scan results
/// use 0, 1 and 2, so this must not collide with them.
pub(crate) const EXIT_USAGE: u8 = 64;

#[derive(Parser)]
#[command(name = "quantumkit", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check whether TLS or SSH servers are protected against recorded-traffic decryption.
    ///
    /// Exit codes: 0 every target is protected; 1 at least one is not protected;
    /// 2 none is unprotected but at least one could not be assessed; 64 bad usage.
    Scan(ScanArgs),

    /// Put post-quantum key exchange in front of an application that cannot be upgraded.
    ///
    /// The proxy terminates TLS and forwards plain HTTP requests to one upstream.
    /// It sees the traffic in the clear, and the connection to the upstream is a
    /// separate one that it reports separately. SIGHUP reloads the configuration.
    Proxy(ProxyFlags),

    /// Check a proxy setup: certificate, upstream, listener and traffic.
    ///
    /// Takes the same flags as `proxy`. Exit 0 when nothing failed, 1 otherwise.
    Doctor(ProxyFlags),

    /// Make a key pair for `seal`/`open` or for `sign`/`verify`.
    ///
    /// Never overwrites a file. The private key is readable by you only.
    Keygen(sdk_cmd::KeygenArgs),

    /// Encrypt data so that only the holder of a private key can read it (preview).
    ///
    /// This is a preview. It uses HPKE (RFC 9180) with the hybrid post-quantum
    /// key encapsulation from draft-ietf-hpke-pq, which is not yet a final
    /// standard. Data sealed now stays readable by later releases, but the format
    /// version may change. Do not rely on it as your only copy of anything.
    Seal(sdk_cmd::SealArgs),

    /// Decrypt data made by `seal`. Exit 1 if the key, context or data is wrong.
    Open(sdk_cmd::OpenArgs),

    /// Sign data with ML-DSA-65, a final post-quantum signature standard.
    Sign(sdk_cmd::SignArgs),

    /// Check a signature made by `sign`. Exit 0 if valid, 1 if not.
    Verify(sdk_cmd::VerifyArgs),

    /// Say what you want in your own words, and be shown the command for it (optional helper).
    ///
    /// For people who do not know the commands. Your sentence is handed to a
    /// small language-model program that you have installed and named; it
    /// suggests one QuantumKit command; you are shown that exact command and
    /// asked before it runs. The model never decides whether anything is
    /// protected: that answer comes from the command, as if you had typed it.
    /// QuantumKit contains no model, and nothing else needs this.
    Ask(ask_cmd::AskArgs),

    /// Work with cryptographic inventories (CycloneDX CBOMs).
    Cbom {
        #[command(subcommand)]
        command: cbom_cmd::CbomCommand,
    },

    /// Make post-quantum certificates for connections between your own systems.
    ///
    /// A small private certificate authority using ML-DSA-65. For example, an
    /// outbound QuantumKit and an inbound one can prove who they are to each
    /// other with these. Public clients such as browsers do not trust it.
    Pki {
        #[command(subcommand)]
        command: pki_cmd::PkiCommand,
    },

    /// Ask a running proxy's admin port whether it is healthy. Exit 0 if so, 1 if not.
    Healthcheck {
        /// The proxy's admin address.
        #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:9090")]
        admin: SocketAddr,
    },
}

#[derive(Args)]
struct ScanArgs {
    /// Servers to scan: a host name, host:port or https:// address (TLS, port 443
    /// unless given), or ssh://host[:port] for an SSH server (port 22 unless given).
    targets: Vec<String>,

    /// File with one target per line. Lines starting with # are comments.
    #[arg(short, long, value_name = "PATH")]
    file: Option<PathBuf>,

    /// Print the report as JSON instead of text.
    #[arg(long)]
    json: bool,

    /// Print a cryptographic inventory (CycloneDX 1.6 CBOM) instead of text.
    #[arg(long, conflicts_with = "json")]
    cbom: bool,

    /// Seconds to wait for each connection and each handshake (1 to 300).
    #[arg(long, value_name = "SECS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout: u64,

    /// How many targets to scan at the same time (1 to 256).
    #[arg(long, value_name = "N", default_value_t = 8, value_parser = clap::value_parser!(u64).range(1..=256))]
    concurrency: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            // Help and version are printed to stdout and are not errors.
            let _ = error.print();
            return if error.use_stderr() {
                ExitCode::from(EXIT_USAGE)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    // `ask` turns into the command it suggests, which then runs exactly as a
    // typed one does: parsed by the same parser, run by the same code below.
    let command = match cli.command {
        Command::Ask(args) => {
            let suggested = match ask_cmd::resolve(args) {
                Ok(suggested) => suggested,
                Err(code) => return code,
            };
            let line = std::iter::once(std::ffi::OsString::from("quantumkit")).chain(suggested);
            match Cli::try_parse_from(line) {
                Ok(Cli {
                    command: Command::Ask(_),
                })
                | Err(_) => {
                    eprintln!(
                        "quantumkit: the suggested command could not be used. Nothing was run"
                    );
                    return ExitCode::from(EXIT_USAGE);
                }
                Ok(cli) => cli.command,
            }
        }
        typed => typed,
    };
    match command {
        // Replaced by the command it suggested, above.
        Command::Ask(_) => ExitCode::from(EXIT_USAGE),
        Command::Scan(args) => scan(args).await,
        Command::Proxy(flags) => proxy_cmd::proxy(flags).await,
        Command::Doctor(flags) => doctor::doctor(flags).await,
        Command::Healthcheck { admin } => proxy_cmd::healthcheck(admin),
        Command::Keygen(args) => sdk_cmd::keygen(args),
        Command::Seal(args) => sdk_cmd::seal(args),
        Command::Open(args) => sdk_cmd::open(args),
        Command::Sign(args) => sdk_cmd::sign(args),
        Command::Verify(args) => sdk_cmd::verify(args),
        Command::Pki { command } => pki_cmd::pki(command),
        Command::Cbom { command } => cbom_cmd::cbom(command),
    }
}

async fn scan(args: ScanArgs) -> ExitCode {
    let targets = match collect_targets(&args) {
        Ok(targets) => targets,
        Err(message) => {
            eprintln!("quantumkit: {message}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let options = ScanOptions {
        timeout: Duration::from_secs(args.timeout),
        concurrency: usize::try_from(args.concurrency).unwrap_or(usize::MAX),
        probe_classical: true,
    };
    let report = scan_targets(&targets, &options).await;

    let as_json = |value: Result<String, serde_json::Error>| {
        value.map(|json| format!("{json}\n")).map_err(|error| {
            eprintln!("quantumkit: could not write the report: {error}");
            ExitCode::from(EXIT_USAGE)
        })
    };
    let text = if args.json {
        match as_json(serde_json::to_string_pretty(&report)) {
            Ok(text) => text,
            Err(code) => return code,
        }
    } else if args.cbom {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .unwrap_or(0);
        let document = cbom::cbom(&report, &cbom::serial_number(), &qk_core::rfc3339_utc(now));
        match as_json(serde_json::to_string_pretty(&document)) {
            Ok(text) => text,
            Err(code) => return code,
        }
    } else {
        render::render(&report)
    };
    // A closed pipe (for example `| head`) must not turn a result into a crash.
    let _ = std::io::stdout().lock().write_all(text.as_bytes());
    ExitCode::from(report.exit_code())
}

/// Targets from the list file first, then from the command line, in the order given.
fn collect_targets(args: &ScanArgs) -> Result<Vec<Target>, String> {
    let mut targets = Vec::new();
    if let Some(path) = &args.file {
        let contents = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        targets = parse_list(&contents)
            .map_err(|(line, error)| format!("{}, line {line}: {error}", path.display()))?;
    }
    for input in &args.targets {
        targets.push(Target::parse(input).map_err(|error| error.to_string())?);
    }
    if targets.is_empty() {
        return Err("no targets given. Name at least one host, or use --file.".to_string());
    }
    Ok(targets)
}
