//! `pqward doctor`: checks a proxy setup and says, in plain sentences, what is
//! fine, what deserves attention and what is broken. Every check that can be made
//! by observation is made that way, with a real connection.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqward_core::{Protection, ScanReport, UnknownReason, SCHEMA_VERSION};
use pqward_proxy::{
    certificate_expiry, check_client_ca, key_file_warnings, observe_upstream, parse_snapshot,
    server_config, spki_pin, CertSource, Mode, Policy, ProxyConfig, Scheme, UpstreamProblem,
};
use pqward_scan::{probe, scan_target, Offer, ProbeOptions, ProbeResult, ScanOptions, Target};

use crate::flags::ProxyFlags;
use crate::proxy_cmd::fetch;
use crate::render;

/// How long each network check may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
/// Below this many days to expiry, the certificate gets a warning.
const EXPIRY_WARNING_DAYS: i64 = 14;
/// Fewest connections on which "nobody would be turned away" is worth saying.
const ENOUGH_CONNECTIONS: u64 = 100;
const SECONDS_PER_DAY: i64 = 86_400;
/// How long to wait for the proxy to count a client it has just turned away.
const REFUSAL_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Default)]
struct Report {
    lines: String,
    failed: bool,
}

impl Report {
    fn add(&mut self, level: Level, text: impl AsRef<str>) {
        let label = match level {
            Level::Ok => "OK  ",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        self.failed |= level == Level::Fail;
        let _ = writeln!(self.lines, "{label}  {}", text.as_ref());
    }
}

pub async fn doctor(flags: ProxyFlags) -> ExitCode {
    let mut report = Report::default();
    let scan_block = run_checks(&flags, &mut report).await;

    let mut out = report.lines;
    if let Some(block) = scan_block {
        out.push('\n');
        out.push_str(&block);
    }
    // A closed pipe must not turn a result into a crash.
    let _ = std::io::stdout().lock().write_all(out.as_bytes());
    if report.failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Run every check. Returns the scan of the listener, if it answered.
async fn run_checks(flags: &ProxyFlags, report: &mut Report) -> Option<String> {
    match server_config(Policy::Require, &CertSource::Dev) {
        Ok(_) => report.add(
            Level::Ok,
            "post-quantum key exchange is available: X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-1024, ML-KEM-768",
        ),
        Err(error) => report.add(
            Level::Fail,
            format!("post-quantum key exchange is not available in this build: {error}"),
        ),
    }

    let config = match flags.build() {
        Ok(config) => config,
        Err(message) => {
            report.add(Level::Fail, format!("configuration: {message}"));
            return None;
        }
    };
    report.add(
        Level::Ok,
        format!(
            "configuration is valid: mode `{}`, policy `{}`, forwarding to {}",
            config.mode,
            config.policy,
            config.upstream.url()
        ),
    );
    for warning in config.warnings() {
        report.add(Level::Warn, warning);
    }

    if config.mode == Mode::Outbound {
        check_upstream(&config, report).await;
        check_outbound_traffic(&config, report);
        check_outbound_listener(&config, report).await;
        return None;
    }
    check_certificate(&config, report);
    let asks_for_client_certificates = check_client_authority(&config, report);
    check_upstream(&config, report).await;
    // Counters are read before the listener is scanned, so the report describes
    // real clients and not this command's own connections.
    let refused_before = check_traffic(&config, report);
    let scan = check_listener(&config, report).await;
    if asks_for_client_certificates && scan.is_some() {
        check_refusal(&config, refused_before, report);
    }
    scan
}

/// Inbound mode with `client_ca`: can the file be used, and what is in it?
/// Returns true when the configuration asks clients for certificates and the
/// authority file is usable.
fn check_client_authority(config: &ProxyConfig, report: &mut Report) -> bool {
    let Some(path) = &config.client_ca else {
        return false;
    };
    if let Err(error) = check_client_ca(path) {
        report.add(Level::Fail, error.to_string());
        return false;
    }
    let authorities: Vec<_> = std::fs::read(path)
        .map(|bytes| {
            x509_parser::pem::Pem::iter_from_buffer(&bytes)
                .filter_map(Result::ok)
                .filter_map(|pem| pqward_scan::inspect(&pem.contents))
                .collect()
        })
        .unwrap_or_default();
    let mut algorithms: Vec<&str> = authorities
        .iter()
        .map(|authority| authority.key_algorithm.as_str())
        .collect();
    algorithms.dedup();
    report.add(
        Level::Ok,
        format!(
            "clients must present a certificate issued by an authority in {} ({})",
            path.display(),
            algorithms.join(", ")
        ),
    );
    if authorities.iter().any(|authority| !authority.post_quantum) {
        report.add(
            Level::Warn,
            "the client authority uses a classical signature: someone with a future quantum computer could forge a client certificate. `pqward pki init` makes an ML-DSA-65 authority",
        );
    }
    true
}

/// The scan of the listener just made a connection without a client certificate.
/// The proxy counts each client it turns away for that reason, so the count
/// going up is the observation that the rule is being enforced.
fn check_refusal(config: &ProxyConfig, before: Option<u64>, report: &mut Report) {
    let Some(before) = before else {
        report.add(
            Level::Warn,
            "could not confirm that clients without a certificate are turned away: the admin port is not answering",
        );
        return;
    };
    let deadline = std::time::Instant::now() + REFUSAL_WAIT;
    loop {
        let now = fetch(config.admin_listen, "/metrics")
            .ok()
            .map(|response| parse_snapshot(&response).client_cert_refusals);
        if now.is_some_and(|count| count > before) {
            report.add(
                Level::Ok,
                "a connection without a client certificate was turned away (observed)",
            );
            return;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    report.add(
        Level::Fail,
        format!(
            "a connection without a client certificate was not turned away by whatever answers on {}. If the proxy was started before `client_ca` was set, reload it (SIGHUP) or restart it",
            config.listen
        ),
    );
}

fn check_certificate(config: &ProxyConfig, report: &mut Report) {
    if let Err(error) = server_config(config.policy, &config.cert) {
        report.add(Level::Fail, error.to_string());
        return;
    }
    let CertSource::Files { key, .. } = &config.cert else {
        return;
    };
    report.add(
        Level::Ok,
        "certificate and private key load and belong together",
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok());
    if let (Some(expiry), Some(now)) = (certificate_expiry(&config.cert), now) {
        let days = expiry.saturating_sub(now).div_euclid(SECONDS_PER_DAY);
        if expiry < now {
            report.add(
                Level::Fail,
                format!(
                    "certificate expired {} days ago; clients will refuse it",
                    -days
                ),
            );
        } else if days < EXPIRY_WARNING_DAYS {
            report.add(Level::Warn, format!("certificate expires in {days} days"));
        } else {
            report.add(
                Level::Ok,
                format!("certificate is valid for {days} more days"),
            );
        }
    }
    match key_file_warnings(key) {
        Some(warning) => report.add(Level::Warn, warning),
        None => report.add(Level::Ok, "private key file is readable only by its owner"),
    }
}

async fn check_upstream(config: &ProxyConfig, report: &mut Report) {
    if let Some(warning) = config
        .upstream_tls
        .client_key
        .as_deref()
        .and_then(key_file_warnings)
    {
        report.add(Level::Warn, warning);
    }
    let url = config.upstream.url();
    let address = (config.upstream.host.as_str(), config.upstream.port);

    if config.upstream.scheme == Scheme::Http {
        let connect = tokio::time::timeout(CHECK_TIMEOUT, tokio::net::TcpStream::connect(address));
        let leg = if config.upstream.is_loopback() {
            "plaintext on loopback"
        } else {
            "plaintext over the network"
        };
        match connect.await {
            Ok(Ok(_)) => report.add(Level::Ok, format!("upstream {url} is reachable ({leg})")),
            Ok(Err(error)) => {
                report.add(
                    Level::Fail,
                    format!("upstream {url} is not reachable: {error}"),
                );
            }
            Err(_) => report.add(
                Level::Fail,
                format!("upstream {url} is not reachable: no answer in time"),
            ),
        }
        return;
    }

    check_upstream_identity(config, report);
    let observed = observe_upstream(config).await;
    if observed == Err(UpstreamProblem::RefusedAsClient) {
        // The upstream is reachable and trusted: the handshake finished. It then
        // turned this proxy away. That is about the proxy's certificate, not the
        // upstream's, so nothing below about trusting the upstream applies.
        report.add(
            Level::Fail,
            match &config.upstream_tls.client_cert {
                None => format!(
                    "upstream {url} asks for a client certificate, and none is configured. Give the proxy one with --upstream-client-cert and --upstream-client-key"
                ),
                Some(cert) => format!(
                    "upstream {url} did not accept the client certificate this proxy presented ({}). It must come from the authority the upstream trusts for clients, be issued for client use, and not have expired",
                    cert.display()
                ),
            },
        );
        return;
    }
    if let Ok(leg) = observed {
        report.add(Level::Ok, format!("upstream {url} is reachable: {leg}"));
        // In outbound mode this leg is the one the policy is about.
        if config.mode == Mode::Outbound && !leg.contains("MLKEM") {
            report.add(
                Level::Warn,
                "the upstream connection uses classical key exchange: the remote service does not offer a post-quantum one, so this traffic is not protected against later decryption",
            );
        }
        return;
    }
    // The proxy's own handshake failed. Look again with the scan probe, which
    // finishes the handshake whatever the certificate says, to find out why.
    let target = Target {
        host: config.upstream.host.clone(),
        port: config.upstream.port,
        protocol: pqward_core::Protocol::Tls,
    };
    let options = ProbeOptions {
        timeout: CHECK_TIMEOUT,
        fetch_server_header: false,
    };
    let must_be_post_quantum = config.mode == Mode::Outbound && config.policy == Policy::Require;
    if must_be_post_quantum {
        let post_quantum = probe(&target, Offer::PostQuantumOnly, &options).await;
        let classical = probe(&target, Offer::ClassicalOnly, &options).await;
        if !matches!(post_quantum, ProbeResult::Connected(_))
            && matches!(classical, ProbeResult::Connected(_))
        {
            report.add(
                Level::Fail,
                format!(
                    "upstream {url} does not offer post-quantum key exchange. With policy `require` every request to it would fail. Use `prefer`, or ask the service's operator to enable X25519MLKEM768"
                ),
            );
            return;
        }
    }
    let text = match probe(&target, Offer::Default, &options).await {
        ProbeResult::Connected(connected) => {
            let problem = connected
                .cert_error
                .unwrap_or_else(|| "its certificate was not accepted".to_string());
            let pin = connected.leaf_cert_der.as_deref().and_then(spki_pin);
            match (config.upstream_tls.pin.is_some(), pin) {
                (true, Some(pin)) => format!(
                    "upstream {url} does not have the pinned key; the key it presents is {pin}"
                ),
                (false, Some(pin)) => format!(
                    "upstream {url} is not trusted: {problem}. If this is the right server, trust its key with: --upstream-pin {pin}"
                ),
                (_, None) => format!("upstream {url} is not trusted: {problem}"),
            }
        }
        ProbeResult::TlsTooOld => format!(
            "upstream {url} only speaks TLS 1.1 or older, which pqward cannot use. Forward to it over plain HTTP on the same machine instead"
        ),
        ProbeResult::Rejected { detail } | ProbeResult::Aborted { detail } => format!(
            "upstream {url} did not complete a TLS handshake: {detail}. If it is a plain HTTP service, use http:// instead. An upstream limited to RSA key exchange or CBC cipher suites cannot be reached over TLS"
        ),
        ProbeResult::Unreachable { detail } => format!("upstream {url} is not reachable: {detail}"),
        ProbeResult::TimedOut { .. } | ProbeResult::Skipped => {
            format!("upstream {url} is not reachable: no answer in time")
        }
    };
    report.add(Level::Fail, text);
}

/// How long the certificate the proxy presents to its upstream has left. An
/// expired one fails every request, so this is said before it happens.
fn check_upstream_identity(config: &ProxyConfig, report: &mut Report) {
    let Some(path) = &config.upstream_tls.client_cert else {
        return;
    };
    let expiry = std::fs::read(path).ok().and_then(|bytes| {
        let pem = x509_parser::pem::Pem::iter_from_buffer(&bytes)
            .next()?
            .ok()?;
        let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
        Some(cert.validity().not_after.timestamp())
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok());
    let (Some(expiry), Some(now)) = (expiry, now) else {
        // The proxy itself reports a file it cannot read; nothing to add here.
        return;
    };
    let what = "the client certificate presented to the upstream";
    let days = expiry.saturating_sub(now).div_euclid(SECONDS_PER_DAY);
    if expiry < now {
        report.add(
            Level::Fail,
            format!(
                "{what} expired {} days ago; the upstream will refuse it",
                -days
            ),
        );
    } else if days < EXPIRY_WARNING_DAYS {
        report.add(
            Level::Warn,
            format!("{what} expires in {days} days. Issue a new one into the same files and reload the proxy (SIGHUP)"),
        );
    } else {
        report.add(Level::Ok, format!("{what} is valid for {days} more days"));
    }
}

/// Scan the proxy's own listener, if something answers there.
async fn check_listener(config: &ProxyConfig, report: &mut Report) -> Option<String> {
    // A listener on every interface is reached through loopback.
    let ip = match config.listen.ip() {
        ip if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    let address = SocketAddr::new(ip, config.listen.port());
    let target = Target {
        host: ip.to_string(),
        port: address.port(),
        protocol: pqward_core::Protocol::Tls,
    };
    // No classical-only connection: the proxy would count it as a classical
    // client, and a later run would then advise against `require` because of it.
    let options = ScanOptions {
        timeout: CHECK_TIMEOUT,
        concurrency: 1,
        probe_classical: false,
    };
    let scan = scan_target(&target, &options).await;
    if scan.unknown_reason == Some(UnknownReason::Unreachable) {
        report.add(
            Level::Warn,
            format!("the proxy is not running on {address}: nothing answered, so the listener was not checked"),
        );
        return None;
    }
    match scan.recorded_traffic {
        Protection::Protected => report.add(
            Level::Ok,
            "the listener gives current clients post-quantum key exchange",
        ),
        Protection::NotProtected => report.add(
            Level::Fail,
            format!("whatever answers on {address} does not give current clients post-quantum key exchange"),
        ),
        Protection::Unknown => report.add(
            Level::Warn,
            format!("the listener on {address} could not be assessed; see below"),
        ),
    }
    Some(render::render(&ScanReport {
        schema_version: SCHEMA_VERSION,
        targets: vec![scan],
    }))
}

/// Outbound mode: is anything listening where the application will connect?
async fn check_outbound_listener(config: &ProxyConfig, report: &mut Report) {
    let connect =
        tokio::time::timeout(CHECK_TIMEOUT, tokio::net::TcpStream::connect(config.listen));
    match connect.await {
        Ok(Ok(_)) => report.add(
            Level::Ok,
            format!("the proxy is accepting connections on {}", config.listen),
        ),
        _ => report.add(
            Level::Warn,
            format!(
                "the proxy is not running on {}: nothing answered",
                config.listen
            ),
        ),
    }
}

/// Outbound mode: how the connections to the remote service have gone so far.
fn check_outbound_traffic(config: &ProxyConfig, report: &mut Report) {
    let Ok(response) = fetch(config.admin_listen, "/metrics") else {
        report.add(
            Level::Warn,
            format!(
                "the admin port {} is not answering, so traffic counts are not available",
                config.admin_listen
            ),
        );
        return;
    };
    let counts = parse_snapshot(&response);
    report.add(
        Level::Ok,
        format!(
            "{} connections to the upstream since start: {} with classical key exchange",
            counts.upstream_total, counts.upstream_classical
        ),
    );
    if config.policy == Policy::Prefer && counts.upstream_classical > 0 {
        report.add(
            Level::Warn,
            "switching to `require` would stop requests to this upstream until it offers post-quantum key exchange",
        );
    }
}

/// Read the running proxy's counters and say what switching to `require` would do.
/// Returns how many clients it has turned away for their certificate so far.
fn check_traffic(config: &ProxyConfig, report: &mut Report) -> Option<u64> {
    let Ok(response) = fetch(config.admin_listen, "/metrics") else {
        report.add(
            Level::Warn,
            format!(
                "the admin port {} is not answering, so traffic counts are not available",
                config.admin_listen
            ),
        );
        return None;
    };
    let counts = parse_snapshot(&response);
    let refused = Some(counts.client_cert_refusals);
    report.add(
        Level::Ok,
        format!(
            "{} connections since start: {} with classical key exchange, {} handshakes failed",
            counts.total, counts.classical, counts.failures
        ),
    );
    if config.policy != Policy::Prefer {
        return refused;
    }
    if counts.classical > 0 {
        report.add(
            Level::Warn,
            format!(
                "switching to `require` would turn away the clients behind those {} classical connections",
                counts.classical
            ),
        );
    } else if counts.total >= ENOUGH_CONNECTIONS {
        report.add(
            Level::Ok,
            format!(
                "no classical connection in {}: `require` would have turned nobody away so far",
                counts.total
            ),
        );
    }
    refused
}
