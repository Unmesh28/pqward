//! `quantumkit proxy` and `quantumkit healthcheck`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::time::Duration;

use qk_proxy::{key_file_warnings, start, CertSource, Running};

use crate::flags::ProxyFlags;
use crate::{logging, EXIT_USAGE};

/// How long `healthcheck` waits for the admin port.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(3);

pub async fn proxy(flags: ProxyFlags) -> ExitCode {
    let config = match flags.build() {
        Ok(config) => config,
        Err(message) => {
            eprintln!("quantumkit: {message}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let mut warnings = config.warnings();
    if let CertSource::Files { key, .. } = &config.cert {
        warnings.extend(key_file_warnings(key));
    }
    if let Some(key) = &config.upstream_tls.client_key {
        warnings.extend(key_file_warnings(key));
    }

    // Logging is ready before the first connection can arrive: every connection,
    // classical ones above all, must leave a log line.
    logging::init_json();
    let running = match start(config.clone()).await {
        Ok(running) => running,
        Err(error) => {
            eprintln!("quantumkit: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    for warning in &warnings {
        tracing::warn!(event = "warning", "{warning}");
    }
    tracing::info!(
        event = "started",
        mode = %config.mode,
        listen = %running.addr,
        admin = %running.admin_addr,
        policy = %running.policy(),
        client_certificates = if config.client_ca.is_some() { "required" } else { "not asked for" },
        upstream = %config.upstream.url(),
        upstream_leg = %running.upstream_leg(),
        "proxy started"
    );

    wait_for_signals(&running, &flags).await;
    tracing::info!(event = "stopping", "shutting down");
    running.shutdown().await;
    ExitCode::SUCCESS
}

/// Returns when the process is asked to stop. A hangup reloads the configuration.
#[cfg(unix)]
async fn wait_for_signals(running: &Running, flags: &ProxyFlags) {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut terminate), Ok(mut interrupt), Ok(mut hangup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    ) else {
        tracing::error!(event = "error", "cannot listen for signals; stopping");
        return;
    };
    loop {
        tokio::select! {
            _ = terminate.recv() => return,
            _ = interrupt.recv() => return,
            _ = hangup.recv() => reload(running, flags),
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signals(_running: &Running, _flags: &ProxyFlags) {
    let _ = tokio::signal::ctrl_c().await;
}

/// Re-read the configuration and apply it. On any problem the proxy keeps what it has.
#[cfg_attr(not(unix), allow(dead_code))]
fn reload(running: &Running, flags: &ProxyFlags) {
    let outcome = flags
        .build()
        .and_then(|config| running.reload(&config).map_err(|error| error.to_string()));
    if let Err(reason) = outcome {
        tracing::error!(
            event = "reload_failed",
            reason = %reason,
            "reload refused; still serving with the previous configuration"
        );
    }
}

pub fn healthcheck(admin: SocketAddr) -> ExitCode {
    match fetch(admin, "/healthz") {
        Ok(response) if response.starts_with("HTTP/1.1 200") => ExitCode::SUCCESS,
        Ok(response) => {
            let status = response.lines().next().unwrap_or("no response");
            eprintln!("quantumkit: {admin} is not healthy: {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("quantumkit: cannot reach {admin}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// One GET to the admin port, with a deadline on every step. Returns the raw response.
pub fn fetch(admin: SocketAddr, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&admin, HEALTH_TIMEOUT)?;
    stream.set_read_timeout(Some(HEALTH_TIMEOUT))?;
    stream.set_write_timeout(Some(HEALTH_TIMEOUT))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {admin}\r\nConnection: close\r\n\r\n"
    )?;
    // The admin port serves small responses; cap what is read from it anyway.
    let mut response = Vec::new();
    stream.take(4 * 1024 * 1024).read_to_end(&mut response)?;
    Ok(String::from_utf8_lossy(&response).into_owned())
}
