//! The client-facing listener: accepts connections, enforces limits, performs the
//! TLS handshake under the configured policy, and hands requests to the forwarder.

use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use qk_core::{Group, TlsVersion};
use rustls::{PeerIncompatible, ProtocolVersion};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::admin::serve_admin;
use crate::config::{Policy, ProxyConfig};
use crate::forward::Forwarder;
use crate::metrics::Metrics;
use crate::tls::{server_config, TlsError};
use crate::upstream;

/// Hyper will not read request heads into a buffer smaller than this.
const MIN_HEAD_BUFFER: usize = 8 * 1024;
/// Pause after a failed `accept`, so a transient error cannot spin the loop.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// Why the proxy could not start, or a reload could not be applied.
#[derive(thiserror::Error, Debug)]
pub enum StartError {
    #[error("{0}")]
    Tls(#[from] TlsError),
    #[error("cannot listen on {addr} for {what}: {reason}")]
    Bind {
        what: &'static str,
        addr: SocketAddr,
        reason: String,
    },
    #[error("upstream: {0}")]
    Upstream(String),
    #[error("reload refused: {0}")]
    Reload(String),
}

/// State shared by every connection.
struct Shared {
    acceptor: RwLock<TlsAcceptor>,
    policy: RwLock<Policy>,
    upstream_leg: RwLock<String>,
    forwarder: Forwarder,
    metrics: Arc<Metrics>,
    config: ProxyConfig,
}

/// A running proxy. Dropping it does not stop it; call [`Running::shutdown`].
pub struct Running {
    /// The address clients connect to.
    pub addr: SocketAddr,
    /// The address serving `/healthz` and `/metrics`.
    pub admin_addr: SocketAddr,
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    admin_task: JoinHandle<()>,
    leg_task: JoinHandle<()>,
}

/// How often the upstream leg is observed again.
const LEG_REFRESH: Duration = Duration::from_secs(60);

/// Start a proxy. Fails before accepting anything if the configuration cannot be honoured.
pub async fn start(config: ProxyConfig) -> Result<Running, StartError> {
    let tls = server_config(config.policy, &config.cert)?;
    let client = upstream::client(&config).map_err(StartError::Upstream)?;

    let bind = |what: &'static str, addr: SocketAddr| async move {
        TcpListener::bind(addr)
            .await
            .map_err(|error| StartError::Bind {
                what,
                addr,
                reason: error.to_string(),
            })
    };
    let listener = bind("clients", config.listen).await?;
    let admin_listener = bind("the admin port", config.admin_listen).await?;
    let local = |listener: &TcpListener, what: &'static str, addr: SocketAddr| {
        listener.local_addr().map_err(|error| StartError::Bind {
            what,
            addr,
            reason: error.to_string(),
        })
    };
    let addr = local(&listener, "clients", config.listen)?;
    let admin_addr = local(&admin_listener, "the admin port", config.admin_listen)?;

    let metrics = Arc::new(Metrics::default());
    let shared = Arc::new(Shared {
        acceptor: RwLock::new(TlsAcceptor::from(tls)),
        policy: RwLock::new(config.policy),
        upstream_leg: RwLock::new(upstream::initial_leg(&config)),
        forwarder: Forwarder {
            client,
            upstream: config.upstream.clone(),
            limits: config.limits.clone(),
            metrics: metrics.clone(),
        },
        metrics: metrics.clone(),
        config,
    });

    // Look at the upstream once before serving, so the first log line is accurate.
    observe_upstream(&shared).await;

    let (stop, stopped) = watch::channel(false);
    let admin_task = tokio::spawn(serve_admin(admin_listener, metrics, stopped.clone()));
    let leg_task = tokio::spawn(refresh_leg(shared.clone(), stopped.clone()));
    let accept_task = tokio::spawn(accept_loop(listener, shared.clone(), stopped));

    Ok(Running {
        addr,
        admin_addr,
        shared,
        stop,
        accept_task,
        admin_task,
        leg_task,
    })
}

/// Record what a real handshake to the upstream negotiates. A failed observation
/// leaves the previous description in place.
async fn observe_upstream(shared: &Shared) {
    if let Some(leg) = upstream::observe_leg(&shared.config).await {
        *write(&shared.upstream_leg) = leg;
    }
}

async fn refresh_leg(shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = tokio::time::sleep(LEG_REFRESH) => observe_upstream(&shared).await,
        }
    }
}

impl Running {
    pub fn metrics(&self) -> Arc<Metrics> {
        self.shared.metrics.clone()
    }

    /// The upstream leg as last observed, for example `plaintext on loopback`.
    pub fn upstream_leg(&self) -> String {
        read(&self.shared.upstream_leg).clone()
    }

    /// The policy currently enforced.
    pub fn policy(&self) -> Policy {
        *read(&self.shared.policy)
    }

    /// Apply a new certificate and policy without dropping connections.
    ///
    /// The new configuration is checked in full first. If anything about it is
    /// wrong, nothing changes and the proxy keeps serving with what it has.
    /// Addresses, the upstream and limits cannot change while running.
    pub fn reload(&self, config: &ProxyConfig) -> Result<(), StartError> {
        let current = &self.shared.config;
        let fixed_parts_differ = config.listen != current.listen
            || config.admin_listen != current.admin_listen
            || config.upstream != current.upstream
            || config.upstream_tls != current.upstream_tls
            || config.limits != current.limits;
        if fixed_parts_differ {
            return Err(StartError::Reload(
                "a change to listen, admin_listen, upstream, upstream_tls or limits needs a restart"
                    .to_string(),
            ));
        }
        let tls = server_config(config.policy, &config.cert)?;
        *write(&self.shared.acceptor) = TlsAcceptor::from(tls);
        *write(&self.shared.policy) = config.policy;
        tracing::info!(event = "reloaded", policy = %config.policy, "configuration reloaded");
        Ok(())
    }

    /// Stop accepting, let requests in flight finish within the grace period, then return.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.accept_task.await;
        let _ = self.admin_task.await;
        let _ = self.leg_task.await;
    }
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    let limits = &shared.config.limits;
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let graceful = GracefulShutdown::new();

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_buf_size(limits.max_header_bytes.max(MIN_HEAD_BUFFER));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX));

    loop {
        let (stream, client) = tokio::select! {
            () = stopped(&mut stop) => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                }
            },
        };
        // Over the limit: close at once rather than queue, so a flood cannot build
        // up a backlog of half-served clients.
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            shared.metrics.connection_rejected();
            continue;
        };
        let shared = shared.clone();
        let builder = builder.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            serve(stream, client, shared, builder, watcher).await;
            drop(permit);
        });
    }

    drop(listener);
    let grace = shared.config.limits.shutdown_grace;
    let _ = tokio::time::timeout(grace, graceful.shutdown()).await;
}

/// Resolves once shutdown has been requested. Returns nothing, so no lock guard
/// from the channel outlives the call.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Counts a connection as open for exactly as long as this value lives.
struct OpenConnection(Arc<Metrics>);

impl OpenConnection {
    fn new(metrics: Arc<Metrics>) -> Self {
        metrics.connection_opened();
        OpenConnection(metrics)
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.0.connection_closed();
    }
}

async fn serve(
    stream: TcpStream,
    client: SocketAddr,
    shared: Arc<Shared>,
    builder: auto::Builder<TokioExecutor>,
    watcher: Watcher,
) {
    let _open = OpenConnection::new(shared.metrics.clone());
    let handshake_timeout = shared.config.limits.handshake_timeout;
    let header_timeout = shared.config.limits.header_timeout;
    let acceptor = read(&shared.acceptor).clone();

    let handshake = tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await;
    let tls = match handshake {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => return handshake_failed(&shared, client, failure_reason(&error)),
        Err(_) => return handshake_failed(&shared, client, "timeout"),
    };

    let (_, session) = tls.get_ref();
    let version = match session.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
        _ => TlsVersion::Tls12,
    };
    let group = session
        .negotiated_key_exchange_group()
        .map(|group| Group::from_iana(u16::from(group.name())));
    shared.metrics.handshake(group.as_ref(), version);
    tracing::info!(
        event = "connection",
        client = %client,
        tls = %version,
        group = group.as_ref().map_or("unknown", |group| group.name.as_str()),
        post_quantum = group.as_ref().is_some_and(Group::is_post_quantum),
        policy = %*read(&shared.policy),
        upstream = %*read(&shared.upstream_leg),
        "client connected"
    );

    // Hyper times out a slow request head, but not a client that says nothing at
    // all after the handshake. This flag lets the idle timer below tell them apart.
    let request_seen = Arc::new(AtomicBool::new(false));
    let seen = request_seen.clone();
    let service = service_fn(move |request| {
        seen.store(true, Ordering::Relaxed);
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(shared.forwarder.forward(request, client).await) }
    });
    let connection = watcher.watch(builder.serve_connection(TokioIo::new(tls), service));
    tokio::pin!(connection);
    tokio::select! {
        _ = &mut connection => {}
        _ = tokio::time::sleep(header_timeout) => {
            if request_seen.load(Ordering::Relaxed) {
                let _ = connection.await;
            }
        }
    }
}

fn handshake_failed(shared: &Shared, client: SocketAddr, reason: &'static str) {
    shared.metrics.handshake_failure(reason);
    tracing::info!(
        event = "handshake_failed",
        client = %client,
        reason,
        policy = %*read(&shared.policy),
        "TLS handshake did not complete"
    );
}

/// A short, stable label for why a handshake failed. Used as a metric label.
fn failure_reason(error: &std::io::Error) -> &'static str {
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return match error.kind() {
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
                "closed"
            }
            _ => "other",
        };
    };
    match tls {
        rustls::Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon) => "no_shared_group",
        rustls::Error::PeerIncompatible(reason) if format!("{reason:?}").contains("Tls1") => {
            "tls_version"
        }
        rustls::Error::InvalidMessage(_) => "not_tls",
        rustls::Error::AlertReceived(_) => "client_alert",
        _ => "other",
    }
}
