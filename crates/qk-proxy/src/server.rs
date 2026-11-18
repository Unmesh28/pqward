//! The client-facing listener: accepts connections, enforces limits, performs the
//! TLS handshake under the configured policy, and hands requests to the forwarder.

use std::convert::Infallible;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use qk_core::{Group, TlsVersion};
use rustls::{PeerIncompatible, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_rustls::LazyConfigAcceptor;

use crate::admin::serve_admin;
use crate::config::{Mode, Policy, ProxyConfig};
use crate::forward::Forwarder;
use crate::metrics::Metrics;
use crate::tls::{ListenerTls, TlsError};
use crate::upstream;

/// Hyper will not read request heads into a buffer smaller than this.
const MIN_HEAD_BUFFER: usize = 8 * 1024;
/// Pause after a failed `accept`, so a transient error cannot spin the loop.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);
/// Most requests one HTTP/2 connection may have open at once.
const MAX_STREAMS_PER_CONNECTION: u32 = 64;
/// How often the upstream leg is observed again.
const LEG_REFRESH: Duration = Duration::from_secs(60);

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
    /// `None` in outbound mode, where the listener is plain HTTP.
    tls: Option<RwLock<Arc<ListenerTls>>>,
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

/// Start a proxy. Fails before accepting anything if the configuration cannot be honoured.
pub async fn start(config: ProxyConfig) -> Result<Running, StartError> {
    let tls = match config.mode {
        Mode::Inbound => Some(ListenerTls::new(config.policy, &config.cert)?),
        Mode::Outbound => None,
    };
    let metrics = Arc::new(Metrics::default());
    let client = upstream::client(&config, metrics.clone()).map_err(StartError::Upstream)?;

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

    let shared = Arc::new(Shared {
        tls: tls.map(|tls| RwLock::new(Arc::new(tls))),
        upstream_leg: RwLock::new(upstream::initial_leg(&config)),
        forwarder: Forwarder {
            client,
            upstream: config.upstream.clone(),
            mode: config.mode,
            upstream_must_be_post_quantum: upstream::upstream_must_be_post_quantum(&config),
            limits: config.limits.clone(),
            metrics: metrics.clone(),
            in_flight: Arc::new(Semaphore::new(config.limits.max_in_flight)),
        },
        metrics: metrics.clone(),
        config,
    });

    // Look at the upstream once before serving, so the first log line is accurate.
    observe_upstream(&shared).await;

    let (stop, stopped) = watch::channel(false);
    let accepting = Arc::new(AtomicBool::new(true));
    let admin_task = tokio::spawn(serve_admin(
        admin_listener,
        metrics,
        accepting.clone(),
        stopped.clone(),
    ));
    let leg_task = tokio::spawn(refresh_leg(shared.clone(), stopped.clone()));
    let accept_task = tokio::spawn(accept_loop(listener, shared.clone(), accepting, stopped));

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

/// Record what a real handshake to the upstream negotiates. When the handshake
/// fails, the description goes back to "not yet observed": the proxy must not go
/// on saying "verified" about an upstream it can no longer verify.
async fn observe_upstream(shared: &Shared) {
    let leg = upstream::observe_leg(&shared.config)
        .await
        .unwrap_or_else(|| upstream::initial_leg(&shared.config));
    *write(&shared.upstream_leg) = leg;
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

    /// Observe the upstream leg again now, instead of waiting for the next refresh.
    pub async fn refresh_upstream_leg(&self) {
        observe_upstream(&self.shared).await;
    }

    /// The policy currently enforced.
    pub fn policy(&self) -> Policy {
        match &self.shared.tls {
            Some(tls) => read(tls).policy,
            None => self.shared.config.policy,
        }
    }

    /// Apply a new certificate and policy without dropping connections.
    ///
    /// The new configuration is checked in full first. If anything about it is
    /// wrong, nothing changes and the proxy keeps serving with what it has.
    /// Addresses, the upstream and limits cannot change while running.
    pub fn reload(&self, config: &ProxyConfig) -> Result<(), StartError> {
        let current = &self.shared.config;
        let fixed_parts_differ = config.mode != current.mode
            || config.listen != current.listen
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
        let Some(listener_tls) = &self.shared.tls else {
            return Err(StartError::Reload(
                "outbound mode has no certificate to reload; a policy change needs a restart"
                    .to_string(),
            ));
        };
        let tls = ListenerTls::new(config.policy, &config.cert)?;
        *write(listener_tls) = Arc::new(tls);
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

/// Resolves once shutdown has been requested. Returns nothing, so no lock guard
/// from the channel outlives the call.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Marks the proxy as not accepting when the accept loop ends, however it ends.
struct Accepting(Arc<AtomicBool>);

impl Drop for Accepting {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

async fn accept_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    accepting: Arc<AtomicBool>,
    mut stop: watch::Receiver<bool>,
) {
    let _accepting = Accepting(accepting);
    let limits = &shared.config.limits;
    let permits = Arc::new(Semaphore::new(limits.max_connections));

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .max_buf_size(limits.max_header_bytes.max(MIN_HEAD_BUFFER));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_STREAMS_PER_CONNECTION)
        .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX));

    let mut connections = JoinSet::new();
    loop {
        let (stream, client) = tokio::select! {
            () = stopped(&mut stop) => break,
            // Reap finished connections so the set does not grow without bound.
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                }
            },
        };
        // Over the limit: close at once rather than queue, so a flood cannot build
        // up a backlog of half-served clients. Idle and stalled connections are
        // closed by their own timers, so slots come back.
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            shared.metrics.connection_rejected();
            continue;
        };
        let shared = shared.clone();
        let builder = builder.clone();
        let stop = stop.clone();
        connections.spawn(async move {
            serve(stream, client, shared, builder, stop).await;
            drop(permit);
        });
    }

    // Each connection has been told to finish what it is doing. Give them the
    // grace period, then end whatever is left.
    drop(listener);
    let grace = shared.config.limits.shutdown_grace;
    let drained = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(grace, drained).await.is_err() {
        connections.shutdown().await;
    }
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

/// What a connection is doing, shared between its I/O, its requests and its timer.
struct Activity {
    started: Instant,
    /// Milliseconds since `started` at which a byte last moved in either direction.
    last_byte: AtomicU64,
    /// Milliseconds since `started` at which a request last finished.
    last_request: AtomicU64,
    /// Requests whose handler is running.
    requests: AtomicUsize,
    request_seen: AtomicBool,
}

impl Activity {
    fn new() -> Self {
        Activity {
            started: Instant::now(),
            last_byte: AtomicU64::new(0),
            last_request: AtomicU64::new(0),
            requests: AtomicUsize::new(0),
            request_seen: AtomicBool::new(false),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn since(&self, mark: &AtomicU64) -> Duration {
        Duration::from_millis(self.now().saturating_sub(mark.load(Ordering::Relaxed)))
    }
}

/// Marks one request as running until dropped.
struct RunningRequest(Arc<Activity>);

impl RunningRequest {
    fn new(activity: Arc<Activity>) -> Self {
        activity.request_seen.store(true, Ordering::Relaxed);
        activity.requests.fetch_add(1, Ordering::Relaxed);
        RunningRequest(activity)
    }
}

impl Drop for RunningRequest {
    fn drop(&mut self) {
        self.0.requests.fetch_sub(1, Ordering::Relaxed);
        self.0.last_request.store(self.0.now(), Ordering::Relaxed);
    }
}

/// A stream that notes every time bytes actually move through it.
struct Watched<S> {
    inner: S,
    activity: Arc<Activity>,
}

impl<S> Watched<S> {
    fn moved(&self) {
        self.activity
            .last_byte
            .store(self.activity.now(), Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buffer);
        if buffer.filled().len() > before {
            self.moved();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if matches!(result, Poll::Ready(Ok(written)) if written > 0) {
            self.moved();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve(
    stream: TcpStream,
    client: SocketAddr,
    shared: Arc<Shared>,
    builder: auto::Builder<TokioExecutor>,
    stop: watch::Receiver<bool>,
) {
    let _open = OpenConnection::new(shared.metrics.clone());
    let Some(listener_tls) = &shared.tls else {
        // Outbound mode: the application speaks plain HTTP on loopback.
        return serve_http(stream, client, shared.clone(), builder, stop).await;
    };
    // One snapshot of policy and settings for the whole handshake, so a reload in
    // the middle cannot pair one policy with another's configuration.
    let tls_state = read(listener_tls).clone();

    let handshake = async {
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
        let config = tls_state.select(start.client_hello().named_groups());
        start.into_stream(config).await
    };
    let handshake_timeout = shared.config.limits.handshake_timeout;
    let tls = match tokio::time::timeout(handshake_timeout, handshake).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            return handshake_failed(&shared, client, tls_state.policy, failure_reason(&error))
        }
        Err(_) => return handshake_failed(&shared, client, tls_state.policy, "timeout"),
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
        policy = %tls_state.policy,
        upstream = %*read(&shared.upstream_leg),
        "client connected"
    );
    serve_http(tls, client, shared.clone(), builder, stop).await;
}

/// Serve HTTP on an established stream, with the idle and no-progress limits.
async fn serve_http<S>(
    stream: S,
    client: SocketAddr,
    shared: Arc<Shared>,
    builder: auto::Builder<TokioExecutor>,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limits = shared.config.limits.clone();
    let activity = Arc::new(Activity::new());
    let for_requests = activity.clone();
    let service = service_fn(move |request| {
        let running = RunningRequest::new(for_requests.clone());
        let shared = shared.clone();
        async move {
            let response = shared.forwarder.forward(request, client).await;
            drop(running);
            Ok::<_, Infallible>(response)
        }
    });
    let io = TokioIo::new(Watched {
        inner: stream,
        activity: activity.clone(),
    });
    let connection = builder.serve_connection(io, service);
    tokio::pin!(connection);

    // A request in progress may wait for the upstream that long without a byte
    // moving; beyond it, or beyond the idle limit, nothing is happening.
    let stall_limit = limits.idle_timeout.max(limits.upstream_timeout);
    let tick = (limits.idle_timeout.min(limits.header_timeout) / 4)
        .clamp(Duration::from_millis(50), Duration::from_secs(1));
    let mut timer = tokio::time::interval(tick);
    let mut closing = false;
    loop {
        tokio::select! {
            _ = &mut connection => return,
            () = stopped(&mut stop), if !closing => {
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
            _ = timer.tick() => {
                let seen = activity.request_seen.load(Ordering::Relaxed);
                // Completed TLS and then said nothing at all.
                if !seen && activity.started.elapsed() >= limits.header_timeout {
                    return;
                }
                // Nothing has moved for too long: a reader that stopped reading, an
                // upstream that stopped sending, or a peer that went away.
                if activity.since(&activity.last_byte) >= stall_limit {
                    return;
                }
                // No request in progress for the idle limit: finish politely.
                let idle = activity.requests.load(Ordering::Relaxed) == 0
                    && activity.since(&activity.last_request) >= limits.idle_timeout;
                if seen && idle && !closing {
                    closing = true;
                    connection.as_mut().graceful_shutdown();
                }
            }
        }
    }
}

fn handshake_failed(shared: &Shared, client: SocketAddr, policy: Policy, reason: &'static str) {
    shared.metrics.handshake_failure(reason);
    tracing::info!(
        event = "handshake_failed",
        client = %client,
        reason,
        policy = %policy,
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
