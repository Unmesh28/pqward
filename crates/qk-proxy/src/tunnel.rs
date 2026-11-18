//! After a protocol upgrade (a WebSocket, usually) the proxy stops interpreting
//! the connection and carries bytes between client and upstream unchanged.

use std::sync::Arc;
use std::time::Duration;

use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::sync::watch;

use crate::metrics::Metrics;
use crate::progress::{Progress, Watched};

/// Longest wait for both sides to finish switching protocols.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

/// Counts a tunnel as open for exactly as long as this value lives.
struct OpenTunnel(Arc<Metrics>);

impl Drop for OpenTunnel {
    fn drop(&mut self) {
        self.0.tunnel_closed();
    }
}

/// Carry bytes both ways until either side closes, nothing has moved for `idle`,
/// or the proxy is stopping. `hold` is whatever must stay alive while the tunnel
/// does: its connection slot and its in-flight permit.
pub(crate) async fn run<H: Send>(
    client: OnUpgrade,
    upstream: OnUpgrade,
    idle: Duration,
    mut stop: watch::Receiver<bool>,
    metrics: Arc<Metrics>,
    hold: H,
) {
    let _hold = hold;
    let upgraded = tokio::time::timeout(UPGRADE_TIMEOUT, async {
        tokio::try_join!(client, upstream)
    });
    let Ok(Ok((client, upstream))) = upgraded.await else {
        return;
    };
    metrics.tunnel_opened();
    let _open = OpenTunnel(metrics);

    let progress = Progress::new();
    let mut client = Watched {
        inner: TokioIo::new(client),
        progress: progress.clone(),
    };
    let mut upstream = Watched {
        inner: TokioIo::new(upstream),
        progress: progress.clone(),
    };
    let copy = tokio::io::copy_bidirectional(&mut client, &mut upstream);
    tokio::pin!(copy);

    let tick = (idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
    let mut timer = tokio::time::interval(tick);
    loop {
        tokio::select! {
            _ = &mut copy => return,
            _ = stop.wait_for(|stop| *stop) => return,
            _ = timer.tick() => {
                if progress.quiet_for() >= idle {
                    return;
                }
            }
        }
    }
}
