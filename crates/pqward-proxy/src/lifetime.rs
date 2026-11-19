//! When a client's connection must end, whatever it is doing.
//!
//! A connection is made on the strength of a handshake. If the listener asked
//! for a client certificate, the connection is only as good as that certificate
//! and the authority that vouched for it. So it ends when the proxy stops, when
//! the certificate expires, or when a reload changes what clients must present.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone)]
pub(crate) struct ConnectionEnd {
    /// True once the proxy is stopping.
    pub(crate) stop: watch::Receiver<bool>,
    /// Counts reloads that changed what clients must present.
    pub(crate) terms: watch::Receiver<u64>,
    /// The count when this connection's handshake began.
    pub(crate) terms_at_start: u64,
    /// When the client's certificate expires, if it presented one.
    pub(crate) expires: Option<Instant>,
}

impl ConnectionEnd {
    /// Resolves when the connection must end.
    pub(crate) async fn ended(&mut self) {
        let expires = self.expires;
        let started = self.terms_at_start;
        let expiry = async move {
            match expires {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = self.stop.wait_for(|stop| *stop) => {}
            _ = self.terms.wait_for(move |terms| *terms != started) => {}
            () = expiry => {}
        }
    }
}

/// The moment a certificate with this `notAfter` (seconds since the Unix epoch)
/// stops being valid. `None` if it is too far away to represent, which is as
/// good as never.
pub(crate) fn expiry_instant(not_after: i64) -> Option<Instant> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    // Valid through the whole of its last second.
    let left = u64::try_from(not_after)
        .unwrap_or(0)
        .saturating_add(1)
        .saturating_sub(now);
    Instant::now().checked_add(Duration::from_secs(left))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }

    #[test]
    fn a_certificate_already_expired_ends_at_once() {
        let at = expiry_instant(now() - 100).unwrap();
        assert!(at <= Instant::now() + Duration::from_millis(50));
        assert!(expiry_instant(-5).unwrap() <= Instant::now() + Duration::from_millis(50));
    }

    #[test]
    fn a_certificate_is_good_through_its_last_second() {
        let left = expiry_instant(now() + 10).unwrap() - Instant::now();
        assert!(
            left > Duration::from_secs(9) && left <= Duration::from_secs(11),
            "{left:?}"
        );
    }

    #[test]
    fn an_absurd_expiry_does_not_overflow() {
        let _ = expiry_instant(i64::MAX);
    }

    #[tokio::test]
    async fn it_ends_on_stop_on_changed_terms_and_on_expiry() {
        let (stop_tx, stop) = watch::channel(false);
        let (terms_tx, terms) = watch::channel(7u64);
        let end = ConnectionEnd {
            stop,
            terms,
            terms_at_start: 7,
            expires: None,
        };

        let mut waiting = end.clone();
        let quiet = tokio::time::timeout(Duration::from_millis(50), waiting.ended()).await;
        assert!(quiet.is_err(), "ended with nothing having happened");

        let mut on_terms = end.clone();
        terms_tx.send(8).unwrap();
        tokio::time::timeout(Duration::from_secs(1), on_terms.ended())
            .await
            .unwrap();

        // A connection that began after that change is not affected by it.
        let mut later = ConnectionEnd {
            terms_at_start: 8,
            ..end.clone()
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(50), later.ended())
                .await
                .is_err()
        );
        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), later.ended())
            .await
            .unwrap();

        let (_keep, stop) = watch::channel(false);
        let mut expiring = ConnectionEnd {
            stop,
            expires: Some(Instant::now() + Duration::from_millis(30)),
            terms_at_start: 8,
            ..end
        };
        tokio::time::timeout(Duration::from_secs(1), expiring.ended())
            .await
            .unwrap();
    }
}
