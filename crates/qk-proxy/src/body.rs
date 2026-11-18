//! Small body wrappers used by the forwarder.

use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::watch;

/// A request body that reports when it has been sent in full.
///
/// The upstream's time to answer is counted from that moment, so an upload that is
/// still making progress is never mistaken for an upstream that is not answering.
pub(crate) struct Tracked<B> {
    inner: B,
    sent: watch::Sender<bool>,
}

impl<B: Body> Tracked<B> {
    pub(crate) fn new(inner: B) -> (Self, watch::Receiver<bool>) {
        let (sent, receiver) = watch::channel(inner.is_end_stream());
        (Tracked { inner, sent }, receiver)
    }
}

impl<B: Body + Unpin> Body for Tracked<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        let finished = match &frame {
            Poll::Pending => false,
            Poll::Ready(None | Some(Err(_))) => true,
            // A body of known length may never be polled past its last frame.
            Poll::Ready(Some(Ok(_))) => self.inner.is_end_stream(),
        };
        if finished {
            self.sent.send_replace(true);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A body that keeps `guard` alive for as long as the body itself lives. Used to
/// count a request as in flight until its response has been sent or abandoned.
pub(crate) struct Holding<B, G> {
    inner: B,
    _guard: G,
}

impl<B, G> Holding<B, G> {
    pub(crate) fn new(inner: B, guard: G) -> Self {
        Holding {
            inner,
            _guard: guard,
        }
    }
}

impl<B: Body + Unpin, G: Unpin> Body for Holding<B, G> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
