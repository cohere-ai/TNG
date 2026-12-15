use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use futures::channel::oneshot;
use futures::{AsyncRead, FutureExt as _};

/// An [`AsyncRead`] whose source arrives later through a oneshot channel.
///
/// The OHTTP client must create its response decryptor before the request writer moves into
/// the task that encrypts the request, but the response body only exists once the request has
/// been sent. The decryptor reads from this until the real body is supplied.
pub struct DeferredReader<R> {
    source: Option<oneshot::Receiver<R>>,
    inner: Option<R>,
}

impl<R> DeferredReader<R> {
    pub fn new() -> (oneshot::Sender<R>, Self) {
        let (tx, rx) = oneshot::channel();
        (
            tx,
            Self {
                source: Some(rx),
                inner: None,
            },
        )
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for DeferredReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(source) = self.source.as_mut() {
            let inner = ready!(source.poll_unpin(cx)).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "response body was never supplied",
                )
            })?;
            self.source = None;
            self.inner = Some(inner);
        }
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_read(cx, buf),
            None => Poll::Ready(Ok(0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DeferredReader;
    use futures::{executor::block_on, AsyncReadExt as _};

    #[test]
    fn reads_the_source_supplied_later() {
        let (tx, mut reader) = DeferredReader::new();
        tx.send(futures::io::Cursor::new(b"body".to_vec())).unwrap();
        let mut out = Vec::new();
        block_on(reader.read_to_end(&mut out)).unwrap();
        assert_eq!(out, b"body");
    }

    #[test]
    fn errors_when_the_source_is_dropped() {
        let (tx, mut reader) = DeferredReader::<futures::io::Cursor<Vec<u8>>>::new();
        drop(tx);
        let mut out = Vec::new();
        let err = block_on(reader.read_to_end(&mut out)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
}
