// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Ties I/O to a lease. Each poll runs inside [`Lease::run`], so the check and
//! the system call it permits cannot be separated by a revocation (SEC-1).

use std::{
    future::Future,
    io,
    pin::{Pin, pin},
    task::{Context, Poll},
};

use aegis_scope::{Lease, Revoked};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, Revoked)
}

/// Drives `future` only while the lease holds. It must be a future whose polls
/// never block and never touch the authority.
pub(crate) async fn guarded<F: Future>(lease: &Lease, future: F) -> Result<F::Output, Revoked> {
    let mut future = pin!(future);
    std::future::poll_fn(
        |context| match lease.run(|| future.as_mut().poll(context)) {
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(revoked) => Poll::Ready(Err(revoked)),
        },
    )
    .await
}

/// Starts `future` only if the lease holds, then lets it finish. For work whose
/// start is what must be authorised, such as a name lookup handed to another
/// thread. Its first poll must not block or touch the authority.
pub(crate) async fn started_under<F: Future>(
    lease: &Lease,
    future: F,
) -> Result<F::Output, Revoked> {
    let mut future = pin!(future);
    let mut started = false;
    std::future::poll_fn(|context| {
        if started {
            return future.as_mut().poll(context).map(Ok);
        }
        started = true;
        match lease.run(|| future.as_mut().poll(context)) {
            Ok(poll) => poll.map(Ok),
            Err(revoked) => Poll::Ready(Err(revoked)),
        }
    })
    .await
}

/// A stream that reads and writes only while its lease holds. Closing is always
/// allowed.
#[derive(Debug)]
pub(crate) struct Guarded<S> {
    inner: S,
    lease: Lease,
}

impl<S: Unpin> Guarded<S> {
    pub(crate) fn new(inner: S, lease: Lease) -> Self {
        Self { inner, lease }
    }

    fn poll_leased<T>(
        &mut self,
        operation: impl FnOnce(Pin<&mut S>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let inner = &mut self.inner;
        self.lease
            .run(|| operation(Pin::new(inner)))
            .unwrap_or_else(|_| Poll::Ready(Err(refused())))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Guarded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_leased(|inner| inner.poll_read(context, buffer))
    }
}

// Vectored writes are deliberately left to the default, which uses `poll_write`.
impl<S: AsyncWrite + Unpin> AsyncWrite for Guarded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_leased(|inner| inner.poll_write(context, data))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_leased(|inner| inner.poll_flush(context))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use aegis_lease::Authority;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// A revocation with no wake-up and no surrounding `select`: the stream
    /// alone must stop the bytes.
    #[tokio::test]
    async fn nothing_crosses_a_revoked_stream_in_either_direction() {
        let authority = Authority::new();
        let (near, mut far) = duplex(64);
        let mut near = Guarded::new(near, authority.lease());
        near.write_all(b"before").await.unwrap();
        far.write_all(b"queued").await.unwrap();

        drop(authority.revoke());

        let error = near.write_all(b"after").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let mut buffer = [0u8; 16];
        let error = near.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(near.flush().await.is_err());

        // Closing still works, and only the bytes from before arrived.
        near.shutdown().await.unwrap();
        let mut received = Vec::new();
        far.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"before");
    }

    #[tokio::test]
    async fn a_revoked_lease_never_starts_the_operation() {
        let authority = Authority::new();
        let lease = authority.lease();
        drop(authority.revoke());
        let mut polled = false;
        let result = guarded(&lease, async { polled = true }).await;
        assert_eq!(result, Err(Revoked));
        assert!(!polled);
        let result = started_under(&lease, async { polled = true }).await;
        assert_eq!(result, Err(Revoked));
        assert!(!polled);
    }
}
