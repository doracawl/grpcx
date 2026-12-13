// TCP transport: byte-stream chunks through the DatagramTransport
// seam (the pumps are chunk-oriented, TCP boundaries don't
// matter). Shared by h2c, tcp-mux and ws-mux.
//
// Writes never spin. What the kernel does not take stays queued in
// the transport: an event loop flushes it when the socket turns
// writable (`send_queued` / `flush`), a blocking caller parks in
// the kernel until there is room (`send`).

use super::DatagramTransport;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
))]
use super::FdParker;
use crate::RpcError;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::time::Duration;

/// Longest a blocking send waits without the peer taking a byte.
const SEND_STALL: Duration = Duration::from_secs(30);

/// Non-blocking TCP transport.
pub struct TcpTransport {
    stream: std::net::TcpStream,
    buf: Box<[u8; 65536]>,
    /// Bytes queued for the socket, from `out_pos` on.
    out: Vec<u8>,
    out_pos: usize,
    /// Reactor handle for the idle park; built on first
    /// [`DatagramTransport::wait_readable`].
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    parker: Option<FdParker>,
    /// Same for a blocking send waiting for room.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    write_parker: Option<FdParker>,
}

impl TcpTransport {
    /// Connect to `addr`.
    pub fn connect(addr: &str) -> Result<Self, RpcError> {
        let stream = std::net::TcpStream::connect(addr)
            .map_err(|_| RpcError::Transport("tcp: connect failed"))?;
        Self::from_stream(stream)
    }

    /// Wrap an accepted stream (server side).
    pub fn from_stream(stream: std::net::TcpStream) -> Result<Self, RpcError> {
        stream
            .set_nonblocking(true)
            .map_err(|_| RpcError::Transport("tcp: nonblocking failed"))?;
        stream.set_nodelay(true).ok();
        Ok(TcpTransport {
            stream,
            buf: Box::new([0u8; 65536]),
            out: Vec::new(),
            out_pos: 0,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd"
            ))]
            parker: None,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd"
            ))]
            write_parker: None,
        })
    }

    /// Write `bytes` until the socket refuses more; how many went.
    fn write_some(&mut self, bytes: &[u8]) -> Result<usize, RpcError> {
        use std::io::Write;
        let mut off = 0;
        while off < bytes.len() {
            match self.stream.write(&bytes[off..]) {
                Ok(0) => return Err(RpcError::Transport("tcp: peer closed")),
                Ok(n) => off += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(RpcError::Transport("tcp: write failed")),
            }
        }
        Ok(off)
    }

    /// Park until the socket may take more bytes, at most `timeout`.
    fn wait_writable(&mut self, timeout: Duration) -> Result<(), RpcError> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        ))]
        {
            use std::os::fd::AsRawFd;
            if self.write_parker.is_none() {
                let fd = self.stream.as_raw_fd();
                self.write_parker = Some(FdParker::watch(fd, grpcx_io::Interest::WRITABLE)?);
            }
            if let Some(p) = self.write_parker.as_mut() {
                p.park(timeout)?;
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        )))]
        {
            let _ = timeout;
            std::thread::yield_now();
        }
        Ok(())
    }
}

impl DatagramTransport for TcpTransport {
    /// Send all of `chunk`, parking in the kernel while the socket
    /// is full; fails once the peer took nothing for 30 s.
    fn send(&mut self, chunk: &[u8]) -> Result<(), RpcError> {
        self.send_queued(chunk)?;
        let mut left = self.flush()?;
        let mut since = std::time::Instant::now();
        while left > 0 {
            if since.elapsed() >= SEND_STALL {
                return Err(RpcError::Transport("tcp: send stalled"));
            }
            self.wait_writable(SEND_STALL - since.elapsed())?;
            let now_left = self.flush()?;
            if now_left < left {
                since = std::time::Instant::now();
            }
            left = now_left;
        }
        Ok(())
    }

    fn send_queued(&mut self, chunk: &[u8]) -> Result<(), RpcError> {
        if self.out_pos == self.out.len() {
            let n = self.write_some(chunk)?;
            self.out.clear();
            self.out_pos = 0;
            self.out.extend_from_slice(&chunk[n..]);
        } else {
            self.out.extend_from_slice(chunk);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<usize, RpcError> {
        if self.out_pos < self.out.len() {
            let out = core::mem::take(&mut self.out);
            let r = self.write_some(&out[self.out_pos..]);
            self.out = out;
            self.out_pos += r?;
        }
        if self.out_pos == self.out.len() {
            self.out.clear();
            self.out_pos = 0;
            // a burst's backlog does not stay allocated
            if self.out.capacity() > 256 * 1024 {
                self.out = Vec::new();
            }
        } else if self.out_pos > self.out.len() / 2 {
            self.out.drain(..self.out_pos);
            self.out_pos = 0;
        }
        Ok(self.out.len() - self.out_pos)
    }

    fn shutdown_write(&mut self) {
        // a peer already gone has nothing left to tell
        let _ = self.stream.shutdown(std::net::Shutdown::Write);
    }

    fn recv(&mut self) -> Result<Option<Vec<u8>>, RpcError> {
        use std::io::Read;
        match self.stream.read(&mut self.buf[..]) {
            Ok(0) => Err(RpcError::Transport("tcp: peer closed")),
            Ok(n) => Ok(Some(self.buf[..n].to_vec())),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(_) => Err(RpcError::Transport("tcp: read failed")),
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    ))]
    fn wait_readable(&mut self, timeout: Duration) -> Result<bool, RpcError> {
        use std::os::fd::AsRawFd;
        if self.parker.is_none() {
            self.parker = Some(FdParker::new(self.stream.as_raw_fd())?);
        }
        if let Some(p) = self.parker.as_mut() {
            p.park(timeout)?;
        }
        Ok(true)
    }
}

#[cfg(any(feature = "transport-h2-tls", feature = "transport-ws-mux-tls"))]
#[path = "tls_transport.rs"]
mod tls;
#[cfg(any(feature = "transport-h2-tls", feature = "transport-ws-mux-tls"))]
pub use tls::TlsTransport;
