//! Opening the TCP connections that show whether somebody listens on a port.

use std::io;
use std::mem::size_of;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd as _;
use std::time::Duration;

/// Connect to `address` within `timeout`. A connection to itself counts as
/// refused, because nobody listens there.
///
/// The kernel picks the client's port from its ephemeral range. When a local
/// `address` lies in that range and nobody listens on it, the kernel can pick the
/// very port that is being connected to. On Linux, TCP then joins the socket to
/// itself, and a dead port looks alive. macOS fails such a connection.
pub fn connect(address: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    TcpStream::connect_timeout(address, timeout).and_then(refuse_itself)
}

fn refuse_itself(stream: TcpStream) -> io::Result<TcpStream> {
    // A peer that hung up already leaves no address to read. It was somebody else.
    if let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr()) {
        if local == peer {
            reset(stream);
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
    }
    Ok(stream)
}

/// Close `stream` with a reset. An ordinary close would keep the port in TIME_WAIT
/// for a minute, and the leg that wants to listen on it could not bind it.
fn reset(stream: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the descriptor is open, and the pointer and length describe `linger`,
    // which outlives the call. A failure leaves an ordinary close.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

#[cfg(test)]
mod tests;
