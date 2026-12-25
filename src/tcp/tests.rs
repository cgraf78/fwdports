use super::*;
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{FromRawFd as _, OwnedFd};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Connect a socket to its own port, as the kernel does by chance on Linux.
fn connect_to_itself() -> io::Result<TcpStream> {
    // SAFETY: socket takes plain integers, and the result is checked before use.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    // SAFETY: the descriptor is open, and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: every field of sockaddr_in may be zero.
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
    let mut length = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let name = (&raw mut address).cast::<libc::sockaddr>();
    // Port zero binds a free port, which getsockname then writes to `address`.
    // SAFETY: `name` and `length` describe `address`, which outlives the calls.
    unsafe {
        let fd = socket.as_raw_fd();
        assert_eq!(libc::bind(fd, name, length), 0);
        assert_eq!(libc::getsockname(fd, name, &raw mut length), 0);
        if libc::connect(fd, name, length) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(socket.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_connection_to_itself_is_refused_and_frees_its_port() {
    let stream = connect_to_itself().unwrap();
    let address = stream.local_addr().unwrap();
    assert_eq!(address, stream.peer_addr().unwrap());

    let error = refuse_itself(stream).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    TcpListener::bind(address).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn macos_makes_no_connection_to_itself() {
    let error = connect_to_itself().unwrap_err();

    assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
}

#[test]
fn a_connection_to_a_listener_opens() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();

    let stream = connect(&address, TIMEOUT).unwrap();

    assert_eq!(stream.peer_addr().unwrap(), address);
}
