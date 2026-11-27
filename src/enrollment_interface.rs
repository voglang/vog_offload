//! Pin enrollment traffic to the interface holding the current Tailscale address.
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    ffi::{CStr, CString},
    io,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    ptr,
    time::Duration,
};

fn interface_name(ip: IpAddr) -> io::Result<CString> {
    let mut head = ptr::null_mut();
    // getifaddrs owns this list until freeifaddrs. Copy the name before release.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut entry = head;
    let mut found = None;
    let kind = if ip.is_loopback() {
        libc::IFF_LOOPBACK
    } else {
        libc::IFF_POINTOPOINT
    } as libc::c_uint;
    unsafe {
        while let Some(interface) = entry.as_ref() {
            entry = interface.ifa_next;
            if interface.ifa_flags & libc::IFF_UP as libc::c_uint != 0
                && interface.ifa_flags & kind != 0
                && crate::local_address::interface_ip(interface.ifa_addr) == Some(ip)
            {
                let name = CStr::from_ptr(interface.ifa_name);
                if found.replace(name.to_owned()).is_some() {
                    found = None;
                    break;
                }
            }
        }
        libc::freeifaddrs(head);
    }
    found.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "cannot identify a unique local enrollment interface",
        )
    })
}

fn scoped_socket(ip: IpAddr) -> io::Result<Socket> {
    let name = interface_name(ip)?;
    let socket = Socket::new(
        if ip.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    #[cfg(target_os = "macos")]
    {
        let index = std::num::NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
            .ok_or_else(io::Error::last_os_error)?;
        if ip.is_ipv4() {
            socket.bind_device_by_index_v4(Some(index))?;
        } else {
            socket.bind_device_by_index_v6(Some(index))?;
        }
    }
    #[cfg(target_os = "linux")]
    socket.bind_device(Some(name.as_bytes()))?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return Err(io::Error::other(
        "enrollment interface binding is unavailable",
    ));
    Ok(socket)
}

pub(super) fn listener(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = scoped_socket(address.ip())?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(16)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

pub(super) fn connect_peer(
    peer: SocketAddr,
    self_ips: &[IpAddr],
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut error = io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no local Tailscale interface for destination",
    );
    for &local in self_ips
        .iter()
        .filter(|ip| ip.is_ipv4() == peer.is_ipv4() && !ip.is_loopback())
    {
        let attempt = (|| {
            let socket = scoped_socket(local)?;
            socket.bind(&SocketAddr::new(local, 0).into())?;
            socket.connect_timeout(&peer.into(), timeout)?;
            Ok(socket.into())
        })();
        match attempt {
            Ok(stream) => return Ok(stream),
            Err(err) => error = err,
        }
    }
    Err(error)
}
