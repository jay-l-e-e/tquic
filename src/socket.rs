use std::io;
use std::net::SocketAddr;

use mio::net::UdpSocket;

use crate::EcnCodepoint;

const CHROMIUM_RECEIVE_BUFFER_SIZE: i32 = 1024 * 1024;

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod platform {
    use std::io;
    use std::mem;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use std::net::SocketAddr;
    use std::net::SocketAddrV4;
    use std::net::SocketAddrV6;
    use std::os::fd::AsRawFd;
    use std::ptr;

    use mio::net::UdpSocket;

    use crate::EcnCodepoint;

    const CONTROL_BUFFER_LENGTH: usize = 512;

    pub(super) const NOT_IMPLEMENTED_ERRORS: [libc::c_int; 3] =
        [libc::ENOSYS, libc::ENOTSUP, libc::ENOPROTOOPT];

    #[cfg(target_vendor = "apple")]
    const TOS_CONTROL_TYPE: libc::c_int = libc::IP_RECVTOS;

    #[cfg(not(target_vendor = "apple"))]
    const TOS_CONTROL_TYPE: libc::c_int = libc::IP_TOS;

    #[repr(align(8))]
    struct ControlBuffer([u8; CONTROL_BUFFER_LENGTH]);

    pub(super) struct Receiver;

    pub(super) fn read_option(
        socket: &UdpSocket,
        level: libc::c_int,
        name: libc::c_int,
    ) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut length = mem::size_of::<libc::c_int>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&mut value as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    fn read_socket_address(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
        match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                let address = unsafe {
                    &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
                    u16::from_be(address.sin_port),
                )))
            }
            libc::AF_INET6 => {
                let address = unsafe {
                    &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(address.sin6_addr.s6_addr),
                    u16::from_be(address.sin6_port),
                    address.sin6_flowinfo,
                    address.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
        }
    }

    pub(super) fn read_ecn_codepoint(message: &libc::msghdr) -> EcnCodepoint {
        if message.msg_controllen == 0 {
            return EcnCodepoint::NotEct;
        }

        let octet_length = unsafe { libc::CMSG_LEN(mem::size_of::<u8>() as libc::c_uint) };
        let integer_length =
            unsafe { libc::CMSG_LEN(mem::size_of::<libc::c_int>() as libc::c_uint) };
        let mut header = unsafe { libc::CMSG_FIRSTHDR(message) };
        while !header.is_null() {
            let control = unsafe { &*header };
            let data = unsafe { libc::CMSG_DATA(header) };
            if control.cmsg_level == libc::IPPROTO_IP
                && control.cmsg_type == TOS_CONTROL_TYPE
                && control.cmsg_len >= octet_length as _
            {
                return EcnCodepoint::from(unsafe { *data });
            }
            if control.cmsg_level == libc::IPPROTO_IPV6
                && control.cmsg_type == libc::IPV6_TCLASS
                && control.cmsg_len >= integer_length as _
            {
                let traffic_class = unsafe { ptr::read_unaligned(data.cast::<libc::c_int>()) };
                return EcnCodepoint::from(traffic_class as u8);
            }
            if control.cmsg_level == libc::IPPROTO_IPV6
                && control.cmsg_type == libc::IPV6_TCLASS
                && control.cmsg_len >= octet_length as _
            {
                return EcnCodepoint::from(unsafe { *data });
            }
            header = unsafe { libc::CMSG_NXTHDR(message, header) };
        }
        EcnCodepoint::NotEct
    }

    fn update_option(
        socket: &UdpSocket,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> io::Result<()> {
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&value as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn create_receiver(socket: &UdpSocket) -> io::Result<Receiver> {
        if socket.local_addr()?.is_ipv6() {
            update_option(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1)?;
            if cfg!(target_vendor = "apple")
                || read_option(socket, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? != 0
            {
                return Ok(Receiver);
            }
        }
        update_option(socket, libc::IPPROTO_IP, libc::IP_RECVTOS, 1)?;
        Ok(Receiver)
    }

    pub(super) fn update_receive_buffer_size(
        socket: &UdpSocket,
        size: libc::c_int,
    ) -> io::Result<()> {
        update_option(socket, libc::SOL_SOCKET, libc::SO_RCVBUF, size)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn update_do_not_fragment(socket: &UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.is_ipv6() {
            update_option(
                socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DO,
            )?;
            if read_option(socket, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? != 0 {
                return Ok(());
            }
        }
        update_option(
            socket,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        )
    }

    #[cfg(target_os = "macos")]
    pub(super) fn update_do_not_fragment(socket: &UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.is_ipv6() {
            return update_option(socket, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1);
        }
        update_option(socket, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)
    }

    #[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
    pub(super) fn update_do_not_fragment(_socket: &UdpSocket) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn receive_from(
        _receiver: &Receiver,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, EcnCodepoint)> {
        socket.try_io(|| {
            let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
            let mut data = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: buffer.len(),
            };
            let mut control = ControlBuffer([0; CONTROL_BUFFER_LENGTH]);
            let mut message: libc::msghdr = unsafe { mem::zeroed() };
            message.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
            message.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            message.msg_iov = &mut data;
            message.msg_iovlen = 1;
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = CONTROL_BUFFER_LENGTH as _;
            let read_length = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
            if read_length < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((
                read_length as usize,
                read_socket_address(&storage)?,
                read_ecn_codepoint(&message),
            ))
        })
    }
}

#[cfg(windows)]
mod platform {
    use std::io;
    use std::mem;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use std::net::SocketAddr;
    use std::net::SocketAddrV4;
    use std::net::SocketAddrV6;
    use std::os::windows::io::AsRawSocket;
    use std::ptr;

    use mio::net::UdpSocket;
    use winapi::ctypes::c_int;
    use winapi::shared::guiddef::GUID;
    use winapi::shared::minwindef::DWORD;
    use winapi::shared::minwindef::ULONG;
    use winapi::shared::winerror::ERROR_CALL_NOT_IMPLEMENTED;
    use winapi::shared::ws2def::AF_INET;
    use winapi::shared::ws2def::AF_INET6;
    use winapi::shared::ws2def::IPPROTO_IP;
    use winapi::shared::ws2def::IPPROTO_IPV6;
    use winapi::shared::ws2def::SIO_GET_EXTENSION_FUNCTION_POINTER;
    use winapi::shared::ws2def::SO_RCVBUF;
    use winapi::shared::ws2def::SOCKADDR;
    use winapi::shared::ws2def::SOCKADDR_IN;
    use winapi::shared::ws2def::SOCKADDR_STORAGE;
    use winapi::shared::ws2def::SOL_SOCKET;
    use winapi::shared::ws2def::WSABUF;
    use winapi::shared::ws2def::WSACMSGHDR;
    use winapi::shared::ws2def::WSAMSG;
    use winapi::shared::ws2ipdef::IP_DONTFRAGMENT;
    use winapi::shared::ws2ipdef::IPV6_V6ONLY;
    use winapi::shared::ws2ipdef::SOCKADDR_IN6_LH;
    use winapi::um::mswsock::LPFN_WSARECVMSG;
    use winapi::um::mswsock::WSAID_WSARECVMSG;
    use winapi::um::winsock2::SOCKET;
    use winapi::um::winsock2::SOCKET_ERROR;
    use winapi::um::winsock2::WSAGetLastError;
    use winapi::um::winsock2::WSAIoctl;
    use winapi::um::winsock2::getsockopt;
    use winapi::um::winsock2::setsockopt;

    use crate::EcnCodepoint;

    pub(super) const IP_ECN: c_int = 50;

    const IP_RECVECN: c_int = 50;

    pub(super) const IPV6_ECN: c_int = 50;

    const IPV6_RECVECN: c_int = 50;

    pub(super) const NOT_IMPLEMENTED_ERRORS: [c_int; 1] = [ERROR_CALL_NOT_IMPLEMENTED as c_int];

    pub(super) const fn align_control_header(length: usize) -> usize {
        let alignment = mem::align_of::<WSACMSGHDR>();
        (length + alignment - 1) & !(alignment - 1)
    }

    pub(super) const fn align_control_data(length: usize) -> usize {
        let alignment = mem::size_of::<usize>();
        (length + alignment - 1) & !(alignment - 1)
    }

    pub(super) const CONTROL_BUFFER_LENGTH: usize = align_control_data(
        mem::size_of::<WSACMSGHDR>() + align_control_header(mem::size_of::<c_int>()),
    );

    pub(super) struct Receiver {
        receive_message: LPFN_WSARECVMSG,
    }

    fn read_last_error() -> io::Error {
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    fn read_raw_socket(socket: &UdpSocket) -> SOCKET {
        socket.as_raw_socket() as SOCKET
    }

    pub(super) fn read_option(socket: &UdpSocket, level: c_int, name: c_int) -> io::Result<c_int> {
        let mut value: c_int = 0;
        let mut length = mem::size_of::<c_int>() as c_int;
        let result = unsafe {
            getsockopt(
                read_raw_socket(socket),
                level,
                name,
                (&mut value as *mut c_int).cast(),
                &mut length,
            )
        };
        if result == SOCKET_ERROR {
            return Err(read_last_error());
        }
        Ok(value)
    }

    fn read_receive_message(socket: &UdpSocket) -> io::Result<LPFN_WSARECVMSG> {
        let mut message_code = WSAID_WSARECVMSG;
        let mut receive_message: LPFN_WSARECVMSG = None;
        let mut length: DWORD = 0;
        let result = unsafe {
            WSAIoctl(
                read_raw_socket(socket),
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&mut message_code as *mut GUID).cast(),
                mem::size_of::<GUID>() as DWORD,
                (&mut receive_message as *mut LPFN_WSARECVMSG).cast(),
                mem::size_of::<LPFN_WSARECVMSG>() as DWORD,
                &mut length,
                ptr::null_mut(),
                None,
            )
        };
        if result == SOCKET_ERROR || receive_message.is_none() {
            return Err(read_last_error());
        }
        Ok(receive_message)
    }

    fn read_socket_address(storage: &SOCKADDR_STORAGE) -> io::Result<SocketAddr> {
        match c_int::from(storage.ss_family) {
            AF_INET => {
                let address =
                    unsafe { &*(storage as *const SOCKADDR_STORAGE).cast::<SOCKADDR_IN>() };
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(unsafe { *address.sin_addr.S_un.S_addr() })),
                    u16::from_be(address.sin_port),
                )))
            }
            AF_INET6 => {
                let address =
                    unsafe { &*(storage as *const SOCKADDR_STORAGE).cast::<SOCKADDR_IN6_LH>() };
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(unsafe { *address.sin6_addr.u.Byte() }),
                    u16::from_be(address.sin6_port),
                    address.sin6_flowinfo,
                    unsafe { *address.u.sin6_scope_id() },
                )))
            }
            _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
        }
    }

    pub(super) fn read_ecn_codepoint(message: &WSAMSG) -> EcnCodepoint {
        let control_length = message.Control.len as usize;
        let header_length = mem::size_of::<WSACMSGHDR>();
        let data_offset = align_control_data(header_length);
        let mut offset = 0;
        while offset + header_length <= control_length {
            let header = unsafe {
                ptr::read_unaligned(message.Control.buf.add(offset).cast::<WSACMSGHDR>())
            };
            let is_ecn = (header.cmsg_level == IPPROTO_IPV6 as c_int
                && header.cmsg_type == IPV6_ECN)
                || (header.cmsg_level == IPPROTO_IP && header.cmsg_type == IP_ECN);
            if is_ecn && offset + data_offset + mem::size_of::<c_int>() <= control_length {
                let ecn = unsafe {
                    ptr::read_unaligned(
                        message
                            .Control
                            .buf
                            .add(offset + data_offset)
                            .cast::<c_int>(),
                    )
                };
                return EcnCodepoint::from(ecn as u8);
            }
            let next_offset = offset + align_control_header(header.cmsg_len);
            if next_offset <= offset {
                break;
            }
            offset = next_offset;
        }
        EcnCodepoint::NotEct
    }

    fn update_option(
        socket: &UdpSocket,
        level: c_int,
        name: c_int,
        value: c_int,
    ) -> io::Result<()> {
        let result = unsafe {
            setsockopt(
                read_raw_socket(socket),
                level,
                name,
                (&value as *const c_int).cast(),
                mem::size_of::<c_int>() as c_int,
            )
        };
        if result == SOCKET_ERROR {
            return Err(read_last_error());
        }
        Ok(())
    }

    pub(super) fn create_receiver(socket: &UdpSocket) -> io::Result<Receiver> {
        let mut v6_only = 0;
        if let SocketAddr::V6(address) = socket.local_addr()?
            && address.ip().to_ipv4_mapped().is_none()
        {
            update_option(socket, IPPROTO_IPV6 as c_int, IPV6_RECVECN, 1)?;
            v6_only = if address.ip().is_unspecified() {
                read_option(socket, IPPROTO_IPV6 as c_int, IPV6_V6ONLY)?
            } else {
                1
            };
        }
        if v6_only == 0 {
            update_option(socket, IPPROTO_IP, IP_RECVECN, 1)?;
        }
        Ok(Receiver {
            receive_message: read_receive_message(socket)?,
        })
    }

    pub(super) fn update_receive_buffer_size(socket: &UdpSocket, size: c_int) -> io::Result<()> {
        update_option(socket, SOL_SOCKET, SO_RCVBUF, size)?;
        if read_option(socket, SOL_SOCKET, SO_RCVBUF)? < size {
            return Err(io::Error::other(
                "the socket receive buffer size cannot be changed",
            ));
        }
        Ok(())
    }

    pub(super) fn update_do_not_fragment(socket: &UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.is_ipv6() {
            return Ok(());
        }
        update_option(socket, IPPROTO_IP, IP_DONTFRAGMENT, 1)
    }

    pub(super) fn receive_from(
        receiver: &Receiver,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, EcnCodepoint)> {
        let receive_message = receiver
            .receive_message
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
        socket.try_io(|| {
            let mut storage: SOCKADDR_STORAGE = unsafe { mem::zeroed() };
            let mut data = WSABUF {
                len: buffer.len() as ULONG,
                buf: buffer.as_mut_ptr().cast(),
            };
            let mut control = [0_usize; CONTROL_BUFFER_LENGTH / mem::size_of::<usize>()];
            let mut message = WSAMSG {
                name: (&mut storage as *mut SOCKADDR_STORAGE).cast::<SOCKADDR>(),
                namelen: mem::size_of::<SOCKADDR_STORAGE>() as c_int,
                lpBuffers: &mut data,
                dwBufferCount: 1,
                Control: WSABUF {
                    len: CONTROL_BUFFER_LENGTH as ULONG,
                    buf: control.as_mut_ptr().cast(),
                },
                dwFlags: 0,
            };
            let mut read_length: DWORD = 0;
            let result = unsafe {
                receive_message(
                    read_raw_socket(socket),
                    &mut message,
                    &mut read_length,
                    ptr::null_mut(),
                    None,
                )
            };
            if result == SOCKET_ERROR {
                return Err(read_last_error());
            }
            Ok((
                read_length as usize,
                read_socket_address(&storage)?,
                read_ecn_codepoint(&message),
            ))
        })
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
)))]
mod platform {
    use std::io;
    use std::net::SocketAddr;

    use mio::net::UdpSocket;

    use crate::EcnCodepoint;

    pub(super) const NOT_IMPLEMENTED_ERRORS: [i32; 0] = [];

    pub(super) struct Receiver;

    pub(super) fn create_receiver(_socket: &UdpSocket) -> io::Result<Receiver> {
        Ok(Receiver)
    }

    pub(super) fn update_receive_buffer_size(_socket: &UdpSocket, _size: i32) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn update_do_not_fragment(_socket: &UdpSocket) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn receive_from(
        _receiver: &Receiver,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, EcnCodepoint)> {
        let (read_length, address) = socket.recv_from(buffer)?;
        Ok((read_length, address, EcnCodepoint::NotEct))
    }
}

fn check_not_implemented(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .is_some_and(|code| platform::NOT_IMPLEMENTED_ERRORS.contains(&code))
}

pub(crate) struct EcnSocket {
    pub(crate) udp_socket: UdpSocket,
    receiver: platform::Receiver,
}

impl EcnSocket {
    pub(crate) fn create(udp_socket: UdpSocket) -> io::Result<Self> {
        platform::update_receive_buffer_size(&udp_socket, CHROMIUM_RECEIVE_BUFFER_SIZE)?;
        if let Err(error) = platform::update_do_not_fragment(&udp_socket)
            && !check_not_implemented(&error)
        {
            return Err(error);
        }
        let receiver = platform::create_receiver(&udp_socket)?;
        Ok(EcnSocket {
            udp_socket,
            receiver,
        })
    }

    pub(crate) fn receive_from(
        &self,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, EcnCodepoint)> {
        platform::receive_from(&self.receiver, &self.udp_socket, buffer)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use std::thread;
    use std::time::Duration;
    use std::time::Instant;

    use super::*;

    const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

    const RECEIVE_RETRY_INTERVAL: Duration = Duration::from_millis(5);

    #[cfg(windows)]
    const SENDABLE_MARKS: [(u8, EcnCodepoint); 2] =
        [(0b10, EcnCodepoint::Ect0), (0b01, EcnCodepoint::Ect1)];

    #[cfg(not(windows))]
    const SENDABLE_MARKS: [(u8, EcnCodepoint); 3] = [
        (0b10, EcnCodepoint::Ect0),
        (0b01, EcnCodepoint::Ect1),
        (0b11, EcnCodepoint::Ce),
    ];

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn send_marked(
        sender: &std::net::UdpSocket,
        destination: SocketAddr,
        payload: &[u8],
        traffic_class: u8,
    ) {
        use std::os::fd::AsRawFd;

        let value = libc::c_int::from(traffic_class);
        let (level, name) = if destination.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_TOS)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        };
        let result = unsafe {
            libc::setsockopt(
                sender.as_raw_fd(),
                level,
                name,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        sender.send_to(payload, destination).unwrap();
    }

    #[cfg(windows)]
    fn create_ecn_control(
        control: &mut [usize],
        level: winapi::ctypes::c_int,
        name: winapi::ctypes::c_int,
        value: winapi::ctypes::c_int,
    ) -> winapi::shared::ws2def::WSABUF {
        use std::mem;
        use std::ptr;

        use winapi::ctypes::c_int;
        use winapi::shared::minwindef::ULONG;
        use winapi::shared::ws2def::WSABUF;
        use winapi::shared::ws2def::WSACMSGHDR;

        let data_offset = platform::align_control_data(mem::size_of::<WSACMSGHDR>());
        let control_pointer = control.as_mut_ptr().cast::<u8>();
        unsafe {
            ptr::write_unaligned(
                control_pointer.cast::<WSACMSGHDR>(),
                WSACMSGHDR {
                    cmsg_len: data_offset + mem::size_of::<c_int>(),
                    cmsg_level: level,
                    cmsg_type: name,
                },
            );
            ptr::write_unaligned(control_pointer.add(data_offset).cast::<c_int>(), value);
        }
        WSABUF {
            len: platform::CONTROL_BUFFER_LENGTH as ULONG,
            buf: control_pointer.cast(),
        }
    }

    #[cfg(windows)]
    fn send_marked(
        sender: &std::net::UdpSocket,
        destination: SocketAddr,
        payload: &[u8],
        traffic_class: u8,
    ) {
        use std::mem;
        use std::os::windows::io::AsRawSocket;
        use std::ptr;

        use winapi::ctypes::c_int;
        use winapi::shared::minwindef::DWORD;
        use winapi::shared::minwindef::ULONG;
        use winapi::shared::ws2def::AF_INET;
        use winapi::shared::ws2def::AF_INET6;
        use winapi::shared::ws2def::IPPROTO_IP;
        use winapi::shared::ws2def::IPPROTO_IPV6;
        use winapi::shared::ws2def::SOCKADDR;
        use winapi::shared::ws2def::SOCKADDR_IN;
        use winapi::shared::ws2def::SOCKADDR_STORAGE;
        use winapi::shared::ws2def::WSABUF;
        use winapi::shared::ws2def::WSAMSG;
        use winapi::shared::ws2ipdef::SOCKADDR_IN6_LH;
        use winapi::um::winsock2::SOCKET;
        use winapi::um::winsock2::WSAGetLastError;
        use winapi::um::winsock2::WSASendMsg;

        let mut storage: SOCKADDR_STORAGE = unsafe { mem::zeroed() };
        let (address_length, level, name) = match destination {
            SocketAddr::V4(destination) => {
                let address =
                    unsafe { &mut *(&mut storage as *mut SOCKADDR_STORAGE).cast::<SOCKADDR_IN>() };
                address.sin_family = AF_INET as u16;
                address.sin_port = destination.port().to_be();
                unsafe {
                    *address.sin_addr.S_un.S_addr_mut() = u32::from(*destination.ip()).to_be();
                }
                (mem::size_of::<SOCKADDR_IN>(), IPPROTO_IP, platform::IP_ECN)
            }
            SocketAddr::V6(destination) => {
                let address = unsafe {
                    &mut *(&mut storage as *mut SOCKADDR_STORAGE).cast::<SOCKADDR_IN6_LH>()
                };
                address.sin6_family = AF_INET6 as u16;
                address.sin6_port = destination.port().to_be();
                unsafe {
                    *address.sin6_addr.u.Byte_mut() = destination.ip().octets();
                }
                (
                    mem::size_of::<SOCKADDR_IN6_LH>(),
                    IPPROTO_IPV6 as c_int,
                    platform::IPV6_ECN,
                )
            }
        };
        let mut control = [0_usize; platform::CONTROL_BUFFER_LENGTH / mem::size_of::<usize>()];
        let mut data = WSABUF {
            len: payload.len() as ULONG,
            buf: payload.as_ptr().cast_mut().cast(),
        };
        let mut message = WSAMSG {
            name: (&mut storage as *mut SOCKADDR_STORAGE).cast::<SOCKADDR>(),
            namelen: address_length as c_int,
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: create_ecn_control(&mut control, level, name, c_int::from(traffic_class)),
            dwFlags: 0,
        };
        let mut sent_length: DWORD = 0;
        let result = unsafe {
            WSASendMsg(
                sender.as_raw_socket() as SOCKET,
                &mut message,
                0,
                &mut sent_length,
                ptr::null_mut(),
                None,
            )
        };
        assert_eq!(
            result,
            0,
            "{}",
            io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
        );
    }

    fn bind_pair(address: IpAddr) -> (EcnSocket, std::net::UdpSocket) {
        let receiver = std::net::UdpSocket::bind(SocketAddr::new(address, 0)).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let receiver = EcnSocket::create(UdpSocket::from_std(receiver)).unwrap();
        let sender = std::net::UdpSocket::bind(SocketAddr::new(address, 0)).unwrap();
        (receiver, sender)
    }

    fn receive(receiver: &EcnSocket) -> (Vec<u8>, SocketAddr, EcnCodepoint) {
        let mut buffer = [0; 1500];
        let deadline = Instant::now() + RECEIVE_TIMEOUT;
        loop {
            match receiver.receive_from(&mut buffer) {
                Ok((read_length, source, ecn_codepoint)) => {
                    return (buffer[..read_length].to_vec(), source, ecn_codepoint);
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(RECEIVE_RETRY_INTERVAL);
                }
                Err(error) => panic!("{error}"),
            }
        }
    }

    #[test]
    fn an_unmarked_datagram_reads_as_not_ect_with_its_source() {
        let (receiver, sender) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let destination = receiver.udp_socket.local_addr().unwrap();
        let mut buffer = [0; 1500];

        assert_eq!(
            receiver.receive_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        sender.send_to(b"unmarked", destination).unwrap();
        assert_eq!(
            receive(&receiver),
            (
                b"unmarked".to_vec(),
                sender.local_addr().unwrap(),
                EcnCodepoint::NotEct
            )
        );
    }

    #[cfg(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple"
    ))]
    #[test]
    fn marked_datagrams_read_with_their_ecn_codepoint_on_both_families() {
        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let (receiver, sender) = bind_pair(address);
            let destination = receiver.udp_socket.local_addr().unwrap();
            for (traffic_class, ecn_codepoint) in SENDABLE_MARKS {
                send_marked(&sender, destination, b"marked", traffic_class);
                assert_eq!(
                    receive(&receiver),
                    (
                        b"marked".to_vec(),
                        sender.local_addr().unwrap(),
                        ecn_codepoint
                    ),
                    "{address} {traffic_class}"
                );
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn a_quic_socket_asks_for_a_larger_receive_buffer_than_the_system_gives_by_default() {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let untouched = UdpSocket::from_std(std::net::UdpSocket::bind(address).unwrap());
        let (configured, _) = bind_pair(address.ip());
        let read = |socket: &UdpSocket| {
            platform::read_option(socket, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap()
        };

        assert!(
            read(&configured.udp_socket) > read(&untouched),
            "QuicSessionPool sets kQuicSocketReceiveBufferSize, 1 MB, through UDPSocketPosix::SetReceiveBufferSize; the system grants as much of it as its limit allows"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_quic_socket_has_the_receive_buffer_chrome_sets_on_windows() {
        use winapi::shared::ws2def::SO_RCVBUF;
        use winapi::shared::ws2def::SOL_SOCKET;

        let (socket, _) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

        assert_eq!(
            platform::read_option(&socket.udp_socket, SOL_SOCKET, SO_RCVBUF).unwrap(),
            CHROMIUM_RECEIVE_BUFFER_SIZE,
            "QuicSessionPool sets kQuicSocketReceiveBufferSize, 1 MB, and UDPSocketWin::SetReceiveBufferSize fails unless getsockopt then reads at least that"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_quic_socket_forbids_fragmentation_on_both_families_as_chrome_sets_it_on_linux() {
        let (ipv4, _) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (ipv6, _) = bind_pair(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let read = |socket: &EcnSocket, level, name| {
            platform::read_option(&socket.udp_socket, level, name).unwrap()
        };
        let is_ipv6_only = read(&ipv6, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) != 0;

        assert_eq!(
            (
                read(&ipv4, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
                read(&ipv6, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
                is_ipv6_only
                    || read(&ipv6, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER) == libc::IP_PMTUDISC_DO,
            ),
            (libc::IP_PMTUDISC_DO, libc::IPV6_PMTUDISC_DO, true),
            "UDPSocketPosix::SetDoNotFragment sets IP_MTU_DISCOVER to IP_PMTUDISC_DO on an IPv4 socket, and IPV6_MTU_DISCOVER to IPV6_PMTUDISC_DO on an IPv6 socket, which also gets IP_PMTUDISC_DO unless it is IPV6_V6ONLY"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_quic_socket_forbids_fragmentation_on_both_families_as_chrome_sets_it_on_macos() {
        let (ipv4, _) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (ipv6, _) = bind_pair(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let read = |socket: &EcnSocket, level, name| {
            platform::read_option(&socket.udp_socket, level, name).unwrap()
        };

        assert_eq!(
            (
                read(&ipv4, libc::IPPROTO_IP, libc::IP_DONTFRAG) != 0,
                read(&ipv6, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG) != 0,
            ),
            (true, true),
            "UDPSocketPosix::SetDoNotFragment sets IP_DONTFRAG on an IPv4 socket and IPV6_DONTFRAG on an IPv6 socket on macOS"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_quic_socket_forbids_fragmentation_on_ipv4_only_as_chrome_sets_it_on_windows() {
        use winapi::ctypes::c_int;
        use winapi::shared::ws2def::IPPROTO_IP;
        use winapi::shared::ws2def::IPPROTO_IPV6;
        use winapi::shared::ws2ipdef::IP_DONTFRAGMENT;
        use winapi::shared::ws2ipdef::IPV6_DONTFRAG;

        let (ipv4, _) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (ipv6, _) = bind_pair(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let read = |socket: &EcnSocket, level, name| {
            platform::read_option(&socket.udp_socket, level, name).unwrap()
        };

        assert_eq!(
            (
                read(&ipv4, IPPROTO_IP, IP_DONTFRAGMENT),
                read(&ipv6, IPPROTO_IPV6 as c_int, IPV6_DONTFRAG),
            ),
            (1, 0),
            "UDPSocketWin::SetDoNotFragment sets IP_DONTFRAGMENT on an IPv4 socket and returns OK without touching an IPv6 socket"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn only_an_option_the_system_does_not_implement_leaves_a_quic_socket_fragmentable() {
        assert_eq!(
            [
                libc::ENOSYS,
                libc::ENOTSUP,
                libc::ENOPROTOOPT,
                libc::EINVAL,
                libc::EACCES
            ]
            .map(|code| check_not_implemented(&io::Error::from_raw_os_error(code))),
            [true, true, true, false, false],
            "QuicSessionPool ignores the ERR_NOT_IMPLEMENTED that MapSystemError makes of ENOSYS, ENOTSUP and ENOPROTOOPT when SetDoNotFragment fails, and fails the session on any other error"
        );
    }

    #[cfg(windows)]
    #[test]
    fn only_an_option_windows_does_not_implement_leaves_a_quic_socket_fragmentable() {
        use winapi::shared::winerror::ERROR_CALL_NOT_IMPLEMENTED;
        use winapi::um::winsock2::WSAEINVAL;
        use winapi::um::winsock2::WSAENOPROTOOPT;

        assert_eq!(
            [ERROR_CALL_NOT_IMPLEMENTED as i32, WSAENOPROTOOPT, WSAEINVAL]
                .map(|code| check_not_implemented(&io::Error::from_raw_os_error(code))),
            [true, false, false],
            "QuicSessionPool ignores the ERR_NOT_IMPLEMENTED that MapSystemError makes of ERROR_CALL_NOT_IMPLEMENTED when SetDoNotFragment fails, and fails the session on any other error, WSAENOPROTOOPT included"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn a_traffic_class_control_message_of_one_octet_reads_as_its_ecn_codepoint() {
        use std::mem;

        let mut control = [0_usize; 8];
        let header = control.as_mut_ptr().cast::<libc::cmsghdr>();
        let mut message: libc::msghdr = unsafe { mem::zeroed() };

        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen =
            unsafe { libc::CMSG_SPACE(mem::size_of::<u8>() as libc::c_uint) } as _;
        unsafe {
            (*header).cmsg_level = libc::IPPROTO_IPV6;
            (*header).cmsg_type = libc::IPV6_TCLASS;
            (*header).cmsg_len = libc::CMSG_LEN(mem::size_of::<u8>() as libc::c_uint) as _;
            *libc::CMSG_DATA(header) = 0b11;
        }

        assert_eq!(
            platform::read_ecn_codepoint(&message),
            EcnCodepoint::Ce,
            "macOS has delivered IPV6_TCLASS with one octet of data, which is the traffic class itself"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_ce_control_message_reads_as_ce_although_windows_lets_no_application_send_one() {
        use std::mem;
        use std::ptr;

        use winapi::ctypes::c_int;
        use winapi::shared::ws2def::IPPROTO_IP;
        use winapi::shared::ws2def::IPPROTO_IPV6;
        use winapi::shared::ws2def::WSAMSG;

        for (level, name) in [
            (IPPROTO_IP, platform::IP_ECN),
            (IPPROTO_IPV6 as c_int, platform::IPV6_ECN),
        ] {
            let mut control = [0_usize; platform::CONTROL_BUFFER_LENGTH / mem::size_of::<usize>()];
            let message = WSAMSG {
                name: ptr::null_mut(),
                namelen: 0,
                lpBuffers: ptr::null_mut(),
                dwBufferCount: 0,
                Control: create_ecn_control(&mut control, level, name, 0b11),
                dwFlags: 0,
            };

            assert_eq!(platform::read_ecn_codepoint(&message), EcnCodepoint::Ce);
        }
    }
}
