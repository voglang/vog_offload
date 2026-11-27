use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
    ptr,
};

#[derive(Default)]
struct Interfaces {
    assigned: HashSet<IpAddr>,
    broadcast: HashSet<IpAddr>,
}

impl Interfaces {
    fn read() -> Option<Self> {
        let mut head = ptr::null_mut();
        // The output pointer is valid for getifaddrs to store its owned list.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return None;
        }

        let mut interfaces = Self::default();
        let mut next = head;
        // The list and its socket addresses remain valid until freeifaddrs.
        unsafe {
            while let Some(entry) = next.as_ref() {
                next = entry.ifa_next;
                let Some(address) = interface_ip(entry.ifa_addr) else {
                    continue;
                };
                if entry.ifa_flags & libc::IFF_UP as libc::c_uint != 0 {
                    interfaces.assigned.insert(address.to_canonical());
                }
                if address.is_ipv4() && entry.ifa_flags & libc::IFF_BROADCAST as libc::c_uint != 0 {
                    #[cfg(target_os = "linux")]
                    let broadcast = entry.ifa_ifu;
                    #[cfg(not(target_os = "linux"))]
                    let broadcast = entry.ifa_dstaddr;
                    if let Some(broadcast) = interface_ip(broadcast) {
                        interfaces.broadcast.insert(broadcast.to_canonical());
                    }
                }
            }
            if !head.is_null() {
                libc::freeifaddrs(head);
            }
        }
        Some(interfaces)
    }

    fn contains_all(&self, addresses: impl Iterator<Item = IpAddr>) -> bool {
        let mut addresses = addresses.peekable();
        addresses.peek().is_some()
            && addresses.all(|address| {
                let address = address.to_canonical();
                !address.is_unspecified()
                    && !address.is_multicast()
                    && address != IpAddr::V4(Ipv4Addr::BROADCAST)
                    && !self.broadcast.contains(&address)
                    && (address.is_loopback() || self.assigned.contains(&address))
            })
    }
}

// `address` is null or one of the sockaddr pointers returned by getifaddrs.
pub(crate) unsafe fn interface_ip(address: *const libc::sockaddr) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    // A non-IP address can use a different sockaddr layout. Read only its family first.
    let family = unsafe { ptr::addr_of!((*address).sa_family).read() };
    match libc::c_int::from(family) {
        libc::AF_INET => {
            let address = unsafe { &*address.cast::<libc::sockaddr_in>() };
            Some(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into())
        }
        libc::AF_INET6 => {
            let address = unsafe { &*address.cast::<libc::sockaddr_in6>() };
            Some(Ipv6Addr::from(address.sin6_addr.s6_addr).into())
        }
        _ => None,
    }
}

pub(crate) fn is_local(address: &str) -> bool {
    let Ok(addresses) = (address, 22).to_socket_addrs() else {
        return false;
    };
    Interfaces::read().is_some_and(|interfaces| interfaces.contains_all(addresses.map(|a| a.ip())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(values: &[&str]) -> Vec<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn local_address_requires_every_resolved_ip_to_belong_to_this_machine() {
        let interfaces = Interfaces {
            assigned: addresses(&["192.0.2.7", "2001:db8::7"])
                .into_iter()
                .collect(),
            ..Interfaces::default()
        };
        for (values, local) in [
            (["192.0.2.7", "2001:db8::7"].as_slice(), true),
            (["127.0.2.9", "::1"].as_slice(), true),
            (["::ffff:192.0.2.7", "::ffff:127.0.0.1"].as_slice(), true),
            (["192.0.2.7", "192.0.2.8"].as_slice(), false),
            (["2001:db8::8", "::1"].as_slice(), false),
            ([].as_slice(), false),
        ] {
            assert_eq!(
                interfaces.contains_all(addresses(values).into_iter()),
                local,
                "{values:?}"
            );
        }
    }

    #[test]
    fn local_address_rejects_non_unicast_and_directed_broadcast_ips() {
        let invalid = [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "224.0.0.1",
            "ff02::1",
            "::ffff:224.0.0.1",
            "255.255.255.255",
            "::ffff:255.255.255.255",
            "192.0.2.255",
            "::ffff:192.0.2.255",
        ];
        let interfaces = Interfaces {
            assigned: addresses(&invalid)
                .into_iter()
                .map(|ip| ip.to_canonical())
                .collect(),
            broadcast: addresses(&["192.0.2.255"]).into_iter().collect(),
        };
        for address in addresses(&invalid) {
            assert!(
                !interfaces.contains_all(std::iter::once(address)),
                "{address}"
            );
        }
    }
}
