//! Linux rtnetlink snapshots. A separate socket keeps collecting changes while
//! we inspect both address families and all routing tables (no table filter).

use super::*;
use std::net::Ipv6Addr;

const HEADER: usize = 16; // nlmsghdr, followed by ifaddrmsg or rtmsg

fn loopback(family: u8, prefix: u8, value: &[u8]) -> bool {
    match i32::from(family) {
        libc::AF_INET => (8..=32).contains(&prefix) && matches!(value, [127, _, _, _]),
        libc::AF_INET6 => prefix == 128 && value == Ipv6Addr::LOCALHOST.octets(),
        _ => false,
    }
}

fn attributes(mut data: &[u8], mut check: impl FnMut(u16, &[u8]) -> bool) -> bool {
    while let [a, b, c, d, ..] = data {
        let len = usize::from(u16::from_ne_bytes([*a, *b]));
        let Some(value) = data.get(4..len) else {
            return false;
        };
        if !check(u16::from_ne_bytes([*c, *d]), value) {
            return false;
        }
        let Some(rest) = data.get(len.next_multiple_of(4)..) else {
            return false;
        };
        data = rest;
    }
    data.is_empty()
}

fn address(data: &[u8], index: u32) -> bool {
    if data.len() < 8 || data[4..8] != index.to_ne_bytes() {
        return false;
    }
    const IFA_PROTO: u16 = 11; // include/uapi/linux/if_addr.h
    let mut found = false;
    attributes(&data[8..], |kind, value| match kind {
        libc::IFA_ADDRESS | libc::IFA_LOCAL => {
            found = true;
            loopback(data[0], data[1], value)
        }
        libc::IFA_BROADCAST | libc::IFA_ANYCAST => loopback(data[0], data[1], value),
        libc::IFA_LABEL | libc::IFA_CACHEINFO | libc::IFA_FLAGS | IFA_PROTO => true,
        _ => false,
    }) && found
}

fn route(data: &[u8], index: u32) -> bool {
    if data.len() < 12 || !matches!(i32::from(data[0]), libc::AF_INET | libc::AF_INET6) {
        return false;
    }
    match data[7] {
        libc::RTN_UNREACHABLE | libc::RTN_BLACKHOLE | libc::RTN_PROHIBIT => return true,
        libc::RTN_UNICAST | libc::RTN_LOCAL | libc::RTN_BROADCAST => {}
        _ => return false,
    }
    let (mut destination, mut device) = (false, false);
    const RTA_PREF: u16 = 20; // include/uapi/linux/rtnetlink.h, IPv6 router preference
    attributes(&data[12..], |kind, value| match kind {
        libc::RTA_DST => {
            destination = true;
            loopback(data[0], data[1], value)
        }
        libc::RTA_OIF => {
            device = true;
            value == index.to_ne_bytes()
        }
        libc::RTA_PREFSRC => loopback(data[0], data[1], value),
        libc::RTA_PRIORITY | libc::RTA_CACHEINFO | libc::RTA_TABLE | RTA_PREF => true,
        // No gateway, multipath, encapsulation, nexthop references or unknown attributes.
        _ => false,
    }) && destination
        && device
}

// An incomplete or interrupted dump never certifies absence of routes.
fn datagram(mut packet: &[u8], request: u16, index: u32) -> Option<bool> {
    while !packet.is_empty() {
        let header = packet.get(..HEADER)?;
        let len = u32::from_ne_bytes(header[..4].try_into().ok()?) as usize;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let flags = i32::from(u16::from_ne_bytes([header[6], header[7]]));
        if header[8..12] != u32::from(request).to_ne_bytes()
            || flags & (libc::NLM_F_DUMP_INTR | libc::NLM_F_DUMP_FILTERED) != 0
        {
            return None;
        }
        let body = packet.get(HEADER..len)?;
        packet = packet.get(len.next_multiple_of(4)..)?;
        if i32::from(kind) == libc::NLMSG_DONE {
            return (body == [0; 4] && packet.is_empty()).then_some(true);
        }
        match (request, kind) {
            (libc::RTM_GETADDR, libc::RTM_NEWADDR) if address(body, index) => {}
            (libc::RTM_GETROUTE, libc::RTM_NEWROUTE) if route(body, index) => {}
            _ => return None,
        }
    }
    Some(false)
}

fn dump(fd: &OwnedFd, request: u16, index: u32) -> bool {
    // AF_UNSPEC, no filter. Both message layouts have a zeroed family at offset 16.
    let mut message = [0u8; HEADER + 12];
    let len: u32 = if request == libc::RTM_GETADDR { 24 } else { 28 };
    message[..4].copy_from_slice(&len.to_ne_bytes());
    message[4..6].copy_from_slice(&request.to_ne_bytes());
    message[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    message[8..12].copy_from_slice(&u32::from(request).to_ne_bytes());
    if rustix::io::write(fd, &message[..len as usize]) != Ok(len as usize) {
        return false;
    }
    let mut buf = [0u8; 32768];
    for _ in 0..16 {
        // SAFETY: fd owns a non-blocking netlink socket; the buffers and their
        // lengths match. Reject truncation and replies from non-kernel peers.
        let (n, peer, size) = unsafe {
            let mut peer: libc::sockaddr_nl = std::mem::zeroed();
            let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
            let n = libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
                (&mut peer as *mut libc::sockaddr_nl).cast(),
                &mut size,
            );
            (n, peer, size)
        };
        if n <= 0
            || n as usize > buf.len()
            || peer.nl_pid != 0
            || size as usize != std::mem::size_of_val(&peer)
        {
            return false;
        }
        match datagram(&buf[..n as usize], request, index) {
            Some(true) => return true,
            Some(false) => {}
            None => return false,
        }
    }
    false
}

pub(super) fn isolated(index: u32) -> bool {
    let Ok(socket) = RouteWatch::socket(0) else {
        return false;
    };
    dump(&socket, libc::RTM_GETADDR, index) && dump(&socket, libc::RTM_GETROUTE, index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(body: &mut Vec<u8>, kind: u16, value: &[u8]) {
        body.extend((4 + value.len() as u16).to_ne_bytes());
        body.extend(kind.to_ne_bytes());
        body.extend(value);
    }

    #[test]
    fn addresses_and_routes_must_stay_inside_loopback_even_on_lo() {
        for (family, prefix, local, external) in [
            (libc::AF_INET, 8, vec![127, 0, 0, 1], vec![192, 0, 2, 1]),
            (
                libc::AF_INET6,
                128,
                Ipv6Addr::LOCALHOST.octets().to_vec(),
                Ipv6Addr::from(2u128).octets().to_vec(),
            ),
        ] {
            for (ip, valid) in [(&local, true), (&external, false)] {
                let mut addr = vec![family as u8, prefix, 0, 0];
                addr.extend(1u32.to_ne_bytes());
                attr(&mut addr, libc::IFA_ADDRESS, ip);
                assert_eq!(address(&addr, 1), valid);
                let mut msg = vec![
                    family as u8,
                    prefix,
                    0,
                    0,
                    55,
                    0,
                    0,
                    libc::RTN_UNICAST,
                    0,
                    0,
                    0,
                    0,
                ];
                attr(&mut msg, libc::RTA_DST, ip);
                attr(&mut msg, libc::RTA_OIF, &1u32.to_ne_bytes());
                assert_eq!(route(&msg, 1), valid);
                assert!(!route(&msg, 2));
                msg[1] = 0;
                assert!(!route(&msg, 1));
                msg[7] = libc::RTN_UNREACHABLE;
                assert!(route(&msg, 1));
                msg[7] = libc::RTN_UNICAST;
                msg[1] = prefix;
                attr(&mut msg, libc::RTA_GATEWAY, &external);
                assert!(!route(&msg, 1));
            }
        }
    }

    #[test]
    fn interrupted_or_truncated_dump_is_not_complete() {
        let mut done = [0u8; 20];
        done[..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        done[8..12].copy_from_slice(&u32::from(libc::RTM_GETROUTE).to_ne_bytes());
        assert_eq!(datagram(&done, libc::RTM_GETROUTE, 1), Some(true));
        assert_eq!(datagram(&done[..19], libc::RTM_GETROUTE, 1), None);
        done[6..8].copy_from_slice(&(libc::NLM_F_DUMP_INTR as u16).to_ne_bytes());
        assert_eq!(datagram(&done, libc::RTM_GETROUTE, 1), None);
    }
}
