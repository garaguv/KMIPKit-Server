//! The header by which a balancer says who connected to it, before the TLS:
//! the PROXY protocol, version 2, section 2.2
//! (<https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>;
//! `docs/decisions/0085-behind-a-balancer.md`).
//!
//! It says an address, and nothing proves it. So it is read only from the
//! machines the configuration names, and from those it has to be there: it is
//! never guessed whether there is one.

use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::time::{Duration, Instant};

const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// The longest that may follow the first 16 bytes: the addresses, and what a
/// balancer adds, which is not used.
const LONGEST: usize = 4096;

/// The machines of a network: `10.0.1.0/24`, or one alone, `10.0.0.5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    bits: u32,
}

impl Network {
    /// Whether the address is of the network, however an IPv4 one is written.
    pub fn has(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                let mask = u32::MAX << (32 - self.bits);
                own.to_bits() == other.to_bits() & mask
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                let mask = u128::MAX << (128 - self.bits);
                own.to_bits() == other.to_bits() & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Network {
    type Err = String;

    fn from_str(text: &str) -> Result<Network, String> {
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address, Some(bits)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("{text:?} is not an address nor a network"))?;
        if address != address.to_canonical() {
            return Err(format!("{text:?}: write it as the IPv4 address it is"));
        }
        let most = if address.is_ipv4() { 32 } else { 128 };
        let bits = bits.map_or(Ok(most), str::parse);
        // Of all the addresses there are, it would believe anybody.
        let bits = bits.ok().filter(|bits| (1..=most).contains(bits));
        let bits = bits.ok_or_else(|| format!("{text:?}: after / goes 1 to {most}"))?;
        let network = Network { address, bits };
        match network.has(address) {
            true => Ok(network),
            false => Err(format!(
                "{text:?}: the address has more bits than the {bits} of its network"
            )),
        }
    }
}

/// What a balancer said with its header, or without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// Who connected to it.
    Client(SocketAddr),
    /// That it is the balancer itself, to see whether the server is there.
    Balancer,
    /// Nothing: it ended before the first byte, as another way to see it.
    Nothing,
}

/// The header. An error is why the connection is closed. It reads the header
/// and not one byte of what follows.
pub fn read(from: &mut impl Read) -> Result<Said, String> {
    let ended = |error: std::io::Error| match error.kind() {
        ErrorKind::UnexpectedEof => "it ended before the header of the balancer did".to_owned(),
        _ => format!("the header of the balancer did not come: {error}"),
    };
    let mut first = [0; 16];
    match from.read_exact(&mut first[..1]) {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(Said::Nothing);
        }
        other => other.map_err(ended)?,
    }
    from.read_exact(&mut first[1..]).map_err(ended)?;
    if first[..12] != SIGNATURE {
        return Err("it does not begin with version 2 of the PROXY protocol".to_owned());
    }
    let length = usize::from(u16::from_be_bytes([first[14], first[15]]));
    if length > LONGEST {
        return Err(format!("the header of the balancer has {length} bytes"));
    }
    let mut rest = vec![0; length];
    from.read_exact(&mut rest).map_err(ended)?;
    // The version and the command, and then the family and TCP. Both
    // addresses come first, and then both ports.
    let (address, port): (IpAddr, usize) = match (first[12], first[13]) {
        (0x20, _) => return Ok(Said::Balancer),
        (0x21, 0x11) if length >= 12 => ([rest[0], rest[1], rest[2], rest[3]].into(), 8),
        (0x21, 0x21) if length >= 36 => {
            let mut own = [0; 16];
            own.copy_from_slice(&rest[..16]);
            (own.into(), 32)
        }
        (0x21, 0x11 | 0x21) => {
            return Err("the header of the balancer lacks the address".to_owned());
        }
        (command, family) => {
            return Err(format!(
                "the header of the balancer is of the kind {command:#04x} {family:#04x}, and not TCP"
            ));
        }
    };
    let port = u16::from_be_bytes([rest[port], rest[port + 1]]);
    Ok(Said::Client(SocketAddr::new(address, port)))
}

/// [`read`] of a connection, in this time all told.
pub(super) fn read_within(tcp: &TcpStream, limit: Duration) -> Result<Said, String> {
    struct Within<'a>(&'a TcpStream, Instant);
    impl Read for Within<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            let left = self.1.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            self.0.set_read_timeout(Some(left))?;
            self.0.read(into)
        }
    }
    // The one it had is that of the connection.
    let had = tcp.read_timeout().map_err(|error| error.to_string())?;
    let said = read(&mut Within(tcp, Instant::now() + limit));
    tcp.set_read_timeout(had)
        .map_err(|error| error.to_string())?;
    said
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: [u8; 2], rest: &[u8]) -> Vec<u8> {
        let length = u16::try_from(rest.len()).unwrap().to_be_bytes();
        [&SIGNATURE[..], &kind, &length, rest].concat()
    }

    #[test]
    fn a_header_says_who_connected_and_nothing_after_it_is_read() {
        let v4 = [203, 0, 113, 7, 10, 0, 0, 5, 0xC0, 1, 0x16, 0x40];
        let mut v6 = [0; 36];
        v6[..4].copy_from_slice(&[0x20, 1, 0x0D, 0xB8]);
        v6[15] = 9;
        v6[32..].copy_from_slice(&v4[8..]);
        let more = [&v4[..], &[3, 0, 4, 1, 2, 3, 4]].concat();
        for (kind, rest, said) in [
            ([0x21, 0x11], &v4[..], Some("203.0.113.7:49153")),
            // What a balancer adds.
            ([0x21, 0x11], &more, Some("203.0.113.7:49153")),
            ([0x21, 0x21], &v6, Some("[2001:db8::9]:49153")),
            // Its own look, whatever else it says.
            ([0x20, 0x00], &[], None),
            ([0x20, 0x11], &v4, None),
        ] {
            let sent = [header(kind, rest), b"the TLS".to_vec()].concat();
            let mut left = &sent[..];
            let said = said.map_or(Said::Balancer, |said| Said::Client(said.parse().unwrap()));
            assert_eq!(read(&mut left), Ok(said));
            assert_eq!(left, b"the TLS");
            // Cut anywhere, it is refused.
            for end in 1..sent.len() - 7 {
                read(&mut &sent[..end]).unwrap_err();
            }
            assert_eq!(read(&mut &sent[..0]), Ok(Said::Nothing));
        }
    }

    #[test]
    fn a_header_that_is_another_thing_is_refused() {
        let v4 = [203, 0, 113, 7, 10, 0, 0, 5, 0xC0, 1, 0x16, 0x40];
        for wrong in [
            // A ClientHello, and version 1.
            [&[0x16, 3, 1, 2, 0, 1, 0, 1, 0xFC, 3, 3][..], &[7; 40]].concat(),
            b"PROXY TCP4 203.0.113.7 10.0.0.5 49153 5696\r\n".to_vec(),
            // Another version, another command, no family, UDP, a socket of Unix.
            header([0x11, 0x11], &v4),
            header([0x22, 0x11], &v4),
            header([0x21, 0x00], &v4),
            header([0x21, 0x12], &v4),
            header([0x21, 0x31], &[0; 216]),
            // Less than its addresses, and too much.
            header([0x21, 0x11], &v4[..11]),
            header([0x21, 0x21], &[0; 35]),
            header([0x21, 0x11], &[0; LONGEST + 1]),
        ] {
            read(&mut &wrong[..]).unwrap_err();
        }
    }

    #[test]
    fn a_network_has_its_machines_and_no_other() {
        let has = |network: &str, address: &str| {
            let network: Network = network.parse().unwrap();
            network.has(address.parse().unwrap())
        };
        assert!(has("10.0.0.5", "10.0.0.5") && !has("10.0.0.5", "10.0.0.4"));
        // The door of IPv6 hears of IPv4 ones like this.
        assert!(has("10.0.0.5", "::ffff:10.0.0.5"));
        assert!(has("10.0.1.0/24", "10.0.1.255") && !has("10.0.1.0/24", "10.0.2.0"));
        assert!(has("128.0.0.0/1", "255.0.0.1") && !has("128.0.0.0/1", "127.0.0.1"));
        assert!(has("2001:db8::/32", "2001:db8:1::1") && !has("2001:db8::/32", "2001:db9::"));
        assert!(!has("10.0.0.5", "2001:db8::") && !has("2001:db8::", "10.0.0.5"));
        for wrong in [
            "",
            "balancer",
            "10.0.0",
            "10.0.0.5:80",
            "10.0.0.0/",
            "10.0.0.0/0",
            "::/0",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.1.5/24",
            "::ffff:10.0.0.5",
            "10.0.0.0/-1",
        ] {
            wrong.parse::<Network>().unwrap_err();
        }
    }
}
