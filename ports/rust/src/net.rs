//! Addresses: authorities in requests, CIDR ranges, the client allowlist and the bypass list.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A host as it is compared: names in lower case, addresses by value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Ip(IpAddr),
}

impl Host {
    fn parse(text: &str) -> Option<Self> {
        if let Some(inner) = text.strip_prefix('[') {
            let address: Ipv6Addr = inner.strip_suffix(']')?.parse().ok()?;
            return Some(Host::Ip(address.into()));
        }
        if let Ok(address) = text.parse::<Ipv4Addr>() {
            return Some(Host::Ip(address.into()));
        }
        // RFC 3986 reg-name. An empty name cannot be dialled.
        let valid = |b: u8| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=".contains(&b);
        let escapes = text.split('%').skip(1).all(|rest| {
            matches!(rest.as_bytes(), [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
        });
        (!text.is_empty() && text.bytes().all(valid) && escapes)
            .then(|| Host::Name(text.to_ascii_lowercase()))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) => f.write_str(name),
            Host::Ip(address) => address.fmt(f),
        }
    }
}

/// The `host[:port]` of a request target or Host field.
#[derive(Clone, Debug)]
pub struct Authority {
    /// The spelling the client used, which is what gets forwarded.
    text: String,
    pub host: Host,
    pub port: Option<u16>,
}

impl Authority {
    /// Parses an authority. User information is refused: a proxy has no use for it, and it hides
    /// the real host from a reader.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim_matches([' ', '\t']);
        let (host, port) = Self::split(text)?;
        let port = match port {
            "" => None,
            digits => Some(digits.parse().ok().filter(|&port| port != 0)?),
        };
        Some(Self {
            text: text.to_owned(),
            host,
            port,
        })
    }

    /// Whether `text` has the form of a Host field value. Unlike [`Authority::parse`], this does
    /// not ask for a port that can be dialled.
    pub fn is_well_formed(text: &str) -> bool {
        Self::split(text).is_some()
    }

    /// Takes `host[:digits]` apart.
    fn split(text: &str) -> Option<(Host, &str)> {
        let (host, port) = match text.rfind(':') {
            Some(at) if !text[at..].contains(']') => (&text[..at], &text[at + 1..]),
            _ => (text, ""),
        };
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((Host::parse(host)?, port))
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The endpoint this authority names when the scheme's port is `default_port`.
    pub fn endpoint(&self, default_port: u16) -> Endpoint {
        Endpoint {
            host: self.host.clone(),
            port: self.port.unwrap_or(default_port),
        }
    }
}

/// A host and port to connect to. Two spellings of one place compare equal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: Host,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(address)) => write!(f, "[{address}]:{}", self.port),
            host => write!(f, "{host}:{}", self.port),
        }
    }
}

/// The host part of a `host:port` flag value, or the whole value when it has no port.
pub fn host_of(address: &str) -> &str {
    let host = match address.rsplit_once(':') {
        Some((host, _)) if !host.contains(':') || host.starts_with('[') => host,
        _ => address,
    };
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

pub fn split_csv(text: &str) -> impl Iterator<Item = &str> {
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let network: IpAddr = address.parse().ok()?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = prefix.parse().ok()?;
        let widest = if network.is_ipv4() { 32 } else { 128 };
        (prefix <= widest).then_some(Self { network, prefix })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        fn high_bits(value: u128, width: u32, prefix: u8) -> u128 {
            value.checked_shr(width - u32::from(prefix)).unwrap_or(0)
        }
        match (self.network, address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let bits = |ip: Ipv4Addr| high_bits(u32::from(ip).into(), 32, self.prefix);
                bits(a) == bits(b)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let bits = |ip: Ipv6Addr| high_bits(ip.into(), 128, self.prefix);
                bits(a) == bits(b)
            }
            _ => false,
        }
    }

    /// An IPv4-mapped range means the IPv4 range it maps.
    fn canonical(self) -> Self {
        match (self.network, self.prefix.checked_sub(96)) {
            (IpAddr::V6(v6), Some(prefix)) => match v6.to_ipv4_mapped() {
                Some(v4) => Self {
                    network: v4.into(),
                    prefix,
                },
                None => self,
            },
            _ => self,
        }
    }
}

/// Which clients may connect. An empty list allows everyone.
#[derive(Clone, Debug, Default)]
pub struct AllowList(Vec<Cidr>);

impl AllowList {
    pub fn parse(text: &str) -> Result<Self, String> {
        split_csv(text)
            .map(|entry| {
                if entry.contains('/') {
                    return Cidr::parse(entry)
                        .map(Cidr::canonical)
                        .ok_or_else(|| format!("invalid CIDR {entry:?}"));
                }
                let address: IpAddr = entry
                    .parse()
                    .map_err(|_| format!("invalid IP address: {entry:?}"))?;
                let network = address.to_canonical();
                let prefix = if network.is_ipv4() { 32 } else { 128 };
                Ok(Cidr { network, prefix })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    pub fn allows(&self, client: IpAddr) -> bool {
        let client = client.to_canonical();
        self.0.is_empty() || self.0.iter().any(|range| range.contains(client))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug)]
enum Rule {
    All,
    Name(String),
    /// A domain and everything under it, stored without the leading dot.
    Domain(String),
    Ip(IpAddr),
    Range(Cidr),
}

/// Hosts that are reached directly, without the upstream proxy.
#[derive(Debug, Default)]
pub struct NoProxy(Vec<(String, Rule)>);

impl NoProxy {
    pub fn parse(patterns: &str) -> Self {
        let rule = |pattern: &str| {
            if pattern == "*" {
                return Rule::All;
            }
            if let Some(range) = Cidr::parse(pattern) {
                return Rule::Range(range);
            }
            if let Ok(address) = pattern.parse() {
                return Rule::Ip(address);
            }
            let name = pattern.to_ascii_lowercase();
            match name.strip_prefix('*').unwrap_or(&name).strip_prefix('.') {
                Some(domain) => Rule::Domain(domain.to_owned()),
                None => Rule::Name(name),
            }
        };
        Self(
            split_csv(patterns)
                .map(|p| (p.to_owned(), rule(p)))
                .collect(),
        )
    }

    /// The pattern that covers `host`, as the operator wrote it.
    pub fn matching(&self, host: &Host) -> Option<&str> {
        self.0
            .iter()
            .find(|(_, rule)| match (rule, host) {
                (Rule::All, _) => true,
                (Rule::Name(name), Host::Name(host)) => name == host,
                (Rule::Domain(domain), Host::Name(host)) => host
                    .strip_suffix(domain.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.')),
                (Rule::Ip(address), Host::Ip(host)) => address == host,
                (Rule::Range(range), Host::Ip(host)) => range.contains(*host),
                _ => false,
            })
            .map(|(pattern, _)| pattern.as_str())
    }
}

/// The ports a CONNECT may name. An explicit `*` allows every valid port; an empty list is refused.
#[derive(Clone, Debug, Default)]
pub struct ConnectPorts(Option<Vec<u16>>);

impl ConnectPorts {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut wildcard = false;
        let mut ports = Vec::new();
        for entry in split_csv(text) {
            if entry == "*" {
                wildcard = true;
                continue;
            }
            let port: u16 = entry
                .parse()
                .ok()
                .filter(|&port| port != 0)
                .ok_or_else(|| format!("invalid CONNECT port {entry:?}"))?;
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        if wildcard {
            return Ok(Self(None));
        }
        if ports.is_empty() {
            return Err("the CONNECT port list is empty".into());
        }
        Ok(Self(Some(ports)))
    }

    pub fn allows(&self, port: u16) -> bool {
        self.0.as_ref().is_none_or(|ports| ports.contains(&port))
    }
}
