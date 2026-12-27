use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use spnego_proxy::net::{AllowList, Authority, ConnectPorts, Endpoint, Host, NoProxy};

fn host_of(text: &str) -> Host {
    if let Ok(address) = text.parse::<IpAddr>() {
        return Host::Ip(address);
    }
    Authority::parse(text)
        .expect("test vector authority should parse")
        .host
}

// ---------------------------------------------------------------------------
// FEAT-NOPROXY-1
// ---------------------------------------------------------------------------

#[test]
fn empty_noproxy_matches_nothing() {
    let matcher = NoProxy::parse("");
    for text in ["example.com", "192.168.1.1", "::1", "foo.bar.com"] {
        assert_eq!(matcher.matching(&host_of(text)), None, "{text}");
    }
}

#[test]
fn exact_names_match_only_the_same_host_ignoring_case() {
    let matcher = NoProxy::parse("example.com");
    assert_eq!(
        matcher.matching(&host_of("example.com")),
        Some("example.com")
    );
    assert_eq!(
        matcher.matching(&host_of("EXAMPLE.COM")),
        Some("example.com")
    );
    assert_eq!(
        matcher.matching(&host_of("example.com:8080")),
        Some("example.com")
    );
    for text in ["other.com", "sub.example.com", "notexample.com"] {
        assert_eq!(matcher.matching(&host_of(text)), None, "{text}");
    }

    let upper = NoProxy::parse("EXAMPLE.COM");
    assert_eq!(upper.matching(&host_of("example.com")), Some("EXAMPLE.COM"));
}

#[test]
fn star_dot_domain_matches_base_subdomains_and_not_lookalikes() {
    let matcher = NoProxy::parse("*.corp.com");
    for text in [
        "foo.corp.com",
        "bar.corp.com",
        "corp.com",
        "CORP.COM",
        "foo.corp.com:443",
        "nested.foo.corp.com",
    ] {
        assert_eq!(
            matcher.matching(&host_of(text)),
            Some("*.corp.com"),
            "{text}"
        );
    }
    for text in [
        "notcorp.com",
        "corp.com.evil.com",
        "othercorp.com",
        "notexample.com",
    ] {
        assert_eq!(matcher.matching(&host_of(text)), None, "{text}");
    }
}

#[test]
fn leading_dot_domain_matches_base_subdomains_and_not_lookalikes() {
    let matcher = NoProxy::parse(".corp.com");
    for text in [
        "foo.corp.com",
        "bar.corp.com",
        "corp.com",
        "corp.com:8080",
        "nested.foo.corp.com",
    ] {
        assert_eq!(
            matcher.matching(&host_of(text)),
            Some(".corp.com"),
            "{text}"
        );
    }
    for text in ["notcorp.com", "othercorp.com", "corp.com.evil.com"] {
        assert_eq!(matcher.matching(&host_of(text)), None, "{text}");
    }
}

#[test]
fn ip_and_cidr_patterns_match_addresses_only() {
    let matcher = NoProxy::parse("192.168.1.100,::1,10.0.0.0/8,192.168.0.0/16,fd00::/8");
    for (text, pattern) in [
        ("192.168.1.100", "192.168.1.100"),
        ("192.168.1.100:8080", "192.168.1.100"),
        ("::1", "::1"),
        ("[::1]:443", "::1"),
        ("10.1.2.3", "10.0.0.0/8"),
        ("10.0.0.0", "10.0.0.0/8"),
        ("10.255.255.255", "10.0.0.0/8"),
        ("10.42.0.1:3128", "10.0.0.0/8"),
        ("192.168.100.200", "192.168.0.0/16"),
        ("192.168.0.0:80", "192.168.0.0/16"),
        ("fd00::1", "fd00::/8"),
    ] {
        assert_eq!(matcher.matching(&host_of(text)), Some(pattern), "{text}");
    }
    for text in [
        "192.169.1.101",
        "::2",
        "172.16.0.1",
        "11.0.0.1",
        "example.com",
    ] {
        assert_eq!(matcher.matching(&host_of(text)), None, "{text}");
    }
}

#[test]
fn multiple_patterns_are_tried_and_whitespace_is_trimmed() {
    let matcher =
        NoProxy::parse("  localhost , 127.0.0.1 , *.internal , 10.0.0.0/8 , 192.168.1.1 ");
    for (text, pattern) in [
        ("localhost", "localhost"),
        ("localhost:8080", "localhost"),
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1:9000", "127.0.0.1"),
        ("foo.internal", "*.internal"),
        ("internal", "*.internal"),
        ("10.5.5.5", "10.0.0.0/8"),
        ("192.168.1.1", "192.168.1.1"),
    ] {
        assert_eq!(matcher.matching(&host_of(text)), Some(pattern), "{text}");
    }
    for text in ["example.com", "192.168.1.2"] {
        assert_eq!(matcher.matching(&host_of(text)), None, "{text}");
    }
}

#[test]
fn bare_star_matches_every_host_and_keeps_its_own_spelling() {
    let matcher = NoProxy::parse("*");
    for text in [
        "example.com",
        "10.0.0.1",
        "localhost",
        "foo.bar.baz:8080",
        "[::1]:443",
    ] {
        assert_eq!(matcher.matching(&host_of(text)), Some("*"), "{text}");
    }
}

#[test]
fn returned_pattern_keeps_the_operator_spelling() {
    let cases = [
        ("EXAMPLE.COM", "example.com", "EXAMPLE.COM"),
        ("*.CORP.COM", "foo.corp.com", "*.CORP.COM"),
        (".CORP.COM", "corp.com", ".CORP.COM"),
        ("192.168.1.1", "192.168.1.1", "192.168.1.1"),
        ("10.0.0.0/8", "10.5.6.7", "10.0.0.0/8"),
    ];
    for (pattern, host, want) in cases {
        let matcher = NoProxy::parse(pattern);
        assert_eq!(
            matcher.matching(&host_of(host)),
            Some(want),
            "{pattern} on {host}"
        );
    }
}

#[test]
fn invalid_patterns_are_treated_as_exact_host_names() {
    let matcher = NoProxy::parse("10.0.0.0/33,bad_host");
    assert_eq!(
        matcher.matching(&Host::Name("10.0.0.0/33".into())),
        Some("10.0.0.0/33")
    );
    assert_eq!(
        matcher.matching(&Host::Name("bad_host".into())),
        Some("bad_host")
    );
    assert_eq!(matcher.matching(&Host::Name("bad-host".into())), None);
}

// ---------------------------------------------------------------------------
// FEAT-ALLOWLIST-1
// ---------------------------------------------------------------------------

fn ip(text: &str) -> IpAddr {
    text.parse().expect("test vector IP should parse")
}

#[test]
fn empty_allowlist_allows_every_address() {
    let list = AllowList::parse("").expect("empty allowlist is valid");
    for text in ["1.2.3.4", "127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        assert!(list.allows(ip(text)), "{text}");
    }
    let blank = AllowList::parse(" , , ").expect("blank entries are ignored");
    assert!(blank.allows(ip("203.0.113.9")));
}

#[test]
fn single_addresses_and_cidrs_match_only_their_members() {
    let list = AllowList::parse("192.168.1.0/24,10.0.0.1").expect("valid allowlist");
    let cases = [
        ("192.168.1.5", true),
        ("192.168.1.255", true),
        ("192.168.2.1", false),
        ("10.0.0.1", true),
        ("10.0.0.2", false),
    ];
    for (address, want) in cases {
        assert_eq!(list.allows(ip(address)), want, "{address}");
    }

    let v6 = AllowList::parse("2001:db8::/32,::1").expect("valid allowlist");
    assert!(v6.allows(ip("2001:db8::1")));
    assert!(v6.allows(ip("::1")));
    assert!(!v6.allows(ip("2001:db9::1")));
    assert!(!v6.allows(ip("::2")));
    assert!(!v6.allows(ip("192.0.2.1")));
}

#[test]
fn ipv4_mapped_clients_and_entries_compare_as_ipv4() {
    let range = AllowList::parse("127.0.0.0/8").expect("valid allowlist");
    assert!(range.allows(ip("127.0.0.1")));
    assert!(range.allows(ip("::ffff:127.0.0.1")));
    assert!(!range.allows(ip("::ffff:128.0.0.1")));

    let exact = AllowList::parse("::ffff:127.0.0.1").expect("valid allowlist");
    assert!(exact.allows(ip("127.0.0.1")));
    assert!(exact.allows(ip("::ffff:127.0.0.1")));
    assert!(!exact.allows(ip("127.0.0.2")));

    let mapped_cidr = AllowList::parse("::ffff:127.0.0.0/104").expect("valid allowlist");
    assert!(mapped_cidr.allows(ip("127.4.5.6")));
    assert!(mapped_cidr.allows(ip("::ffff:127.4.5.6")));
    assert!(!mapped_cidr.allows(ip("128.0.0.1")));

    let mapped_all = AllowList::parse("::ffff:0.0.0.0/96").expect("valid allowlist");
    assert!(mapped_all.allows(ip("203.0.113.9")));
    assert!(!mapped_all.allows(ip("2001:db8::1")));
}

#[test]
fn prefix_edges_zero_thirty_two_and_one_twenty_eight_work() {
    let all_v4 = AllowList::parse("0.0.0.0/0").expect("valid allowlist");
    assert!(all_v4.allows(ip("1.2.3.4")));
    assert!(all_v4.allows(ip("255.255.255.255")));
    assert!(all_v4.allows(ip("::ffff:1.2.3.4")));
    assert!(!all_v4.allows(ip("2001:db8::1")));

    let one_v4 = AllowList::parse("0.0.0.0/32").expect("valid allowlist");
    assert!(one_v4.allows(ip("0.0.0.0")));
    assert!(!one_v4.allows(ip("0.0.0.1")));

    let all_v6 = AllowList::parse("::/0").expect("valid allowlist");
    assert!(all_v6.allows(ip("::")));
    assert!(all_v6.allows(ip("2001:db8::1")));
    assert!(!all_v6.allows(ip("127.0.0.1")));
    assert!(!all_v6.allows(ip("::ffff:127.0.0.1")));

    let one_v6 = AllowList::parse("2001:db8::1/128,::/128").expect("valid allowlist");
    assert!(one_v6.allows(ip("2001:db8::1")));
    assert!(one_v6.allows(ip("::")));
    assert!(!one_v6.allows(ip("2001:db8::2")));
    assert!(!one_v6.allows(ip("::1")));
}

#[test]
fn invalid_allowlist_entries_are_refused() {
    for input in [
        "not-an-ip",
        "192.168.1.0/33",
        "2001:db8::/129",
        "10.0.0.0/",
        "10.0.0.0/+8",
        "10.0.0.0/-1",
        "10.0.0.0/8/9",
        "192.168.1.1/abc",
        "300.1.1.1",
        "127.0.0.1,bad",
    ] {
        let result = AllowList::parse(input);
        assert!(result.is_err(), "{input} should be refused");
    }
}

#[test]
fn allowlist_reports_whether_it_is_empty() {
    assert!(
        AllowList::parse("")
            .expect("empty allowlist is valid")
            .is_empty()
    );
    assert!(
        AllowList::parse(" , \t , ")
            .expect("blank allowlist is valid")
            .is_empty()
    );
    assert!(
        !AllowList::parse("127.0.0.1")
            .expect("valid allowlist")
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// HTTP-2 and TUNNEL-3
// ---------------------------------------------------------------------------

#[test]
fn connect_ports_refuse_an_empty_list_and_wildcard_allows_all() {
    for text in ["", " ", ",", " , \t, "] {
        assert!(ConnectPorts::parse(text).is_err(), "{text:?}");
    }
    let all = ConnectPorts::parse("*").expect("explicit wildcard");
    for port in [1, 25, 443, 8443, 65535] {
        assert!(all.allows(port), "{port}");
    }
    let mixed = ConnectPorts::parse("443, *").expect("wildcard among ports");
    assert!(mixed.allows(25));
}

#[test]
fn connect_ports_compare_by_port_number() {
    let list = ConnectPorts::parse("0443, 8443").expect("valid port list");
    assert!(list.allows(443));
    assert!(list.allows(8443));
    assert!(!list.allows(4430));
    assert!(!list.allows(25));
    for text in ["0", "65536", "not-a-port", "443, 0"] {
        assert!(ConnectPorts::parse(text).is_err(), "{text:?}");
    }
}

// ---------------------------------------------------------------------------
// FEAT-KEEPALIVE-6
// ---------------------------------------------------------------------------

#[test]
fn authority_endpoints_compare_equal_for_equivalent_spellings() {
    let cases = [
        ("example.com", "example.com:80", 80),
        ("example.com", "EXAMPLE.COM:80", 80),
        ("EXAMPLE.COM", "example.com", 80),
        ("example.com:080", "example.com:80", 80),
        ("127.0.0.1", "127.0.0.1:80", 80),
        ("[::1]", "[0:0:0:0:0:0:0:1]:80", 80),
        ("[2001:0db8::1]:443", "[2001:db8::1]:443", 443),
        ("[::1]:443", "[::1]:443", 443),
    ];
    for (left, right, default_port) in cases {
        let a = Authority::parse(left).expect("left authority");
        let b = Authority::parse(right).expect("right authority");
        assert_eq!(
            a.endpoint(default_port),
            b.endpoint(default_port),
            "{left} vs {right}"
        );
    }

    let unequal = [
        ("example.com:80", "example.com:81", 80),
        ("a.example.com", "b.example.com", 80),
        ("[::1]", "[::1]:81", 80),
        ("[::1]:443", "[::2]:443", 443),
        ("127.0.0.1", "127.0.0.2", 80),
        ("example.com:443", "example.com:80", 80),
    ];
    for (left, right, default_port) in unequal {
        let a = Authority::parse(left).expect("left authority");
        let b = Authority::parse(right).expect("right authority");
        assert_ne!(
            a.endpoint(default_port),
            b.endpoint(default_port),
            "{left} vs {right}"
        );
    }
}

#[test]
fn authority_keeps_the_clients_spelling_and_trimmed_boundaries() {
    let authority = Authority::parse(" Example.COM:080 ").expect("valid authority");
    assert_eq!(authority.as_str(), "Example.COM:080");
    assert_eq!(authority.host, Host::Name("example.com".into()));
    assert_eq!(authority.port, Some(80));
    assert_eq!(
        authority.endpoint(443),
        Endpoint {
            host: Host::Name("example.com".into()),
            port: 80,
        }
    );
}

#[test]
fn malformed_authorities_are_refused() {
    for text in [
        "user@example",
        "bad%ZZ",
        "bad%4",
        "bad%",
        "user:pass@example",
        "user:pass@example.com",
        "example.com:0",
        "example.com:65536",
        "example.com:99999",
        "",
        ":80",
        ":443",
        "example.com:+80",
        "example.com:-80",
        "example.com: 80",
        "example.com:http",
        "example.com:80x",
        "[]",
        "[]:80",
        "[::1",
        "[::1]x",
        "[user@::1]",
        "example.com:80:90",
    ] {
        assert!(
            Authority::parse(text).is_none(),
            "{text:?} should be refused"
        );
    }
}

// ---------------------------------------------------------------------------
// Naive references and properties
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum RefHost {
    Name(String),
    Ip(IpAddr),
}

fn reference_cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = text.split_once('/')?;
    let network: IpAddr = address.parse().ok()?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let widest = if network.is_ipv4() { 32 } else { 128 };
    (prefix <= widest).then_some((network, prefix))
}

fn prefix_matches(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let mut remaining = usize::from(prefix);
    for (&x, &y) in a.iter().zip(b) {
        if remaining == 0 {
            break;
        }
        let take = remaining.min(8);
        let mask = 0xff_u8 << (8 - take);
        if (x & mask) != (y & mask) {
            return false;
        }
        remaining -= take;
    }
    true
}

fn reference_cidr_contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(a), IpAddr::V4(b)) => prefix_matches(&a.octets(), &b.octets(), prefix),
        (IpAddr::V6(a), IpAddr::V6(b)) => prefix_matches(&a.octets(), &b.octets(), prefix),
        _ => false,
    }
}

fn reference_no_proxy(patterns: &str, host: &Host) -> Option<String> {
    for raw in patterns.split(',') {
        let pattern = raw.trim();
        if pattern.is_empty() {
            continue;
        }
        if pattern == "*" {
            return Some(pattern.to_owned());
        }
        if let Some((network, prefix)) = reference_cidr(pattern) {
            if let Host::Ip(address) = host
                && reference_cidr_contains(network, prefix, *address)
            {
                return Some(pattern.to_owned());
            }
            continue;
        }
        if let Ok(address) = pattern.parse::<IpAddr>() {
            if let Host::Ip(host_ip) = host
                && *host_ip == address
            {
                return Some(pattern.to_owned());
            }
            continue;
        }
        let lowered = pattern.to_ascii_lowercase();
        let stripped = lowered.strip_prefix('*').unwrap_or(&lowered);
        if let Some(domain) = stripped.strip_prefix('.') {
            if let Host::Name(name) = host {
                let suffix = format!(".{domain}");
                if name == domain || name.ends_with(&suffix) {
                    return Some(pattern.to_owned());
                }
            }
        } else if let Host::Name(name) = host
            && name == stripped
        {
            return Some(pattern.to_owned());
        }
    }
    None
}

fn reference_unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn reference_allow_entry(entry: &str) -> Option<(IpAddr, u8)> {
    if let Some((network, prefix)) = reference_cidr(entry) {
        if let IpAddr::V6(v6) = network
            && prefix >= 96
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Some((IpAddr::V4(v4), prefix - 96));
        }
        Some((network, prefix))
    } else {
        let address = reference_unmap(entry.parse().ok()?);
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        Some((address, prefix))
    }
}

fn reference_allowlist_allows(entries: &str, client: IpAddr) -> bool {
    let parsed: Vec<_> = entries
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| reference_allow_entry(entry).expect("generated entries are valid"))
        .collect();
    if parsed.is_empty() {
        return true;
    }
    let client = reference_unmap(client);
    parsed
        .iter()
        .any(|&(network, prefix)| reference_cidr_contains(network, prefix, client))
}

fn host_strategy() -> impl Strategy<Value = Host> {
    prop_oneof![
        prop::collection::vec("[a-z]{1,5}", 1..4).prop_map(|labels| Host::Name(labels.join("."))),
        any::<[u8; 4]>().prop_map(|octets| Host::Ip(IpAddr::V4(Ipv4Addr::from(octets)))),
        any::<u128>().prop_map(|bits| Host::Ip(IpAddr::V6(Ipv6Addr::from(bits)))),
    ]
}

fn pattern_token_strategy() -> impl Strategy<Value = String> {
    let domain = prop::collection::vec("[a-zA-Z]{1,5}", 1..4).prop_map(|l| l.join("."));
    prop_oneof![
        Just("*".to_owned()),
        Just(String::new()),
        domain.clone(),
        domain.clone().prop_map(|d| format!("*.{d}")),
        domain.prop_map(|d| format!(".{d}")),
        any::<[u8; 4]>().prop_map(|o| Ipv4Addr::from(o).to_string()),
        any::<u128>().prop_map(|b| Ipv6Addr::from(b).to_string()),
        any::<[u8; 4]>().prop_map(|o| {
            let ip = Ipv4Addr::from(o);
            format!("{ip}/{}", u32::from(o[0]) % 33)
        }),
        (any::<u128>(), 0_u8..=128).prop_map(|(b, p)| format!("{}/{}", Ipv6Addr::from(b), p)),
    ]
    .prop_flat_map(|token| {
        prop_oneof![
            Just(token.clone()),
            Just(format!(" {token} ")),
            Just(format!("\t{token}")),
        ]
    })
}

fn patterns_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(pattern_token_strategy(), 0..5).prop_map(|tokens| tokens.join(","))
}

fn allow_entry_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(|o| Ipv4Addr::from(o).to_string()),
        any::<[u8; 4]>().prop_map(|o| Ipv4Addr::from(o).to_string().to_uppercase()),
        any::<u128>().prop_map(|b| Ipv6Addr::from(b).to_string()),
        any::<u128>().prop_map(|b| Ipv6Addr::from(b).to_string().to_uppercase()),
        (any::<[u8; 4]>(), 0_u8..=32).prop_map(|(o, p)| format!("{}/{}", Ipv4Addr::from(o), p)),
        (any::<u128>(), 0_u8..=128).prop_map(|(b, p)| format!("{}/{}", Ipv6Addr::from(b), p)),
        any::<[u8; 4]>().prop_map(|o| format!("::ffff:{}", Ipv4Addr::from(o))),
        (any::<[u8; 4]>(), 0_u8..=128).prop_map(|(o, p)| format!(
            "::ffff:{}/{}",
            Ipv4Addr::from(o),
            p
        )),
    ]
}

fn allowlist_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(allow_entry_strategy(), 0..5).prop_map(|entries| entries.join(", "))
}

fn client_ip_strategy() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(|o| IpAddr::V4(Ipv4Addr::from(o))),
        any::<u128>().prop_map(|b| IpAddr::V6(Ipv6Addr::from(b))),
        any::<[u8; 4]>().prop_map(|o| IpAddr::V6(Ipv4Addr::from(o).to_ipv6_mapped())),
    ]
}

#[derive(Clone, Debug)]
struct AuthoritySpec {
    text: String,
    host: RefHost,
    port: Option<u16>,
}

impl AuthoritySpec {
    fn key(&self, default_port: u16) -> (RefHost, u16) {
        (self.host.clone(), self.port.unwrap_or(default_port))
    }
}

fn authority_strategy() -> impl Strategy<Value = AuthoritySpec> {
    let host = prop_oneof![
        prop::collection::vec("[a-zA-Z]{1,4}", 2..4).prop_map(|labels| {
            let mixed = labels.join(".");
            let lowered = mixed.to_ascii_lowercase();
            (mixed, RefHost::Name(lowered))
        }),
        any::<[u8; 4]>().prop_map(|octets| {
            let ip = Ipv4Addr::from(octets);
            (ip.to_string(), RefHost::Ip(IpAddr::V4(ip)))
        }),
        (any::<u128>(), any::<bool>()).prop_map(|(bits, expanded)| {
            let ip = Ipv6Addr::from(bits);
            let inner = if expanded {
                let segments: Vec<_> = ip
                    .segments()
                    .iter()
                    .map(|segment| format!("{segment:04x}"))
                    .collect();
                segments.join(":")
            } else {
                ip.to_string()
            };
            (format!("[{inner}]"), RefHost::Ip(IpAddr::V6(ip)))
        }),
    ];
    let edge = prop_oneof![Just(""), Just(" "), Just("\t")];
    (host, prop::option::of(1_u16..=65535), edge.clone(), edge).prop_map(
        |((host_text, host), port, left, right)| {
            let port_text = port.map_or_else(String::new, |p| format!(":{p}"));
            AuthoritySpec {
                text: format!("{left}{host_text}{port_text}{right}"),
                host,
                port,
            }
        },
    )
}

proptest! {
    #[test]
    fn noproxy_matches_the_naive_grammar(patterns in patterns_strategy(), host in host_strategy()) {
        let matcher = NoProxy::parse(&patterns);
        let expected = reference_no_proxy(&patterns, &host);
        prop_assert_eq!(matcher.matching(&host), expected.as_deref());
    }

    #[test]
    fn allowlist_matches_the_naive_grammar(entries in allowlist_strategy(), client in client_ip_strategy()) {
        let list = AllowList::parse(&entries).map_err(TestCaseError::fail)?;
        prop_assert_eq!(
            list.allows(client),
            reference_allowlist_allows(&entries, client)
        );
    }

    #[test]
    fn authority_endpoints_equal_iff_naive_keys_equal(
        a in authority_strategy(),
        b in authority_strategy(),
        default_port in 1_u16..=65535,
    ) {
        let parsed_a = Authority::parse(&a.text)
            .ok_or_else(|| TestCaseError::fail(format!("authority failed to parse: {}", a.text)))?;
        let parsed_b = Authority::parse(&b.text)
            .ok_or_else(|| TestCaseError::fail(format!("authority failed to parse: {}", b.text)))?;
        prop_assert_eq!(
            parsed_a.endpoint(default_port) == parsed_b.endpoint(default_port),
            a.key(default_port) == b.key(default_port),
        );
    }
}
