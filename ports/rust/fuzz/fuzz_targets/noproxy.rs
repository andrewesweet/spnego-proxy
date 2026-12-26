//! Bypassing the upstream by mistake skips authentication, so the match is checked against a
//! second, simpler reading of the rules.
#![no_main]

use std::net::IpAddr;

use libfuzzer_sys::fuzz_target;
use spnego_proxy::net::{Authority, Host, NoProxy};

fn matches(pattern: &str, host: &Host) -> bool {
    match host {
        _ if pattern == "*" => true,
        Host::Name(name) => {
            let pattern = pattern.to_ascii_lowercase();
            let suffix = pattern.strip_prefix('*').unwrap_or(&pattern);
            if pattern.parse::<IpAddr>().is_ok() {
                false
            } else if let Some(domain) = suffix.strip_prefix('.') {
                name == domain || name.ends_with(suffix)
            } else {
                *name == pattern
            }
        }
        Host::Ip(address) => match pattern.split_once('/') {
            None => pattern.parse() == Ok(*address),
            Some((_, prefix)) if prefix.starts_with('+') => false,
            Some((network, prefix)) => {
                let (Ok(network), Ok(prefix)) =
                    (network.parse::<IpAddr>(), prefix.parse::<usize>())
                else {
                    return false;
                };
                let bits = |address: IpAddr| -> Vec<bool> {
                    let octets = match address {
                        IpAddr::V4(v4) => v4.octets().to_vec(),
                        IpAddr::V6(v6) => v6.octets().to_vec(),
                    };
                    octets
                        .iter()
                        .flat_map(|octet| (0..8).rev().map(move |bit| octet >> bit & 1 == 1))
                        .collect()
                };
                let (network, address) = (bits(network), bits(*address));
                network.len() == address.len()
                    && prefix <= network.len()
                    && network[..prefix] == address[..prefix]
            }
        },
    }
}

fuzz_target!(|input: (&str, &str)| {
    let (patterns, authority) = input;
    let Some(authority) = Authority::parse(authority) else {
        return;
    };
    let list = NoProxy::parse(patterns);
    let expected = patterns
        .split(',')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .find(|pattern| matches(pattern, &authority.host));
    assert_eq!(list.matching(&authority.host), expected);
});
