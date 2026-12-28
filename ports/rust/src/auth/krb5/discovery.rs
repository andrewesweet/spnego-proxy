//! TCP KDC selection inside one AS or TGS exchange.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use domain::base::{Name, RelativeName, ToName};
use domain::resolv::stub::StubResolver;
use tokio::net::TcpStream;

use super::Network;
use crate::dial::{Speaker, connect_tcp};

pub(super) enum Kdcs {
    Listed(Vec<String>),
    Dns(String),
}

pub(super) enum Host {
    Listed(String),
    Srv(Arc<StubResolver>, Name<Vec<u8>>, u16),
}

impl Host {
    pub(super) async fn connect(&self, deadline: tokio::time::Instant) -> io::Result<TcpStream> {
        let addresses: Vec<_> = match self {
            Self::Listed(host) => {
                let address = if let Ok(ip) = host.parse::<IpAddr>() {
                    SocketAddr::new(ip, 88).to_string()
                } else if host.contains(':') && !host.ends_with(']') {
                    host.clone()
                } else {
                    format!("{host}:88")
                };
                tokio::net::lookup_host(address).await?.collect()
            }
            Self::Srv(resolver, target, port) => {
                let answer = resolver.lookup_host(target).await?;
                answer.port_iter(*port).collect()
            }
        };
        connect_tcp(Some(deadline), &addresses, Speaker::Proxy).await
    }
}

impl Network {
    fn resolver(&self) -> StubResolver {
        if let Some(addr) = self.resolver {
            use domain::resolv::stub::conf::{ResolvConf, ServerConf, Transport};
            let mut conf = ResolvConf::new();
            conf.servers.push(ServerConf::new(addr, Transport::UdpTcp));
            conf.finalize();
            return StubResolver::from_conf(conf);
        }
        StubResolver::new()
    }

    pub(super) async fn locate(&self, kdcs: Kdcs) -> io::Result<Vec<Host>> {
        match kdcs {
            Kdcs::Listed(mut hosts) => {
                if let Some(i) = self
                    .preferred
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|good| hosts.iter().position(|h| h == good))
                {
                    hosts.swap(0, i);
                }
                Ok(hosts.into_iter().map(Host::Listed).collect())
            }
            Kdcs::Dns(realm) => {
                let resolver = Arc::new(self.resolver());
                let service = "_kerberos._tcp"
                    .parse::<RelativeName<Vec<u8>>>()
                    .expect("fixed service");
                let name = realm.parse::<Name<Vec<u8>>>().map_err(io::Error::other)?;
                // domain orders by RFC 2782. Never promote yesterday's working
                // KDC over a higher priority. Port zero marks its bare-name
                // fallback on NODATA, which is not a Kerberos service.
                let answer = resolver
                    .lookup_srv(service, name, 0)
                    .await
                    .map_err(io::Error::other)?;
                Ok(answer
                    .into_iter()
                    .flat_map(domain::resolv::lookup::srv::FoundSrvs::into_srvs)
                    .filter(|srv| srv.port() != 0 && !srv.target().is_root())
                    .map(|srv| Host::Srv(Arc::clone(&resolver), srv.target().to_name(), srv.port()))
                    .collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Context, LoginError};
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::time::{Duration, Instant};

    const QUERY: &[u8] = b"\x09_kerberos\x04_tcp\x07EXAMPLE\x04TEST\0\0\x21\0\x01";
    const TARGET: &[u8] = b"\x03kdc\x04test\0";

    fn resolver() -> (Network, UdpSocket) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let network = Network {
            resolver: Some(socket.local_addr().unwrap()),
            ..Network::default()
        };
        (network, socket)
    }

    // All names in these replies are fixed. Echo only the question and ID.
    fn answer(socket: &UdpSocket, question: &[u8], records: &[Vec<u8>]) {
        let mut packet = [0; 1024];
        let (len, peer) = socket.recv_from(&mut packet).unwrap();
        let query = &packet[12..len];
        assert!(query[..question.len()].eq_ignore_ascii_case(question));
        let mut reply = packet[..2].to_vec();
        reply.extend([
            0x81,
            0x80,
            0,
            1,
            0,
            u8::try_from(records.len()).unwrap(),
            0,
            0,
            0,
            0,
        ]);
        reply.extend(&query[..question.len()]);
        for record in records {
            reply.extend([0xc0, 12]);
            reply.extend(&question[question.len() - 4..]);
            reply.extend([0, 0, 0, 1, 0, u8::try_from(record.len()).unwrap()]);
            reply.extend(record);
        }
        socket.send_to(&reply, peer).unwrap();
    }

    fn srv(priority: u16, weight: u16, port: u16, name: &[u8]) -> Vec<u8> {
        [
            priority.to_be_bytes().as_slice(),
            &weight.to_be_bytes(),
            &port.to_be_bytes(),
            name,
        ]
        .concat()
    }

    fn respond(listener: &TcpListener) {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut request = [0; 5];
        tcp.read_exact(&mut request).unwrap();
        assert_eq!(request, [0, 0, 0, 1, 42]);
        tcp.write_all(&[0, 0, 0, 1, 7]).unwrap();
    }

    fn send(network: &Network, kdcs: Kdcs, limit: Duration) -> Result<Vec<u8>, LoginError> {
        network.request(kdcs, &[42], None, false, Instant::now() + limit)
    }

    #[test]
    fn a_silent_address_does_not_hide_a_second_address_of_the_same_srv_target() {
        use socket2::{Domain, Socket, Type};
        use std::net::TcpStream;

        let (network, socket) = resolver();
        let good = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = good.local_addr().unwrap().port();
        let blocked = SocketAddr::from(([127, 0, 0, 2], port));
        let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        listener.bind(&blocked.into()).unwrap();
        listener.listen(1).unwrap();
        // Fill the Linux accept queue and confirm the next TCP connect stalls.
        let mut held = Vec::new();
        loop {
            match TcpStream::connect_timeout(&blocked, Duration::from_millis(100)) {
                Ok(stream) if held.len() < 8 => held.push(stream),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                _ => panic!("could not fill the listen queue"),
            }
        }
        let dns = std::thread::spawn(move || {
            answer(&socket, QUERY, &[srv(1, 1, port, TARGET)]);
            answer_addresses(&socket, &[vec![127, 0, 0, 2], vec![127, 0, 0, 1]]);
        });
        let kdc = std::thread::spawn(move || respond(&good));
        let result = send(
            &network,
            Kdcs::Dns("EXAMPLE.TEST".into()),
            Duration::from_secs(3),
        );
        assert_eq!(result.unwrap(), [7]);
        dns.join().unwrap();
        kdc.join().unwrap();
    }

    fn answer_addresses(socket: &UdpSocket, addresses: &[Vec<u8>]) {
        for _ in 0..2 {
            let mut packet = [0; 1024];
            socket.peek_from(&mut packet).unwrap();
            let kind = packet[12 + TARGET.len() + 1];
            let q = [TARGET, &[0, kind, 0, 1]].concat();
            match kind {
                1 => answer(socket, &q, addresses),
                28 => answer(socket, &q, &[]),
                _ => panic!("unexpected address query"),
            }
        }
    }

    #[test]
    fn srv_uses_lowest_reachable_priority_and_advertised_port() {
        let (network, socket) = resolver();
        let listener = || TcpListener::bind("127.0.0.1:0").unwrap();
        let high = listener();
        let low = listener();
        let other = listener();
        let unavailable = listener();
        let port = |s: &TcpListener| s.local_addr().unwrap().port();
        let records = [
            srv(30, 100, port(&low), TARGET),
            srv(20, 1, port(&high), TARGET),
            srv(10, 1, port(&unavailable), TARGET),
            srv(30, 5, port(&other), TARGET),
        ];
        drop(unavailable);
        let dns = std::thread::spawn(move || {
            answer(&socket, QUERY, &records);
            for _ in 0..2 {
                answer_addresses(&socket, &[vec![127, 0, 0, 1]]);
            }
        });
        let kdc = std::thread::spawn(move || respond(&high));
        assert_eq!(
            send(
                &network,
                Kdcs::Dns("EXAMPLE.TEST".into()),
                Duration::from_secs(3)
            )
            .unwrap(),
            [7]
        );
        dns.join().unwrap();
        kdc.join().unwrap();
        for unused in [low, other] {
            unused.set_nonblocking(true).unwrap();
            assert_eq!(
                unused.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn srv_root_or_empty_answer_finds_no_kdc() {
        for records in [vec![srv(0, 0, 88, b"\0")], vec![]] {
            let (network, socket) = resolver();
            let dns = std::thread::spawn(move || answer(&socket, QUERY, &records));
            let result = send(
                &network,
                Kdcs::Dns("EXAMPLE.TEST".into()),
                Duration::from_secs(2),
            );
            assert!(matches!(result, Err(LoginError::Failed(ref s)) if s.contains("no TCP KDC")));
            dns.join().unwrap();
        }
    }

    #[test]
    fn silent_resolver_ends_at_the_attempt_deadline() {
        let (network, socket) = resolver();
        let start = Instant::now();
        let result = send(
            &network,
            Kdcs::Dns("EXAMPLE.TEST".into()),
            Duration::from_millis(150),
        );
        assert!(matches!(result, Err(LoginError::Failed(ref s)) if s == "KDC timeout"));
        assert!(
            (Duration::from_millis(140)..Duration::from_millis(500)).contains(&start.elapsed())
        );
        let mut packet = [0; 1024];
        socket.recv_from(&mut packet).unwrap();
        assert!(packet[12..12 + QUERY.len()].eq_ignore_ascii_case(QUERY));
        // Even the resolver's transport tasks must have stopped by now.
        assert_quiet(&socket);
    }

    fn assert_quiet(socket: &UdpSocket) {
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert_eq!(
            socket.peek_from(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }

    #[test]
    fn profile_controls_srv_and_listed_kdc_wins() {
        // Isolate KRB5_CONFIG from the process running other tests.
        if let Ok(setting) = std::env::var("PROXY_TEST_DNS_SETTING") {
            let (network, socket) = resolver();
            let network = Arc::new(network);
            let context = Context::with_network(Arc::clone(&network)).unwrap();
            let kdcs = context.kdcs(b"EXAMPLE.TEST").unwrap();
            assert_quiet(&socket);
            if setting == "true" {
                let dns = socket.try_clone().unwrap();
                let reply = std::thread::spawn(move || answer(&dns, QUERY, &[]));
                assert!(send(&network, kdcs, Duration::from_secs(2)).is_err());
                reply.join().unwrap();
            } else {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .unwrap();
                let _guard = runtime.enter();
                let result = send(&network, kdcs, Duration::from_secs(2));
                if setting == "listed" {
                    assert_eq!(result.unwrap(), [7]);
                } else {
                    assert!(result.is_err());
                }
            }
            assert_quiet(&socket);
            return;
        }
        let kdc = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = kdc.local_addr().unwrap();
        let server = std::thread::spawn(move || respond(&kdc));
        for setting in ["true", "false", "unset", "listed"] {
            let mut profile = tempfile::NamedTempFile::new().unwrap();
            writeln!(profile, "[libdefaults]").unwrap();
            if setting != "unset" {
                writeln!(profile, " dns_lookup_kdc = {}", setting != "false").unwrap();
            }
            if setting == "listed" {
                writeln!(profile, "[realms]\n EXAMPLE.TEST = {{\n  kdc = {addr}\n }}").unwrap();
            }
            assert!(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "auth::krb5::discovery::tests::profile_controls_srv_and_listed_kdc_wins"
                    ])
                    .env("PROXY_TEST_DNS_SETTING", setting)
                    .env("KRB5_CONFIG", profile.path())
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }
        server.join().unwrap();
    }
}
