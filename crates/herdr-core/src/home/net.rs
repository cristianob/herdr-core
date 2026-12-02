use super::book::{HomeAddr, Server};
use iroh::endpoint::{BindError, BindOpts, Connection, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey, Watcher};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme, client::danger::*};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const CORE_ALPN: &[u8] = b"herdr-core/0";
pub(crate) const SHARED_CORE_ALPN: &[u8] = b"herdr-core/1";
pub(crate) const HOME_ALPN: &[u8] = b"herdr-home/0";

mod resolver;

pub(super) fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

#[derive(Debug)]
struct PinnedCa {
    sha256: [u8; 32],
    name: Option<ServerName<'static>>,
    /// When set, verify the server's leaf certificate against this identity regardless of the
    /// dialed address (used for public Homes whose fallback `known` IPs are excluded from the cert).
    cert_name: Option<ServerName<'static>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        server: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use rustls::CertificateError;
        let identity = if let Some(cert_name) = &self.cert_name {
            cert_name.clone()
        } else {
            match (&self.name, server) {
                (Some(name), _) if name == server => name.clone(),
                (Some(_), _) => return Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName)),
                (None, ServerName::DnsName(name)) => resolver::ipv6_alias(name.as_ref())
                    .map_or_else(|| server.to_owned(), |ip| ServerName::IpAddress(IpAddr::V6(ip).into())),
                (None, _) => server.to_owned(),
            }
        };
        let ca = chain.last().filter(|ca| Sha256::digest(ca.as_ref()).as_slice() == self.sha256);
        let ca = ca.ok_or(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone().into_owned())?;
        let verifier = WebPkiServerVerifier::builder_with_provider(roots.into(), self.provider.clone())
            .build()
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        verifier.verify_server_cert(leaf, &chain[..chain.len() - 1], &identity, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("Home requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(msg, cert, signature, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub(super) fn ca_config(server: ServerName<'static>, sha256: [u8; 32]) -> iroh_relay::tls::CaTlsConfig {
    pinned_ca(Some(server), None, sha256)
}

fn pinned_ca(
    name: Option<ServerName<'static>>,
    cert_name: Option<ServerName<'static>>,
    sha256: [u8; 32],
) -> iroh_relay::tls::CaTlsConfig {
    iroh_relay::tls::CaTlsConfig::custom_server_cert_verifier(Arc::new(move |provider| {
        Ok(Arc::new(PinnedCa { sha256, name: name.clone(), cert_name: cert_name.clone(), provider }))
    }))
}

fn relay(server: &Server, qad: Option<u16>) -> io::Result<iroh::RelayConfig> {
    let mut relay = iroh::RelayConfig::from(server.relay_url()?);
    relay.quic = qad.map(iroh_relay::RelayQuicConfig::new);
    Ok(relay)
}

pub(super) async fn add_relay_aliases(endpoint: &Endpoint, previous: &HomeAddr, next: &HomeAddr) -> io::Result<()> {
    if !next.relay_off {
        for server in next.known.iter().filter(|server| !previous.known.contains(server)) {
            let config = relay(server, next.qad)?;
            endpoint.insert_relay(config.url.clone(), Arc::new(config)).await;
        }
    }
    Ok(())
}

pub(super) async fn endpoint(
    key: SecretKey,
    alpns: &[&[u8]],
    home: Option<&HomeAddr>,
    binds: &[SocketAddr],
) -> io::Result<Endpoint> {
    let transport = QuicTransportConfig::builder()
        .keep_alive_interval(Duration::from_secs(12))
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().expect("30 seconds is a QUIC timeout")))
        .build();
    let mut reports = iroh::NetReportConfig::default();
    reports.captive_portal_check = false;
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(alpns.iter().map(|alpn| alpn.to_vec()).collect())
        .transport_config(transport)
        .net_report_config(reports)
        .dns_resolver(iroh::dns::DnsResolver::custom(resolver::System))
        .clear_address_lookup()
        .clear_ip_transports();
    builder = match home.filter(|home| !home.relay_off) {
        Some(home) => {
            let relays = home.servers().map(|server| relay(server, home.qad)).collect::<io::Result<Vec<_>>>()?;
            let cert_name = (!home.loopback()).then(|| home.server.tls_name()).transpose()?;
            builder.relay_mode(RelayMode::Custom(RelayMap::from_iter(relays))).ca_tls_config(pinned_ca(
                None,
                cert_name,
                home.ca_sha256,
            ))
        }
        None => builder.relay_mode(RelayMode::Disabled),
    };
    let v4 = binds.iter().any(SocketAddr::is_ipv4);
    for bind in binds {
        let optional_ipv6 = v4 && bind.is_ipv6();
        builder =
            builder.bind_addr_with_opts(*bind, BindOpts::default().set_is_required(!optional_ipv6)).map_err(error)?;
    }
    builder.bind().await.map_err(|err| match err {
        BindError::Sockets { source, .. } => source,
        other => error(other),
    })
}

pub(super) fn tailnet(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]),
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Whether `ip` is a private LAN/ULA or Tailscale address (not a globally routable public IP).
pub(super) fn is_private_or_tailnet(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || tailnet(IpAddr::V4(v4)),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn parse_tailscale_status(bytes: &[u8]) -> Option<Vec<IpAddr>> {
    let status: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let ips: Vec<IpAddr> = status["Self"]["TailscaleIPs"]
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str()?.parse::<IpAddr>().ok())
        .filter(|ip| tailnet(*ip))
        .collect();
    (!ips.is_empty()).then_some(ips)
}

async fn tailscale_ips() -> Option<Vec<IpAddr>> {
    #[cfg(target_os = "macos")]
    const CANDIDATES: &[&str] = &[
        "tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
    ];
    #[cfg(not(target_os = "macos"))]
    const CANDIDATES: &[&str] = &["tailscale"];

    for program in CANDIDATES {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(["status", "--json"]).stdin(std::process::Stdio::null()).kill_on_drop(true);
        match tokio::time::timeout(Duration::from_secs(2), cmd.output()).await {
            Ok(Ok(out)) => {
                if let Some(ips) = out.status.success().then(|| parse_tailscale_status(&out.stdout)).flatten() {
                    return Some(ips);
                }
                return None;
            }
            Ok(Err(err)) if err.kind() == io::ErrorKind::NotFound => continue,
            _ => return None,
        }
    }
    None
}

fn pick_v4_v6(ips: impl IntoIterator<Item = IpAddr>) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut v4 = None;
    let mut v6 = None;
    for ip in ips {
        match ip {
            IpAddr::V4(ip) if v4.is_none() => v4 = Some(ip),
            IpAddr::V6(ip) if v6.is_none() => v6 = Some(ip),
            _ => {}
        }
    }
    (v4, v6)
}

fn is_tailscale_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("tailscale") || lower.starts_with("ts")
}

fn usable(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

fn interface_ips(state: &netwatch::interfaces::State) -> impl Iterator<Item = IpAddr> + '_ {
    state.interfaces.values().filter(|iface| iface.is_up()).flat_map(|iface| iface.addrs().map(|net| net.addr()))
}

pub(super) async fn known_servers(primary: &Server, relay_off: bool) -> Vec<Server> {
    if primary.loopback() {
        return Vec::new();
    }
    let ips: BTreeSet<IpAddr> = if relay_off {
        // Ask tailscaled instead of guessing RFC 6598 CGNAT ranges on arbitrary interfaces.
        let Some(ts_ips) = tailscale_ips().await else { return Vec::new() };
        ts_ips.into_iter().filter(|ip| usable(*ip)).collect()
    } else {
        let state = netwatch::interfaces::State::new().await;
        state
            .interfaces
            .iter()
            .filter(|(name, iface)| {
                iface.is_up() && !["docker", "br-", "veth"].iter().any(|prefix| name.starts_with(prefix))
            })
            .flat_map(|(_, iface)| iface.addrs().map(|net| net.addr()))
            .filter(|ip| usable(*ip))
            .collect()
    };
    ips.into_iter()
        .filter_map(|ip| Server::new(ip.to_string(), primary.port).ok())
        .filter(|candidate| candidate != primary)
        .take(8)
        .collect()
}

fn validate_relay_off_bind(
    explicit: Option<IpAddr>,
    ts_ips: Option<&[IpAddr]>,
    active_ips: &[IpAddr],
) -> io::Result<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
    let explicit = explicit.map(|ip| ip.to_canonical());
    if let Some(ts_ips) = ts_ips {
        if let Some(explicit) = explicit
            && !ts_ips.iter().any(|ip| ip.to_canonical() == explicit)
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("explicit relay-off address {explicit} is not one of this machine's Tailscale addresses"),
            ));
        }
        return Ok(pick_v4_v6(ts_ips.iter().copied()));
    }
    if let Some(explicit) = explicit {
        if !tailnet(explicit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "explicit relay-off address {explicit} is not a Tailscale address (expected 100.64.0.0/10 or fd7a:115c:a1e0::/48)"
                ),
            ));
        }
        if !active_ips.iter().any(|ip| ip.to_canonical() == explicit) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("explicit relay-off address {explicit} is not assigned to any active interface"),
            ));
        }
        return Ok(pick_v4_v6([explicit]));
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "cannot query Tailscale via `tailscale status --json`; pass --ip <tailscale-ip> explicitly so CGNAT interfaces are not guessed",
    ))
}

/// Bind addresses for the Home service itself. When `--relay-off` is set on a non-loopback
/// Home, asks `tailscaled` for real Tailscale IPs; if `tailscaled` cannot be queried, requires
/// an explicit tailnet `--ip` present on a local interface so non-Tailscale interfaces are not bound.
pub(super) async fn binds_for_home(home: &HomeAddr, v4: u16, v6: u16) -> io::Result<Vec<SocketAddr>> {
    if !home.relay_off || home.loopback() {
        return binds(home, v4, v6).await;
    }
    let explicit = home.server.host.parse::<IpAddr>().ok();
    let ts_ips = tailscale_ips().await;
    let active_ips = if ts_ips.is_none() && explicit.is_some() {
        let state = netwatch::interfaces::State::new().await;
        interface_ips(&state).collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let (ip4, ip6) = validate_relay_off_bind(explicit, ts_ips.as_deref(), &active_ips)?;
    Ok(ip4
        .map(|ip| SocketAddr::new(ip.into(), v4))
        .into_iter()
        .chain(ip6.map(|ip| SocketAddr::new(ip.into(), v6)))
        .collect())
}

pub(super) async fn binds(home: &HomeAddr, v4: u16, v6: u16) -> io::Result<Vec<SocketAddr>> {
    let (ip4, ip6) = if home.loopback() {
        (Some(Ipv4Addr::LOCALHOST), Some(Ipv6Addr::LOCALHOST))
    } else if home.relay_off {
        let (ip4, ip6) = if let Some(ts_ips) = tailscale_ips().await {
            pick_v4_v6(ts_ips)
        } else {
            // Without tailscaled CLI, only trust named tailscale interfaces or Tailscale's unique ULA prefix
            // (never arbitrary RFC 6598 100.64/10 CGNAT addresses).
            let state = netwatch::interfaces::State::new().await;
            let verified = state
                .interfaces
                .iter()
                .filter(|(_, iface)| iface.is_up())
                .flat_map(|(name, iface)| {
                    let ts_iface = is_tailscale_interface(name);
                    iface.addrs().map(move |net| (ts_iface, net.addr()))
                })
                .filter(|&(ts_iface, ip)| tailnet(ip) && (ts_iface || ip.is_ipv6()))
                .map(|(_, ip)| ip)
                .collect::<BTreeSet<_>>();
            pick_v4_v6(verified)
        };
        if ip4.is_none() && ip6.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "relay-off Home needs an active Tailscale address (`tailscale status --json` or a tailscale interface)",
            ));
        }
        (ip4, ip6)
    } else {
        (Some(Ipv4Addr::UNSPECIFIED), Some(Ipv6Addr::UNSPECIFIED))
    };
    Ok(ip4
        .map(|ip| SocketAddr::new(ip.into(), v4))
        .into_iter()
        .chain(ip6.map(|ip| SocketAddr::new(ip.into(), v6)))
        .collect())
}

pub(super) fn free_port(mut addr: SocketAddr) -> SocketAddr {
    if addr.port() != 0 && UdpSocket::bind(addr).is_err_and(|err| err.kind() == io::ErrorKind::AddrInUse) {
        addr.set_port(0);
    }
    addr
}

pub(super) async fn control_addr(home: &HomeAddr) -> io::Result<EndpointAddr> {
    let mut address = EndpointAddr::new(home.key);
    for server in home.servers() {
        if home.relay_off {
            if let Ok(addrs) = tokio::net::lookup_host((server.host.as_str(), server.port)).await {
                for addr in addrs.filter(|addr| home.allows_ip(addr.ip())) {
                    address = address.with_ip_addr(addr);
                }
            }
        } else {
            address = address.with_relay_url(server.relay_url()?);
        }
    }
    Ok(address)
}

pub(super) fn is_transient_bind_error(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable)
}

pub(super) async fn wait_network_change() {
    let Ok(monitor) = netwatch::netmon::Monitor::new().await else {
        std::future::pending::<()>().await;
        unreachable!()
    };
    let mut states = monitor.interface_state();
    let initial = states.get();
    let initial_ips: BTreeSet<_> = interface_ips(&initial).collect();
    loop {
        match states.updated().await {
            Ok(updated) => {
                let ips: BTreeSet<_> = interface_ips(&updated).collect();
                if ips != initial_ips
                    || updated.is_major_change(&initial)
                    || updated.last_unsuspend != initial.last_unsuspend
                {
                    return;
                }
            }
            Err(_) => std::future::pending::<()>().await,
        }
    }
}

pub(super) async fn watch_network(endpoint: &Endpoint) -> ! {
    let Ok(monitor) = netwatch::netmon::Monitor::new().await else { std::future::pending().await };
    let mut states = monitor.interface_state();
    let mut state = states.get();
    let mut explicit = BTreeSet::new();
    loop {
        let next: BTreeSet<_> = interface_ips(&state)
            .filter(|ip| ip.is_ipv6() && tailnet(*ip))
            .flat_map(|ip| {
                endpoint
                    .bound_sockets()
                    .into_iter()
                    .filter(SocketAddr::is_ipv6)
                    .filter(move |addr| addr.ip().is_unspecified() || addr.ip() == ip)
                    .map(move |addr| SocketAddr::new(ip, addr.port()))
            })
            .collect();
        for addr in explicit.difference(&next) {
            endpoint.remove_external_addr(addr).await;
        }
        for addr in next.difference(&explicit) {
            endpoint.add_external_addr(*addr).await;
        }
        explicit = next;
        let Ok(updated) = states.updated().await else { std::future::pending().await };
        if updated.is_major_change(&state) || updated.last_unsuspend != state.last_unsuspend {
            endpoint.network_change().await;
        }
        state = updated;
    }
}

pub(super) fn log_paths(conn: Connection, peer: iroh::EndpointId) {
    use n0_future::StreamExt;
    tokio::spawn(async move {
        let mut paths = conn.paths_stream();
        let mut last = Vec::new();
        while let Some(list) = paths.next().await {
            let current: Vec<_> =
                list.iter().filter(|path| path.is_selected()).map(|path| path.remote_addr().clone()).collect();
            if !current.is_empty() && current != last {
                eprintln!("core: home line {peer}: {current:?}");
                last = current;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tailscale_status_extracts_verified_tailnet_ips() {
        let json = br#"{"Self":{"TailscaleIPs":["100.65.10.2","fd7a:115c:a1e0::42","192.168.1.5"]}}"#;
        let ips = parse_tailscale_status(json).unwrap();
        assert_eq!(
            ips,
            vec!["100.65.10.2".parse::<IpAddr>().unwrap(), "fd7a:115c:a1e0::42".parse::<IpAddr>().unwrap()]
        );
        assert!(parse_tailscale_status(br#"{"Self":{"TailscaleIPs":["192.168.1.5"]}}"#).is_none());
        assert!(parse_tailscale_status(b"not json").is_none());
    }

    #[test]
    fn relay_off_bind_rejects_non_tailnet_explicit_ips_and_validates_against_tailscaled() {
        let lan: IpAddr = "192.168.1.5".parse().unwrap();
        let public: IpAddr = "203.0.113.10".parse().unwrap();
        let ts4: IpAddr = "100.65.10.2".parse().unwrap();
        let ts4_other: IpAddr = "100.65.10.9".parse().unwrap();
        let ts6: IpAddr = "fd7a:115c:a1e0::42".parse().unwrap();

        assert!(validate_relay_off_bind(Some(lan), None, &[lan]).is_err());
        assert!(validate_relay_off_bind(Some(public), None, &[public]).is_err());
        assert!(validate_relay_off_bind(Some(ts4), None, &[lan]).is_err());
        assert_eq!(
            validate_relay_off_bind(Some(ts4), None, &[ts4]).unwrap(),
            (Some("100.65.10.2".parse().unwrap()), None)
        );
        assert_eq!(
            validate_relay_off_bind(Some(ts6), None, &[ts6]).unwrap(),
            (None, Some("fd7a:115c:a1e0::42".parse().unwrap()))
        );
        assert!(validate_relay_off_bind(Some(lan), Some(&[ts4, ts6]), &[]).is_err());
        assert!(validate_relay_off_bind(Some(ts4_other), Some(&[ts4, ts6]), &[]).is_err());
        assert_eq!(
            validate_relay_off_bind(Some(ts4), Some(&[ts4, ts6]), &[]).unwrap(),
            (Some("100.65.10.2".parse().unwrap()), Some("fd7a:115c:a1e0::42".parse().unwrap()))
        );
    }
}
