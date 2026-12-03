use super::{Shared, State, book};
use crate::home::book::{Enroll, HomeAddr, LeaveRequest, RemovalProbe, Snapshot};
use crate::home::net::{self, ca_config, error, provider};
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode, service::Service};
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh_relay::http::{RELAY_PROBE_RELATIVE_PATH, RELAY_RELATIVE_PATH};
use iroh_relay::quic::{ALPN_QUIC_ADDR_DISC, QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON};
use iroh_relay::server::http_server::{BytesBody, Handlers, RelayService, RelayServiceWithNotify};
use iroh_relay::server::streams::MaybeTlsStream;
use iroh_relay::server::{ClientRateLimit, Metrics};
use noq::crypto::rustls::QuicServerConfig;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PublicKeyData,
    SigningKey,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

const JOIN_PATH: &str = "/join";
pub(super) const PEER_IP_HEADER: &str = "x-herdr-peer-ip";
const MAX_CONNS_PER_IP: usize = 8;
const MAX_QAD_PER_IP: usize = 4;
const MAX_QAD_TASKS: usize = 256;
pub(super) const MAX_HTTPS_TASKS: usize = 1024;
pub(super) const MAX_JOIN_INFLIGHT: usize = 64;
const TLS_TIMEOUT: Duration = Duration::from_secs(2);
const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const BODY_TIMEOUT: Duration = Duration::from_secs(2);
const RELAY_AUTH_TIMEOUT: Duration = Duration::from_secs(4);
const QAD_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(2);
const QAD_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const QAD_MAX_LIFETIME: Duration = Duration::from_secs(15);
const RELAY_BYTES_PER_SEC: u32 = 16 * 1024 * 1024;
const RELAY_BURST_BYTES: u32 = 4 * 1024 * 1024;
const LEGACY_CA_CN: &str = "Herdr Home CA";
const LEGACY_LEAF_CN: &str = "Herdr Home";

pub(super) fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(v6),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (!0u128 << 80))),
    }
}

#[derive(Default)]
pub(super) struct ConnLimit(Mutex<HashMap<IpAddr, usize>>);

pub(super) struct ConnGuard {
    limit: Arc<ConnLimit>,
    ip: IpAddr,
}

impl ConnLimit {
    pub(super) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        self.try_acquire_max(ip, MAX_CONNS_PER_IP)
    }

    pub(super) fn try_acquire_max(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<ConnGuard> {
        let ip = source_key(ip);
        let mut counts = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let count = counts.entry(ip).or_insert(0);
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(ConnGuard { limit: self.clone(), ip })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut counts = self.limit.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

fn ca_params_with_cn(cn: &str) -> CertificateParams {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.distinguished_name = rcgen::DistinguishedName::new();
    ca.distinguished_name.push(DnType::CommonName, cn);
    ca
}

fn ca_params() -> CertificateParams {
    ca_params_with_cn("localhost")
}

pub(super) fn authority() -> io::Result<(Vec<u8>, Vec<u8>)> {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(error)?;
    let cert = ca_params().self_signed(&key).map_err(error)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

// rcgen generates ML-DSA keys but cannot reload their PKCS#8 encoding yet.
struct PqCaKey(PqdsaKeyPair);

impl PublicKeyData for PqCaKey {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ML_DSA_65
    }
}

impl SigningKey for PqCaKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.0.algorithm().signature_len()];
        self.0.sign(msg, &mut signature).map_err(|_| rcgen::Error::RemoteKeyError)?;
        Ok(signature)
    }
}

pub(super) fn issue_leaf(state: &mut State) -> io::Result<()> {
    let params = if state.ca.windows(LEGACY_CA_CN.len()).any(|w| w == LEGACY_CA_CN.as_bytes()) {
        ca_params_with_cn(LEGACY_CA_CN)
    } else {
        ca_params()
    };
    let pq;
    let legacy;
    let ca_key: &dyn SigningKey = match PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &state.ca_key) {
        Ok(key) => {
            pq = PqCaKey(key);
            &pq
        }
        Err(_) => {
            legacy = KeyPair::try_from(state.ca_key.as_slice()).map_err(error)?;
            &legacy
        }
    };
    let issuer = Issuer::new(params, ca_key);
    let mut names = std::collections::BTreeSet::from(["127.0.0.1".to_string(), "::1".to_string()]);
    if state.addr.relay_off || state.addr.loopback() {
        for server in state.addr.servers() {
            names.insert(server.host.clone());
        }
    } else {
        // Public Homes keep private LAN/VPC/tailnet fallback addresses out of the public TLS cert.
        names.insert(state.addr.server.host.clone());
    }
    let mut leaf = CertificateParams::new(names.into_iter().collect::<Vec<_>>()).map_err(error)?;
    leaf.distinguished_name = rcgen::DistinguishedName::new();
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    leaf.not_before = now - time::Duration::minutes(5);
    leaf.not_after = now + time::Duration::days(90);
    let key = KeyPair::generate_for(&PKCS_ML_DSA_65).map_err(error)?;
    let cert = leaf.signed_by(&key, &issuer).map_err(error)?;
    state.cert = cert.der().to_vec();
    state.leaf_key = key.serialize_der();
    state.leaf_expires_at = leaf.not_after.unix_timestamp() as u64;
    Ok(())
}

/// Detects an older public Home leaf certificate carrying the legacy `"Herdr Home"`
/// Subject CN or private fallback `known` IP SANs so startup reissues it immediately.
pub(super) fn leaf_needs_migration(state: &State) -> bool {
    if state.addr.relay_off || state.addr.loopback() {
        return false;
    }
    let has_legacy_leaf_cn = state
        .cert
        .windows(LEGACY_LEAF_CN.len())
        .enumerate()
        .any(|(i, w)| w == LEGACY_LEAF_CN.as_bytes() && !state.cert[i..].starts_with(LEGACY_CA_CN.as_bytes()));
    if has_legacy_leaf_cn {
        return true;
    }
    state.addr.known.iter().filter(|s| s.host != state.addr.server.host).any(|server| {
        match server.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                let mut needle = [0u8; 6];
                needle[0] = 0x87;
                needle[1] = 0x04;
                needle[2..].copy_from_slice(&ip.octets());
                state.cert.windows(needle.len()).any(|w| w == needle)
            }
            Ok(IpAddr::V6(ip)) => {
                let mut needle = [0u8; 18];
                needle[0] = 0x87;
                needle[1] = 0x10;
                needle[2..].copy_from_slice(&ip.octets());
                state.cert.windows(needle.len()).any(|w| w == needle)
            }
            Err(_) => false,
        }
    })
}

fn certified(state: &State) -> io::Result<Arc<rustls::sign::CertifiedKey>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(state.leaf_key.clone()));
    let chain = vec![state.cert.clone().into(), state.ca.clone().into()];
    Ok(Arc::new(rustls::sign::CertifiedKey::from_der(chain, key, &provider()).map_err(error)?))
}

#[derive(Debug)]
pub(super) struct Leaf(RwLock<Arc<rustls::sign::CertifiedKey>>);

impl Leaf {
    pub fn reload(&self, state: &State) -> io::Result<()> {
        *self.0.write().unwrap() = certified(state)?;
        Ok(())
    }
}

impl rustls::server::ResolvesServerCert for Leaf {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.read().unwrap().clone())
    }
}

pub(super) fn server_tls(state: &State) -> io::Result<(Arc<rustls::ServerConfig>, Arc<Leaf>)> {
    let leaf = Arc::new(Leaf(RwLock::new(certified(state)?)));
    let tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(error)?
        .with_no_client_auth()
        .with_cert_resolver(leaf.clone());
    Ok((Arc::new(tls), leaf))
}

pub(super) fn format_bind_error(bind: SocketAddr, err: io::Error) -> io::Error {
    if err.kind() == io::ErrorKind::PermissionDenied && bind.port() < 1024 {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("cannot bind {bind}: ports below 1024 need root or CAP_NET_BIND_SERVICE; pick one with --port"),
        );
    }
    err
}

pub(super) fn bind_listeners(binds: &[SocketAddr]) -> io::Result<Vec<TcpListener>> {
    let mut http = Vec::new();
    for bind in binds {
        match listener(*bind) {
            Ok(listener) => http.push(listener),
            Err(err) if bind.is_ipv6() && binds.iter().any(SocketAddr::is_ipv4) && platform_ipv6_absent(&err) => {}
            Err(err) => return Err(format_bind_error(*bind, err)),
        }
    }
    Ok(http)
}

pub(super) fn check_binds(binds: &[SocketAddr], home: &HomeAddr) -> io::Result<()> {
    let mut http = Vec::new();
    for bind in binds {
        match bind_tcp(*bind) {
            Ok(listener) => http.push(listener),
            Err(err) if bind.is_ipv6() && binds.iter().any(SocketAddr::is_ipv4) && platform_ipv6_absent(&err) => {}
            Err(err) => return Err(format_bind_error(*bind, err)),
        }
    }
    let udp_port = home.qad.or_else(|| home.relay_off.then_some(home.server.port));
    if let Some(port) = udp_port {
        let ipv6_loopback = home.server.host.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
        let mut udp_binds = http.iter().map(std::net::TcpListener::local_addr).collect::<io::Result<Vec<_>>>()?;
        if !home.relay_off && udp_binds.iter().any(|addr| !addr.ip().is_loopback()) {
            udp_binds.retain(|addr| !addr.ip().is_loopback());
        }
        if !crate::platform::QAD_IPV6_LOOPBACK && !ipv6_loopback && udp_binds.iter().any(SocketAddr::is_ipv4) {
            udp_binds.retain(|addr| !(addr.is_ipv6() && addr.ip().is_loopback()));
        }
        for mut bind in udp_binds {
            bind.set_port(port);
            let sock = socket2::Socket::new(
                socket2::Domain::for_address(bind),
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            if bind.is_ipv6() {
                let _ = sock.set_only_v6(true);
            }
            sock.bind(&bind.into()).map_err(|err| format_bind_error(bind, err))?;
        }
    }
    Ok(())
}

fn relay_rate_limit() -> ClientRateLimit {
    let mut limit = ClientRateLimit::new(NonZeroU32::new(RELAY_BYTES_PER_SEC).expect("nonzero rate"));
    limit.max_burst_bytes = Some(NonZeroU32::new(RELAY_BURST_BYTES).expect("nonzero burst"));
    limit
}

/// Bounded QUIC address-discovery (QAD) listener with global/per-source admission
/// budgets, establishment timeout, and hard connection lifetime.
pub(super) struct QadServer {
    endpoint: noq::Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for QadServer {
    fn drop(&mut self) {
        self.task.abort();
        self.endpoint.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
    }
}

impl QadServer {
    #[cfg(test)]
    fn quic_addr(&self) -> Option<SocketAddr> {
        self.endpoint.local_addr().ok()
    }

    fn spawn(bind: SocketAddr, tls: &rustls::ServerConfig) -> io::Result<Self> {
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![ALPN_QUIC_ADDR_DISC.to_vec()];
        let crypto = QuicServerConfig::try_from(tls).map_err(error)?;
        let mut server_config = noq::ServerConfig::with_crypto(Arc::new(crypto));
        server_config.max_incoming(MAX_QAD_TASKS);
        let transport = Arc::get_mut(&mut server_config.transport).expect("unique transport config");
        transport
            .max_concurrent_uni_streams(0u8.into())
            .max_concurrent_bidi_streams(0u8.into())
            .max_idle_timeout(Some(QAD_IDLE_TIMEOUT.try_into().expect("valid idle timeout")))
            .send_observed_address_reports(true);
        let endpoint = noq::Endpoint::server(server_config, bind)
            .map_err(|err| error(format!("Home address discovery on {bind}: {err:#}")))?;
        let ep = endpoint.clone();
        let task = tokio::spawn(async move {
            let per_ip = Arc::new(ConnLimit::default());
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    incoming = ep.accept() => {
                        let Some(incoming) = incoming else { break };
                        let peer_ip = incoming.remote_address().ip();
                        let guard = if tasks.len() < MAX_QAD_TASKS {
                            per_ip.try_acquire_max(peer_ip, MAX_QAD_PER_IP)
                        } else {
                            None
                        };
                        let Some(guard) = guard else {
                            incoming.refuse();
                            continue;
                        };
                        tasks.spawn(async move {
                            let _guard = guard;
                            let Ok(result) = tokio::time::timeout(QAD_ESTABLISH_TIMEOUT, incoming).await else {
                                return;
                            };
                            let Ok(conn) = result.inspect_err(|err| {
                                if net::quic_kx_mismatch(err) {
                                    net::log_kx_mismatch();
                                }
                            }) else {
                                return;
                            };
                            let _ = tokio::time::timeout(QAD_MAX_LIFETIME, conn.closed()).await;
                            conn.close(QUIC_ADDR_DISC_CLOSE_CODE, QUIC_ADDR_DISC_CLOSE_REASON);
                        });
                    }
                }
            }
            tasks.abort_all();
        });
        Ok(Self { endpoint, task })
    }
}

pub(super) async fn listen(
    shared: Arc<Shared>,
    tls: &rustls::ServerConfig,
    binds: &[SocketAddr],
    home: &HomeAddr,
) -> io::Result<(Vec<TcpListener>, RelayService, Vec<QadServer>)> {
    let http = bind_listeners(binds)?;
    let relay = RelayService::new(
        Handlers::default(),
        Default::default(),
        Some(relay_rate_limit()),
        iroh_relay::KeyCache::new(1024),
        shared,
        Arc::new(Metrics::default()),
    );
    let qad = if let Some(port) = home.qad {
        let ipv6_loopback = home.server.host.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
        address_discovery(tls, &http, port, ipv6_loopback)?
    } else {
        Vec::new()
    };
    Ok((http, relay, qad))
}

fn platform_ipv6_absent(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported)
        || crate::platform::address_family_unavailable(err)
}

fn address_discovery(
    tls: &rustls::ServerConfig,
    http: &[TcpListener],
    port: u16,
    ipv6_loopback_required: bool,
) -> io::Result<Vec<QadServer>> {
    let mut binds = http.iter().map(TcpListener::local_addr).collect::<io::Result<Vec<_>>>()?;
    if binds.iter().any(|addr| !addr.ip().is_loopback()) {
        binds.retain(|addr| !addr.ip().is_loopback());
    }
    if !crate::platform::QAD_IPV6_LOOPBACK && !ipv6_loopback_required && binds.iter().any(SocketAddr::is_ipv4) {
        binds.retain(|addr| !(addr.is_ipv6() && addr.ip().is_loopback()));
    }
    binds.sort_by_key(SocketAddr::is_ipv4);
    let mut servers = Vec::new();
    for mut bind in binds {
        bind.set_port(port);
        let dual_stack = bind.is_ipv6()
            && bind.ip().is_unspecified()
            && socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                .is_ok_and(|socket| socket.set_only_v6(false).is_ok());
        servers.push(QadServer::spawn(bind, tls)?);
        if dual_stack {
            break;
        }
    }
    Ok(servers)
}

fn bind_tcp(bind: SocketAddr) -> io::Result<std::net::TcpListener> {
    let sock =
        socket2::Socket::new(socket2::Domain::for_address(bind), socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if bind.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into())?;
    sock.listen(128)?;
    Ok(sock.into())
}

fn listener(bind: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::from_std(bind_tcp(bind)?)
}

pub(super) async fn accept(listeners: &[TcpListener], start: &mut usize) -> io::Result<(TcpStream, IpAddr)> {
    let len = listeners.len();
    if len == 0 {
        return Err(error("no Home HTTPS listener"));
    }
    std::future::poll_fn(|cx| {
        for offset in 0..len {
            let idx = (*start + offset) % len;
            if let std::task::Poll::Ready(result) = listeners[idx].poll_accept(cx) {
                *start = (idx + 1) % len;
                return std::task::Poll::Ready(result.map(|(stream, peer)| (stream, source_key(peer.ip()))));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

pub(super) fn acceptor(tls: &Arc<rustls::ServerConfig>) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(tls.clone())
}

pub(super) async fn connection(
    stream: TcpStream,
    _guard: ConnGuard,
    shared: Arc<Shared>,
    relay: RelayService,
    tls: tokio_rustls::TlsAcceptor,
) {
    let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip().to_canonical());
    let Ok(result) = tokio::time::timeout(TLS_TIMEOUT, tls.accept(stream)).await else { return };
    let Ok(stream) = result.inspect_err(|err| {
        if err.get_ref().is_some_and(|source| net::tls_kx_mismatch(source)) {
            net::log_kx_mismatch();
        }
    }) else {
        return;
    };
    let io = TokioIo::new(MaybeTlsStream::Tls(stream));
    let established = Arc::new(tokio::sync::Notify::new());
    let upgraded = Arc::new(AtomicBool::new(false));
    let wait_established = established.notified();
    tokio::pin!(wait_established);
    wait_established.as_mut().enable();
    let service = hyper::service::service_fn({
        let (shared, relay, established, upgraded) =
            (shared.clone(), relay.clone(), established.clone(), upgraded.clone());
        move |req| {
            let (shared, relay, established, upgraded) =
                (shared.clone(), relay.clone(), established.clone(), upgraded.clone());
            async move {
                let res = dispatch(req, peer_ip, shared, relay, established).await;
                if res.status() == StatusCode::SWITCHING_PROTOCOLS {
                    upgraded.store(true, Ordering::Release);
                }
                Ok::<_, Infallible>(res)
            }
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .keep_alive(false)
        .serve_connection(io, service)
        .with_upgrades()
        .await;
    if upgraded.load(Ordering::Acquire) {
        let _ = tokio::time::timeout(RELAY_AUTH_TIMEOUT, wait_established).await;
    }
}

async fn dispatch(
    mut req: Request<Incoming>,
    peer_ip: Option<IpAddr>,
    shared: Arc<Shared>,
    relay: RelayService,
    established: Arc<tokio::sync::Notify>,
) -> Response<BytesBody> {
    match (req.method(), req.uri().path().strip_prefix('/').unwrap_or_default()) {
        (&Method::GET, RELAY_RELATIVE_PATH) if !shared.relay_off => {
            // Strip any client-supplied internal header and attach the verified TCP peer IP.
            req.headers_mut().remove(PEER_IP_HEADER);
            if let Some(ip) = peer_ip
                && let Ok(val) = hyper::header::HeaderValue::from_str(&ip.to_string())
            {
                req.headers_mut().insert(PEER_IP_HEADER, val);
            }
            RelayServiceWithNotify::with_timeout(relay, established, RELAY_AUTH_TIMEOUT)
                .call(req)
                .await
                .expect("relay returns an HTTP response")
        }
        (&Method::GET, RELAY_PROBE_RELATIVE_PATH) => response(StatusCode::OK, Bytes::new()),
        (&Method::POST, route @ ("join" | "removed" | "leave")) => {
            let route = match route {
                "join" => "join",
                "leave" => "leave",
                _ => "removed",
            };
            let Ok(_permit) = shared.join_limit.clone().try_acquire_owned() else {
                return response(StatusCode::TOO_MANY_REQUESTS, "Home is busy, try again shortly");
            };
            let body =
                tokio::time::timeout(BODY_TIMEOUT, Limited::new(req.into_body(), book::MAX_JOIN).collect()).await;
            let Ok(Ok(body)) = body else { return response(StatusCode::BAD_REQUEST, "invalid Home request") };
            let body = body.to_bytes();
            let result = tokio::task::spawn_blocking(move || match route {
                "join" => serde_json::from_slice(&body)
                    .map_err(error)
                    .and_then(|request| shared.enroll(request))
                    .and_then(|snapshot| serde_json::to_vec(&snapshot).map(Some).map_err(error))
                    .map(|bytes| (bytes, None)),
                "leave" => serde_json::from_slice(&body)
                    .map_err(error)
                    .and_then(|request| shared.leave(request))
                    .map(|removed| (Some(b"{}".to_vec()), removed)),
                _ => serde_json::from_slice(&body)
                    .map_err(error)
                    .and_then(|probe| {
                        shared.removed(probe).map(|receipt| serde_json::to_vec(&receipt).map_err(error)).transpose()
                    })
                    .map(|bytes| (bytes, None)),
            })
            .await;
            let result = match result {
                Ok(inner) => inner,
                Err(e) => Err(error(e)),
            };
            match result {
                Ok((Some(bytes), removed)) => {
                    if let Some(key) = removed {
                        super::kick_removed(&relay, key);
                    }
                    response(StatusCode::OK, bytes)
                }
                Ok((None, _)) => response(StatusCode::NOT_FOUND, "not found"),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => response(StatusCode::GONE, e.to_string()),
                Err(e) => response(StatusCode::FORBIDDEN, e.to_string()),
            }
        }
        _ => response(StatusCode::NOT_FOUND, "not found"),
    }
}

fn response(status: StatusCode, body: impl Into<Bytes>) -> Response<BytesBody> {
    let mut result = Response::new(Box::new(Full::new(body.into())) as BytesBody);
    *result.status_mut() = status;
    result
}

pub(super) async fn enroll(home: &HomeAddr, request: Enroll) -> io::Result<Snapshot> {
    let (status, body) = post(home, JOIN_PATH, &request).await?;
    match status {
        StatusCode::OK => Ok(serde_json::from_slice(&body)?),
        StatusCode::GONE => Err(crate::home::removed_error()),
        _ => Err(error(String::from_utf8_lossy(&body))),
    }
}

pub(super) async fn removed(home: &HomeAddr, probe: RemovalProbe) -> io::Result<Option<super::Revocation>> {
    let (status, body) = post(home, "/removed", &probe).await?;
    match status {
        StatusCode::OK => Ok(Some(serde_json::from_slice(&body)?)),
        StatusCode::NOT_FOUND => Ok(None),
        _ => Err(error(String::from_utf8_lossy(&body))),
    }
}

pub(super) async fn leave(home: &HomeAddr, request: LeaveRequest) -> io::Result<()> {
    let (status, body) = post(home, "/leave", &request).await?;
    match status {
        StatusCode::OK => Ok(()),
        _ => Err(error(String::from_utf8_lossy(&body))),
    }
}

async fn post(home: &HomeAddr, path: &str, body: &impl serde::Serialize) -> io::Result<(StatusCode, Bytes)> {
    let mut servers = home.servers();
    let mut latest = None;
    for server in &mut servers {
        match tokio::time::timeout(Duration::from_secs(2), post_to(home, server, path, body)).await {
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(err)) => latest = Some(err),
            Err(err) => latest = Some(error(err)),
        }
    }
    Err(latest.unwrap_or_else(|| error("no Home address")))
}

async fn post_to(
    home: &HomeAddr,
    server: &super::Server,
    path: &str,
    body: &impl serde::Serialize,
) -> io::Result<(StatusCode, Bytes)> {
    // Public Homes keep private fallback addresses out of the leaf cert, so validate against the public identity.
    let name = if !home.relay_off && !home.loopback() { home.server.tls_name()? } else { server.tls_name()? };
    let tls = ca_config(name.clone(), home.ca_sha256).client_config(provider()).map_err(error)?;
    let stream = if home.relay_off {
        let addresses: Vec<_> = tokio::net::lookup_host((server.host.as_str(), server.port))
            .await?
            .filter(|address| home.allows_ip(address.ip()))
            .collect();
        TcpStream::connect(addresses.as_slice()).await?
    } else {
        TcpStream::connect((server.host.as_str(), server.port)).await?
    };
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, stream).await.map_err(|err| {
        if err.get_ref().is_some_and(|source| net::tls_kx_mismatch(source)) {
            net::log_kx_mismatch();
            io::Error::new(err.kind(), net::KX_UPDATE)
        } else {
            err
        }
    })?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(error)?;
    let driver = tokio::spawn(conn);
    let result = async {
        let request = Request::post(path)
            .header(hyper::header::HOST, server.to_string())
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body)?)))
            .map_err(error)?;
        let response = sender.send_request(request).await.map_err(error)?;
        let status = response.status();
        let body = Limited::new(response.into_body(), book::MAX_BOOK).collect().await.map_err(error)?.to_bytes();
        Ok((status, body))
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use std::net::IpAddr;

    #[test]
    fn per_ip_connection_limits_isolate_flooding_sources() {
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let a_v4mapped: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        let v6_a1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6_a2: IpAddr = "2001:db8:1:3::9999".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:2:1::1".parse().unwrap();

        let conns = Arc::new(ConnLimit::default());
        let mut guards = Vec::new();
        for _ in 0..MAX_CONNS_PER_IP {
            guards.push(conns.try_acquire(a).expect("under per-IP conn cap"));
        }
        assert!(conns.try_acquire(a).is_none(), "flooding IP hits per-IP conn cap");
        assert!(conns.try_acquire(a_v4mapped).is_none(), "v4-mapped IP shares v4 bucket");
        assert!(conns.try_acquire(b).is_some(), "other IP is unaffected");
        guards.pop();
        assert!(conns.try_acquire(a).is_some(), "slot returns on drop");

        let mut v6_guards = Vec::new();
        for _ in 0..MAX_CONNS_PER_IP {
            v6_guards.push(conns.try_acquire(v6_a1).expect("under /48 cap"));
        }
        assert!(conns.try_acquire(v6_a2).is_none(), "second subnet in same /48 shares bucket");
        assert!(conns.try_acquire(v6_other).is_some(), "different /48 is unaffected");
    }

    #[tokio::test]
    async fn stalled_tls_handshake_closes_within_tight_timeout() {
        let running = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = running.local_addr().unwrap();
        let state =
            State::new(super::super::Server::try_from("127.0.0.1:443".to_string()).unwrap(), None, false).unwrap();
        let (tls, _) = server_tls(&state).unwrap();
        let shared = Arc::new(Shared::new(std::path::PathBuf::new(), state));
        let relay = RelayService::new(
            Handlers::default(),
            Default::default(),
            None,
            iroh_relay::KeyCache::new(16),
            shared.clone(),
            Arc::new(Metrics::default()),
        );
        let conns = Arc::new(ConnLimit::default());
        let client = tokio::spawn(async move {
            let _stream = TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let (stream, peer) = running.accept().await.unwrap();
        let guard = conns.try_acquire(peer.ip().to_canonical()).unwrap();
        let start = std::time::Instant::now();
        connection(stream, guard, shared, relay, acceptor(&tls)).await;
        assert!(start.elapsed() < Duration::from_secs(4), "TLS timeout took {:?}", start.elapsed());
        client.abort();
    }

    #[test]
    fn privileged_port_permission_denied_explains_how_to_fix() {
        let low = format_bind_error(
            "0.0.0.0:443".parse().unwrap(),
            io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
        );
        assert_eq!(low.kind(), io::ErrorKind::PermissionDenied);
        assert!(low.to_string().contains("ports below 1024"));
        assert!(low.to_string().contains("--port"));

        let high = format_bind_error(
            "0.0.0.0:8443".parse().unwrap(),
            io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
        );
        assert!(!high.to_string().contains("ports below 1024"));

        let busy = format_bind_error(
            "0.0.0.0:443".parse().unwrap(),
            io::Error::new(io::ErrorKind::AddrInUse, "address in use"),
        );
        assert_eq!(busy.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn public_cert_hides_private_addresses_and_uses_neutral_names() {
        let params = ca_params();
        let mut names = params.distinguished_name.iter();
        assert_eq!(names.next(), Some((&DnType::CommonName, &rcgen::DnValue::Utf8String("localhost".into()))));
        assert!(names.next().is_none());

        let mut state =
            State::new(super::super::Server::try_from("home.example.com:8443".to_string()).unwrap(), None, false)
                .unwrap();
        state.addr.known = vec![
            super::super::Server::try_from("192.168.1.42:8443".to_string()).unwrap(),
            super::super::Server::try_from("100.64.0.10:8443".to_string()).unwrap(),
        ];
        issue_leaf(&mut state).unwrap();
        assert!(!state.ca.windows(b"Herdr".len()).any(|w| w == b"Herdr"));
        assert!(!state.cert.windows(b"Herdr".len()).any(|w| w == b"Herdr"));
        assert!(state.cert.windows(b"home.example.com".len()).any(|w| w == b"home.example.com"));
        // IPv4 SANs are encoded as 4 raw octets in the X.509 IPAddress SAN extension.
        assert!(!state.cert.windows(4).any(|w| w == [192, 168, 1, 42]));
        assert!(!state.cert.windows(4).any(|w| w == [100, 64, 0, 10]));

        // Private --relay-off Homes still include their Tailscale fallback addresses.
        let mut private =
            State::new(super::super::Server::try_from("100.64.0.10:8443".to_string()).unwrap(), None, true).unwrap();
        private.addr.known = vec![super::super::Server::try_from("100.64.0.11:8443".to_string()).unwrap()];
        issue_leaf(&mut private).unwrap();
        assert!(private.cert.windows(4).any(|w| w == [100, 64, 0, 10]));
        assert!(private.cert.windows(4).any(|w| w == [100, 64, 0, 11]));
    }

    #[tokio::test]
    async fn address_discovery_uses_the_bound_http_families() {
        let state = State::new(super::super::Server::new("localhost".into(), 443).unwrap(), None, false).unwrap();
        let pin = state.addr.ca_sha256;
        let mut state: State = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        issue_leaf(&mut state).unwrap();
        let (tls, _) = server_tls(&state).unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        drop(udp);
        let v4 = listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let one = address_discovery(&tls, &[v4], port, false).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        assert_eq!(one[0].quic_addr(), Some(addr));
        let mut client = ca_config(ServerName::from(addr.ip()), pin).client_config(provider()).unwrap();
        client.alpn_protocols = vec![ALPN_QUIC_ADDR_DISC.to_vec()];
        let client = noq::crypto::rustls::QuicClientConfig::try_from(client).unwrap();
        let ep = noq::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = ep.connect_with(noq::ClientConfig::new(Arc::new(client)), addr, "127.0.0.1").unwrap();
        let conn = tokio::time::timeout(QAD_ESTABLISH_TIMEOUT, connecting).await.unwrap().unwrap();
        let data = conn.handshake_data().unwrap().downcast::<noq::crypto::rustls::HandshakeData>().unwrap();
        assert_eq!(data.negotiated_key_exchange_group, Some(rustls::NamedGroup::X25519MLKEM768));
        drop(one);

        if let Ok(v6) = listener("[::1]:0".parse().unwrap()) {
            let v4 = listener("127.0.0.1:0".parse().unwrap()).unwrap();
            let both = address_discovery(&tls, &[v4, v6], 0, false).unwrap();
            assert_eq!(both.len(), if crate::platform::QAD_IPV6_LOOPBACK { 2 } else { 1 });
            if crate::platform::QAD_IPV6_LOOPBACK {
                assert!(both[0].quic_addr().unwrap().is_ipv6());
            }
            assert!(both.last().unwrap().quic_addr().unwrap().is_ipv4());
        }
    }

    #[tokio::test]
    async fn enrollment_negotiates_hybrid_and_limits_the_request_body() {
        let running = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = running.local_addr().unwrap();
        let state =
            State::new(super::super::Server::new(addr.ip().to_string(), addr.port()).unwrap(), None, false).unwrap();
        let (tls, _) = server_tls(&state).unwrap();
        let home = state.addr.clone();
        let shared = Arc::new(Shared::new(std::path::PathBuf::new(), state));
        let relay = RelayService::new(
            Handlers::default(),
            Default::default(),
            None,
            iroh_relay::KeyCache::new(16),
            shared.clone(),
            Arc::new(Metrics::default()),
        );
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = running.accept().await.unwrap();
                let stream = acceptor(&tls).accept(stream).await.unwrap();
                assert_eq!(
                    stream.get_ref().1.negotiated_key_exchange_group().unwrap().name(),
                    rustls::NamedGroup::X25519MLKEM768,
                );
                let service = hyper::service::service_fn(|request| {
                    let (shared, relay) = (shared.clone(), relay.clone());
                    async move {
                        Ok::<_, Infallible>(
                            dispatch(request, None, shared, relay, Arc::new(tokio::sync::Notify::new())).await,
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
        // A JSON string is not an enrollment. At 4 KiB it reaches decoding, above it the body is rejected.
        for (size, expected) in [(4096, StatusCode::FORBIDDEN), (4097, StatusCode::BAD_REQUEST)] {
            let (status, _) = post(&home, JOIN_PATH, &"a".repeat(size - 2)).await.unwrap();
            assert_eq!(status, expected);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn the_pinned_ca_still_requires_the_correct_ip_san() {
        let running = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = running.local_addr().unwrap();
        let state =
            State::new(super::super::Server::try_from("127.0.0.2:443".to_string()).unwrap(), None, false).unwrap();
        let (tls, _) = server_tls(&state).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = running.accept().await.unwrap();
            assert!(acceptor(&tls).accept(stream).await.is_err());
        });
        let wrong: IpAddr = "127.0.0.3".parse().unwrap();
        let config = ca_config(ServerName::from(wrong), state.addr.ca_sha256).client_config(provider()).unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let rejected = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::from(wrong), stream)
            .await
            .unwrap_err();
        assert!(rejected.to_string().contains("not valid for name"), "{rejected}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn relay_upgrade_holds_conn_guard_until_auth_or_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let running = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = running.local_addr().unwrap();
        let state =
            State::new(super::super::Server::try_from("127.0.0.1:443".to_string()).unwrap(), None, false).unwrap();
        let (tls, _) = server_tls(&state).unwrap();
        let ca_sha = state.addr.ca_sha256;
        let shared = Arc::new(Shared::new(std::path::PathBuf::new(), state));
        let relay = RelayService::new(
            Handlers::default(),
            Default::default(),
            None,
            iroh_relay::KeyCache::new(16),
            shared.clone(),
            Arc::new(Metrics::default()),
        );
        let conns = Arc::new(ConnLimit::default());
        let server = tokio::spawn({
            let conns = conns.clone();
            async move {
                let (stream, peer) = running.accept().await.unwrap();
                let guard = conns.try_acquire(peer.ip().to_canonical()).unwrap();
                connection(stream, guard, shared, relay, acceptor(&tls)).await;
            }
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let cfg = ca_config(ServerName::from(ip), ca_sha).client_config(provider()).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client =
            tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(ServerName::from(ip), tcp).await.unwrap();
        assert_eq!(
            client.get_ref().1.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768,
        );
        client
            .write_all(
                b"GET /relay HTTP/1.1\r\n\
                  Host: 127.0.0.1\r\n\
                  Upgrade: websocket\r\n\
                  Connection: upgrade\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\
                  Sec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 101"), "unexpected response: {:?}", &buf[..n.min(64)]);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let held = conns.0.lock().unwrap().get(&source_key(ip)).copied().unwrap_or(0);
        assert_eq!(held, 1, "unauthenticated upgraded relay socket must keep holding ConnGuard");
        server.abort();
    }

    #[test]
    fn public_leaf_migration_detects_legacy_cn_and_private_san_and_clears_after_reissue() {
        let mut state =
            State::new(super::super::Server::new("home.example.com".into(), 8443).unwrap(), None, false).unwrap();
        state.addr.known = vec![super::super::Server::new("10.0.0.42".into(), 8443).unwrap()];
        // Newly issued public leaf needs no migration.
        assert!(!leaf_needs_migration(&state));

        // Legacy CA ("Herdr Home CA") + legacy leaf ("Herdr Home" + private IP SAN).
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params_with_cn(LEGACY_CA_CN).self_signed(&ca_key).unwrap();
        state.ca = ca.der().to_vec();
        state.ca_key = ca_key.serialize_der();
        let issuer = Issuer::new(ca_params_with_cn(LEGACY_CA_CN), KeyPair::try_from(state.ca_key.as_slice()).unwrap());
        let mut old_leaf =
            CertificateParams::new(vec!["home.example.com".into(), "10.0.0.42".into(), "127.0.0.1".into()]).unwrap();
        old_leaf.distinguished_name.push(DnType::CommonName, LEGACY_LEAF_CN);
        let leaf_key = KeyPair::generate().unwrap();
        state.cert = old_leaf.signed_by(&leaf_key, &issuer).unwrap().der().to_vec();
        state.leaf_key = leaf_key.serialize_der();
        assert!(leaf_needs_migration(&state), "legacy leaf with Herdr Home CN and private SAN must trigger migration");

        // Reissuing under the legacy CA clears the migration flag while keeping the existing CA valid.
        issue_leaf(&mut state).unwrap();
        assert!(!leaf_needs_migration(&state), "reissued public leaf must not trigger migration");
        assert!(certified(&state).is_ok());
    }

    #[tokio::test]
    async fn accept_rotates_start_index_across_multiple_listeners() {
        let l1 = listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let l2 = listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let a1 = l1.local_addr().unwrap();
        let a2 = l2.local_addr().unwrap();
        let _c1 = TcpStream::connect(a1).await.unwrap();
        let _c2 = TcpStream::connect(a2).await.unwrap();
        let _c3 = TcpStream::connect(a1).await.unwrap();
        let listeners = [l1, l2];
        let mut turn = 0;
        let (s1, _) = accept(&listeners, &mut turn).await.unwrap();
        let (s2, _) = accept(&listeners, &mut turn).await.unwrap();
        assert_eq!(s1.local_addr().unwrap(), a1);
        assert_eq!(
            s2.local_addr().unwrap(),
            a2,
            "second listener must not be starved while first has queued connections"
        );
    }
}
