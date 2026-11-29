use super::{Shared, State, book};
use crate::home::book::{Enroll, HomeAddr, Snapshot};
use crate::home::net::{ca_config, error};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode, service::Service};
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh_relay::http::{RELAY_PROBE_RELATIVE_PATH, RELAY_RELATIVE_PATH};
use iroh_relay::server::http_server::{BytesBody, Handlers, RelayService, RelayServiceWithNotify};
use iroh_relay::server::streams::MaybeTlsStream;
use iroh_relay::server::{Metrics, QuicConfig, Server, ServerConfig};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

const JOIN_PATH: &str = "/join";

pub(super) fn certificates(host: &str) -> io::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.distinguished_name.push(DnType::CommonName, "Herdr Home CA");
    let ca_key = KeyPair::generate().map_err(error)?;
    let ca_cert = ca.self_signed(&ca_key).map_err(error)?;
    let mut leaf = CertificateParams::new(vec![host.into()]).map_err(error)?;
    leaf.distinguished_name.push(DnType::CommonName, "Herdr Home");
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().map_err(error)?;
    let cert = leaf.signed_by(&key, &Issuer::new(ca, ca_key)).map_err(error)?;
    Ok((cert.der().to_vec(), ca_cert.der().to_vec(), key.serialize_der()))
}

pub(super) fn server_tls(state: &State) -> io::Result<Arc<rustls::ServerConfig>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(state.leaf_key.clone()));
    let chain = vec![state.cert.clone().into(), state.ca.clone().into()];
    let tls = rustls::ServerConfig::builder_with_provider(iroh_relay::tls::default_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(error)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(error)?;
    Ok(Arc::new(tls))
}

pub(super) async fn listen(
    shared: Arc<Shared>,
    tls: &rustls::ServerConfig,
    bind: SocketAddr,
    qad: Option<u16>,
) -> io::Result<(TcpListener, RelayService, Option<Server>)> {
    let http = TcpListener::bind(bind).await?;
    let relay = RelayService::new(
        Handlers::default(),
        Default::default(),
        None,
        iroh_relay::KeyCache::new(1024),
        shared,
        Arc::new(Metrics::default()),
    );
    let qad = if let Some(port) = qad {
        let mut config = ServerConfig::default();
        let mut quic = QuicConfig::new(SocketAddr::new(bind.ip(), port));
        quic.server_config = Some(tls.clone());
        config.quic = Some(quic);
        Some(Server::spawn(config).await.map_err(error)?)
    } else {
        None
    };
    Ok((http, relay, qad))
}

pub(super) fn acceptor(tls: &Arc<rustls::ServerConfig>) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(tls.clone())
}

pub(super) async fn connection(
    stream: TcpStream,
    shared: Arc<Shared>,
    relay: RelayService,
    tls: tokio_rustls::TlsAcceptor,
) {
    let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await else { return };
    let io = TokioIo::new(MaybeTlsStream::Tls(stream));
    let service = hyper::service::service_fn(move |req| {
        let (shared, relay) = (shared.clone(), relay.clone());
        async move { Ok::<_, Infallible>(dispatch(req, &shared, relay).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .keep_alive(false)
        .serve_connection(io, service)
        .with_upgrades()
        .await;
}

async fn dispatch(req: Request<Incoming>, shared: &Shared, relay: RelayService) -> Response<BytesBody> {
    match (req.method(), req.uri().path().strip_prefix('/').unwrap_or_default()) {
        (&Method::GET, RELAY_RELATIVE_PATH) => RelayServiceWithNotify::new(relay, Arc::new(tokio::sync::Notify::new()))
            .call(req)
            .await
            .expect("relay returns an HTTP response"),
        (&Method::GET, RELAY_PROBE_RELATIVE_PATH) => response(StatusCode::OK, Bytes::new()),
        (&Method::POST, "join") => {
            let body = Limited::new(req.into_body(), book::MAX_JOIN).collect();
            let request: Option<Enroll> = tokio::time::timeout(Duration::from_secs(5), body)
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|body| serde_json::from_slice(&body.to_bytes()).ok());
            let Some(request) = request else { return response(StatusCode::BAD_REQUEST, "invalid enrollment request") };
            match shared.enroll(request).and_then(|snapshot| serde_json::to_vec(&snapshot).map_err(error)) {
                Ok(bytes) => response(StatusCode::OK, bytes),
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
    let name = home.server.tls_name()?;
    let tls =
        ca_config(name.clone(), home.ca_sha256).client_config(iroh_relay::tls::default_provider()).map_err(error)?;
    let stream = TcpStream::connect((home.server.host.as_str(), home.server.port)).await?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, stream).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(error)?;
    let driver = tokio::spawn(conn);
    let result = async {
        let request = Request::post(JOIN_PATH)
            .header(hyper::header::HOST, home.server.to_string())
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&request)?)))
            .map_err(error)?;
        let response = sender.send_request(request).await.map_err(error)?;
        let status = response.status();
        let body = Limited::new(response.into_body(), book::MAX_BOOK).collect().await.map_err(error)?.to_bytes();
        if !status.is_success() {
            return Err(error(String::from_utf8_lossy(&body)));
        }
        Ok(serde_json::from_slice(&body)?)
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;

    #[tokio::test]
    async fn the_pinned_ca_still_requires_the_correct_ip_san() {
        let running = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = running.local_addr().unwrap();
        let state = State::new(super::super::Server::try_from("127.0.0.2:443".to_string()).unwrap(), None).unwrap();
        let tls = server_tls(&state).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = running.accept().await.unwrap();
            assert!(acceptor(&tls).accept(stream).await.is_err());
        });
        let config = ca_config(ServerName::from(addr.ip()), state.addr.ca_sha256)
            .client_config(iroh_relay::tls::default_provider())
            .unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let rejected = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::from(addr.ip()), stream)
            .await
            .unwrap_err();
        assert!(rejected.to_string().contains("not valid for name"), "{rejected}");
        server.await.unwrap();
    }
}
