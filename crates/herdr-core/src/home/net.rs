use super::book::HomeAddr;
use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::{Endpoint, RelayMap, RelayMode, SecretKey};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme, client::danger::*};
use sha2::{Digest, Sha256};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const CORE_ALPN: &[u8] = b"herdr-core/0";
pub(crate) const HOME_ALPN: &[u8] = b"herdr-home/0";

pub(super) fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

#[derive(Debug)]
struct PinnedCa {
    sha256: [u8; 32],
    server: ServerName<'static>,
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
        if server != &self.server {
            return Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        let ca = chain.last().filter(|ca| Sha256::digest(ca.as_ref()).as_slice() == self.sha256);
        let ca = ca.ok_or(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone().into_owned())?;
        let verifier = WebPkiServerVerifier::builder_with_provider(roots.into(), self.provider.clone())
            .build()
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        verifier.verify_server_cert(leaf, &chain[..chain.len() - 1], server, ocsp, now)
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
    iroh_relay::tls::CaTlsConfig::custom_server_cert_verifier(Arc::new(move |provider| {
        Ok(Arc::new(PinnedCa { sha256, server: server.clone(), provider }))
    }))
}

pub(super) async fn endpoint(
    key: SecretKey,
    alpns: &[&[u8]],
    home: Option<&HomeAddr>,
    bind: Option<SocketAddr>,
    relay_only: bool,
) -> io::Result<Endpoint> {
    let transport = QuicTransportConfig::builder()
        .keep_alive_interval(Duration::from_secs(1))
        .max_idle_timeout(Some(Duration::from_secs(4).try_into().expect("four seconds is a QUIC timeout")))
        .default_path_keep_alive_interval(Duration::from_secs(1))
        .default_path_max_idle_timeout(Duration::from_secs(4))
        .build();
    let mut reports = iroh::NetReportConfig::default();
    reports.captive_portal_check = false;
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(alpns.iter().map(|alpn| alpn.to_vec()).collect())
        .transport_config(transport)
        .net_report_config(reports)
        .dns_resolver(iroh::dns::DnsResolver::builder().with_system_defaults().disable_fallback().build())
        .clear_address_lookup();
    builder = match home {
        Some(home) => {
            let mut relay = iroh::RelayConfig::from(home.server.relay_url()?);
            relay.quic = home.qad.map(iroh_relay::RelayQuicConfig::new);
            builder
                .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay])))
                .ca_tls_config(ca_config(home.server.tls_name()?, home.ca_sha256))
        }
        None => builder.relay_mode(RelayMode::Disabled),
    };
    if relay_only {
        builder = builder.clear_ip_transports();
    } else if let Some(bind) = bind {
        builder = builder.clear_ip_transports().bind_addr(bind).map_err(error)?;
    }
    builder.bind().await.map_err(error)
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
    use iroh::{EndpointAddr, SecretKey};

    #[tokio::test]
    async fn two_peers_can_exchange_bytes_directly_without_a_relay() {
        let bind = Some("127.0.0.1:0".parse().unwrap());
        let client = super::endpoint(SecretKey::generate(), &[], None, bind, false).await.unwrap();
        let server = super::endpoint(SecretKey::generate(), &[super::CORE_ALPN], None, bind, false).await.unwrap();
        let addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
        let exchange = async {
            let receive = tokio::spawn(async move {
                let conn = server.accept().await.unwrap().await.unwrap();
                let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
                let bytes = rx.read_to_end(16).await.unwrap();
                tx.write_all(&bytes).await.unwrap();
                tx.finish().unwrap();
                tx.stopped().await.unwrap();
            });
            let conn = client.connect(addr, super::CORE_ALPN).await.unwrap();
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            tx.write_all(b"hello").await.unwrap();
            tx.finish().unwrap();
            assert_eq!(rx.read_to_end(16).await.unwrap(), b"hello");
            receive.await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), exchange).await.unwrap();
    }
}
