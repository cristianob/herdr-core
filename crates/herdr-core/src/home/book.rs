use super::net::error;
use crate::api::CoreInfo;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const MAX_BOOK: usize = 512 * 1024;
pub(super) const MAX_JOIN: usize = 4096;
const PREFIX: &str = "herdr-home/0:";
const BOOK_DOMAIN: &[u8] = b"herdr-home/0 book\0";
const JOIN_DOMAIN: &[u8] = b"herdr-home/0 join\0";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(super) struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    pub fn tls_name(&self) -> io::Result<rustls::pki_types::ServerName<'static>> {
        rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(error)
    }

    pub fn bind_ip(&self) -> Ipv4Addr {
        if self.host == "localhost" {
            return Ipv4Addr::LOCALHOST;
        }
        self.host.parse::<Ipv4Addr>().ok().filter(Ipv4Addr::is_loopback).unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    pub fn relay_url(&self) -> io::Result<iroh::RelayUrl> {
        format!("https://{self}").parse().map_err(error)
    }
}

impl TryFrom<String> for Server {
    type Error = io::Error;

    fn try_from(input: String) -> io::Result<Self> {
        let (host, port) = input.rsplit_once(':').ok_or_else(|| error("Home address requires a host and port"))?;
        let port: u16 = port.parse().map_err(error)?;
        if port == 0 || host == "0.0.0.0" || host.contains(':') {
            return Err(error("choose a reachable Home host and nonzero port"));
        }
        let server = Self { host: host.to_ascii_lowercase(), port };
        server.tls_name()?;
        if server.relay_url()?.host_str() != Some(&server.host) {
            return Err(error("invalid Home host"));
        }
        Ok(server)
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl From<Server> for String {
    fn from(server: Server) -> Self {
        server.to_string()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct HomeAddr {
    pub server: Server,
    pub qad: Option<u16>,
    pub ca_sha256: [u8; 32],
    pub key: EndpointId,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Invite {
    pub home: HomeAddr,
    pub token: String,
}

impl Invite {
    pub fn encode(&self) -> io::Result<String> {
        Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?)))
    }

    pub fn decode(input: &str) -> io::Result<Self> {
        let data = input.trim().strip_prefix(PREFIX).ok_or_else(|| error("expected a herdr-home/0 invitation"))?;
        let invite: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(data).map_err(error)?)?;
        if invite.token.len() != 64 {
            return Err(error("invalid Home invitation"));
        }
        Ok(invite)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Member {
    pub key: EndpointId,
    pub name: String,
    pub core: Option<CoreInfo>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Book {
    pub revision: u64,
    pub members: BTreeMap<EndpointId, Member>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SignedBook {
    payload: String,
    signature: Signature,
}

impl SignedBook {
    pub fn new(book: &Book, key: &SecretKey) -> io::Result<Self> {
        let payload = serde_json::to_string(book)?;
        let signature = key.sign(&[BOOK_DOMAIN, payload.as_bytes()].concat());
        Ok(Self { payload, signature })
    }

    pub fn verify(&self, key: EndpointId) -> io::Result<Book> {
        key.verify(&[BOOK_DOMAIN, self.payload.as_bytes()].concat(), &self.signature).map_err(error)?;
        Ok(serde_json::from_str(&self.payload)?)
    }
}

pub(super) type Hints = BTreeMap<EndpointId, Vec<SocketAddr>>;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Snapshot {
    pub book: SignedBook,
    pub hints: Hints,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Enroll {
    pub token: String,
    pub member: Member,
    pub signature: Signature,
}

impl Enroll {
    pub fn new(invite: Invite, member: Member, key: &SecretKey) -> io::Result<Self> {
        let signature = key.sign(&Self::message(invite.home.key, &invite.token, &member)?);
        Ok(Self { token: invite.token, member, signature })
    }

    pub fn verify(&self, home: EndpointId) -> io::Result<()> {
        self.member.key.verify(&Self::message(home, &self.token, &self.member)?, &self.signature).map_err(error)
    }

    fn message(home: EndpointId, token: &str, member: &Member) -> io::Result<Vec<u8>> {
        Ok([JOIN_DOMAIN, &serde_json::to_vec(&(home, token, member))?].concat())
    }
}

pub(super) fn hash(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(super) async fn read<T: serde::de::DeserializeOwned>(
    input: &mut (impl AsyncReadExt + Unpin),
    limit: usize,
) -> io::Result<T> {
    let len = input.read_u32().await? as usize;
    if len > limit {
        return Err(error("Home message too large"));
    }
    let mut body = vec![0; len];
    input.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

pub(super) async fn write(output: &mut (impl AsyncWriteExt + Unpin), data: &impl Serialize) -> io::Result<()> {
    let body = serde_json::to_vec(data)?;
    output.write_u32(body.len().try_into().map_err(error)?).await?;
    output.write_all(&body).await
}
