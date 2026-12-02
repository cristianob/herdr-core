use super::net::error;
use crate::api::CoreInfo;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const MAX_BOOK: usize = 512 * 1024;
pub(super) const MAX_SIGNED_BOOK: usize = 384 * 1024;
/// Extra headroom reserved strictly for permission-narrowing updates (e.g. setting outbound off
/// on a default member) so security withdrawals still fit within `MAX_BOOK`.
pub(super) const MAX_SIGNED_BOOK_HARD: usize = 408 * 1024;
pub(super) const MAX_SNAPSHOT_HINTS: usize = 96 * 1024;
pub(super) const MAX_JOIN: usize = 4096;
pub(super) const VERSION_MISMATCH: &str = "this needs a newer Herdr, run hc update";
const PREFIX: &str = "herdr-home/0:";
const BOOK_DOMAIN: &[u8] = b"herdr-home/0 book\0";
const JOIN_DOMAIN: &[u8] = b"herdr-home/0 join\0";
const REMOVED_DOMAIN: &[u8] = b"herdr-home/0 removed\0";
const REVOKED_DOMAIN: &[u8] = b"herdr-home/0 revoked\0";
const LEAVE_DOMAIN: &[u8] = b"herdr-home/0 leave\0";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(super) struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    pub fn new(host: String, port: u16) -> io::Result<Self> {
        let host = host.to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();
        if port == 0 || ip.is_some_and(|ip| ip.is_unspecified()) {
            return Err(error("choose a reachable Home host and nonzero port"));
        }
        let server = Self { host: ip.map_or(host, |ip| ip.to_string()), port };
        server.tls_name()?;
        if server.relay_url()?.host_str() != Some(&server.relay_host()) {
            return Err(error("invalid Home host"));
        }
        Ok(server)
    }

    pub fn tls_name(&self) -> io::Result<rustls::pki_types::ServerName<'static>> {
        rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(error)
    }

    pub fn loopback(&self) -> bool {
        self.host == "localhost" || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    pub fn relay_url(&self) -> io::Result<iroh::RelayUrl> {
        format!("https://{}:{}", self.relay_host(), self.port).parse().map_err(error)
    }

    pub fn relay_host(&self) -> String {
        match self.host.parse::<std::net::Ipv6Addr>() {
            // iroh-relay 1.5 passes URL host_str (including brackets) to rustls.
            Ok(ip) => format!("ip6-{:032x}.herdr-home.invalid", ip.to_bits()),
            Err(_) => self.host.clone(),
        }
    }
}

impl TryFrom<String> for Server {
    type Error = io::Error;

    fn try_from(input: String) -> io::Result<Self> {
        let (host, port) = input.rsplit_once(':').ok_or_else(|| error("Home address requires a host and port"))?;
        let port = port.parse().map_err(error)?;
        if let Some(host) = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')) {
            let ip: std::net::Ipv6Addr = host.parse().map_err(error)?;
            return Self::new(ip.to_string(), port);
        }
        if host.contains(':') {
            return Err(error("put brackets around an IPv6 Home address"));
        }
        Self::new(host.to_string(), port)
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known: Vec<Server>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay_off: bool,
}

impl HomeAddr {
    pub fn servers(&self) -> impl Iterator<Item = &Server> {
        std::iter::once(&self.server).chain(&self.known)
    }

    pub fn identity_matches(&self, other: &Self) -> bool {
        self.key == other.key && self.ca_sha256 == other.ca_sha256
    }

    pub fn same_transport(&self, other: &Self) -> bool {
        self.identity_matches(other)
            && self.server == other.server
            && self.qad == other.qad
            && self.relay_off == other.relay_off
    }

    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        !self.relay_off || super::net::tailnet(ip) || (self.loopback() && ip.is_loopback())
    }

    pub fn valid_hint(&self, addr: SocketAddr) -> bool {
        if addr.port() == 0 {
            return false;
        }
        let ip = addr.ip().to_canonical();
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if ip.is_loopback() && !self.loopback() {
            return false;
        }
        let valid_scope = match ip {
            IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
            IpAddr::V6(v6) => !v6.is_unicast_link_local(),
        };
        valid_scope && self.allows_ip(ip)
    }

    pub fn loopback(&self) -> bool {
        self.servers().all(Server::loopback)
    }

    pub fn relay_loopback(&self) -> Self {
        Self {
            server: Server { host: Ipv4Addr::LOCALHOST.to_string(), port: self.server.port },
            known: Vec::new(),
            qad: None,
            ..self.clone()
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Invite {
    pub home: HomeAddr,
    pub token: String,
}

mod ca_sha256_wire {
    use serde::{Deserializer, Serializer, de};
    use std::fmt;

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        let mut hex = String::with_capacity(64);
        for byte in bytes {
            use fmt::Write;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        serializer.serialize_str(&hex)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u8; 32];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 64-character hex string or 32-byte array")
            }

            fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
                let bytes = s.as_bytes();
                if bytes.len() != 64 {
                    return Err(E::invalid_length(bytes.len(), &"64 hex characters"));
                }
                let nibble = |b: u8| match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                };
                let mut out = [0u8; 32];
                for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
                    let (Some(hi), Some(lo)) = (nibble(pair[0]), nibble(pair[1])) else {
                        return Err(E::invalid_value(de::Unexpected::Str(s), &"hex digits"));
                    };
                    *slot = (hi << 4) | lo;
                }
                Ok(out)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &"32 bytes"))?;
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(33, &"32 bytes"));
                }
                Ok(out)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Serialize, Deserialize)]
struct InviteHome {
    server: Server,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    qad: Option<u16>,
    #[serde(with = "ca_sha256_wire")]
    ca_sha256: [u8; 32],
    key: EndpointId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    known: Vec<Server>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    relay_off: bool,
}

#[derive(Serialize, Deserialize)]
struct InviteWire {
    home: InviteHome,
    token: String,
}

impl Invite {
    pub fn encode(&self) -> io::Result<String> {
        let wire = InviteWire {
            home: InviteHome {
                server: self.home.server.clone(),
                qad: self.home.qad,
                ca_sha256: self.home.ca_sha256,
                key: self.home.key,
                known: self.home.known.clone(),
                relay_off: self.home.relay_off,
            },
            token: self.token.clone(),
        };
        Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&wire)?)))
    }

    pub fn decode(input: &str) -> io::Result<Self> {
        let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        let data = match clean.strip_prefix(PREFIX) {
            Some(data) => data,
            None if clean.starts_with("herdr-home/") => return Err(error(VERSION_MISMATCH)),
            None => return Err(error("expected a herdr-home/0 invitation")),
        };
        let wire: InviteWire = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(data).map_err(error)?)?;
        if wire.token.len() != 64 {
            return Err(error("invalid Home invitation"));
        }
        Ok(Self {
            home: HomeAddr {
                server: wire.home.server,
                qad: wire.home.qad,
                ca_sha256: wire.home.ca_sha256,
                key: wire.home.key,
                known: wire.home.known,
                relay_off: wire.home.relay_off,
            },
            token: wire.token,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Member {
    pub key: EndpointId,
    pub name: String,
    pub core: Option<CoreInfo>,
    #[serde(default, skip_serializing_if = "Policy::is_default")]
    pub policy: Policy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Inbound {
    #[default]
    Everyone,
    Selected(BTreeSet<EndpointId>),
    Nobody,
}

impl<'de> Deserialize<'de> for Inbound {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) if s == "everyone" => Ok(Self::Everyone),
            serde_json::Value::String(s) if s == "nobody" => Ok(Self::Nobody),
            serde_json::Value::Object(mut map) if map.len() == 1 && map.contains_key("selected") => {
                let raw = map.remove("selected").expect("checked");
                let keys: BTreeSet<EndpointId> = serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
                Ok(Self::Selected(keys))
            }
            // Unknown future variants fail closed so older members keep syncing revocations.
            serde_json::Value::String(_) | serde_json::Value::Object(_) => Ok(Self::Nobody),
            other => Err(serde::de::Error::custom(format!("invalid inbound policy: {other}"))),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Policy {
    pub inbound: Inbound,
    pub outbound_off: bool,
    pub expires_at: Option<u64>,
}

impl Policy {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn live(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expiry| now < expiry)
    }
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Book {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub version: u32,
    pub revision: u64,
    pub members: BTreeMap<EndpointId, Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<HomeAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<EndpointId>,
}

impl Book {
    pub fn next_expiry(&self, after: u64) -> Option<u64> {
        self.members.values().filter_map(|member| member.policy.expires_at).filter(|&expiry| expiry > after).min()
    }
    pub fn allows(&self, from: EndpointId, to: EndpointId, now: u64) -> bool {
        let (Some(source), Some(target)) = (self.members.get(&from), self.members.get(&to)) else { return false };
        from != to
            && target.core.is_some()
            && source.policy.live(now)
            && target.policy.live(now)
            && !source.policy.outbound_off
            && source.policy.expires_at.is_none()
            && match &target.policy.inbound {
                Inbound::Everyone => true,
                Inbound::Selected(keys) => keys.contains(&from),
                Inbound::Nobody => false,
            }
    }

    pub fn key(&self, name: &str) -> Option<EndpointId> {
        self.members.values().find(|m| m.name == name || m.key.to_string() == name).map(|m| m.key)
    }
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
        #[derive(Deserialize)]
        struct Header {
            #[serde(default)]
            version: u64,
        }
        key.verify(&[BOOK_DOMAIN, self.payload.as_bytes()].concat(), &self.signature).map_err(error)?;
        if let Ok(header) = serde_json::from_str::<Header>(&self.payload)
            && header.version > 0
        {
            return Err(error(VERSION_MISMATCH));
        }
        let book: Book = serde_json::from_str(&self.payload)?;
        if book.version > 0 {
            return Err(error(VERSION_MISMATCH));
        }
        let mut cores = BTreeSet::new();
        for (key, member) in &book.members {
            if *key != member.key || member.core.as_ref().is_some_and(|core| !cores.insert(&core.id)) {
                return Err(error("Home member list contains conflicting identities"));
            }
        }
        Ok(book)
    }

    pub fn verify_update(&self, key: EndpointId, previous: &Self) -> io::Result<Book> {
        let revision = previous.verify(key)?.revision;
        let book = self.verify(key)?;
        if book.revision < revision {
            return Err(error("Home sent an older member list"));
        }
        if book.revision == revision && self.payload != previous.payload {
            return Err(error("Home sent a different member list at the same revision"));
        }
        Ok(book)
    }
}

pub(super) type Hints = BTreeMap<EndpointId, Vec<SocketAddr>>;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Snapshot {
    pub book: SignedBook,
    pub hints: Hints,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Control {
    Revoked { revoked: Revocation },
    Book(Snapshot),
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Revocation {
    key: EndpointId,
    revision: u64,
    signature: Signature,
}

impl Revocation {
    pub fn new(home: &SecretKey, key: EndpointId, revision: u64) -> Self {
        let signature = home.sign(&Self::message(home.public(), key, revision));
        Self { key, revision, signature }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn message(home: EndpointId, key: EndpointId, revision: u64) -> Vec<u8> {
        [REVOKED_DOMAIN, home.as_bytes(), key.as_bytes(), &revision.to_be_bytes()].concat()
    }

    pub fn verify(&self, home: EndpointId, key: EndpointId, min_revision: u64) -> io::Result<()> {
        if self.key != key || self.revision < min_revision {
            return Err(error("Home sent an invalid removal receipt"));
        }
        home.verify(&Self::message(home, self.key, self.revision), &self.signature).map_err(error)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Enroll {
    pub token: String,
    pub member: Member,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    pub signature: Signature,
}

impl Enroll {
    pub fn new(invite: Invite, member: Member, key: &SecretKey) -> io::Result<Self> {
        let payload = serde_json::to_string(&(invite.home.key, &invite.token, &member))?;
        let signature = key.sign(&[JOIN_DOMAIN, payload.as_bytes()].concat());
        Ok(Self { token: invite.token, member, payload: Some(payload), signature })
    }

    /// Verifies the enrollment signature and returns the signed `Member`.
    /// When `payload` is present, verifies the signature over the raw bytes before deserializing
    /// so unknown forward-compatible fields never break signature verification.
    pub fn verify(&self, home: EndpointId) -> io::Result<Member> {
        if let Some(payload) = &self.payload {
            let (signed_home, signed_token, signed_member): (EndpointId, String, Member) =
                serde_json::from_str(payload)?;
            if signed_home != home || signed_token != self.token {
                return Err(error("enrollment payload does not match invitation"));
            }
            signed_member.key.verify(&[JOIN_DOMAIN, payload.as_bytes()].concat(), &self.signature).map_err(error)?;
            return Ok(signed_member);
        }
        let legacy = [JOIN_DOMAIN, &serde_json::to_vec(&(home, &self.token, &self.member))?].concat();
        self.member.key.verify(&legacy, &self.signature).map_err(error)?;
        Ok(self.member.clone())
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct RemovalProbe {
    pub key: EndpointId,
    signature: Signature,
}

impl RemovalProbe {
    pub fn new(home: EndpointId, key: &SecretKey) -> Self {
        let signature = key.sign(&[REMOVED_DOMAIN, home.as_bytes()].concat());
        Self { key: key.public(), signature }
    }

    pub fn proves_key(&self, home: EndpointId) -> bool {
        self.key.verify(&[REMOVED_DOMAIN, home.as_bytes()].concat(), &self.signature).is_ok()
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct LeaveRequest {
    pub key: EndpointId,
    signature: Signature,
}

impl LeaveRequest {
    pub fn new(home: EndpointId, key: &SecretKey) -> Self {
        let signature = key.sign(&[LEAVE_DOMAIN, home.as_bytes()].concat());
        Self { key: key.public(), signature }
    }

    pub fn proves_key(&self, home: EndpointId) -> bool {
        self.key.verify(&[LEAVE_DOMAIN, home.as_bytes()].concat(), &self.signature).is_ok()
    }
}

pub(super) fn hash(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(super) fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub(super) async fn until_expiry(expiry: Option<u64>, now: u64) {
    if let Some(expiry) = expiry {
        // Short sleep slices also bound wall-clock drift after host suspend/resume.
        tokio::time::sleep(std::time::Duration::from_secs(expiry.saturating_sub(now).min(30))).await;
    } else {
        std::future::pending().await
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str) -> Member {
        Member {
            key: SecretKey::generate().public(),
            name: name.into(),
            core: Some(CoreInfo { id: "same-core".into(), name: name.into() }),
            policy: Policy::default(),
        }
    }

    #[test]
    fn a_signature_does_not_make_ambiguous_member_identities_valid() {
        let signing = SecretKey::generate();
        let a = member("a");
        let b = member("b");
        for members in [BTreeMap::from([(a.key, b.clone())]), BTreeMap::from([(a.key, a), (b.key, b)])] {
            let signed = SignedBook::new(&Book { revision: 1, members, ..Book::default() }, &signing).unwrap();
            assert!(signed.verify(signing.public()).is_err());
        }
    }

    #[test]
    fn a_revision_cannot_describe_two_different_memberships() {
        let signing = SecretKey::generate();
        let old = SignedBook::new(&Book::default(), &signing).unwrap();
        let a = member("a");
        let changed =
            SignedBook::new(&Book { members: BTreeMap::from([(a.key, a)]), ..Book::default() }, &signing).unwrap();
        assert!(changed.verify_update(signing.public(), &old).is_err());
        assert!(old.verify_update(signing.public(), &old).is_ok());
        let newer = SignedBook::new(&Book { revision: 1, ..Book::default() }, &signing).unwrap();
        assert!(old.verify_update(signing.public(), &newer).is_err());
    }

    #[test]
    fn a_removal_receipt_is_bound_to_one_member_and_home() {
        let home = SecretKey::generate();
        let key = SecretKey::generate().public();
        let other = SecretKey::generate().public();
        let receipt = Revocation::new(&home, key, 3);
        assert!(receipt.verify(home.public(), key, 3).is_ok());
        assert!(receipt.verify(home.public(), other, 3).is_err());
        assert!(receipt.verify(home.public(), key, 4).is_err());
        assert!(receipt.verify(other, key, 3).is_err());
    }

    #[test]
    fn sandbox_can_receive_until_expiry_and_only_from_its_selected_members() {
        let a = member("a");
        let other = member("other");
        let mut sandbox = member("sandbox");
        sandbox.policy =
            Policy { expires_at: Some(10), inbound: Inbound::Selected(BTreeSet::from([a.key])), outbound_off: true };
        let (a_key, other_key, sandbox_key) = (a.key, other.key, sandbox.key);
        let book = Book {
            revision: 1,
            members: BTreeMap::from([(a_key, a), (other_key, other), (sandbox_key, sandbox)]),
            ..Book::default()
        };
        assert!(book.allows(a_key, sandbox_key, 9));
        assert!(!book.allows(other_key, sandbox_key, 9));
        assert!(!book.allows(sandbox_key, a_key, 9));
        assert!(!book.allows(a_key, sandbox_key, 10));
    }

    #[test]
    fn leave_request_is_bound_to_key_home_and_leave_domain() {
        let home = SecretKey::generate().public();
        let other_home = SecretKey::generate().public();
        let key = SecretKey::generate();
        let leave = LeaveRequest::new(home, &key);
        assert!(leave.proves_key(home));
        assert!(!leave.proves_key(other_home));
        // A RemovalProbe cannot be replayed as a LeaveRequest.
        let probe = RemovalProbe::new(home, &key);
        let as_leave: LeaveRequest = serde_json::from_slice(&serde_json::to_vec(&probe).unwrap()).unwrap();
        assert!(!as_leave.proves_key(home));
    }

    #[test]
    fn invite_decode_ignores_whitespace_and_line_breaks() {
        let home = HomeAddr {
            server: Server::new("127.0.0.1".into(), 8443).unwrap(),
            qad: None,
            ca_sha256: [7; 32],
            key: SecretKey::generate().public(),
            known: Vec::new(),
            relay_off: true,
        };
        let invite = Invite { home: home.clone(), token: "a".repeat(64) };
        let encoded = invite.encode().unwrap();
        let wrapped = format!("  {}\n\t{}\r\n {}  \n", &encoded[..20], &encoded[20..60], &encoded[60..]);
        let decoded = Invite::decode(&wrapped).unwrap();
        assert_eq!(decoded.token, invite.token);
        assert!(decoded.home.same_transport(&home));
    }

    #[test]
    fn compact_invite_uses_hex_ca_keeps_known_omits_null_qad_and_decodes_legacy_array() {
        let home = HomeAddr {
            server: Server::new("100.65.168.11".into(), 8443).unwrap(),
            qad: None,
            ca_sha256: [0xab; 32],
            key: SecretKey::generate().public(),
            known: vec![Server::new("fd7a:115c:a1e0::1".into(), 8443).unwrap()],
            relay_off: true,
        };
        let invite = Invite { home: home.clone(), token: "f".repeat(64) };
        let compact = invite.encode().unwrap();
        let payload = URL_SAFE_NO_PAD.decode(compact.strip_prefix(PREFIX).unwrap()).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(json["home"]["ca_sha256"], "ab".repeat(32));
        assert!(json["home"].get("qad").is_none(), "null qad must be omitted: {json}");
        assert_eq!(json["home"]["known"], serde_json::json!(["[fd7a:115c:a1e0::1]:8443"]));

        let decoded = Invite::decode(&compact).unwrap();
        assert!(decoded.home == home);

        // Legacy invite with 32-number ca_sha256 array, explicit qad: null, and known addresses still decodes.
        let legacy_json = serde_json::to_vec(&invite).unwrap();
        let legacy = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&legacy_json));
        assert!(compact.len() + 70 < legacy.len(), "compact={} legacy={}", compact.len(), legacy.len());
        let decoded_legacy = Invite::decode(&legacy).unwrap();
        assert!(decoded_legacy.home == home);
        assert_eq!(decoded_legacy.token, invite.token);

        // Malformed hex and multi-byte UTF-8 ca_sha256 (straddling even byte boundaries) are rejected without panicking.
        for bad_ca in ["zz".repeat(32), format!("a{}b", "é".repeat(31))] {
            let bad_hex = serde_json::json!({
                "home": {"server": "127.0.0.1:8443", "ca_sha256": bad_ca, "key": home.key},
                "token": invite.token,
            });
            let bad = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&bad_hex).unwrap()));
            assert!(Invite::decode(&bad).is_err());
        }
    }

    #[test]
    fn book_host_is_optional_and_additive() {
        let host = SecretKey::generate().public();
        let signing = SecretKey::generate();
        let with_host = Book { revision: 2, host: Some(host), ..Book::default() };
        let signed = SignedBook::new(&with_host, &signing).unwrap();
        assert!(signed.payload.contains(&host.to_string()));
        assert_eq!(signed.verify(signing.public()).unwrap().host, Some(host));

        // Older books without `host` still decode cleanly with host = None.
        let without_host = Book { revision: 1, ..Book::default() };
        let json = serde_json::to_string(&without_host).unwrap();
        assert!(!json.contains("\"host\""));
        let decoded: Book = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.host, None);
    }

    #[test]
    fn valid_hint_rejects_unroutable_and_non_loopback_reflection_targets() {
        let public = HomeAddr {
            server: Server::new("home.example.com".into(), 8443).unwrap(),
            qad: None,
            ca_sha256: [1; 32],
            key: SecretKey::generate().public(),
            known: Vec::new(),
            relay_off: false,
        };
        assert!(public.valid_hint("203.0.113.10:5555".parse().unwrap()));
        assert!(!public.valid_hint("203.0.113.10:0".parse().unwrap()));
        assert!(!public.valid_hint("0.0.0.0:5555".parse().unwrap()));
        assert!(!public.valid_hint("127.0.0.1:5555".parse().unwrap()));
        assert!(!public.valid_hint("[::1]:5555".parse().unwrap()));
        assert!(!public.valid_hint("169.254.1.2:5555".parse().unwrap()));
        assert!(!public.valid_hint("[fe80::1]:5555".parse().unwrap()));
        assert!(!public.valid_hint("224.0.0.1:5555".parse().unwrap()));
        assert!(!public.valid_hint("255.255.255.255:5555".parse().unwrap()));
        // P2-2: IPv4-mapped IPv6 addresses must be canonicalized before scope checks.
        assert!(!public.valid_hint("[::ffff:127.0.0.1]:5555".parse().unwrap()));
        assert!(!public.valid_hint("[::ffff:169.254.169.254]:80".parse().unwrap()));
        assert!(!public.valid_hint("[::ffff:0.0.0.0]:5555".parse().unwrap()));
        assert!(!public.valid_hint("[::ffff:224.0.0.1]:5555".parse().unwrap()));
        assert!(!public.valid_hint("[::ffff:255.255.255.255]:5555".parse().unwrap()));

        let local = HomeAddr { server: Server::new("127.0.0.1".into(), 8443).unwrap(), ..public };
        assert!(local.valid_hint("127.0.0.1:5555".parse().unwrap()));
        assert!(!local.valid_hint("127.0.0.1:0".parse().unwrap()));
    }

    #[test]
    fn enroll_verifies_raw_payload_and_unknown_inbound_and_versions_degrade_safely() {
        let home_key = SecretKey::generate();
        let member_key = SecretKey::generate();
        let m = Member { key: member_key.public(), name: "desk".into(), core: None, policy: Policy::default() };
        let token = "a".repeat(64);
        // Raw payload with an extra unknown field still verifies cleanly without re-serialization.
        let payload = serde_json::json!([
            home_key.public(),
            token,
            {"key": m.key, "name": "desk", "core": null, "future_field": 123}
        ])
        .to_string();
        let sig = member_key.sign(&[JOIN_DOMAIN, payload.as_bytes()].concat());
        let enroll = Enroll { token: token.clone(), member: m.clone(), payload: Some(payload), signature: sig };
        assert_eq!(enroll.verify(home_key.public()).unwrap().name, "desk");

        // Legacy Enroll without `payload` still verifies.
        let legacy_sig =
            member_key.sign(&[JOIN_DOMAIN, &serde_json::to_vec(&(home_key.public(), &token, &m)).unwrap()].concat());
        let legacy = Enroll { token, member: m, payload: None, signature: legacy_sig };
        assert_eq!(legacy.verify(home_key.public()).unwrap().name, "desk");

        // Unknown Inbound variants deserialize fail-closed to Nobody.
        let unknown_str: Inbound = serde_json::from_str("\"future_mode\"").unwrap();
        let unknown_obj: Inbound = serde_json::from_str("{\"group\":[\"ops\"]}").unwrap();
        assert_eq!(unknown_str, Inbound::Nobody);
        assert_eq!(unknown_obj, Inbound::Nobody);

        // Future invite and book versions return a friendly upgrade message.
        let err = Invite::decode("herdr-home/1:AAAA").err().expect("future invite rejected");
        assert_eq!(err.to_string(), VERSION_MISMATCH);
        let future = Book { version: 1, revision: 1, ..Book::default() };
        let signed = SignedBook::new(&future, &home_key).unwrap();
        assert_eq!(signed.verify(home_key.public()).err().expect("future book rejected").to_string(), VERSION_MISMATCH);
        // P3-2: future-version book with incompatible schema still returns VERSION_MISMATCH instead of JSON parse error.
        let future_schema_payload = r#"{"version":2,"revision":5,"members":["breaking-list-schema"]}"#.to_string();
        let future_sig = home_key.sign(&[BOOK_DOMAIN, future_schema_payload.as_bytes()].concat());
        let future_signed = SignedBook { payload: future_schema_payload, signature: future_sig };
        assert_eq!(
            future_signed.verify(home_key.public()).err().expect("future schema book rejected").to_string(),
            VERSION_MISMATCH
        );
    }
}
