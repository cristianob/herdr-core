use super::{Home, View, allowed};
use crate::home::net::{self, CORE_ALPN, SHARED_CORE_ALPN, error};
use crate::runtime::Core;
use iroh::endpoint::{Connection, WeakConnectionHandle};
use iroh::{EndpointAddr, EndpointId};
use std::io;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::watch;

pub(super) struct Line {
    conn: WeakConnectionHandle,
    outgoing: bool,
    ended: Weak<watch::Sender<bool>>,
}

pub(super) struct Shared {
    conn: WeakConnectionHandle,
    instance: [u8; 32],
}

pub(crate) struct Peer {
    pub(super) conn: Connection,
    home: Arc<Home>,
    outgoing: bool,
    ended: Arc<watch::Sender<bool>>,
}

impl Peer {
    pub fn trusted(&self) -> bool {
        self.while_trusted(|| ()).is_some()
    }

    pub fn while_trusted<T>(&self, work: impl FnOnce() -> T) -> Option<T> {
        let view = self.home.view.lock().unwrap();
        (!*self.ended.borrow()
            && self.conn.close_reason().is_none()
            && view.trusts(self.home.endpoint.id(), self.conn.remote_id(), self.outgoing))
        .then(work)
    }

    pub fn closed(&self) -> impl Future<Output = ()> + use<> {
        let mut ended = self.ended.subscribe();
        let conn = self.conn.clone();
        async move {
            tokio::select! {
                _ = ended.wait_for(|ended| *ended) => {},
                _ = conn.closed() => {},
            }
        }
    }

    pub fn finish(&self) {
        self.ended.send_replace(true);
        if self.conn.alpn() == CORE_ALPN {
            self.conn.close(0u32.into(), b"Home line closed");
        }
    }
}

impl View {
    fn shared_peer(&self, me: EndpointId, key: EndpointId) -> bool {
        [me, key].into_iter().all(|key| self.book.members.get(&key).is_some_and(|m| m.core.is_some()))
    }

    fn shared_conn(&self, key: EndpointId) -> Option<Connection> {
        self.shared.get(&key)?.conn.upgrade().filter(|conn| conn.close_reason().is_none())
    }

    pub(super) fn cut_lines(&mut self, me: EndpointId) {
        let (book, blocked) = (&self.book, &self.blocked);
        self.lines.retain(|line| {
            let (Some(conn), Some(ended)) = (line.conn.upgrade(), line.ended.upgrade()) else { return false };
            if !allowed(book, blocked, me, conn.remote_id(), line.outgoing) {
                ended.send_replace(true);
                if conn.alpn() == CORE_ALPN {
                    conn.close(2u32.into(), b"Home access ended");
                }
                return false;
            }
            conn.close_reason().is_none()
        });
        self.shared.retain(|key, shared| {
            let Some(conn) = shared.conn.upgrade() else { return false };
            if !allowed(book, blocked, me, *key, true) && !allowed(book, blocked, me, *key, false) {
                conn.close(2u32.into(), b"Home access ended");
                return false;
            }
            conn.close_reason().is_none()
        });
    }
}

pub(super) fn close_reason_text(conn: &Connection) -> Option<String> {
    match conn.close_reason()? {
        iroh::endpoint::ConnectionError::ApplicationClosed(close) => {
            let text = String::from_utf8_lossy(&close.reason).trim().to_owned();
            (!text.is_empty()).then_some(text)
        }
        _ => None,
    }
}

impl Home {
    pub(super) fn keep(self: &Arc<Self>, conn: Connection, outgoing: bool) -> io::Result<Peer> {
        let mut view = self.view.lock().unwrap();
        if conn.alpn() == CORE_ALPN && view.shared_peer(self.endpoint.id(), conn.remote_id()) {
            conn.close(1u32.into(), b"Home cores use the shared protocol");
            return Err(error("Home cores use the shared protocol"));
        }
        if !view.trusts(self.endpoint.id(), conn.remote_id(), outgoing) {
            if conn.alpn() == CORE_ALPN {
                conn.close(2u32.into(), b"Home access ended");
            }
            return Err(error("Home access denied"));
        }
        let ended = Arc::new(watch::channel(false).0);
        view.lines.retain(|line| line.ended.strong_count() != 0);
        view.lines.push(Line { conn: conn.weak_handle(), outgoing, ended: Arc::downgrade(&ended) });
        Ok(Peer { conn, home: self.clone(), outgoing, ended })
    }

    pub(super) async fn share(&self, core: &Core, conn: &Connection, outgoing: bool) -> io::Result<bool> {
        let denied = |msg: String| io::Error::new(io::ErrorKind::PermissionDenied, msg);
        let (me, key) = (self.endpoint.id(), conn.remote_id());
        let allowed = |view: &View| view.shared_peer(me, key) && view.trusts(me, key, outgoing);
        if !allowed(&self.view.lock().unwrap()) {
            conn.close(2u32.into(), b"Home access ended");
            return Err(denied("Home access denied".into()));
        }
        let instance = match tokio::time::timeout(Duration::from_secs(5), self.exchange_instance(conn, outgoing)).await
        {
            Ok(Ok(instance)) => instance,
            _ => {
                if let Some(reason) = close_reason_text(conn) {
                    return Err(denied(reason));
                }
                conn.close(1u32.into(), b"Home shared connection handshake failed");
                return Err(error("Home shared connection handshake failed"));
            }
        };
        let mut view = self.view.lock().unwrap();
        if !allowed(&view) {
            conn.close(2u32.into(), b"Home access ended");
            return Err(denied("Home access denied".into()));
        }
        let member = &view.book.members[&key];
        let identity = member.core.as_ref().expect("shared peer has a core");
        if let Some(ssh_name) = super::colliding_ssh_machine(core, &identity.id) {
            let reason = format!(
                "Home member {} shares a core with SSH machine {ssh_name} on {}; run `hc machine rm {ssh_name}` on {} to switch to Home",
                member.name, core.info.name, core.info.name
            );
            conn.close(2u32.into(), reason.as_bytes());
            return Err(denied(reason));
        }
        if identity.id == core.info.id {
            conn.close(2u32.into(), b"Home core identity matches this core");
            return Err(denied("Home core identity matches this core".into()));
        }
        if let Some(previous) = view.shared_conn(key) {
            // Both sides use the same tie-break if their permission updates cross.
            if view.shared[&key].instance == instance && previous.side() != conn.side() && (me < key) != outgoing {
                conn.close(0u32.into(), b"Home peer already connected");
                return Ok(false);
            }
            previous.close(0u32.into(), b"Home peer connected on its other line");
        }
        view.shared.insert(key, Shared { conn: conn.weak_handle(), instance });
        self.link_changed.notify_waiters();
        net::log_paths(conn.clone(), key);
        Ok(true)
    }

    async fn exchange_instance(&self, conn: &Connection, outgoing: bool) -> io::Result<[u8; 32]> {
        let (mut tx, mut rx) = if outgoing { conn.open_bi().await } else { conn.accept_bi().await }.map_err(error)?;
        tx.write_all(&self.instance).await.map_err(error)?;
        tx.finish().map_err(error)?;
        let mut instance = [0; 32];
        rx.read_exact(&mut instance).await.map_err(error)?;
        Ok(instance)
    }

    pub(super) async fn wait_for_shared_conn(&self, key: EndpointId) -> io::Result<Connection> {
        let me = self.endpoint.id();
        loop {
            let changed = self.link_changed.notified();
            {
                let view = self.view.lock().unwrap();
                if !view.trusts(me, key, true) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Home access denied"));
                }
                if let Some(conn) = view.shared_conn(key) {
                    return Ok(conn);
                }
            }
            changed.await;
        }
    }

    pub async fn wait_for_peer_link(&self, target: &str) {
        let Ok(key) = target.strip_prefix(super::TARGET).unwrap_or_default().parse::<EndpointId>() else {
            std::future::pending::<()>().await;
            return;
        };
        if self.wait_for_shared_conn(key).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    pub(super) async fn connect_peer(
        self: &Arc<Self>,
        core: &Arc<Core>,
        address: EndpointAddr,
    ) -> io::Result<Connection> {
        let (me, key) = (self.endpoint.id(), address.id);
        let prefer_until = tokio::time::Instant::now() + Duration::from_millis(500);
        loop {
            // Create the waiter before reading the view so notify_waiters covers changes before its first poll.
            let changed = self.link_changed.notified();
            let wait = {
                let view = self.view.lock().unwrap();
                if !view.trusts(me, key, true) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Home access denied"));
                }
                if let Some(conn) = view.shared_conn(key) {
                    return Ok(conn);
                }
                me > key && view.trusts(me, key, false)
            };
            if wait && tokio::time::Instant::now() < prefer_until {
                // Give the other core the first dial when both sides can do it.
                let _ = tokio::time::timeout_at(prefer_until, changed).await;
                continue;
            }
            let conn = tokio::select! {
                res = self.wait_for_shared_conn(key) => return res,
                res = self.endpoint.connect(address.clone(), SHARED_CORE_ALPN) => res.map_err(error)?,
            };
            if self.share(core, &conn, true).await? {
                tokio::spawn(self.clone().serve_shared(core.clone(), conn.clone()));
                return Ok(conn);
            }
        }
    }

    pub(super) async fn serve_legacy(self: &Arc<Self>, core: Arc<Core>, conn: Connection) {
        let Ok(peer) = self.keep(conn, false) else { return };
        if let Ok(Ok((tx, rx))) = tokio::time::timeout(Duration::from_secs(5), peer.conn.accept_bi()).await {
            self.serve_stream(&core, &peer, rx, tx).await;
        }
        peer.finish();
    }

    pub(super) async fn serve_shared(self: Arc<Self>, core: Arc<Core>, conn: Connection) {
        let mut tasks = tokio::task::JoinSet::new();
        let mut previous: Option<Arc<watch::Sender<bool>>> = None;
        loop {
            tokio::select! {
                accepted = conn.accept_bi(), if tasks.len() < 2 => {
                    let Ok((tx, rx)) = accepted else { break };
                    if let Ok(peer) = self.keep(conn.clone(), false) {
                        if let Some(previous) = previous.replace(peer.ended.clone()) {
                            previous.send_replace(true);
                        }
                        let (home, core) = (self.clone(), core.clone());
                        tasks.spawn(async move { home.serve_stream(&core, &peer, rx, tx).await });
                    }
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        while tasks.join_next().await.is_some() {}
    }

    async fn serve_stream(
        &self,
        core: &Arc<Core>,
        peer: &Peer,
        rx: iroh::endpoint::RecvStream,
        tx: iroh::endpoint::SendStream,
    ) {
        let member = self.view.lock().unwrap().book.members.get(&peer.conn.remote_id()).cloned();
        if let Some(member) = member {
            let _ = crate::server::serve_home_peer(core.clone(), peer, member.core.as_ref(), rx, tx).await;
        }
    }
}
