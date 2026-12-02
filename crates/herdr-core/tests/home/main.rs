#![cfg(unix)]

#[path = "../common/mod.rs"]
mod common;

mod lifecycle;
mod membership;
mod security;
mod transport;

pub(crate) use common::{Session, framed::Viewer};
pub(crate) use serde_json::{Value, json};
pub(crate) use std::net::TcpListener;
pub(crate) use std::time::{Duration, Instant};

pub(crate) fn set_home(session: &Session, enabled: bool) {
    let config = session.root.join("config/herdr-core/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::fs::write(config, format!("[experimental]\nhome = {enabled}\n")).unwrap();
}

pub(crate) fn enabled_session() -> Session {
    let session = Session::new();
    set_home(&session, true);
    session
}

pub(crate) fn rpc(session: &Session, method: &str, params: Value) -> Value {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(session.socket()).unwrap();
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    writeln!(stream, "{request}").unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

pub(crate) struct Home(pub(crate) Session);

impl Home {
    pub(crate) fn new() -> Self {
        Self::start("--ip", "127.0.0.1", None)
    }

    pub(crate) fn start(host_flag: &str, host: &str, qad: Option<u16>) -> Self {
        let home = Self(enabled_session());
        let port = free_port();
        let mut args = vec!["home", "init", host_flag, host, "--port", &port];
        let qad = qad.map(|port| port.to_string());
        if let Some(qad) = &qad {
            args.extend(["--qad-port", qad]);
        }
        home.0.json(&args);
        home
    }

    pub(crate) fn invite(&self) -> String {
        self.invite_with(&[])
    }

    pub(crate) fn invite_with(&self, options: &[&str]) -> String {
        self.0.json(&[&["home", "invite"][..], options].concat())["token"].as_str().unwrap().to_owned()
    }

    pub(crate) fn state(&self) -> Value {
        load(&self.0, "state/herdr-home/test/home.json")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.0.hc(&["home", "stop"]);
    }
}

pub(crate) fn free_port() -> String {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string()
}

pub(crate) fn load(session: &Session, file: &str) -> Value {
    serde_json::from_slice(&std::fs::read(session.root.join(file)).unwrap()).unwrap()
}

pub(crate) fn machine(session: &Session, name: &str) -> Value {
    session.json(&["machine", "ls"])["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|machine| machine["name"] == name)
        .cloned()
        .unwrap_or_default()
}

pub(crate) fn join(session: &Session, token: &str, args: &[&str]) -> Value {
    let raw = session.hc_input(&[&["join"][..], args].concat(), token.as_bytes());
    assert!(raw.status.success(), "{}", String::from_utf8_lossy(&raw.stderr));
    serde_json::from_slice(&raw.stdout).unwrap()
}

pub(crate) fn eventually(within: Duration, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < within, "condition timed out after {within:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}
