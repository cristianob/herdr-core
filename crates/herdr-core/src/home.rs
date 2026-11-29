//! Home enrollment, membership and transport. The Home and terminal core
//! have separate state and run in separate processes.

mod book;
mod member;
mod net;
mod service;

pub(crate) use member::{Home, Peer, is_target, start};
pub use service::{HomeCmd, Join, join, run};
