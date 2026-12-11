//! Hardened read+broadcast JSON-RPC and ZMQ proxy for Mastercoin Core (`OMNILAB-EVAL.md` §2(a)).

pub mod allowlist;
pub mod auth;
pub mod broadcast;
pub mod config;
pub mod jsonrpc;
pub mod ratelimit;
pub mod server;
pub mod upstream;
pub mod zmq;

pub use config::{BroadcastConfig, KeyClass, KeyEntry, LimitsConfig, ProxyConfig, ZmqConfig};
pub use server::{spawn_server, ProxyState, RunningServer};
