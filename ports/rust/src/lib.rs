//! A forward proxy that adds SPNEGO authentication towards an upstream proxy.
//!
//! Clients speak plain HTTP/1.1 to it. Requests go to the upstream proxy with a Kerberos token,
//! or straight to the target when the bypass list names it.

pub mod alarm;
pub mod app;
pub mod auth;
pub mod cli;
pub mod dial;
pub mod duration;
pub mod error;
pub mod exchange;
pub mod halves;
pub mod http;
pub mod log;
pub mod net;
pub mod random;
pub mod rest;
pub mod server;
pub mod session;
pub mod splice;
pub mod sync;
pub mod tunnel;
pub mod workers;
