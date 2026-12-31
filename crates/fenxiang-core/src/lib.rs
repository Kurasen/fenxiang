//! Rust rewrite of the Fenxiang.Core infrastructure layer.

pub mod auth;
pub mod config;
pub mod identity;
pub mod ipc;
pub mod lan;
pub mod modem;
pub mod protocol;
pub mod startup;
pub mod starriver;
pub mod update;

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
