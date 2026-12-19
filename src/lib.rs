#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod assuan;
pub mod backend;
#[forbid(unsafe_code)]
pub mod client;
pub mod config;
#[forbid(unsafe_code)]
pub mod crypto;
#[forbid(unsafe_code)]
pub mod protocol;
pub mod server;
pub mod unlock;
