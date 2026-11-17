//! Issues zkCard proof requests and verifies the phone's answers; a local demo.
//!
//! ```text
//! browser                     server                                 zkCard
//! -------                     ------                                 ------
//! POST /requests  ---------->  issues a challenge under the origin
//!                 <----------  link zkcard://request?u=<request URL>, QR code
//!                                                       <----------  GET <request URL>
//!                              {"challenge": hex}       ---------->  taps, proves
//!                                                       <----------  POST <request URL>?rid=..&index=..
//!                              verifies                 ---------->  {"verified": true} or 422
//! GET /requests/{id}/status -> outcome: nullifier, BIN attributes
//! ```
//!
//! The origin is that of [`PublicUrl`], the URL the phone fetches the request from.

#![forbid(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_in_result,
    clippy::panic_in_result_fn,
    clippy::string_slice,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod api;
mod public_url;
mod requests;
mod verifier;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    response::Html,
    routing::{get, post},
};
use emv::{BinTable, CaTable, VerifyingKey};

pub use public_url::PublicUrl;

/// Proofs are under 1 MiB.
const MAX_BODY_BYTE_LEN: usize = 1 << 20;

/// How the server runs.
pub struct Config {
    /// Where the phone reaches the server; the origin challenges are issued under.
    pub public_url: PublicUrl,
    /// CA keys whose cards are accepted.
    pub ca_table: CaTable,
    /// The BIN table whose root disclosure requests name; the app ships the same table.
    pub bin_table: BinTable,
    /// One per scheme whose cards are accepted; the app's proving keys' counterparts.
    pub verifying_keys: Vec<VerifyingKey>,
    /// How long a request can be answered.
    pub ttl: Duration,
}

/// Error of this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a valid [`PublicUrl`].
    #[error("public URL: {0}")]
    PublicUrl(&'static str),
}

/// The server's routes: the demo page, and the request endpoints.
pub fn router(config: Config) -> Router {
    let server = Arc::new(api::Server::new(config));
    Router::new()
        .route("/", get(|| async { Html(include_str!("page.html")) }))
        .route("/requests", post(api::create))
        .route("/requests/{id}", get(api::challenge).post(api::answer))
        .route("/requests/{id}/status", get(api::status))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTE_LEN))
        .with_state(server)
}
