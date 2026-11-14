//! What every Basyrix Worker shares below auth.
//!
//! The TypeScript Workers this replaces are Hono apps on workerd, and callers depend on details
//! Hono and JavaScript supply implicitly: which path a URL routes as, what a 404 or an unhandled
//! error looks like, how `JSON.stringify` writes a number. This crate pins those down so a Rust
//! Worker answers with the same bytes:
//!
//! - [`Reply`]: the response a handler decides on, with Hono's defaults for 404 and 500.
//! - [`json`]: JSON fragments carried as text exactly as `JSON.stringify` wrote them.
//! - [`hono`]: the path Hono routes on and the value `c.req.param()` returns.
//! - [`Runtime`] and [`Db`]: the seams to JavaScript and D1. Handlers are written against these
//!   traits, so they run on the host in `cargo test` and against workerd in production
//!   ([`worker`], compiled only for `wasm32`).

pub mod db;
pub mod hono;
pub mod json;
pub mod migrate;
pub mod reply;
pub mod runtime;
pub mod text;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(target_arch = "wasm32")]
pub mod worker;

pub use db::{Bind, Db};
pub use json::{Object, Raw};
pub use reply::Reply;
pub use runtime::{Field, JsonFields, Runtime};

/// An unexpected failure: the request ends as Hono's default 500 and the message is only logged.
/// The TypeScript equivalent is any exception that reaches Hono's error handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault(pub String);

impl Fault {
    pub fn new(message: impl Into<String>) -> Self {
        Fault(message.into())
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}
