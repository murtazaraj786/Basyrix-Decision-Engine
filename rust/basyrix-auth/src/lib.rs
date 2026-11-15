//! Authentication and authorisation for every Basyrix Worker: the Rust port of
//! `services/shared/auth`, verifier side.
//!
//! - [`authenticate`]: session cookie, then API key, then the `guest` identity.
//! - [`permissions`]: the role to surface matrix and API-key grants.
//! - [`token`] and [`keys`]: session verification under the ML-DSA-87 profile (production) and
//!   the HS256 profile that applies while `AUTH_TOKEN_PROFILE` is unset.
//!
//! Issuing sessions, passwords, TOTP and API-key creation stay in auth-api and are not here.
//! No cryptographic primitive is implemented in this crate: [`token::Crypto`] is backed by Web
//! Crypto in a Worker ([`worker`], `wasm32` only) and by a test double on the host.

pub mod encoding;
pub mod keys;
pub mod middleware;
pub mod permissions;
pub mod store;
pub mod token;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(target_arch = "wasm32")]
pub mod worker;

pub use keys::{TokenEnv, TokenKey};
pub use middleware::{authenticate, AuthContext, Credentials, Kind, Outcome};
pub use permissions::{require_surface_access, tenant_filter, Action, Surface};
pub use token::Crypto;
