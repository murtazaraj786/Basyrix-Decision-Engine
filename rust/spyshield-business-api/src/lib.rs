//! spyshield-business-api: Basyrix Shield for Business, the Rust build of
//! `services/spyshield-business-api`.
//!
//! Fleet enrollment, enrolled-device scan submission, webhooks, SecOps forwarding and God's Eye.
//! The routes are `spyshield_api::routes` served as [`Service::Business`], so the two Workers
//! cannot drift, and both read and write the same spyshield D1 database.

pub use spyshield_api::routes::Service;

#[cfg(target_arch = "wasm32")]
mod entry {
    use worker::{event, Context, Env, Request, Response, Result};

    #[event(fetch)]
    async fn fetch(request: Request, env: Env, ctx: Context) -> Result<Response> {
        spyshield_api::worker::fetch(spyshield_api::routes::Service::Business, request, env, ctx).await
    }
}
