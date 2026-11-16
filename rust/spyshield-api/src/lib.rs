//! spyshield-api: Basyrix Shield detection backend, the Rust build of `services/spyshield-api`.
//!
//! Deployed as `spyshield-api-rs` beside the TypeScript Worker and against the same databases.
//! Paths, status codes, JSON field names and order, and error `detail` strings are identical;
//! the golden vectors (`tests/vectors/`) and `services/contract-tests` hold it to that.
//!
//! Everything except [`worker`] is plain Rust over the seams in [`js`] and `basyrix-http`, and is
//! tested on the host. `spyshield-business-api` mounts the same [`routes`] as a second Worker.

pub mod catalog;
pub mod detect;
pub mod endpoint;
pub mod entitlements;
pub mod family;
pub mod iocs;
pub mod js;
pub mod malware;
pub mod ops;
pub mod outbound;
pub mod routes;
pub mod stix;
pub mod store;
pub mod text;
pub mod types;
pub mod val;
pub mod validate;

#[cfg(feature = "testing")]
pub mod testing;

#[cfg(target_arch = "wasm32")]
pub mod worker;

#[cfg(all(target_arch = "wasm32", feature = "entry"))]
mod entry {
    use worker::{event, Context, Env, Request, Response, Result, ScheduleContext, ScheduledEvent};

    #[event(fetch)]
    async fn fetch(request: Request, env: Env, ctx: Context) -> Result<Response> {
        crate::worker::fetch(crate::routes::Service::Consumer, request, env, ctx).await
    }

    #[event(scheduled)]
    async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
        crate::worker::scheduled(env).await;
    }
}
