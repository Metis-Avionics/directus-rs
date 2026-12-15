//! `directus-api` — the axum binary of the directus-rs migration.
//!
//! M0 scope: `/server/ping` + `/server/info` served natively with the
//! fork's wire shapes, the Directus error envelope wired into axum responses,
//! and an explicit middleware wiring point. Items/auth/etc. routes arrive
//! through the Governor rung ladder (crates/router): until a route has a
//! native rung, its requests fall through to the Node fork.
//!
//! Parity references (fork commit `68857f7`):
//! * `/server/ping` → literal body `pong`, `Content-Type: text/html;
//!   charset=utf-8` (express `res.send`)
//!   (`api/src/app.ts`: `app.get('/server/ping', (_req, res) => res.send('pong'))`)
//! * `/server/info` → `{ data: { project: … } }` envelope through the
//!   `respond` middleware (`api/src/middleware/respond.ts`)
//! * unknown routes → 404 `RouteNotFoundError` (`{ errors: [ … ] }`)

mod http;
mod server;

use tracing_subscriber::{EnvFilter, prelude::*};

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(filter)
        .init();

    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(8055);

    let app = server::router();
    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap_or_else(|error| panic!("cannot bind {host}:{port}: {error}"));

    tracing::info!(%host, %port, "directus-rs api listening (M0 scaffold; items routes fall back to Node rung)");
    axum::serve(listener, app)
        .await
        .unwrap_or_else(|error| panic!("server failed: {error}"));
}
