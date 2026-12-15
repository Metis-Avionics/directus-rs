//! Binary entry: env → AppState → router serve.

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

    let state = directus_api::state::AppState::from_env()
        .await
        .unwrap_or_else(|error| panic!("app state: {error}"));

    let app = directus_api::router(state);
    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap_or_else(|error| panic!("cannot bind {host}:{port}: {error}"));

    tracing::info!(%host, %port, "directus-rs api listening (M1 items-read rung)");
    axum::serve(listener, app)
        .await
        .unwrap_or_else(|error| panic!("server failed: {error}"));
}
