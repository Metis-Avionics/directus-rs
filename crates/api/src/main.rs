//! Binary entry: env → AppState → router serve (+ the Track C console seam:
//! when the `console` feature is on, the api's own listen address is the
//! console's consumer base — see `directus_web::api::set_api_base_override`).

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

    // Track C §9 posture: a process serving the API and the console together
    // points the console's probes at its OWN listen address, unless the
    // deployment pinned DIRECTUS_WEB_API_BASE explicitly (env wins — the
    // typed override only fills the unset case; no env mutation, no unsafe).
    #[cfg(feature = "console")]
    {
        let pinned = std::env::var(directus_web::api::API_BASE_ENV)
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
        if !pinned {
            let base = format!("http://127.0.0.1:{port}");
            directus_web::api::set_api_base_override(base.clone());
            tracing::info!(%base, "console consumer base defaulted to this process (DIRECTUS_WEB_API_BASE unset)");
        }
    }

    let app = directus_api::router(state);
    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap_or_else(|error| panic!("cannot bind {host}:{port}: {error}"));

    tracing::info!(%host, %port, "directus-rs api listening (M1 items-read rung)");
    axum::serve(listener, app)
        .await
        .unwrap_or_else(|error| panic!("server failed: {error}"));
}
