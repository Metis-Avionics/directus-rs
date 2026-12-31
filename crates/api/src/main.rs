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
    // Fail-closed config (2026-12-19 sweep): an invalid PORT refuses boot
    // loud instead of silently serving on 8055 (a deployment that asked
    // for another port must never come up on the default unnoticed).
    let port: u16 =
        parse_port(std::env::var("PORT").ok().as_deref()).unwrap_or_else(|error| panic!("{error}"));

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
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap_or_else(|error| panic!("server failed: {error}"));
}

/// `PORT` env parse: absent → fork default 8055; present must be a valid
/// u16 port, otherwise a loud boot refusal (never a silent default).
fn parse_port(raw: Option<&str>) -> Result<u16, String> {
    match raw {
        None => Ok(8055),
        Some(raw) => raw
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("invalid PORT: {raw:?} (expected 0-65535)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_port_refuses_loud_not_silent_default() {
        assert_eq!(parse_port(None), Ok(8055));
        assert_eq!(parse_port(Some("8057")), Ok(8057));
        assert!(parse_port(Some("banana")).is_err());
        assert!(parse_port(Some("99999")).is_err());
        assert!(parse_port(Some("-1")).is_err());
        assert!(parse_port(Some("")).is_err());
    }
}

/// `PORT` env parse: absent → fork default 8055; present must be a valid
/// u16 port, otherwise a loud boot refusal (never a silent default).
fn parse_port(raw: Option<&str>) -> Result<u16, String> {
    match raw {
        None => Ok(8055),
        Some(raw) => raw
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("invalid PORT: {raw:?} (expected 0-65535)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_port_refuses_loud_not_silent_default() {
        assert_eq!(parse_port(None), Ok(8055));
        assert_eq!(parse_port(Some("8057")), Ok(8057));
        assert!(parse_port(Some("banana")).is_err());
        assert!(parse_port(Some("99999")).is_err());
        assert!(parse_port(Some("-1")).is_err());
        assert!(parse_port(Some("")).is_err());
    }
}
