//! Signal Garden vSOC — Rust API service.
//!
//! Backend-only port of the TanStack Start server functions. Every `/api/*` route
//! requires a valid Keycloak access token (see `auth`); there is no database yet:
//!   GET  /api/intel/live        -> CISA KEV + FIRST EPSS, aggregated (intel::live)
//!   POST /api/intel/osv         -> OSV.dev package/version lookup     (osv::query)
//!   GET  /api/intel/nvd         -> NVD API 2.0 recent CVEs           (nvd::recent)
//!   GET  /api/intel/feed-status -> live reachability for the catalog (feed_status::status)
//! plus an unauthenticated /health check.
//!
//! Network exposure is opt-in:
//!   VSOC_API_BIND             interface to listen on (default 127.0.0.1)
//!   PORT                      port (default 8787)
//!   VSOC_API_ALLOWED_ORIGINS  comma-separated CORS allowlist (default: none)
//!   OIDC_ISSUER               Keycloak realm URL, e.g. http://localhost:8180/realms/vsoc
//!   OIDC_AUDIENCE             required token audience (default vsoc-api)

mod auth;
mod feed_status;
mod intel;
mod nvd;
mod osv;

use std::time::Duration;

use axum::http::{header, HeaderValue, Method};
use axum::{routing::get, routing::post, Router};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

/// Shared state handed to every handler.
#[derive(Clone)]
pub struct AppState {
    /// One pooled HTTP client reused for all outbound feed calls.
    pub http: reqwest::Client,
    /// JWKS cache for Keycloak token verification.
    pub jwks: auth::JwksCache,
    /// Accepted token issuer (Keycloak realm) and audience.
    pub oidc: auth::OidcSettings,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .init();

    let http = reqwest::Client::builder()
        .user_agent("vsoc-intel/1.0")
        .timeout(Duration::from_secs(20))
        .build()
        .expect("failed to build HTTP client");

    let state = AppState {
        http,
        jwks: auth::JwksCache::new(),
        oidc: auth::OidcSettings::from_env().unwrap_or_else(|e| panic!("{e}")),
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/intel/live", get(intel::live))
        .route("/api/intel/osv", post(osv::query))
        .route("/api/intel/nvd", get(nvd::recent))
        .route("/api/intel/feed-status", get(feed_status::status))
        .layer(cors_layer())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    let bind = std::env::var("VSOC_API_BIND").unwrap_or_else(|_| "127.0.0.1".into());
    let addr = format!("{bind}:{port}");

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("failed to bind {addr}: {e}"));
    tracing::info!("vsoc-api listening on http://{addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");
}

/// CORS restricted to the origins in `VSOC_API_ALLOWED_ORIGINS`.
/// With the variable unset, no cross-origin browser calls are allowed.
fn cors_layer() -> CorsLayer {
    let origins = parse_origins(&std::env::var("VSOC_API_ALLOWED_ORIGINS").unwrap_or_default());
    if origins.is_empty() {
        tracing::warn!("VSOC_API_ALLOWED_ORIGINS is unset: cross-origin requests are blocked");
    }
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
}

/// Parse a comma-separated origin list, skipping blanks, wildcards and invalid values.
fn parse_origins(raw: &str) -> Vec<HeaderValue> {
    raw.split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty() && *o != "*")
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect()
}

/// Liveness probe.
async fn health() -> &'static str {
    "ok"
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::parse_origins;

    #[test]
    fn parses_origin_allowlist() {
        let got = parse_origins(" http://localhost:3000, ,https://vsoc.example.com ");
        assert_eq!(got, ["http://localhost:3000", "https://vsoc.example.com"]);
    }

    #[test]
    fn rejects_wildcard_and_empty() {
        assert!(parse_origins("").is_empty());
        assert!(parse_origins("*").is_empty());
    }
}
