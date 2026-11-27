//! OpenID Connect access-token verification against Keycloak (design document 9.1).
//!
//! Bearer tokens are verified locally, without a network call per request:
//!   * the signing keys come from the issuer's discovery document (`jwks_uri`),
//!     cached for an hour and refetched early when an unknown key id appears
//!     (key rotation);
//!   * `iss` must equal `OIDC_ISSUER` and `aud` must contain `OIDC_AUDIENCE`
//!     (default `vsoc-api`);
//!   * only asymmetric algorithms are accepted (RS256, PS256, ES256);
//!   * the caller needs at least one internal vSOC realm role.
//!
//! `AuthUser` is an axum extractor: add it as a handler argument to require auth.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::async_trait;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::{request::Parts, StatusCode};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::Value;
use tokio::sync::RwLock;

/// How long a fetched JWKS stays fresh before we refetch.
const JWKS_TTL: Duration = Duration::from_secs(3600);
/// Minimum gap between forced refetches triggered by an unknown key id.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);
/// Roles allowed to use the internal API. Suppliers use the Supplier Portal only.
const APP_ROLES: &[&str] = &[
    "vsoc-analyst",
    "product-security-engineer",
    "psirt-lead",
    "compliance-officer",
    "org-admin",
    "platform-admin",
];

/// Issuer and audience the API accepts, read from the environment.
#[derive(Clone, Debug)]
pub struct OidcSettings {
    pub issuer: String,
    pub audience: String,
}

impl OidcSettings {
    pub fn from_env() -> Result<Self, String> {
        let issuer = std::env::var("OIDC_ISSUER")
            .map_err(|_| "Missing environment variable: OIDC_ISSUER".to_string())?
            .trim_end_matches('/')
            .to_string();
        let audience = std::env::var("OIDC_AUDIENCE").unwrap_or_else(|_| "vsoc-api".into());
        Ok(Self { issuer, audience })
    }
}

/// Thread-safe, lazily-populated JWKS cache.
#[derive(Clone)]
pub struct JwksCache {
    inner: Arc<RwLock<Option<Cached>>>,
}

struct Cached {
    set: JwkSet,
    fetched: Instant,
}

impl JwksCache {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(None)),
        }
    }

    /// Return a cached JWKS, refetching if empty, stale, or `force`d (and not fetched very recently).
    async fn get(
        &self,
        http: &reqwest::Client,
        issuer: &str,
        force: bool,
    ) -> Result<JwkSet, String> {
        if let Some(c) = self.inner.read().await.as_ref() {
            let age = c.fetched.elapsed();
            if age < JWKS_TTL && (!force || age < JWKS_MIN_REFRESH) {
                return Ok(c.set.clone());
            }
        }

        let discovery: Value = http
            .get(format!("{issuer}/.well-known/openid-configuration"))
            .send()
            .await
            .map_err(|e| format!("OIDC discovery failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("OIDC discovery failed: {e}"))?
            .json()
            .await
            .map_err(|e| format!("OIDC discovery parse failed: {e}"))?;
        let jwks_uri = discovery
            .get("jwks_uri")
            .and_then(Value::as_str)
            .ok_or("OIDC discovery has no jwks_uri")?;
        let set: JwkSet = http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| format!("JWKS fetch failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("JWKS fetch failed: {e}"))?
            .json()
            .await
            .map_err(|e| format!("JWKS parse failed: {e}"))?;

        *self.inner.write().await = Some(Cached {
            set: set.clone(),
            fetched: Instant::now(),
        });
        Ok(set)
    }
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Authenticated principal extracted from a verified token.
#[derive(Debug, Clone)]
pub struct AuthUser {
    /// `sub` claim: the Keycloak user id.
    #[allow(dead_code)]
    pub user_id: String,
    /// Known vSOC realm roles from `realm_access.roles`.
    #[allow(dead_code)]
    pub roles: Vec<String>,
}

#[async_trait]
impl<S> FromRequestParts<S> for AuthUser
where
    crate::AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = (StatusCode, String);

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app = crate::AppState::from_ref(state);
        let token = bearer_token(parts)?;
        let claims = verify(&token, &app.http, &app.jwks, &app.oidc).await?;
        user_from_claims(&claims)
    }
}

/// Build the principal from verified claims and enforce the internal-role rule.
fn user_from_claims(claims: &Value) -> Result<AuthUser, (StatusCode, String)> {
    let user_id = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unauthorized("No user ID found in token"))?
        .to_string();
    let roles: Vec<String> = claims
        .pointer("/realm_access/roles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|r| APP_ROLES.contains(r) || *r == "supplier")
        .map(str::to_string)
        .collect();
    if !roles.iter().any(|r| APP_ROLES.contains(&r.as_str())) {
        return Err((
            StatusCode::FORBIDDEN,
            "Forbidden: your account has no vSOC role".into(),
        ));
    }
    Ok(AuthUser { user_id, roles })
}

/// Pull and sanity-check the `Authorization: Bearer <jwt>` header.
fn bearer_token(parts: &Parts) -> Result<String, (StatusCode, String)> {
    let header = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| unauthorized("No authorization header provided"))?
        .to_str()
        .map_err(|_| unauthorized("Invalid authorization header"))?;

    let token = header
        .strip_prefix("Bearer ")
        .ok_or_else(|| unauthorized("Only Bearer tokens are supported"))?
        .trim();

    if token.is_empty() {
        return Err(unauthorized("No token provided"));
    }
    if token.split('.').count() != 3 {
        return Err(unauthorized("Invalid token"));
    }
    Ok(token.to_string())
}

/// Verify a token and return its claims, or an Unauthorized rejection.
async fn verify(
    token: &str,
    http: &reqwest::Client,
    jwks: &JwksCache,
    oidc: &OidcSettings,
) -> Result<Value, (StatusCode, String)> {
    let header = decode_header(token).map_err(|_| unauthorized("Invalid token"))?;
    if !matches!(
        header.alg,
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256
    ) {
        return Err(unauthorized("Unsupported token algorithm"));
    }
    let kid = header
        .kid
        .ok_or_else(|| unauthorized("Token missing key id (kid)"))?;

    let unavailable = |e: String| {
        tracing::error!("{e}");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Identity provider unavailable".to_string(),
        )
    };
    let mut set = jwks
        .get(http, &oidc.issuer, false)
        .await
        .map_err(unavailable)?;
    if set.find(&kid).is_none() {
        set = jwks
            .get(http, &oidc.issuer, true)
            .await
            .map_err(unavailable)?;
    }
    let jwk = set
        .find(&kid)
        .ok_or_else(|| unauthorized("Signing key not found"))?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| unauthorized("Unusable signing key"))?;

    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[&oidc.issuer]);
    validation.set_audience(&[&oidc.audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

    let data =
        decode::<Value>(token, &key, &validation).map_err(|_| unauthorized("Invalid token"))?;
    Ok(data.claims)
}

fn unauthorized(msg: &str) -> (StatusCode, String) {
    (StatusCode::UNAUTHORIZED, format!("Unauthorized: {msg}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use serde_json::json;

    fn parts(auth: Option<&str>) -> Parts {
        let mut req = Request::builder().uri("/");
        if let Some(v) = auth {
            req = req.header(axum::http::header::AUTHORIZATION, v);
        }
        req.body(()).unwrap().into_parts().0
    }

    fn settings() -> OidcSettings {
        OidcSettings {
            issuer: "http://127.0.0.1:9/realms/vsoc".into(),
            audience: "vsoc-api".into(),
        }
    }

    #[test]
    fn bearer_token_requires_header() {
        assert_eq!(
            bearer_token(&parts(None)).unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn bearer_token_rejects_other_schemes_and_malformed_tokens() {
        assert!(bearer_token(&parts(Some("Basic abc"))).is_err());
        assert!(bearer_token(&parts(Some("Bearer "))).is_err());
        assert!(bearer_token(&parts(Some("Bearer not-a-jwt"))).is_err());
    }

    #[test]
    fn bearer_token_accepts_three_part_jwt() {
        assert_eq!(bearer_token(&parts(Some("Bearer a.b.c"))).unwrap(), "a.b.c");
    }

    #[tokio::test]
    async fn verify_rejects_symmetric_algorithms() {
        // Header {"alg":"HS256","typ":"JWT"}: shared-secret tokens are never accepted.
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.sig";
        let err = verify(
            token,
            &reqwest::Client::new(),
            &JwksCache::new(),
            &settings(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn roles_are_required() {
        let ok =
            json!({"sub": "u1", "realm_access": {"roles": ["offline_access", "vsoc-analyst"]}});
        let user = user_from_claims(&ok).unwrap();
        assert_eq!(user.roles, ["vsoc-analyst"]);

        let none = json!({"sub": "u1", "realm_access": {"roles": ["offline_access"]}});
        assert_eq!(
            user_from_claims(&none).unwrap_err().0,
            StatusCode::FORBIDDEN
        );

        let supplier = json!({"sub": "u1", "realm_access": {"roles": ["supplier"]}});
        assert_eq!(
            user_from_claims(&supplier).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn subject_is_required() {
        let claims = json!({"realm_access": {"roles": ["org-admin"]}});
        assert_eq!(
            user_from_claims(&claims).unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }
}
