//! Port of `getFeedStatus` from `src/lib/intel.functions.ts`.
//!
//! Live: real reachability for the master feed registry. The registry is
//! `config/threat-feeds.json` — the same file the TypeScript side loads — embedded
//! at build time, so both services agree on which feeds exist and which are on.
//!
//! Feeds switched off by an admin (`"enabled": false`, or listed in the
//! `VSOC_FEEDS_DISABLE` env override) are reported as `disabled` and never probed.
//! Of the enabled feeds, the four keyless probe-safe ones are checked now with a
//! short timeout; keyed feeds whose env var is unset report `key-required`, and
//! everything else `planned`.

use std::collections::HashSet;
use std::future::Future;
use std::sync::OnceLock;

use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::AppState;

/// Per-probe timeout, matching the 7s `AbortController` in the TS version.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(7);

/// The master registry, embedded at compile time. Rebuild the API after editing it.
const REGISTRY_JSON: &str = include_str!("../../config/threat-feeds.json");

/// One registry entry (mirrors `FeedSource` in `src/lib/feed-registry.ts`).
/// Optional fields are emitted only when set, like the TS type.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedSource {
    pub id: String,
    pub name: String,
    pub category: String,
    pub data: String,
    /// "Free" | "Free key" | "Paid key" | "Membership"
    pub access: String,
    pub cadence: String,
    pub url: String,
    /// The admin switch.
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core: Option<bool>,
    /// Name of the env var that holds this feed's secret (never the secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Registry {
    #[allow(dead_code)]
    version: u32,
    feeds: Vec<FeedSource>,
}

/// Parse the embedded registry once. Panics at first use if the JSON is invalid,
/// which surfaces a broken config immediately rather than silently serving nothing.
pub fn registry() -> &'static [FeedSource] {
    static REG: OnceLock<Vec<FeedSource>> = OnceLock::new();
    REG.get_or_init(|| {
        let reg: Registry =
            serde_json::from_str(REGISTRY_JSON).expect("config/threat-feeds.json is invalid");
        let mut seen = HashSet::new();
        for f in &reg.feeds {
            assert!(
                seen.insert(f.id.clone()),
                "config/threat-feeds.json: duplicate feed id {}",
                f.id
            );
        }
        reg.feeds
    })
}

/// Ids forced off by the `VSOC_FEEDS_DISABLE` env override (comma-separated).
fn env_disabled() -> HashSet<String> {
    std::env::var("VSOC_FEEDS_DISABLE")
        .ok()
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a feed is on right now. Handlers must check this before contacting a feed.
pub fn is_feed_active(id: &str) -> bool {
    let forced_off = env_disabled();
    registry()
        .iter()
        .any(|s| s.id == id && s.enabled && !forced_off.contains(&s.id))
}

/// Error text for a switched-off feed (same wording as the TS server functions).
pub fn switched_off(name: &str) -> String {
    format!("{name} is switched off in the feed registry")
}

/// Result of a live reachability probe.
#[derive(Clone, Copy)]
struct Probe {
    ok: bool,
    ms: u128,
}

/// Run a probe only if the feed is active; otherwise skip the network call entirely.
async fn maybe<F: Future<Output = Probe>>(run: bool, f: F) -> Option<Probe> {
    if run {
        Some(f.await)
    } else {
        None
    }
}

/// `GET /api/intel/feed-status`
pub async fn status(_user: AuthUser, State(state): State<AppState>) -> Json<Value> {
    let fetched_at = crate::intel::now_iso8601();
    let reg = registry();
    let forced_off = env_disabled();
    let is_active = |s: &FeedSource| s.enabled && !forced_off.contains(&s.id);
    let want = |id: &str| reg.iter().any(|s| s.id == id && is_active(s));

    // Probe the keyless, worker-safe feeds concurrently — but only the ones that are on.
    let (kev, epss, osv, nvd) = tokio::join!(
        maybe(want("kev"), probe_head(&state.http, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")),
        maybe(want("epss"), probe_get(&state.http, "https://api.first.org/data/v1/epss?limit=1")),
        maybe(want("osv"), probe_osv(&state.http)),
        maybe(want("nvd"), probe_get(&state.http, "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1")),
    );

    let live_for = |id: &str| -> Option<Probe> {
        match id {
            "kev" => kev,
            "epss" => epss,
            "osv" => osv,
            "nvd" => nvd,
            _ => None,
        }
    };

    let feeds: Vec<Value> = reg
        .iter()
        .map(|s| {
            let active = is_active(s);
            let disabled_by: Option<&str> = if !s.enabled {
                Some("config")
            } else if forced_off.contains(&s.id) {
                Some("env")
            } else {
                None
            };
            let (status, ms): (&str, Option<u128>) = if !active {
                ("disabled", None)
            } else {
                match live_for(&s.id) {
                    Some(p) => (if p.ok { "live" } else { "unreachable" }, Some(p.ms)),
                    None => {
                        let key_missing = s
                            .auth_env
                            .as_deref()
                            .map(|e| std::env::var(e).map(|v| v.is_empty()).unwrap_or(true))
                            .unwrap_or(false);
                        (
                            if key_missing {
                                "key-required"
                            } else {
                                "planned"
                            },
                            None,
                        )
                    }
                }
            };
            // Spread the source fields, then add the runtime state (mirrors `{ ...s, active, disabledBy, status, ms }`).
            let mut v = serde_json::to_value(s).unwrap_or_else(|_| json!({}));
            if let Value::Object(map) = &mut v {
                map.insert("active".into(), json!(active));
                map.insert("disabledBy".into(), json!(disabled_by));
                map.insert("status".into(), json!(status));
                map.insert("ms".into(), json!(ms));
            }
            v
        })
        .collect();

    let live_count = feeds
        .iter()
        .filter(|f| f.get("status").and_then(Value::as_str) == Some("live"))
        .count();
    let enabled_count = reg.iter().filter(|s| is_active(s)).count();

    Json(json!({
        "fetchedAt": fetched_at,
        "feeds": feeds,
        "liveCount": live_count,
        "enabledCount": enabled_count,
        "total": feeds.len(),
    }))
}

/// A GET probe: reachable + latency, with a short timeout.
async fn probe_get(http: &reqwest::Client, url: &str) -> Probe {
    run_probe(http.get(url)).await
}

/// A HEAD probe (used for the large KEV JSON file).
async fn probe_head(http: &reqwest::Client, url: &str) -> Probe {
    run_probe(http.head(url)).await
}

/// The OSV probe posts a tiny real query body, like the TS version.
async fn probe_osv(http: &reqwest::Client) -> Probe {
    let req = http.post("https://api.osv.dev/v1/query").json(
        &json!({ "package": { "name": "left-pad", "ecosystem": "npm" }, "version": "0.0.1" }),
    );
    run_probe(req).await
}

/// Execute a probe request, timing it and treating any error/timeout as "not ok".
async fn run_probe(req: reqwest::RequestBuilder) -> Probe {
    let started = std::time::Instant::now();
    let fut = req.timeout(PROBE_TIMEOUT).send();
    let ok = matches!(fut.await, Ok(res) if res.status().is_success());
    Probe {
        ok,
        ms: started.elapsed().as_millis(),
    }
}

#[cfg(test)]
mod tests {
    use super::is_feed_active;

    #[test]
    fn unknown_and_config_disabled_feeds_are_inactive() {
        assert!(is_feed_active("kev"));
        assert!(!is_feed_active("ghsa"));
        assert!(!is_feed_active("no-such-feed"));
    }
}
