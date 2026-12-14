use super::*;
use crate::{config::SiteRole, postgres::Database};
use sqlx::types::Json as SqlJson;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::time::timeout;

const LIMIT: usize = 500;
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct Log {
    recent: Mutex<VecDeque<Entry>>,
    write_errors: AtomicU64,
}

#[derive(Clone, serde::Serialize, Deserialize)]
pub(super) struct Entry {
    at: i64,
    actor: String,
    role: String,
    site: Option<String>,
    method: String,
    path: String,
    pub status: u16,
}

impl Entry {
    pub fn new(principal: &Principal, parts: &http::request::Parts, body: &[u8]) -> Self {
        // Never record headers, credentials, raw bodies, query strings or IPs.
        let site = match parts.uri.path() {
            "/internal/challenge/sites" => serde_json::from_slice::<ChallengeSiteUpdate>(body)
                .ok()
                .map(|change| change.site),
            "/internal/maintenance" => serde_json::from_slice::<MaintenanceUpdate>(body)
                .ok()
                .and_then(|change| change.site),
            "/internal/site-bans"
            | "/v1/maintenance"
            | "/v1/challenge/sites"
            | "/v1/events"
            | "/v1/history" => {
                url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
                    .find_map(|(key, value)| (key == "site").then(|| value.into_owned()))
            }
            _ => None,
        }
        .filter(|name| challenge::valid_site_id(name));
        let role = match &principal.scope {
            None => "admin",
            Some((_, SiteRole::Viewer)) => "viewer",
            Some((_, SiteRole::SiteAdmin)) => "site_admin",
        };
        Self {
            at: time::OffsetDateTime::now_utc().unix_timestamp(),
            actor: hex(&digest(&SHA256, principal.key_id.as_bytes()).as_ref()[..8]),
            role: role.into(),
            site,
            method: parts.method.to_string(),
            path: parts.uri.path().to_owned(),
            status: 0,
        }
    }
}

impl Log {
    pub(super) async fn record(&self, db: Option<&Database>, entry: Entry) {
        {
            let mut recent = self.recent.lock().unwrap_or_else(|err| err.into_inner());
            recent.push_front(entry.clone());
            recent.truncate(LIMIT);
        }
        if let Some(db) = db {
            let write = async {
                sqlx::query("INSERT INTO waf_management_audit (entry) VALUES ($1)")
                    .bind(SqlJson(entry))
                    .execute(db.migrated_pool()?)
                    .await
            };
            if !matches!(timeout(TIMEOUT, write).await, Ok(Ok(_))) {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("management audit write failed");
            }
        }
    }
}

pub(super) async fn list(State(state): State<AdminState>) -> Response {
    let errors = state.audit.write_errors.load(Ordering::Relaxed);
    let db = state.events.database.as_deref();
    if let Some(db) = db {
        let read = async {
            sqlx::query_scalar::<_, SqlJson<Entry>>(
                "SELECT entry FROM waf_management_audit ORDER BY id DESC LIMIT $1",
            )
            .bind(LIMIT as i64)
            .fetch_all(db.migrated_pool()?)
            .await
        };
        if let Ok(Ok(rows)) = timeout(TIMEOUT, read).await {
            return private_json(
                serde_json::json!({"source": "postgres", "write_errors": errors, "entries": rows}),
            );
        }
    }
    let entries = state
        .audit
        .recent
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    private_json(serde_json::json!({
        "source": if db.is_some() { "fallback" } else { "memory" },
        "write_errors": errors,
        "entries": entries
    }))
}
