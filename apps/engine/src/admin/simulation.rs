//! Compare a sample against two scopes on the same installed snapshot.
use super::*;
use crate::rules::{Exclusion, RuleSet, Scope};
use serde_json::{Value, json};

struct Policy {
    categories: HashMap<String, bool>,
    exclusions: Arc<[Exclusion]>,
    mode: Mode,
}

pub(super) struct Policies {
    sites: HashMap<String, Policy>,
    permits: Arc<tokio::sync::Semaphore>,
}

impl Policies {
    pub fn new(cfg: &Config) -> Self {
        let defaults: Arc<[Exclusion]> = cfg.exclusions.clone().into();
        let sites = cfg
            .sites
            .iter()
            .map(|site| {
                (
                    site.name.clone(),
                    Policy {
                        categories: site.categories(&cfg.rules),
                        exclusions: site
                            .exclusions
                            .clone()
                            .map_or_else(|| defaults.clone(), Arc::from),
                        mode: site.mode.unwrap_or(cfg.mode),
                    },
                )
            })
            .collect();
        Self {
            sites,
            permits: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    site: String,
    method: String,
    target: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    extra_exclusions: Vec<Exclusion>,
}

impl Sample {
    fn evaluate(&self, rules: &RuleSet, policy: &Policy) -> Option<Value> {
        let method = http::Method::from_bytes(self.method.as_bytes()).ok()?;
        let uri = self.target.parse::<http::Uri>().ok()?;
        if !self.target.starts_with('/')
            || uri.authority().is_some()
            || self.target.contains('#')
            || crate::path_policy::canonical_path(uri.path()).is_none()
            || self.headers.len() > 32
            || self.extra_exclusions.len() > 16
        {
            return None;
        }
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            let key = name.parse::<header::HeaderName>().ok()?;
            if matches!(
                key,
                header::AUTHORIZATION | header::COOKIE | header::PROXY_AUTHORIZATION
            ) || headers
                .insert(key, HeaderValue::from_str(value).ok()?)
                .is_some()
            {
                return None;
            }
        }
        let media = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("text/plain")
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        let agent = headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let first = |exclusions: &[Exclusion]| {
            let scope = Scope::new(&policy.categories, exclusions, &method, uri.path());
            rules.user_agent(agent, &scope)
                .or_else(|| rules.request_head(&uri, &headers, &scope))
                .or_else(|| (!self.body.is_empty()).then(|| rules.request_body(self.body.as_bytes(), &media, &scope)).flatten())
                .map(|rule| json!({"rule":rule.name, "category":rule.category, "severity":rule.severity}))
        };
        let mut candidate = policy.exclusions.to_vec();
        candidate.extend_from_slice(&self.extra_exclusions);
        Some(json!({
            "mode": policy.mode,
            "current": first(&policy.exclusions),
            "candidate": first(&candidate),
        }))
    }
}

pub(super) async fn compare(State(state): State<AdminState>, request: Request) -> Response {
    if state.proxy_modules.is_some() {
        return api_error(StatusCode::NOT_IMPLEMENTED, "external rule engine");
    }
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid rule sample or site");
    let Ok(body) = bounded_body(request, 64 * 1024, state.request_body_timeout).await else {
        return invalid();
    };
    let policies = state.simulations;
    let Ok(permit) = policies.permits.clone().try_acquire_owned() else {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "simulation busy");
    };
    let snapshot = state.rules.snapshot();
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let sample = serde_json::from_slice::<Sample>(&body).ok()?;
        let policy = policies.sites.get(&sample.site)?;
        sample.evaluate(snapshot.for_site(&sample.site), policy)
    })
    .await
    {
        Ok(Some(result)) => private_json(result),
        Ok(None) => invalid(),
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "simulation failed"),
    }
}
