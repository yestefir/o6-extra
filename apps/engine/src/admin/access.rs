use super::*;
use crate::config::{DataApi, SiteRole};

pub(super) struct Account {
    pub signing_key: hmac::Key,
    pub principal: Principal,
}

#[derive(Clone)]
pub(super) struct Principal {
    pub key_id: String,
    pub scope: Option<(String, SiteRole)>,
}

pub(super) fn accounts(api: &DataApi) -> HashMap<String, Account> {
    let mut accounts = HashMap::new();
    let mut register = |key: &str, secret: &str, scope| {
        accounts.insert(
            key.to_owned(),
            Account {
                signing_key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
                principal: Principal {
                    key_id: key.to_owned(),
                    scope,
                },
            },
        );
    };
    register(&api.access_key, &api.secret_key, None);
    for entry in &api.site_keys {
        register(
            &entry.access_key,
            &entry.secret_key,
            Some((entry.site.clone(), entry.role)),
        );
    }
    accounts
}

impl Principal {
    pub fn site(&self) -> Option<&str> {
        self.scope.as_ref().map(|(site, _)| site.as_str())
    }

    // The primary key has full access. Site keys must opt into each route
    // explicitly, including new read endpoints that might aggregate tenants.
    pub fn permits(&self, method: &http::Method, uri: &http::Uri, body: &[u8]) -> bool {
        let Some((site, role)) = &self.scope else {
            return true;
        };
        let mut requested = url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .filter_map(|(key, value)| (key == "site").then_some(value));
        let target = requested.next();
        if requested.next().is_some() || target.as_deref().is_some_and(|name| name != site) {
            return false;
        }
        let admin = *role == SiteRole::SiteAdmin;
        match (method.as_str(), uri.path()) {
            ("GET", "/v1/auth/verify" | "/v1/events" | "/v1/history" | "/v1/traffic") => true,
            ("GET", "/v1/maintenance" | "/v1/challenge/sites" | "/internal/site-bans") => {
                target.is_some()
            }
            ("POST" | "DELETE", "/internal/site-bans") => admin && target.is_some(),
            ("PUT", "/internal/maintenance") if admin => {
                serde_json::from_slice::<MaintenanceUpdate>(body)
                    .is_ok_and(|update| update.site.as_ref() == Some(site))
            }
            ("PUT", "/internal/challenge/sites") if admin => {
                serde_json::from_slice::<ChallengeSiteUpdate>(body)
                    .is_ok_and(|update| update.site == *site)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod member_device_tests {
    use super::*;

    #[test]
    fn member_device_requires_the_primary_management_key() {
        let uri: http::Uri = "/internal/identity/device/v1".parse().unwrap();
        let primary = Principal {
            key_id: "primary".into(),
            scope: None,
        };
        let scoped = Principal {
            key_id: "site".into(),
            scope: Some(("shop".into(), SiteRole::SiteAdmin)),
        };
        assert!(primary.permits(&http::Method::POST, &uri, b"{}"));
        assert!(!scoped.permits(&http::Method::POST, &uri, b"{}"));
    }
}
