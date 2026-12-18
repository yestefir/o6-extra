//! Privacy-preserving device recognition in observation mode. A device is not
//! an account and never grants clearance or changes a challenge decision.
use super::*;

const DEVICE_COOKIE: &str = "__Host-waf_device";
const DEVICE_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(150);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberDeviceRequest {
    pub site: String,
    pub host: String,
    pub account_ref: String,
    #[serde(default)]
    pub device_id: String,
    pub action: String,
}

fn valid_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_record(value: &str) -> bool {
    if value == "v1" {
        return true;
    }
    let parts: Vec<_> = value.split(':').collect();
    matches!(parts.as_slice(), ["m1", account, epoch] if valid_id(account) && epoch.len() == 32 && epoch.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

#[derive(Debug, PartialEq, Eq)]
enum Lookup {
    Known,
    Unknown,
    Unavailable,
}

fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .filter(|(name, _)| name.trim() == DEVICE_COOKIE)
        .map(|(_, value)| value);
    let value = values.next()?;
    if values.next().is_some()
        || value.len() != 64
        || !value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    Some(value)
}

impl Challenge {
    /// The management caller must authenticate the application and obtain the
    /// device ID from the same authenticated browser request, not user input.
    pub(crate) async fn member_device(
        &self,
        request: &MemberDeviceRequest,
        context: Option<&CallContext>,
    ) -> Result<&'static str, &'static str> {
        if !self.device_enabled {
            return Err("disabled");
        }
        if !super::sites::valid_site_id(&request.site)
            || request.host.is_empty()
            || request.host.len() > 255
            || request.host.contains(['@', '/', '?', '#', ' ', '\\'])
            || request.host.parse::<http::uri::Authority>().is_err()
            || !(1..=128).contains(&request.account_ref.len())
            || !request
                .account_ref
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
            || !matches!(
                request.action.as_str(),
                "link" | "unlink" | "status" | "revoke_all"
            )
            || (request.action != "revoke_all" && !valid_id(&request.device_id))
            || (request.action == "revoke_all" && !request.device_id.is_empty())
        {
            return Err("invalid");
        }
        let Some(store) = &self.redis else {
            return Err("unavailable");
        };
        let scope = Scope::new(
            &request.site,
            "https",
            &request.host,
            &HeaderMap::new(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            "0.0.0.0",
        );
        let account = hex(hmac::sign(
            &self.key,
            format!(
                "member-device/v1\0{}\0{}",
                scope.device_scope, request.account_ref
            )
            .as_bytes(),
        )
        .as_ref());
        let epoch = format!(
            "{}:member-epoch:{}:{}",
            self.prefix, scope.device_scope, account
        );
        let placeholder = "0".repeat(64);
        let device = self.device_key(
            &scope,
            if request.device_id.is_empty() {
                &placeholder
            } else {
                &request.device_id
            },
        );
        let generation = random_hex().map_err(|_| "unavailable")?;
        let outcome = store
            .device_member_for(
                context,
                &device,
                &epoch,
                &account,
                &request.action,
                &generation,
            )
            .await
            .map_err(|_| "unavailable")?;
        if outcome == "linked" && request.action == "link" {
            self.record_device_score(&device, "link", context).await;
        }
        match outcome.as_str() {
            "linked" => Ok("linked"),
            "unlinked" => Ok("unlinked"),
            "revoked" => Ok("revoked"),
            "missing" => Err("missing"),
            "conflict" => Err("conflict"),
            _ => Err("unavailable"),
        }
    }
    async fn record_device_score(&self, device: &str, event: &str, context: Option<&CallContext>) {
        if !self.device_score_enabled {
            return;
        }
        let Some(store) = &self.redis else {
            return;
        };
        if !matches!(tokio::time::timeout(LOOKUP_TIMEOUT,
            store.device_score_for(context, device, event, "", "")).await, Ok(Ok(result)) if result.starts_with('{'))
        {
            self.device_score_errors.fetch_add(1, Relaxed);
        }
    }

    /// Score reads are authorized against the current account epoch atomically.
    pub(crate) async fn member_device_score(
        &self,
        request: &MemberDeviceRequest,
        context: Option<&CallContext>,
    ) -> Result<serde_json::Value, &'static str> {
        if !self.device_score_enabled {
            return Err("disabled");
        }
        let mut status = request.clone();
        status.action = "status".into();
        self.member_device(&status, context).await?;
        let scope = Scope::new(
            &request.site,
            "https",
            &request.host,
            &HeaderMap::new(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            "0.0.0.0",
        );
        let account = hex(hmac::sign(
            &self.key,
            format!(
                "member-device/v1\0{}\0{}",
                scope.device_scope, request.account_ref
            )
            .as_bytes(),
        )
        .as_ref());
        let epoch = format!(
            "{}:member-epoch:{}:{}",
            self.prefix, scope.device_scope, account
        );
        let store = self.redis.as_ref().ok_or("unavailable")?;
        let result = tokio::time::timeout(
            LOOKUP_TIMEOUT,
            store.device_score_for(
                context,
                &self.device_key(&scope, &request.device_id),
                "read",
                &epoch,
                &account,
            ),
        )
        .await
        .map_err(|_| "unavailable")?
        .map_err(|_| "unavailable")?;
        match result.as_str() {
            "unlinked" => Err("unlinked"),
            "missing" => Err("missing"),
            _ => serde_json::from_str(&result).map_err(|_| "unavailable"),
        }
    }

    pub(super) async fn forget_device(
        &self,
        scope: &Scope,
        headers: &HeaderMap,
        context: Option<&CallContext>,
    ) -> Result<String, ()> {
        // A browser may still remove a previously issued identity after the
        // operator disables recognition.
        if !scope.secure {
            return Err(());
        }
        if let Some(id) = cookie_value(headers) {
            let Some(store) = &self.redis else {
                return Err(());
            };
            if !matches!(
                tokio::time::timeout(
                    LOOKUP_TIMEOUT,
                    store.device_score_for(context, &self.device_key(scope, id), "forget", "", "")
                )
                .await,
                Ok(Ok(_))
            ) {
                self.device_storage_errors.fetch_add(1, Relaxed);
                return Err(());
            }
        }
        Ok(format!(
            "{DEVICE_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
        ))
    }
    fn device_key(&self, scope: &Scope, id: &str) -> String {
        format!(
            "{}:device:{}:{}",
            self.prefix,
            scope.device_scope,
            hex(digest(&SHA256, id.as_bytes()).as_ref())
        )
    }

    async fn lookup_device(
        &self,
        scope: &Scope,
        headers: &HeaderMap,
        context: Option<&CallContext>,
    ) -> Lookup {
        if !self.device_enabled || !scope.secure {
            return Lookup::Unknown;
        }
        let Some(id) = cookie_value(headers) else {
            return Lookup::Unknown;
        };
        let Some(store) = &self.redis else {
            return Lookup::Unavailable;
        };
        match tokio::time::timeout(
            LOOKUP_TIMEOUT,
            store.get_for(context, &self.device_key(scope, id)),
        )
        .await
        {
            Ok(Ok(Some(value))) if valid_record(&value) => Lookup::Known,
            Ok(Ok(_)) => Lookup::Unknown,
            _ => {
                self.device_storage_errors.fetch_add(1, Relaxed);
                Lookup::Unavailable
            }
        }
    }

    pub(crate) async fn observe_device(
        &self,
        scope: &Scope,
        headers: &HeaderMap,
        context: Option<&CallContext>,
    ) {
        if self.lookup_device(scope, headers, context).await == Lookup::Known {
            self.device_recognized.fetch_add(1, Relaxed);
            tracing::debug!(site = %scope.site, "challenge device recognized");
        }
    }

    /// Issue only after proof succeeds. Existing, valid devices retain their ID;
    /// storage failure leaves the existing cookie and clearance flow untouched.
    pub(super) async fn device_cookie_after_proof(
        &self,
        scope: &Scope,
        headers: &HeaderMap,
        context: Option<&CallContext>,
    ) -> Option<String> {
        if !self.device_enabled || !scope.secure {
            return None;
        }
        let store = self.redis.as_ref()?;
        match self.lookup_device(scope, headers, context).await {
            Lookup::Known => {
                if let Some(id) = cookie_value(headers) {
                    self.record_device_score(&self.device_key(scope, id), "proof", context)
                        .await;
                }
                return None;
            }
            Lookup::Unavailable => return None,
            Lookup::Unknown => {}
        }
        let mut random = [0u8; 32];
        SystemRandom::new().fill(&mut random).ok()?;
        let id = hex(&random);
        let created = tokio::time::timeout(
            LOOKUP_TIMEOUT,
            store.compare_and_swap_for(
                context,
                &self.device_key(scope, &id),
                None,
                "v1",
                DEVICE_TTL,
            ),
        )
        .await;
        match created {
            Ok(Ok(true)) => {
                self.device_issued.fetch_add(1, Relaxed);
                self.record_device_score(&self.device_key(scope, &id), "proof", context)
                    .await;
                Some(format!(
                    "{DEVICE_COOKIE}={id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
                    DEVICE_TTL.as_secs()
                ))
            }
            _ => {
                self.device_storage_errors.fetch_add(1, Relaxed);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn device_score_is_observational_scoped_atomic_and_deleted() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let store = redis_state::Store::new(
            &endpoint,
            &format!("score-test:{stamp}:"),
            Duration::from_secs(2),
        )
        .unwrap();
        let config: Config = serde_yaml::from_str("{enabled: true, device_recognition: true, device_score_observation: true, allow_local_replay_storage: true}").unwrap();
        let secret = format!("device-score-secret-{stamp}-long-enough");
        let a =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(store.clone()))).unwrap();
        let b =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(store.clone()))).unwrap();
        let empty = HeaderMap::new();
        let scope = Scope::new(
            "shop",
            "https",
            "example.test",
            &empty,
            "192.0.2.1".parse().unwrap(),
            "192.0.2.1",
        );
        let cookie = a
            .device_cookie_after_proof(&scope, &empty, None)
            .await
            .unwrap();
        let pair = cookie.split(';').next().unwrap();
        let id = pair.split_once('=').unwrap().1;
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(pair).unwrap());
        let new_ip = Scope::new(
            "shop",
            "https",
            "example.test",
            &headers,
            "198.51.100.2".parse().unwrap(),
            "198.51.100.2",
        );
        assert_eq!(
            b.lookup_device(&new_ip, &headers, None).await,
            Lookup::Known
        );
        let (one, two) = tokio::join!(
            a.device_cookie_after_proof(&scope, &headers, None),
            b.device_cookie_after_proof(&new_ip, &headers, None)
        );
        assert!(one.is_none() && two.is_none());
        let mut request = MemberDeviceRequest {
            site: "shop".into(),
            host: "example.test".into(),
            account_ref: "member-42".into(),
            device_id: id.into(),
            action: "link".into(),
        };
        let (one, two) = tokio::join!(
            a.member_device(&request, None),
            b.member_device(&request, None)
        );
        assert_eq!(one, Ok("linked"));
        assert_eq!(two, Ok("linked"));
        request.action = "score".into();
        let score = a.member_device_score(&request, None).await.unwrap();
        assert_eq!(score["score"], 45);
        assert_eq!(score["history"].as_array().unwrap().len(), 3);
        assert!(!score.to_string().contains(id));
        let assessment = b.assess(&scope, None, &b.decision("shop")).await.unwrap();
        assert!(!b.can_pass(&scope, &headers, &assessment));
        let mut other = request.clone();
        other.account_ref = "other".into();
        assert_eq!(a.member_device_score(&other, None).await, Err("unlinked"));
        let mut other_site = request.clone();
        other_site.site = "other".into();
        assert_eq!(
            a.member_device_score(&other_site, None).await,
            Err("missing")
        );
        request.action = "revoke_all".into();
        request.device_id.clear();
        assert_eq!(a.member_device(&request, None).await, Ok("revoked"));
        request.action = "score".into();
        request.device_id = id.into();
        assert_eq!(a.member_device_score(&request, None).await, Err("unlinked"));
        let key = a.device_key(&scope, id);
        assert!(store.get(&format!("{key}:score")).await.unwrap().is_some());
        a.forget_device(&scope, &headers, None).await.unwrap();
        assert!(store.get(&key).await.unwrap().is_none());
        assert!(store.get(&format!("{key}:score")).await.unwrap().is_none());
        a.record_device_score(&key, "proof", None).await;
        assert!(store.get(&format!("{key}:score")).await.unwrap().is_none());
        let short = format!("{key}-short");
        store
            .set(&short, "v1", Duration::from_millis(250))
            .await
            .unwrap();
        a.record_device_score(&short, "proof", None).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            store
                .get(&format!("{short}:score"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn member_links_are_scoped_atomic_and_revocable() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let namespace = format!("member-device-test:{}:{stamp}:", std::process::id());
        let store = redis_state::Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
        let replica =
            redis_state::Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
        let config: Config = serde_yaml::from_str(
            "{enabled: true, device_recognition: true, allow_local_replay_storage: true}",
        )
        .unwrap();
        let secret = format!("device-member-secret-{stamp}-long-enough");
        let first =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(store.clone()))).unwrap();
        let second =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(replica))).unwrap();
        let headers = HeaderMap::new();
        let scope = Scope::new(
            "shop",
            "https",
            "example.test",
            &headers,
            "192.0.2.1".parse().unwrap(),
            "192.0.2.1",
        );
        let mut ids = Vec::new();
        for _ in 0..2 {
            let cookie = first
                .device_cookie_after_proof(&scope, &headers, None)
                .await
                .unwrap();
            ids.push(
                cookie
                    .split(';')
                    .next()
                    .unwrap()
                    .split_once('=')
                    .unwrap()
                    .1
                    .to_owned(),
            );
        }
        let mut request = MemberDeviceRequest {
            site: "shop".into(),
            host: "example.test".into(),
            account_ref: "member-42".into(),
            device_id: ids[0].clone(),
            action: "link".into(),
        };
        let mut invalid = request.clone();
        invalid.host = "example.test/path".into();
        assert_eq!(first.member_device(&invalid, None).await, Err("invalid"));
        invalid = request.clone();
        invalid.device_id = "not-a-device".into();
        assert_eq!(first.member_device(&invalid, None).await, Err("invalid"));
        invalid = request.clone();
        invalid.action = "revoke_all".into();
        assert_eq!(first.member_device(&invalid, None).await, Err("invalid"));
        assert_eq!(first.member_device(&request, None).await, Ok("linked"));
        assert_eq!(second.member_device(&request, None).await, Ok("linked"));
        let mut device_headers = HeaderMap::new();
        device_headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{DEVICE_COOKIE}={}", ids[0])).unwrap(),
        );
        assert_eq!(
            second.lookup_device(&scope, &device_headers, None).await,
            Lookup::Known
        );
        let assessment = second
            .assess(&scope, None, &second.decision("shop"))
            .await
            .unwrap();
        assert!(
            !second.can_pass(&scope, &device_headers, &assessment),
            "member association must never grant clearance"
        );
        let stored = store
            .get(&first.device_key(&scope, &ids[0]))
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.contains("member-42"));
        assert!(valid_record(&stored));
        let account = hex(hmac::sign(
            &first.key,
            format!(
                "member-device/v1\0{}\0{}",
                scope.device_scope, request.account_ref
            )
            .as_bytes(),
        )
        .as_ref());
        let epoch = format!(
            "{}:member-epoch:{}:{}",
            first.prefix, scope.device_scope, account
        );
        store.delete(&epoch).await.unwrap();
        request.action = "status".into();
        assert_eq!(second.member_device(&request, None).await, Ok("unlinked"));
        request.action = "link".into();
        assert_eq!(first.member_device(&request, None).await, Ok("linked"));
        let mut other = request.clone();
        other.account_ref = "member-99".into();
        assert_eq!(second.member_device(&other, None).await, Err("conflict"));
        let mut wrong_site = request.clone();
        wrong_site.site = "other".into();
        assert_eq!(
            second.member_device(&wrong_site, None).await,
            Err("missing")
        );
        request.device_id = ids[1].clone();
        assert_eq!(second.member_device(&request, None).await, Ok("linked"));
        request.action = "revoke_all".into();
        request.device_id.clear();
        assert_eq!(first.member_device(&request, None).await, Ok("revoked"));
        assert_eq!(
            second.lookup_device(&scope, &device_headers, None).await,
            Lookup::Known
        );
        for id in &ids {
            request.action = "status".into();
            request.device_id = id.clone();
            assert_eq!(second.member_device(&request, None).await, Ok("unlinked"));
        }
        request.action = "link".into();
        assert_eq!(first.member_device(&request, None).await, Ok("linked"));
        request.action = "unlink".into();
        assert_eq!(second.member_device(&request, None).await, Ok("unlinked"));
        assert_eq!(
            store
                .get(&first.device_key(&scope, &request.device_id))
                .await
                .unwrap()
                .as_deref(),
            Some("v1")
        );
        let short_key = first.device_key(&scope, &ids[0]);
        store
            .set(&short_key, "v1", Duration::from_millis(300))
            .await
            .unwrap();
        request.device_id = ids[0].clone();
        request.action = "link".into();
        assert_eq!(first.member_device(&request, None).await, Ok("linked"));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(
            store.get(&short_key).await.unwrap(),
            None,
            "linking must not extend device lifetime"
        );
        let cookie = first
            .device_cookie_after_proof(&scope, &headers, None)
            .await
            .unwrap();
        let id = cookie
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_owned();
        let mut race_a = request.clone();
        race_a.action = "link".into();
        race_a.device_id = id;
        let mut race_b = race_a.clone();
        race_b.account_ref = "competing-member".into();
        let (a, b) = tokio::join!(
            first.member_device(&race_a, None),
            second.member_device(&race_b, None)
        );
        assert!(matches!(
            (a, b),
            (Ok("linked"), Err("conflict")) | (Err("conflict"), Ok("linked"))
        ));
    }

    #[test]
    fn rejects_malformed_or_duplicate_cookies() {
        let id = "a".repeat(64);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{DEVICE_COOKIE}={id}")).unwrap(),
        );
        assert_eq!(cookie_value(&headers), Some(id.as_str()));
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("{DEVICE_COOKIE}={id}")).unwrap(),
        );
        assert_eq!(cookie_value(&headers), None);
        headers.clear();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("__Host-waf_device=invalid"),
        );
        assert_eq!(cookie_value(&headers), None);
    }

    #[test]
    fn enabling_recognition_without_shared_storage_is_rejected() {
        let config: Config = serde_yaml::from_str(
            "{enabled: true, device_recognition: true, allow_local_replay_storage: true}",
        )
        .unwrap();
        let error = Challenge::build(
            &config,
            &[],
            "test-secret-with-at-least-32-characters",
            None,
        )
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("requires shared Redis"));
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn recognizes_same_device_after_ip_change_and_respects_scope_and_revocation() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let namespace = format!("device-test:{}:{stamp}:", std::process::id());
        let first_store =
            redis_state::Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
        let second_store =
            redis_state::Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
        let config: Config =
            serde_yaml::from_str("{enabled: true, difficulty: 1, device_recognition: true, allow_local_replay_storage: true}").unwrap();
        let secret = format!("device-secret-{stamp}-at-least-32-characters");
        let first =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(first_store))).unwrap();
        let second = Challenge::build(
            &config,
            &[],
            &secret,
            Some(Storage::Direct(second_store.clone())),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, HeaderValue::from_static("browser-a"));
        let old = Scope::new(
            "shop",
            "https",
            "example.test",
            &headers,
            "192.0.2.1".parse().unwrap(),
            "192.0.2.1",
        );
        let token = first.sign(&format!(
            "challenge2|{}|192.0.2.1|1|pow|target|{}",
            now_ms(),
            old.fingerprint
        ));
        let nonce = (0u64..)
            .map(|n| n.to_string())
            .find(|nonce| super::super::verify::valid_pow(&token, nonce, 1))
            .unwrap();
        let body = serde_json::json!({"token":token,"nonce":nonce,"target_id":"target"});
        let mut request = axum::http::Request::new(Body::from(body.to_string()));
        *request.method_mut() = Method::POST;
        *request.headers_mut() = headers.clone();
        let response = first
            .verify(&old, request, None, &first.decision("shop"))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = waf::module::http_wire::Page::capture(response)
            .await
            .unwrap()
            .into_response()
            .unwrap();
        let cookies: Vec<_> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        assert_eq!(cookies.len(), 2);
        let cookie = cookies
            .iter()
            .find(|value| value.starts_with(DEVICE_COOKIE))
            .unwrap();
        assert!(cookie.contains("Secure; SameSite=Lax"));
        let pair = cookie.split(';').next().unwrap();
        headers.insert(header::COOKIE, HeaderValue::from_str(pair).unwrap());
        let clearance = cookies
            .iter()
            .find(|value| value.starts_with("__waf_clearance="))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        headers.append(header::COOKIE, HeaderValue::from_str(clearance).unwrap());
        let new_ip = Scope::new(
            "shop",
            "https",
            "example.test",
            &headers,
            "198.51.100.2".parse().unwrap(),
            "198.51.100.2",
        );
        assert_eq!(
            second.lookup_device(&new_ip, &headers, None).await,
            Lookup::Known
        );
        let assessment = second
            .assess(&new_ip, None, &second.decision("shop"))
            .await
            .unwrap();
        assert!(
            !second.can_pass(&new_ip, &headers, &assessment),
            "device recognition must not bypass the IP-bound clearance"
        );
        headers.insert(header::USER_AGENT, HeaderValue::from_static("browser-b"));
        let new_ip = Scope::new(
            "shop",
            "https",
            "example.test",
            &headers,
            "198.51.100.2".parse().unwrap(),
            "198.51.100.2",
        );
        assert_eq!(
            second.lookup_device(&new_ip, &headers, None).await,
            Lookup::Known
        );
        assert!(
            second
                .device_cookie_after_proof(&new_ip, &headers, None)
                .await
                .is_none()
        );
        second.observe_device(&new_ip, &headers, None).await;
        assert_eq!(second.stats()["device_recognized_total"], 1);
        let other_site = Scope::new(
            "other",
            "https",
            "example.test",
            &headers,
            new_ip.ip,
            "198.51.100.2",
        );
        let other_host = Scope::new(
            "shop",
            "https",
            "other.test",
            &headers,
            new_ip.ip,
            "198.51.100.2",
        );
        let http = Scope::new(
            "shop",
            "http",
            "example.test",
            &headers,
            new_ip.ip,
            "198.51.100.2",
        );
        for scope in [&other_site, &other_host, &http] {
            assert_eq!(
                second.lookup_device(scope, &headers, None).await,
                Lookup::Unknown
            );
        }
        assert!(
            second
                .device_cookie_after_proof(&http, &headers, None)
                .await
                .is_none()
        );
        let mut tampered = HeaderMap::new();
        tampered.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{DEVICE_COOKIE}={}", "0".repeat(64))).unwrap(),
        );
        assert_eq!(
            second.lookup_device(&new_ip, &tampered, None).await,
            Lookup::Unknown
        );
        let key = second.device_key(&new_ip, cookie_value(&headers).unwrap());
        second_store
            .set(&key, "v1", Duration::from_millis(5))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            second.lookup_device(&new_ip, &headers, None).await,
            Lookup::Unknown
        );
        second_store.set(&key, "v1", DEVICE_TTL).await.unwrap();
        headers.insert("x-waf-device", HeaderValue::from_static("forget"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://attacker.test"),
        );
        let mut cross_origin = axum::http::Request::new(Body::empty());
        *cross_origin.method_mut() = Method::POST;
        *cross_origin.headers_mut() = headers.clone();
        assert_eq!(
            second
                .verify(&new_ip, cross_origin, None, &second.decision("shop"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            second.lookup_device(&new_ip, &headers, None).await,
            Lookup::Known
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://example.test"),
        );
        let mut request = axum::http::Request::new(Body::empty());
        *request.method_mut() = Method::POST;
        *request.headers_mut() = headers.clone();
        let disabled_config: Config = serde_yaml::from_str(
            "{enabled: true, difficulty: 1, allow_local_replay_storage: true}",
        )
        .unwrap();
        let disabled = Challenge::build(
            &disabled_config,
            &[],
            &secret,
            Some(Storage::Direct(second_store)),
        )
        .unwrap();
        let response = disabled
            .verify(&new_ip, request, None, &disabled.decision("shop"))
            .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(
            response
                .headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        assert_eq!(
            second.lookup_device(&new_ip, &headers, None).await,
            Lookup::Unknown
        );
    }
}
