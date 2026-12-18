//! Privacy-preserving device recognition in observation mode. A device is not
//! an account and never grants clearance or changes a challenge decision.
use super::*;

const DEVICE_COOKIE: &str = "__Host-waf_device";
const DEVICE_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(150);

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
                    store.delete_for(context, &self.device_key(scope, id))
                )
                .await,
                Ok(Ok(()))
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
            Ok(Ok(Some(value))) if value == "v1" => Lookup::Known,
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
            Lookup::Known | Lookup::Unavailable => return None,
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
