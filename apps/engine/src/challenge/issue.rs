use super::*;

// This only selects the response format after the clearance check has failed.
// Fetch metadata and Accept must never grant access to the upstream.
fn wants_page(method: &Method, headers: &HeaderMap) -> bool {
    if method != Method::GET
        || [
            "rsc",
            "next-router-state-tree",
            "next-router-prefetch",
            "next-action",
            "x-nextjs-data",
            "x-requested-with",
            "range",
            "purpose",
            "sec-purpose",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return false;
    }
    let modes = headers.get_all("sec-fetch-mode");
    if modes
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"navigate"))
    {
        return false;
    }
    let navigation = modes
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"navigate"));
    // A service worker forwarding fetch(event.request) may send dest=empty for
    // an actual navigation. Require an explicit navigation mode in that case.
    if headers.get_all("sec-fetch-dest").iter().any(|v| {
        !v.as_bytes().eq_ignore_ascii_case(b"document")
            && !(navigation && v.as_bytes().eq_ignore_ascii_case(b"empty"))
    }) {
        return false;
    }
    let mut html = false;
    for value in headers.get_all(header::ACCEPT) {
        let Ok(value) = value.to_str() else {
            return false;
        };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let media = parts.next().unwrap_or_default().trim();
            if media.eq_ignore_ascii_case("text/x-component") {
                return false;
            }
            if media.eq_ignore_ascii_case("text/html")
                && parts.all(|param| {
                    let Some((key, value)) = param.split_once('=') else {
                        return true;
                    };
                    !key.trim().eq_ignore_ascii_case("q")
                        || value
                            .trim()
                            .parse::<f32>()
                            .is_ok_and(|q| q > 0.0 && q <= 1.0)
                })
            {
                html = true;
            }
        }
    }
    html
}

#[test]
fn only_document_requests_get_html() {
    let mut headers = HeaderMap::new();
    assert!(!wants_page(&Method::GET, &headers));
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("text/html;q=0, */*"),
    );
    assert!(!wants_page(&Method::GET, &headers));
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static("Text/HTML;q=0.8, */*"),
    );
    assert!(wants_page(&Method::GET, &headers));
    assert!(!wants_page(&Method::POST, &headers));
    let mut forwarded_navigation = headers.clone();
    forwarded_navigation.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
    forwarded_navigation.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
    assert!(wants_page(&Method::GET, &forwarded_navigation));
    for (name, value) in [
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("accept", "text/x-component"),
        ("rsc", "1"),
        ("next-router-prefetch", "1"),
        ("sec-purpose", "prefetch"),
        ("range", "bytes=0-10"),
        ("x-requested-with", "XMLHttpRequest"),
    ] {
        let mut background = headers.clone();
        background.append(name, HeaderValue::from_static(value));
        assert!(!wants_page(&Method::GET, &background), "{name}");
    }
}

impl Challenge {
    pub async fn required_response(
        &self,
        method: &Method,
        uri: &http::Uri,
        headers: &HeaderMap,
        scope: &Scope,
        ray: &str,
        assessment: &Assessment,
        context: Option<&CallContext>,
    ) -> Response<Body> {
        // An intermediary may strip the RSC header but retain Next's cache key.
        let rsc = uri.query().is_some_and(|query| {
            query
                .split('&')
                .any(|field| field.split('=').next() == Some("_rsc"))
        });
        if !rsc && wants_page(method, headers) {
            return self.page(scope, ray, assessment, context).await;
        }
        (
            StatusCode::FORBIDDEN,
            [
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
                ("x-waf-challenge", "1"),
                ("x-waf-challenge-level", assessment.level.label()),
                ("x-waf-ray", ray),
            ],
            axum::Json(serde_json::json!({
                "error": "access requires browser verification",
                "reason": "challenge_required",
            })),
        )
            .into_response()
    }

    pub fn stats(&self) -> serde_json::Value {
        let rejected = self.rejected.lock().expect("challenge stats");
        let verified = self.verified.load(Relaxed);
        serde_json::json!({
            "enabled": true, "pages_issued_total": self.pages.load(Relaxed),
            "verification_attempts_total": self.attempts.load(Relaxed), "verified_total": verified,
            "storage_errors_total": self.storage_errors.load(Relaxed),
            "decisions_total": &*self.decisions.lock().expect("challenge decisions"),
            "site_stats": &*self.site_stats.lock().expect("challenge site stats"),
            "site_stats_dropped_total": self.site_stats_dropped.load(Relaxed),
            "measurement_errors_total": self.measurement_errors.load(Relaxed),
            "device_issued_total": self.device_issued.load(Relaxed),
            "device_recognition_enabled": self.device_enabled,
            "device_score_observation_enabled": self.device_score_enabled,
            "device_score_errors_total": self.device_score_errors.load(Relaxed),
            "device_recognized_total": self.device_recognized.load(Relaxed),
            "device_storage_errors_total": self.device_storage_errors.load(Relaxed),
            "rejected_total": &*rejected, "replay_entries": self.local.lock().expect("challenge state").used.len(),
            "replay_capacity": self.max_entries, "solve_duration_count": verified,
            "solve_duration_sum_seconds": self.solve_sum_ns.load(Relaxed) as f64 / 1_000_000_000.0,
            "solve_duration_buckets": BUCKETS.iter().zip(&self.solve_buckets).map(|(upper, count)|
                serde_json::json!({"le": *upper as f64 / 1000.0, "count": count.load(Relaxed)})).collect::<Vec<_>>(),
        })
    }

    /// Records only fixed decision labels; never include request data in counters.
    pub(crate) fn record_decision(&self, site: &str, reason: &'static str) {
        *self
            .decisions
            .lock()
            .expect("challenge decisions")
            .entry(reason)
            .or_default() += 1;
        self.with_site_stats(site, |stats| {
            *stats.decisions.entry(reason).or_default() += 1
        });
        tracing::debug!(site, reason, "challenge decision");
    }

    pub(super) fn with_site_stats(&self, site: &str, update: impl FnOnce(&mut SiteStats)) {
        // Ignore invalid names, while tracking every valid site seen by this process.
        if site.is_empty() || site.len() > 128 {
            self.site_stats_dropped.fetch_add(1, Relaxed);
            return;
        }
        let mut sites = self.site_stats.lock().expect("challenge site stats");
        update(sites.entry(site.to_owned()).or_default());
    }

    pub(crate) fn log_assessment(&self, site: &str, assessment: &Assessment) {
        tracing::debug!(
            site,
            risk = assessment.level.label(),
            mode = assessment.mode.label(),
            difficulty = assessment.difficulty,
            "challenge assessment"
        );
    }

    pub(super) fn record_rejection(&self, reason: &str) {
        *self
            .rejected
            .lock()
            .expect("challenge stats")
            .entry(reason.into())
            .or_default() += 1;
    }

    /// Host pages come first, then the site's, then the global ones.
    fn template_for(&self, scope: &Scope) -> &setup::Page {
        let host = crate::config::normalize_host(scope.host());
        self.host_templates
            .get(&host)
            .or_else(|| self.host_templates.get(&format!("@{}", scope.site)))
            .or_else(|| self.site_templates.get(&scope.site))
            .unwrap_or(&self.template)
    }

    pub(super) async fn page(
        &self,
        scope: &Scope,
        ray: &str,
        assessment: &Assessment,
        context: Option<&CallContext>,
    ) -> Response<Body> {
        let Ok(target) = random_hex() else {
            self.record_rejection("entropy");
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "entropy",
                "challenge unavailable",
            );
        };
        let mode = assessment.mode.label();
        let difficulty = assessment.difficulty;
        let level = assessment.level.label();
        let issued_ms = now_ms();
        let token = self.sign(&format!(
            "challenge2|{}|{}|{}|{mode}|{target}|{}",
            issued_ms, scope.raw_ip, difficulty, scope.fingerprint
        ));
        let hosts = self
            .site_hosts
            .get(&scope.site)
            .map_or(&[][..], Vec::as_slice);
        let rendered = self.template_for(scope).render(&setup::Facts {
            token: &token,
            difficulty,
            mode,
            target: &target,
            ray,
            risk: level,
            site: &scope.site,
            host: scope.host(),
            hosts,
        });
        let html = match rendered {
            Ok(html) if html.len() <= MAX_PAGE_BYTES => html,
            _ => {
                self.record_rejection("page");
                return reject(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "page",
                    "challenge unavailable",
                );
            }
        };
        let _ = self
            .track_best_effort(
                &scope.site,
                &token,
                session_measurement::Event::Created {
                    issued_ms,
                    deadline_ms: issued_ms + FRESH_MS + SKEW_MS,
                },
                context,
            )
            .await;
        self.pages.fetch_add(1, Relaxed);
        self.with_site_stats(&scope.site, |stats| stats.pages += 1);
        tracing::debug!(site = %scope.site, risk = level, mode, difficulty, "challenge page issued");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                ("content-type", "text/html; charset=utf-8"),
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "same-origin"),
                ("x-waf-challenge", "1"),
                ("x-waf-challenge-level", level),
                ("x-waf-ray", ray),
            ],
            html,
        )
            .into_response()
    }

    pub fn can_pass(&self, scope: &Scope, headers: &HeaderMap, assessment: &Assessment) -> bool {
        if assessment.level == risk::Level::Malicious {
            return false;
        }
        let risk = assessment.signal.cutoff();
        let now = now_ms();
        if assessment.signal.vouched_at > risk
            && assessment.signal.observed_at <= now - self.risky_ttl * 1_000
        {
            return true;
        }
        let cookies = headers.get_all(header::COOKIE);
        let cookie_count = cookies
            .iter()
            .map(|value| {
                value
                    .as_bytes()
                    .iter()
                    .filter(|byte| **byte == b';')
                    .count()
                    + 1
            })
            .sum::<usize>();
        if max_cookie_count().is_some_and(|limit| cookie_count > limit) {
            return false;
        }
        cookies
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|header| header.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter_map(|(key, value)| {
                let value = value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .unwrap_or(value);
                (key.trim() == COOKIE && value.len() <= 2048).then_some(value)
            })
            .any(|token| {
                let Some(payload) = self.decode(token) else {
                    return false;
                };
                let fields: Vec<_> = payload.split('|').collect();
                let ["clearance2", expires, issued, ip, binding, difficulty, mode] =
                    fields.as_slice()
                else {
                    return false;
                };
                let expiry = expires.parse::<i64>().ok();
                let issued = issued.parse::<i64>().ok();
                matches_ip(ip, scope.ip)
                    && *binding == scope.fingerprint
                    && expiry.zip(issued).is_some_and(|(expiry, issued)| {
                        expiry > now / 1000
                            && expiry > issued / 1000
                            && now / 1000 < issued / 1000 + self.ttl_for(&scope.site)
                            && issued > risk
                            && issued <= now + SKEW_MS
                    })
                    && difficulty
                        .parse::<u32>()
                        .is_ok_and(|diff| (assessment.difficulty..=20).contains(&diff))
                    && ProofMode::parse(mode).is_some_and(|mode| mode.satisfies(assessment.mode))
            })
    }
}
