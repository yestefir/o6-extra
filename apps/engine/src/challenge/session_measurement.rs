//! State transitions for challenge telemetry; never used to make access decisions.
use super::{CallContext, Challenge, SHA256, digest, hex, now_ms};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const RETENTION_MS: i64 = 86_400_000;
const CAS_ATTEMPTS: usize = 16;

#[derive(Default)]
pub(super) struct Cache {
    value: Option<serde_json::Value>,
    last_attempt: Option<std::time::Instant>,
    last_success_ms: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredSession {
    site: String,
    session: Session,
}

#[derive(Clone, Copy)]
pub(super) enum Event {
    Created { issued_ms: i64, deadline_ms: i64 },
    Exit,
    Verified,
}

impl Challenge {
    /// Serve the last complete snapshot while a single background refresh runs.
    pub(crate) fn measurement_cached(self: &std::sync::Arc<Self>) -> serde_json::Value {
        use std::sync::atomic::Ordering;
        let mut cache = self.measurement_cache.lock().expect("measurement cache");
        let due = cache
            .last_attempt
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(30));
        if due
            && self
                .measurement_refreshing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            cache.last_attempt = Some(std::time::Instant::now());
            let challenge = self.clone();
            tokio::spawn(async move {
                let result = challenge.measurement_stats(None).await;
                let mut cache = challenge
                    .measurement_cache
                    .lock()
                    .expect("measurement cache");
                cache.last_attempt = Some(std::time::Instant::now());
                if result["available"] == true {
                    cache.last_success_ms = Some(now_ms());
                    cache.value = Some(result);
                } else if let Some(previous) = cache.value.as_mut() {
                    previous["stale"] = serde_json::json!(true);
                    previous["refresh_error"] = result["reason"].clone();
                } else {
                    cache.value = Some(result);
                }
                challenge
                    .measurement_refreshing
                    .store(false, Ordering::Release);
            });
        }
        let mut value = cache
            .value
            .clone()
            .unwrap_or_else(|| serde_json::json!({"available":false,"reason":"warming"}));
        value["last_success_ms"] = serde_json::json!(cache.last_success_ms);
        value["refreshing"] =
            serde_json::json!(self.measurement_refreshing.load(Ordering::Acquire));
        value
    }
    pub(super) async fn track_best_effort(
        &self,
        site: &str,
        token: &str,
        event: Event,
        context: Option<&CallContext>,
    ) {
        if self.redis.is_none() {
            return;
        }
        if !matches!(
            tokio::time::timeout(
                Duration::from_millis(150),
                self.track_session(site, token, event, context)
            )
            .await,
            Ok(Ok(true))
        ) {
            self.measurement_errors.fetch_add(1, super::Relaxed);
        }
    }
    pub(crate) async fn measurement_stats(
        &self,
        context: Option<&CallContext>,
    ) -> serde_json::Value {
        use futures_util::{StreamExt, stream};
        let Some(store) = &self.redis else {
            return serde_json::json!({"available": false, "reason": "shared_storage_required"});
        };
        let now = now_ms();
        let from = now - 23 * 3_600_000;
        let mut sites: std::collections::BTreeSet<String> = self
            .site_hosts
            .keys()
            .cloned()
            .chain(self.sites.keys().cloned())
            .collect();
        sites.extend(
            self.site_stats
                .lock()
                .expect("challenge site stats")
                .keys()
                .cloned(),
        );
        // Page issuance waits at most 150 ms for the index write. Exclude the
        // newest second so paginated ranks stay stable while requests arrive.
        let until = now - 1_000;
        let registries = stream::iter(((from / 3_600_000)..=(until / 3_600_000)).map(
            |bucket| async move {
                let registry = format!("{}:measurement-sites:{bucket}", self.prefix);
                let mut cursor = String::new();
                let mut found = Vec::new();
                loop {
                    let page = store
                        .registry_page_for(context, &registry, &cursor)
                        .await
                        .map_err(|_| ())?;
                    let count = page.len();
                    if let Some(last) = page.last() {
                        if *last == cursor {
                            return Err(());
                        }
                        cursor = last.clone();
                    }
                    found.extend(page);
                    if count < 512 {
                        return Ok(found);
                    }
                }
            },
        ))
        .buffer_unordered(16)
        .collect::<Vec<_>>()
        .await;
        for registry in registries {
            let Ok(found) = registry else {
                return serde_json::json!({"available":false,"reason":"registry_unavailable"});
            };
            sites.extend(found);
        }
        let mut tasks = Vec::new();
        for site in sites {
            let site_digest = hex(digest(&SHA256, site.as_bytes()).as_ref());
            for bucket in (from / 3_600_000)..=(until / 3_600_000) {
                tasks.push((
                    site.clone(),
                    format!("{}:measurement-index:{site_digest}:{bucket}", self.prefix),
                ));
            }
        }
        let results = stream::iter(tasks.into_iter().map(|(site, index)| async move {
            let mut cohort = Cohort::default();
            let mut cursor = String::new();
            loop {
                match store
                    .indexed_values_for(context, &index, from, until, &cursor)
                    .await
                {
                    Ok((next, page)) => {
                        let count = page.len();
                        for value in page {
                            let Ok(record) = serde_json::from_str::<StoredSession>(&value) else {
                                return (site, Err("invalid_record"));
                            };
                            if record.site != site {
                                return (site, Err("site_mismatch"));
                            }
                            cohort.observe(&record.session, now);
                        }
                        if count < 512 {
                            break (site, Ok(cohort));
                        }
                        if next.is_empty() || next == cursor {
                            break (site, Err("invalid_cursor"));
                        }
                        cursor = next;
                    }
                    Err(_) => break (site, Err("storage_error")),
                }
            }
        }))
        .buffer_unordered(16)
        .collect::<Vec<_>>()
        .await;
        let mut records = std::collections::BTreeMap::<String, Cohort>::new();
        for (site, result) in results {
            let Ok(cohort) = result else {
                return serde_json::json!({"available": false, "reason": result.unwrap_err()});
            };
            let total = records.entry(site).or_default();
            total.pending += cohort.pending;
            total.verified += cohort.verified;
            total.reported_exit += cohort.reported_exit;
            total.unknown += cohort.unknown;
        }
        let data: std::collections::BTreeMap<_, _> = records
            .into_iter()
            .map(|(site, cohort)| {
                let rate = cohort.reported_exit_rate();
                (
                    site,
                    serde_json::json!({"counts":cohort,"reported_exit_rate":rate}),
                )
            })
            .collect();
        serde_json::json!({"available":true,"from_ms":from,"until_ms":until,"sites":data})
    }
    /// Persist one session without ever storing its challenge token. The caller
    /// must authenticate the token and resolve the site before calling this.
    /// Returns false when the session was not recorded (missing, expired, or
    /// no shared store). Telemetry failures must not change access decisions.
    pub(super) async fn track_session(
        &self,
        site: &str,
        token: &str,
        event: Event,
        context: Option<&CallContext>,
    ) -> Result<bool, ()> {
        let Some(store) = &self.redis else {
            return Ok(false);
        };
        if site.is_empty() || site.len() > 128 || token.is_empty() || token.len() > 2048 {
            return Ok(false);
        }
        let key = format!(
            "{}:measurement:{}",
            self.prefix,
            hex(digest(&SHA256, token.as_bytes()).as_ref())
        );
        for _ in 0..CAS_ATTEMPTS {
            let previous = store.get_for(context, &key).await.map_err(|_| ())?;
            let mut record: StoredSession = match previous.as_deref() {
                Some(value) => serde_json::from_str(value).map_err(|_| ())?,
                None => match event {
                    Event::Created {
                        issued_ms,
                        deadline_ms,
                    } => {
                        let Some(session) = Session::new(issued_ms, deadline_ms) else {
                            return Ok(false);
                        };
                        StoredSession {
                            site: site.to_owned(),
                            session,
                        }
                    }
                    _ => return Ok(false),
                },
            };
            if record.site != site {
                return Ok(false);
            }
            match event {
                Event::Created {
                    issued_ms,
                    deadline_ms,
                } => {
                    if record.session.issued_ms != issued_ms
                        || record.session.deadline_ms != deadline_ms
                    {
                        return Ok(false);
                    }
                }
                Event::Exit => record.session.report_exit(),
                Event::Verified => record.session.verify(),
            }
            let remaining = record
                .session
                .issued_ms
                .saturating_add(RETENTION_MS)
                .saturating_sub(now_ms());
            if !(1..=RETENTION_MS).contains(&remaining) {
                return Ok(false);
            }
            let value = serde_json::to_string(&record).map_err(|_| ())?;
            if previous.is_none() {
                let site_digest = hex(digest(&SHA256, site.as_bytes()).as_ref());
                let bucket = record.session.issued_ms / 3_600_000;
                let index = format!("{}:measurement-index:{site_digest}:{bucket}", self.prefix);
                let registry = format!("{}:measurement-sites:{bucket}", self.prefix);
                if store
                    .indexed_create_for(
                        context,
                        &key,
                        &index,
                        &value,
                        record.session.issued_ms,
                        Duration::from_millis(remaining as u64),
                        &registry,
                        site,
                    )
                    .await
                    .map_err(|_| ())?
                {
                    return Ok(true);
                }
                continue;
            }
            if store
                .compare_and_swap_for(
                    context,
                    &key,
                    previous.as_deref(),
                    &value,
                    Duration::from_millis(remaining as u64),
                )
                .await
                .map_err(|_| ())?
            {
                return Ok(true);
            }
        }
        Err(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Pending,
    ReportedExit,
    Verified,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Session {
    pub issued_ms: i64,
    pub deadline_ms: i64,
    reported_exit: bool,
    verified: bool,
}

impl Session {
    pub fn new(issued_ms: i64, deadline_ms: i64) -> Option<Self> {
        (deadline_ms > issued_ms).then_some(Self {
            issued_ms,
            deadline_ms,
            reported_exit: false,
            verified: false,
        })
    }

    /// Idempotent. An exit can be reported more than once or arrive before success.
    pub fn report_exit(&mut self) {
        self.reported_exit = true;
    }

    /// Only invoke after the server has accepted the proof and issued clearance.
    pub fn verify(&mut self) {
        self.verified = true;
    }

    /// Do not finalize exits until the observation window has ended: a later
    /// success overrides them, including if events arrive out of order.
    pub fn outcome(&self, now_ms: i64) -> Outcome {
        if self.verified {
            Outcome::Verified
        } else if now_ms < self.deadline_ms {
            Outcome::Pending
        } else if self.reported_exit {
            Outcome::ReportedExit
        } else {
            Outcome::Unknown
        }
    }
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Cohort {
    pub pending: u64,
    pub verified: u64,
    pub reported_exit: u64,
    pub unknown: u64,
}

impl Cohort {
    fn observe(&mut self, session: &Session, now_ms: i64) {
        if now_ms < session.deadline_ms {
            self.pending += 1;
            return;
        }
        match session.outcome(now_ms) {
            Outcome::Pending => self.pending += 1,
            Outcome::Verified => self.verified += 1,
            Outcome::ReportedExit => self.reported_exit += 1,
            Outcome::Unknown => self.unknown += 1,
        }
    }
    #[cfg(test)]
    pub fn from_sessions<'a>(sessions: impl IntoIterator<Item = &'a Session>, now_ms: i64) -> Self {
        let mut counts = Self::default();
        for session in sessions {
            // A completed cohort includes only sessions whose observation
            // window has closed, even when verification happened early.
            counts.observe(session, now_ms);
        }
        counts
    }

    pub fn reported_exit_rate(&self) -> Option<f64> {
        let observed = self.verified + self.reported_exit;
        (observed > 0).then(|| self.reported_exit as f64 / observed as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cached_measurement_survives_slow_and_failed_refresh() {
        use std::sync::atomic::Ordering;
        let config: super::super::Config =
            serde_yaml::from_str("{enabled: true, allow_local_replay_storage: true}").unwrap();
        let challenge = Challenge::build(
            &config,
            &[],
            "test-secret-with-at-least-32-characters",
            None,
        )
        .unwrap();
        {
            let mut cache = challenge.measurement_cache.lock().unwrap();
            cache.value =
                Some(serde_json::json!({"available": true, "sites": {"shop": {"count": 7}}}));
            cache.last_attempt = Some(std::time::Instant::now());
            cache.last_success_ms = Some(now_ms());
        }
        challenge
            .measurement_refreshing
            .store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(4100)).await;
        let before = std::time::Instant::now();
        let during = challenge.measurement_cached();
        assert!(before.elapsed() < Duration::from_millis(250));
        assert_eq!(during["available"], true);
        assert_eq!(during["sites"]["shop"]["count"], 7);
        assert_eq!(during["refreshing"], true);
        challenge
            .measurement_refreshing
            .store(false, Ordering::Release);
        challenge.measurement_cache.lock().unwrap().last_attempt = None;
        challenge.measurement_cached();
        let after = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snapshot = challenge.measurement_cached();
                if snapshot["refreshing"] == false {
                    break snapshot;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(after["available"], true);
        assert_eq!(after["stale"], true);
        assert_eq!(after["sites"]["shop"]["count"], 7);
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn shared_session_survives_exit_and_success_race() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let namespace = format!("session-test:{}:{stamp}:", std::process::id());
        let store_a =
            super::super::redis_state::Store::new(&endpoint, &namespace, Duration::from_secs(2))
                .unwrap();
        let store_b =
            super::super::redis_state::Store::new(&endpoint, &namespace, Duration::from_secs(2))
                .unwrap();
        let config: super::super::Config =
            serde_yaml::from_str("{enabled: true, allow_local_replay_storage: true}").unwrap();
        let secret = format!("session-test-secret-{stamp}-long-enough");
        let a = Challenge::build(
            &config,
            &[],
            &secret,
            Some(super::super::Storage::Direct(store_a)),
        )
        .unwrap();
        let b = Challenge::build(
            &config,
            &[],
            &secret,
            Some(super::super::Storage::Direct(store_b)),
        )
        .unwrap();
        let now = now_ms();
        let token = "opaque-test-token";
        assert!(
            a.track_session(
                "shop",
                token,
                Event::Created {
                    issued_ms: now - 400_000,
                    deadline_ms: now - 1
                },
                None
            )
            .await
            .unwrap()
        );
        let (exit, success) = tokio::join!(
            a.track_session("shop", token, Event::Exit, None),
            b.track_session("shop", token, Event::Verified, None)
        );
        assert!(exit.unwrap());
        assert!(success.unwrap());
        for n in 0..520 {
            assert!(
                a.track_session(
                    "shop",
                    &format!("other-token-{n}"),
                    Event::Created {
                        issued_ms: now - 400_000,
                        deadline_ms: now - 1
                    },
                    None
                )
                .await
                .unwrap()
            );
        }
        // All sites are recorded by a different replica; the reader has no
        // process-local entries or configured site list for them.
        for n in 0..270 {
            assert!(
                a.track_session(
                    &format!("site-{n:03}"),
                    &format!("site-token-{n}"),
                    Event::Created {
                        issued_ms: now - 400_000,
                        deadline_ms: now - 1
                    },
                    None
                )
                .await
                .unwrap()
            );
        }
        let result = tokio::time::timeout(Duration::from_secs(60), b.measurement_stats(None))
            .await
            .unwrap();
        assert_eq!(result["available"], true);
        assert!(result["sites"].as_object().unwrap().len() >= 271);
        assert_eq!(result["sites"]["site-269"]["counts"]["unknown"], 1);
        assert_eq!(result["sites"]["shop"]["counts"]["verified"], 1);
        assert_eq!(result["sites"]["shop"]["counts"]["reported_exit"], 0);
        assert_eq!(result["sites"]["shop"]["counts"]["unknown"], 520);
        let start = std::time::Instant::now();
        let cached = b.measurement_cached();
        assert!(start.elapsed() < Duration::from_millis(250));
        assert_eq!(cached["refreshing"], true);
        let cached = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let value = b.measurement_cached();
                if value["refreshing"] == false {
                    break value;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(cached["available"], true);
        assert_eq!(cached["sites"]["site-269"]["counts"]["unknown"], 1);

        let headers = super::super::HeaderMap::new();
        let ip = "127.0.0.1".parse().unwrap();
        let scope =
            super::super::Scope::new("shop", "https", "example.test", &headers, ip, "127.0.0.1");
        let issued = now_ms();
        let signed = a.sign(&format!(
            "challenge2|{issued}|127.0.0.1|15|pow|target|{}",
            scope.fingerprint
        ));
        assert!(
            a.track_session(
                "shop",
                &signed,
                Event::Created {
                    issued_ms: issued,
                    deadline_ms: issued + 360_000
                },
                None
            )
            .await
            .unwrap()
        );
        let request = axum::http::Request::builder()
            .method("POST")
            .header("x-waf-measurement", "exit")
            .body(axum::body::Body::from(
                serde_json::json!({"token": signed}).to_string(),
            ))
            .unwrap();
        let response = b.verify(&scope, request, None, &b.decision("shop")).await;
        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
        let key = format!(
            "{}:measurement:{}",
            b.prefix,
            hex(digest(&SHA256, signed.as_bytes()).as_ref())
        );
        let value = b
            .redis
            .as_ref()
            .unwrap()
            .get_for(None, &key)
            .await
            .unwrap()
            .unwrap();
        let record: StoredSession = serde_json::from_str(&value).unwrap();
        assert!(record.session.reported_exit);
    }

    #[tokio::test]
    async fn no_shared_store_does_not_claim_measurement() {
        let config: super::super::Config =
            serde_yaml::from_str("{enabled: true, allow_local_replay_storage: true}").unwrap();
        let challenge = Challenge::build(
            &config,
            &[],
            "test-secret-with-at-least-32-characters",
            None,
        )
        .unwrap();
        let now = now_ms();
        assert!(
            !challenge
                .track_session(
                    "shop",
                    "token",
                    Event::Created {
                        issued_ms: now,
                        deadline_ms: now + 300_000
                    },
                    None
                )
                .await
                .unwrap()
        );
    }

    #[test]
    fn exit_is_provisional_and_success_wins_in_either_order() {
        let mut first = Session::new(100, 200).unwrap();
        first.report_exit();
        first.report_exit();
        assert_eq!(first.outcome(199), Outcome::Pending);
        assert_eq!(first.outcome(200), Outcome::ReportedExit);
        first.verify();
        first.verify();
        assert_eq!(first.outcome(201), Outcome::Verified);

        let mut second = Session::new(100, 200).unwrap();
        second.verify();
        second.report_exit();
        assert_eq!(second.outcome(201), Outcome::Verified);
    }

    #[test]
    fn missing_exit_is_unknown_only_after_deadline() {
        let session = Session::new(100, 200).unwrap();
        assert_eq!(session.outcome(199), Outcome::Pending);
        assert_eq!(session.outcome(200), Outcome::Unknown);
        assert!(Session::new(100, 100).is_none());
        let serialized = serde_json::to_string(&session).unwrap();
        let restored: Session = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.outcome(200), Outcome::Unknown);
    }

    #[test]
    fn rate_excludes_pending_and_unknown_sessions() {
        let mut verified = Session::new(0, 100).unwrap();
        verified.verify();
        let mut exited = Session::new(0, 100).unwrap();
        exited.report_exit();
        let unknown = Session::new(0, 100).unwrap();
        let pending = Session::new(0, 300).unwrap();
        let early = Cohort::from_sessions([&verified, &exited], 50);
        assert_eq!(early.pending, 2);
        assert_eq!(early.reported_exit_rate(), None);
        let cohort = Cohort::from_sessions([&verified, &exited, &unknown, &pending], 200);
        assert_eq!(
            cohort,
            Cohort {
                pending: 1,
                verified: 1,
                reported_exit: 1,
                unknown: 1
            }
        );
        assert_eq!(cohort.reported_exit_rate(), Some(0.5));
        assert_eq!(Cohort::default().reported_exit_rate(), None);
    }
}
