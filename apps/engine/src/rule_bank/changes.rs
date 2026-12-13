//! Review and activate validated local sources or a retained snapshot.
use super::*;
use crate::rules::Pattern;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub digest: String,
    pub source: bool,
    pub base_digest: String,
    pub base_version: i64,
}

pub enum Failure {
    Conflict,
    Invalid,
    Unavailable,
}

fn version(snapshot: &RuleSnapshot, persistent: bool) -> i64 {
    if persistent {
        snapshot.persistent_version
    } else {
        snapshot.version as i64
    }
}

fn index(rules: &RuleSet) -> BTreeMap<String, (&'static str, usize, Pattern)> {
    let patterns = rules.patterns();
    let mut result = BTreeMap::new();
    for (kind, patterns) in [
        ("request", patterns.requests),
        ("response", patterns.responses),
        ("user_agent", patterns.user_agents),
    ] {
        for (order, pattern) in patterns.into_iter().flatten().enumerate() {
            result.insert(pattern.name().to_owned(), (kind, order, pattern));
        }
    }
    result
}

fn compare(active: &RuleSnapshot, candidate: &RuleSnapshot) -> Vec<Value> {
    let mut changes = Vec::new();
    let sites = active
        .sites
        .keys()
        .chain(candidate.sites.keys())
        .collect::<BTreeSet<_>>();
    for site in std::iter::once(None).chain(sites.into_iter().map(Some)) {
        let rules = |snapshot: &RuleSnapshot| {
            index(match site {
                Some(name) => snapshot.for_site(name),
                None => &snapshot.core,
            })
        };
        let before = rules(active);
        let after = rules(candidate);
        for name in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            let change = match (before.get(name), after.get(name)) {
                (None, Some(_)) => "added",
                (Some(_), None) => "removed",
                (Some((kind, _, a)), Some((other, _, b))) if kind != other || a != b => "changed",
                (Some((_, a, _)), Some((_, b, _))) if a != b => "moved",
                _ => continue,
            };
            changes.push(json!({"site": site, "name": name, "change": change}));
        }
    }
    changes
}

impl RuleBank {
    pub async fn versions(self: &Arc<Self>, database: Option<&Database>) -> Result<Value, Failure> {
        let bank = self.clone();
        let source_digest = tokio::task::spawn_blocking(move || {
            RuleSources::read(bank.core.as_deref(), &bank.overlays).map(|source| source.digest)
        })
        .await
        .map_err(|_| Failure::Unavailable)?
        .ok();
        let active = self.snapshot();
        let history: Vec<String> = match database {
            Some(db) => db
                .previous_rule_digests()
                .await
                .map_err(|_| Failure::Unavailable)?,
            None => self
                .history
                .lock()
                .expect("rule history lock poisoned")
                .iter()
                .rev()
                .map(|snapshot| snapshot.digest.clone())
                .collect(),
        };
        Ok(json!({
            "digest": active.digest, "version": version(&active, database.is_some()),
            "source_digest": source_digest,
            "persistent": database.is_some(), "history": history,
        }))
    }

    async fn candidate(
        self: &Arc<Self>,
        database: Option<&Database>,
        selection: &Selection,
    ) -> Result<RuleSnapshot, Failure> {
        let bank = self.clone();
        let digest = selection.digest.clone();
        let candidate = if selection.source {
            tokio::task::spawn_blocking(move || {
                RuleSources::read(bank.core.as_deref(), &bank.overlays)?
                    .compile(bank.core.as_deref(), &bank.overlays)
            })
            .await
            .map_err(|_| Failure::Unavailable)?
            .map_err(|_| Failure::Invalid)?
        } else if let Some(db) = database {
            let stored = db.rule_snapshot(&digest).await.map_err(|err| match err {
                sqlx::Error::RowNotFound => Failure::Conflict,
                _ => Failure::Unavailable,
            })?;
            tokio::task::spawn_blocking(move || bank.compile_stored(stored, digest))
                .await
                .map_err(|_| Failure::Unavailable)?
                .map_err(|_| Failure::Invalid)?
        } else {
            self.history
                .lock()
                .expect("rule history lock poisoned")
                .iter()
                .find(|item| item.digest == digest)
                .map(|item| (**item).clone())
                .ok_or(Failure::Conflict)?
        };
        if candidate.digest != selection.digest {
            return Err(Failure::Conflict);
        }
        self.validate_candidate(&candidate)
            .map_err(|_| Failure::Invalid)?;
        Ok(candidate)
    }

    pub async fn change(
        self: &Arc<Self>,
        database: Option<&Database>,
        selection: Selection,
        activate: bool,
    ) -> Result<Value, Failure> {
        let _guard = self.update.lock().await;
        let active = self.snapshot();
        if selection.base_version <= 0
            || version(&active, database.is_some()) != selection.base_version
            || active.digest != selection.base_digest
            || active.digest == selection.digest
        {
            return Err(Failure::Conflict);
        }
        let candidate = self.candidate(database, &selection).await?;
        if !activate {
            let changes = tokio::task::spawn_blocking(move || compare(&active, &candidate))
                .await
                .map_err(|_| Failure::Unavailable)?;
            return Ok(json!({"changes": changes}));
        }
        let next = if let Some(db) = database {
            // Commit against the version the operator reviewed. All replicas,
            // including this one, install the winner on the next sync tick.
            db.activate_rules(
                &candidate.digest,
                &candidate.stored(),
                selection.base_version,
            )
            .await
            .map_err(|_| Failure::Unavailable)?
            .ok_or(Failure::Conflict)?
        } else {
            self.install(candidate);
            self.snapshot().version as i64
        };
        if selection.source {
            *self
                .source_digest
                .write()
                .expect("rule source lock poisoned") = selection.digest.clone();
        }
        tracing::info!(version = next, digest = %selection.digest, source = selection.source, "WAF rules activated");
        Ok(json!({"digest": selection.digest, "version": next}))
    }
}
