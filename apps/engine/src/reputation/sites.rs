use super::*;
use crate::{config::Site, postgres::MAX_ACTIVE_IP_BANS};

#[derive(Default)]
pub(super) struct Policies {
    pub(super) shared: Vec<String>,
    pub(super) isolated: HashMap<String, Reputation>,
}

type SiteCandidate = (String, String, i64, i64, Vec<String>);
type BanRow = (
    String,
    String,
    String,
    OffsetDateTime,
    Option<OffsetDateTime>,
);

impl Store {
    // Serialize a publication with scans using the previous set of sites.
    pub async fn configure_sites(&self, sites: &[Site]) {
        let _write = self.writes.lock().await;
        let mut policies = Policies::default();
        for site in sites {
            match &site.reputation {
                None => policies.shared.push(site.name.clone()),
                Some(settings) if settings.enabled != Some(false) => {
                    policies
                        .isolated
                        .insert(site.name.clone(), settings.effective(&self.policy));
                }
                Some(_) => {}
            }
        }
        self.sites.store(Arc::new(policies));
    }

    pub fn has_site(&self, site: &str) -> bool {
        self.sites.load().isolated.contains_key(site)
    }

    pub async fn is_banned_for(&self, site: &Site, ip: IpAddr) -> bool {
        let Some(settings) = &site.reputation else {
            return self.is_banned(ip).await;
        };
        if settings.enabled == Some(false) {
            return false;
        }
        let Ok(pool) = self.database.migrated_pool() else {
            return true;
        };
        self.site_checks
            .get_with((site.name.clone(), ip), async {
                let check = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM waf_site_ip_bans
                 WHERE site = $1 AND ip = $2 AND (expires_at IS NULL OR expires_at > now()))",
                )
                .bind(&site.name)
                .bind(ip.to_string())
                .fetch_one(pool);
                !matches!(timeout(BAN_CHECK_TIMEOUT, check).await, Ok(Ok(false)))
            })
            .await
    }

    pub async fn site_bans(&self, site: &str) -> Result<Vec<Ban>, sqlx::Error> {
        let rows = bounded(
            sqlx::query_as::<_, BanRow>(
                "SELECT ip, reason, source, created_at, expires_at FROM waf_site_ip_bans
             WHERE site = $1 AND (expires_at IS NULL OR expires_at > now())
             ORDER BY created_at DESC",
            )
            .bind(site)
            .fetch_all(self.database.migrated_pool()?),
        )
        .await?;
        Ok(rows
            .into_iter()
            .map(|(ip, reason, source, created_at, expires_at)| Ban {
                ip,
                reason,
                source,
                created_at,
                expires_at,
            })
            .collect())
    }

    pub async fn remove_site_ban(&self, site: &str, ip: IpAddr) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        bounded(
            sqlx::query("DELETE FROM waf_site_ip_bans WHERE site = $1 AND ip = $2")
                .bind(site)
                .bind(ip.to_string())
                .execute(self.database.migrated_pool()?),
        )
        .await?;
        self.site_checks.invalidate(&(site.to_owned(), ip)).await;
        Ok(())
    }

    pub async fn add_site_ban(
        &self,
        site: &str,
        ip: IpAddr,
        reason: &str,
        hours: i32,
    ) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        let inserted = self
            .write_site_bans(
                &[(site.to_owned(), ip.to_string(), reason.to_owned(), hours)],
                "manual",
            )
            .await?;
        if inserted.is_empty() {
            return Err(sqlx::Error::Protocol(
                "active IP ban capacity reached".into(),
            ));
        }
        self.site_checks.invalidate(&(site.to_owned(), ip)).await;
        Ok(())
    }

    // Lock the count and batch together across replicas. A concurrent manual ban
    // takes precedence over a candidate collected by an earlier scan.
    async fn write_site_bans(
        &self,
        rows: &[(String, String, String, i32)],
        source: &str,
    ) -> Result<Vec<(String, String, String)>, sqlx::Error> {
        let pool = self.database.migrated_pool()?;
        bounded(async {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(0x5741465342414Ei64).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM waf_site_ip_bans WHERE (site, ip) IN (
                SELECT site, ip FROM waf_site_ip_bans WHERE expires_at <= now()
                ORDER BY expires_at LIMIT 1000
            )").execute(&mut *tx).await?;
            let inserted = sqlx::query_as(
                "WITH candidates AS (
                    SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::int[])
                    AS c(site, ip, reason, hours)
                 ), active AS (
                    SELECT site, ip FROM waf_site_ip_bans WHERE expires_at IS NULL OR expires_at > now()
                 ), available AS (
                    SELECT c.* FROM candidates c WHERE NOT EXISTS (
                        SELECT 1 FROM active a WHERE a.site = c.site AND a.ip = c.ip
                    ) LIMIT greatest(0, $5::bigint - (SELECT count(*) FROM active))
                 )
                 INSERT INTO waf_site_ip_bans (site, ip, reason, source, expires_at)
                 SELECT site, ip, reason, $6,
                    CASE WHEN hours <> 0 THEN now() + make_interval(hours => hours) END
                 FROM (
                    SELECT * FROM available UNION ALL
                    SELECT c.* FROM candidates c JOIN active USING (site, ip) WHERE $6 = 'manual'
                 ) selected
                 ON CONFLICT (site, ip) DO UPDATE SET reason = EXCLUDED.reason,
                    source = EXCLUDED.source, expires_at = EXCLUDED.expires_at, created_at = now()
                 RETURNING site, ip, reason"
            )
            .bind(rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>())
            .bind(rows.iter().map(|r| r.1.as_str()).collect::<Vec<_>>())
            .bind(rows.iter().map(|r| r.2.as_str()).collect::<Vec<_>>())
            .bind(rows.iter().map(|r| r.3).collect::<Vec<_>>())
            .bind(MAX_ACTIVE_IP_BANS).bind(source)
            .fetch_all(&mut *tx).await?;
            tx.commit().await?;
            Ok(inserted)
        }).await
    }

    pub(super) async fn scan_sites(
        &self,
        events: &events::Store,
        policies: &Policies,
    ) -> Result<(), sqlx::Error> {
        let mut names = Vec::new();
        let mut windows = Vec::new();
        let mut thresholds = Vec::new();
        for (site, policy) in &policies.isolated {
            if policy.auto_ban {
                names.push(site.as_str());
                windows.push(policy.window_hours);
                thresholds.push(policy.threshold);
            }
        }
        let Some(longest) = windows.iter().max() else {
            return Ok(());
        };
        let candidates = bounded(sqlx::query_as::<_, SiteCandidate>(
            "SELECT e.site, e.ip, count(*), count(DISTINCT NULLIF(e.rule, '')),
                    array_agg(DISTINCT e.category)
             FROM waf_events e
             JOIN unnest($1::text[], $2::int[], $3::bigint[]) p(site, hours, threshold) ON e.site = p.site
             WHERE e.ts > now() - make_interval(hours => $4)
               AND e.ts > now() - make_interval(hours => p.hours)
               AND e.action = 'blocked' AND e.ip <> ''
               AND e.category NOT IN ('reputation', 'limit', 'rate_limit', 'data_leak',
                   'path_shield', 'reader_shield', 'bad_user_agent', 'reconnaissance')
               AND NOT EXISTS (
                   SELECT 1 FROM waf_site_ip_bans b WHERE b.site = e.site AND b.ip = e.ip
                     AND (b.expires_at IS NULL OR b.expires_at > now())
               )
             GROUP BY e.site, e.ip, p.threshold
             HAVING count(*) >= p.threshold AND count(DISTINCT NULLIF(e.rule, '')) >= 2
             ORDER BY count(*) DESC LIMIT 500"
        ).bind(names).bind(&windows).bind(thresholds).bind(longest)
          .fetch_all(self.database.migrated_pool()?)).await?;
        let mut rows = Vec::new();
        for (site, address, count, rules, categories) in candidates {
            if let Ok(ip) = address.parse::<IpAddr>() {
                let hours = policies.isolated[&site].ban_hours;
                rows.push((
                    site,
                    ip.to_canonical().to_string(),
                    automatic_reason(count, rules, &categories),
                    hours,
                ));
            }
        }
        if !rows.is_empty() {
            for (site, address, reason) in self.write_site_bans(&rows, "auto").await? {
                if let Ok(ip) = address.parse() {
                    self.site_checks.invalidate(&(site.clone(), ip)).await;
                    events.record_auto_ban(&site, ip, &reason);
                }
            }
        }
        Ok(())
    }
}
