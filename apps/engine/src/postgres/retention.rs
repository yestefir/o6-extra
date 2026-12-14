use super::*;

#[derive(Default)]
pub(super) struct Retention {
    names: Vec<String>,
    days: Vec<i32>,
}

impl Retention {
    pub(super) fn from_sites(sites: &[config::Site]) -> Self {
        let (names, days) = sites
            .iter()
            .filter_map(|site| {
                site.event_retention_days
                    .map(|days| (site.name.clone(), days))
            })
            .unzip();
        Self { names, days }
    }

    pub(super) async fn purge_events(
        &self,
        connection: &mut PgConnection,
        default_days: i32,
    ) -> Result<(), sqlx::Error> {
        // Keep both deletes in the same transaction, including aggregate triggers.
        sqlx::query(
            "DELETE FROM waf_events WHERE ts < now() - make_interval(days => $1)
             AND (site IS NULL OR site <> ALL($2::text[]))",
        )
        .bind(default_days)
        .bind(&self.names)
        .execute(&mut *connection)
        .await?;
        if !self.names.is_empty() {
            sqlx::query(
                "DELETE FROM waf_events e USING unnest($1::text[], $2::int[]) AS policy(site, days)
                 WHERE e.site = policy.site AND e.ts < now() - make_interval(days => policy.days)",
            )
            .bind(&self.names)
            .bind(&self.days)
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    }
}

impl Database {
    pub fn configure_retention(&self, sites: &[config::Site]) {
        self.retention.store(Arc::new(Retention::from_sites(sites)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires a PostgreSQL endpoint in WAF_TEST_POSTGRES_URL"]
    async fn separate_expiry_including_null_sites_and_restored_defaults() {
        let url = std::env::var("WAF_TEST_POSTGRES_URL").unwrap();
        let mut db = PgConnection::connect(&url).await.unwrap();
        let mut tx = db.begin().await.unwrap();
        sqlx::raw_sql(
            "CREATE TEMP TABLE waf_events (site text, ts timestamptz) ON COMMIT DROP;
             INSERT INTO waf_events VALUES
                ('short', now() - interval '2 days'), ('short', now() - interval '1 day'),
                ('long', now() - interval '21 days'), ('long', now() - interval '19 days'),
                ('shared', now() - interval '11 days'), ('shared', now() - interval '9 days'),
                (NULL, now() - interval '11 days');",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        let policies = Retention {
            names: vec!["short".into(), "long".into()],
            days: vec![1, 20],
        };
        let query = "SELECT coalesce(site, '-') FROM waf_events ORDER BY site";
        policies.purge_events(&mut tx, 10).await.unwrap();
        let rows: Vec<String> = sqlx::query_scalar(query).fetch_all(&mut *tx).await.unwrap();
        assert_eq!(rows, ["long", "shared", "short"]);
        Retention::default()
            .purge_events(&mut tx, 10)
            .await
            .unwrap();
        let rows: Vec<String> = sqlx::query_scalar(query).fetch_all(&mut *tx).await.unwrap();
        assert_eq!(rows, ["shared", "short"]);
        tx.rollback().await.unwrap();
    }
}
