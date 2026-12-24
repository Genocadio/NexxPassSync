use std::sync::{
    atomic::{AtomicI64, AtomicU64},
    Arc,
};

use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::sync::broadcast;

use crate::{config::Config, rate_limit::RateLimiter, replay::ReplayFilter};

#[derive(Debug)]
pub struct Metrics {
    pub start_time: std::time::Instant,
    pub total_requests: AtomicU64,
    pub error_requests: AtomicU64,
    pub active_sse_connections: AtomicI64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            start_time: std::time::Instant::now(),
            total_requests: AtomicU64::new(0),
            error_requests: AtomicU64::new(0),
            active_sse_connections: AtomicI64::new(0),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SyncNotification {
    pub account_id: Vec<u8>,
    pub seq: Option<i64>,
    pub revoked_device_id: Option<uuid::Uuid>,
    pub revoked_reason: Option<String>,
    pub revocation_proof: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub database: PgPool,
    pub token_hmac_key: [u8; 32],
    pub deployment_epoch: u64,
    pub rate_limiter: RateLimiter,
    pub stream_counter: crate::rate_limit::StreamCounter,
    pub replay_filter: Arc<ReplayFilter>,
    pub sync_notifier: broadcast::Sender<SyncNotification>,
    pub metrics: Arc<Metrics>,
}

impl AppState {
    pub async fn connect(config: &Config) -> Result<Self, sqlx::Error> {
        let database = PgPoolOptions::new()
            .max_connections(config.database_max_connections)
            .min_connections(std::cmp::min(2, config.database_max_connections))
            .acquire_timeout(std::time::Duration::from_secs(5))
            .idle_timeout(std::time::Duration::from_secs(600))
            .max_lifetime(std::time::Duration::from_secs(1800))
            .after_connect(|conn, _meta| {
                Box::pin(async move {
                    sqlx::query("SET statement_timeout = '10s'")
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect(&config.database_url)
            .await?;
        let (sync_notifier, _) = broadcast::channel(2048);
        Ok(Self {
            database,
            token_hmac_key: config.token_hmac_key,
            deployment_epoch: config.deployment_epoch,
            rate_limiter: RateLimiter::new(),
            stream_counter: crate::rate_limit::StreamCounter::default(),
            replay_filter: Arc::new(ReplayFilter::new()),
            sync_notifier,
            metrics: Arc::new(Metrics::default()),
        })
    }

    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError> {
        sqlx::migrate!("./migrations").run(&self.database).await?;
        self.backfill_checkpoint_digests().await?;
        Ok(())
    }

    /// P0-7: give every pre-existing account a correct `(seq, digest)` baseline
    /// before digest verification is enforced. Idempotent: only accounts with a
    /// NULL digest are backfilled.
    async fn backfill_checkpoint_digests(&self) -> Result<(), sqlx::Error> {
        use sqlx::Row;
        let accounts =
            sqlx::query("SELECT account_id FROM accounts WHERE checkpoint_digest IS NULL")
                .fetch_all(&self.database)
                .await?;
        for row in accounts {
            let account_id: Vec<u8> = row.try_get("account_id")?;
            let items = sqlx::query(
                "SELECT item_id, version FROM items \
                 WHERE account_id = $1 AND deleted = FALSE",
            )
            .bind(&account_id)
            .fetch_all(&self.database)
            .await?;
            let mut accumulator = crate::digest::zero_digest();
            for item in items {
                let item_id: uuid::Uuid = item.try_get("item_id")?;
                let version: i64 = item.try_get("version")?;
                crate::digest::digest_add(
                    &mut accumulator,
                    &crate::digest::item_term(&item_id, version),
                );
            }
            sqlx::query(
                "UPDATE accounts SET checkpoint_digest = $2 \
                 WHERE account_id = $1 AND checkpoint_digest IS NULL",
            )
            .bind(&account_id)
            .bind(accumulator.to_vec())
            .execute(&self.database)
            .await?;
        }
        Ok(())
    }
}
