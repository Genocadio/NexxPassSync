use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::error::AppError;

const PRUNE_THRESHOLD: usize = 10_000;
const MAX_TRACKED_KEYS: usize = 50_000;
const MIN_PRUNE_INTERVAL: Duration = Duration::from_secs(30);

struct RateLimiterInner {
    entries: HashMap<String, Vec<Instant>>,
    last_pruned: Instant,
}

#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<RateLimiterInner>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RateLimiterInner {
                entries: HashMap::new(),
                last_pruned: Instant::now(),
            })),
        }
    }

    /// Checks if a request for `key` is allowed given `max_requests` within `window`.
    /// If allowed, records the request and returns Ok(()).
    /// If exceeded, returns Err(AppError::RateLimited { retry_after_s }).
    pub fn check_rate_limit(
        &self,
        key: &str,
        max_requests: usize,
        window: Duration,
    ) -> Result<(), AppError> {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Periodically prune expired entries at most once per MIN_PRUNE_INTERVAL
        if guard.entries.len() > PRUNE_THRESHOLD
            && now.duration_since(guard.last_pruned) >= MIN_PRUNE_INTERVAL
        {
            guard.entries.retain(|_, v| {
                v.retain(|t| now.duration_since(*t) < window);
                !v.is_empty()
            });
            guard.last_pruned = now;
        }

        // Hard memory cap against random-key floods
        if !guard.entries.contains_key(key) && guard.entries.len() >= MAX_TRACKED_KEYS {
            return Err(AppError::RateLimited { retry_after_s: 30 });
        }

        let timestamps = guard.entries.entry(key.to_string()).or_default();
        timestamps.retain(|t| now.duration_since(*t) < window);

        if timestamps.len() >= max_requests {
            let earliest = timestamps[0];
            let elapsed = now.duration_since(earliest);
            let remaining = window.saturating_sub(elapsed).as_secs() + 1;
            return Err(AppError::RateLimited {
                retry_after_s: remaining as u32,
            });
        }

        timestamps.push(now);
        Ok(())
    }
}

/// Per-device request budgets for the signed API (requests per minute).
///
/// Generous for real clients (a full first sync pages through `pull` and
/// `items`, attachment-heavy vaults fetch many blobs), tight enough that a
/// buggy client in a loop or a stolen device key cannot hammer the
/// database. Each device also shares an account-wide ceiling, so many
/// devices of one account cannot multiply it without bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteBudget {
    pub bucket: &'static str,
    pub per_minute: usize,
}

pub const ACCOUNT_PER_MINUTE: usize = 3_000;

/// The budget a signed request falls under, from its method and path
/// (relative to `/v1`).
pub fn budget_for(method: &axum::http::Method, path: &str) -> RouteBudget {
    let p = path.strip_prefix("/v1").unwrap_or(path);
    let b = |bucket, per_minute| RouteBudget { bucket, per_minute };
    if p == "/sync/events" {
        // Connection attempts; how many may stay open is capped separately.
        return b("events", 20);
    }
    if p == "/sync/batch" {
        return b("batch", 240);
    }
    if p == "/sync/pull" || p == "/sync/ack" {
        return b("pull", 600);
    }
    if p.starts_with("/sync/items/") {
        return b("items", 1_200);
    }
    if p.starts_with("/sync/attachments/") {
        if p.ends_with("/reconcile") {
            return b("attach-reconcile", 240);
        }
        return if method == axum::http::Method::PUT {
            b("attach-put", 300)
        } else {
            b("attach-get", 1_200)
        };
    }
    if p.starts_with("/rotation/") {
        // A rotation rewrites the vault in pages.
        return b("rotation", 1_200);
    }
    b("account", 120)
}

/// Caps how many live event streams one device holds open: a client bug
/// that reconnects without closing would otherwise pile up connections.
#[derive(Clone, Default)]
pub struct StreamCounter {
    open: Arc<Mutex<HashMap<uuid::Uuid, usize>>>,
}

pub const MAX_STREAMS_PER_DEVICE: usize = 3;

/// Held for the life of one stream; releases its slot when dropped.
pub struct StreamSlot {
    open: Arc<Mutex<HashMap<uuid::Uuid, usize>>>,
    device: uuid::Uuid,
}

impl StreamCounter {
    pub fn acquire(&self, device: uuid::Uuid) -> Result<StreamSlot, AppError> {
        let mut guard = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let n = guard.entry(device).or_insert(0);
        if *n >= MAX_STREAMS_PER_DEVICE {
            return Err(AppError::RateLimited { retry_after_s: 30 });
        }
        *n += 1;
        Ok(StreamSlot {
            open: self.open.clone(),
            device,
        })
    }

    #[cfg(test)]
    pub fn open_for(&self, device: uuid::Uuid) -> usize {
        let guard = self.open.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&device).copied().unwrap_or(0)
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut guard = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = guard.get_mut(&self.device) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                guard.remove(&self.device);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_cover_the_hot_sync_routes() {
        use axum::http::Method;
        assert_eq!(budget_for(&Method::POST, "/v1/sync/batch").bucket, "batch");
        assert_eq!(budget_for(&Method::POST, "/v1/sync/pull").bucket, "pull");
        assert_eq!(budget_for(&Method::POST, "/v1/sync/ack").bucket, "pull");
        assert_eq!(budget_for(&Method::GET, "/v1/sync/events").bucket, "events");
        assert_eq!(
            budget_for(&Method::GET, "/v1/sync/items/abc").bucket,
            "items"
        );
        assert_eq!(
            budget_for(&Method::GET, "/v1/sync/attachments/r/a").bucket,
            "attach-get"
        );
        assert_eq!(
            budget_for(&Method::PUT, "/v1/sync/attachments/r/a").bucket,
            "attach-put"
        );
        assert_eq!(
            budget_for(&Method::POST, "/v1/sync/attachments/r/reconcile").bucket,
            "attach-reconcile"
        );
        assert_eq!(
            budget_for(&Method::POST, "/v1/rotation/rewrite").bucket,
            "rotation"
        );
        assert_eq!(budget_for(&Method::GET, "/v1/devices").bucket, "account");
    }

    #[test]
    fn stream_slots_are_capped_and_released() {
        let counter = StreamCounter::default();
        let device = uuid::Uuid::new_v4();
        let slots: Vec<_> = (0..MAX_STREAMS_PER_DEVICE)
            .map(|_| counter.acquire(device))
            .collect();
        assert!(slots.iter().all(|s| s.is_ok()));
        assert!(counter.acquire(device).is_err(), "one too many");
        assert!(
            counter.acquire(uuid::Uuid::new_v4()).is_ok(),
            "other devices unaffected"
        );
        drop(slots);
        assert_eq!(counter.open_for(device), 0);
        assert!(counter.acquire(device).is_ok());
    }

    #[test]
    fn test_rate_limiter_enforces_window_and_recovers() {
        let limiter = RateLimiter::new();
        let window = Duration::from_millis(50);

        assert!(limiter.check_rate_limit("k1", 2, window).is_ok());
        assert!(limiter.check_rate_limit("k1", 2, window).is_ok());
        assert!(limiter.check_rate_limit("k1", 2, window).is_err());

        std::thread::sleep(Duration::from_millis(60));
        assert!(limiter.check_rate_limit("k1", 2, window).is_ok());
    }
}
