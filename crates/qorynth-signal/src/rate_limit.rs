//! Per-node token-bucket rate limiting. Pure logic: callers pass the clock.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use qorynth_proto::NodeId;

/// `max_requests` requests are allowed per `window`, with bursts up to `max_requests`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitConfig {
    pub max_requests: u32,
    pub window: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 50,
            window: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

/// Token buckets keyed by node ID.
#[derive(Debug)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    buckets: HashMap<NodeId, Bucket>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            buckets: HashMap::new(),
        }
    }

    fn capacity(&self) -> f64 {
        f64::from(self.cfg.max_requests)
    }

    fn refilled(&self, bucket: Bucket, now: Instant) -> f64 {
        let capacity = self.capacity();
        let window = self.cfg.window.as_secs_f64();
        if window <= 0.0 {
            return capacity;
        }
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        (bucket.tokens + elapsed * capacity / window).min(capacity)
    }

    /// Consume one token for `id`. Returns false when the bucket is empty.
    pub fn check(&mut self, id: NodeId, now: Instant) -> bool {
        let capacity = self.capacity();
        let current = match self.buckets.get(&id) {
            Some(bucket) => self.refilled(*bucket, now),
            None => capacity,
        };
        let allowed = current >= 1.0;
        let tokens = if allowed { current - 1.0 } else { current };
        self.buckets.insert(
            id,
            Bucket {
                tokens,
                updated: now,
            },
        );
        allowed
    }

    /// Forget buckets that have refilled completely; they are indistinguishable from new ones.
    pub fn prune(&mut self, now: Instant) {
        let capacity = self.capacity();
        let snapshot: Vec<(NodeId, Bucket)> = self.buckets.iter().map(|(k, v)| (*k, *v)).collect();
        for (id, bucket) in snapshot {
            if self.refilled(bucket, now) >= capacity {
                self.buckets.remove(&id);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn limiter(max: u32, secs: u64) -> RateLimiter {
        RateLimiter::new(RateLimitConfig {
            max_requests: max,
            window: Duration::from_secs(secs),
        })
    }

    #[test]
    fn default_bucket_rejects_request_51_without_refill() {
        let cfg = RateLimitConfig::default();
        assert_eq!(cfg.window, Duration::from_secs(10));
        let mut limiter = RateLimiter::new(cfg);
        let now = Instant::now();
        for _ in 0..50 {
            assert!(limiter.check(id(1), now));
        }
        assert!(!limiter.check(id(1), now));
    }

    #[test]
    fn allows_burst_then_denies() {
        let mut l = limiter(3, 10);
        let now = Instant::now();
        assert!(l.check(id(1), now));
        assert!(l.check(id(1), now));
        assert!(l.check(id(1), now));
        assert!(!l.check(id(1), now));
        assert!(!l.check(id(1), now));
    }

    #[test]
    fn buckets_are_per_node() {
        let mut l = limiter(1, 10);
        let now = Instant::now();
        assert!(l.check(id(1), now));
        assert!(!l.check(id(1), now));
        assert!(l.check(id(2), now));
    }

    #[test]
    fn refills_over_time() {
        let mut l = limiter(2, 10);
        let t0 = Instant::now();
        assert!(l.check(id(1), t0));
        assert!(l.check(id(1), t0));
        assert!(!l.check(id(1), t0));
        // 5 s refills one token (2 per 10 s).
        assert!(l.check(id(1), t0 + Duration::from_secs(5)));
        assert!(!l.check(id(1), t0 + Duration::from_secs(5)));
        // Refill never exceeds capacity.
        let later = t0 + Duration::from_secs(1000);
        assert!(l.check(id(1), later));
        assert!(l.check(id(1), later));
        assert!(!l.check(id(1), later));
    }

    #[test]
    fn zero_limit_denies_everything() {
        let mut l = limiter(0, 10);
        assert!(!l.check(id(1), Instant::now()));
    }

    #[test]
    fn prune_drops_only_full_buckets() {
        let mut l = limiter(2, 10);
        let t0 = Instant::now();
        assert!(l.check(id(1), t0));
        assert!(l.check(id(2), t0));
        assert!(l.check(id(2), t0));
        l.prune(t0 + Duration::from_secs(5));
        assert_eq!(l.len(), 1);
        l.prune(t0 + Duration::from_secs(60));
        assert!(l.is_empty());
    }
}
