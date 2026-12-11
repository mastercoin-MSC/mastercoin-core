//! Token-bucket rate limiter (per-key and per-IP) and global in-flight concurrency guard.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::config::KeyClass;

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(per_min: u32, now: Instant) -> Self {
        let cap = (per_min as f64).max(1.0);
        Self {
            tokens: cap,
            capacity: cap,
            refill_per_sec: cap / 60.0,
            last_refill: now,
        }
    }

    /// Consume 1 token if available; otherwise return `Err(retry_after_secs)`.
    fn take(&mut self, now: Instant) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - self.tokens;
            let wait = (deficit / self.refill_per_sec).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

pub struct RateLimiter {
    key_buckets: Mutex<HashMap<(String, u8), Bucket>>,
    ip_buckets: Mutex<HashMap<(IpAddr, u8), Bucket>>,
    ip_read_per_min: u32,
    ip_broadcast_per_min: u32,
}

impl RateLimiter {
    pub fn new(ip_read_per_min: u32, ip_broadcast_per_min: u32) -> Self {
        Self {
            key_buckets: Mutex::new(HashMap::new()),
            ip_buckets: Mutex::new(HashMap::new()),
            ip_read_per_min,
            ip_broadcast_per_min,
        }
    }

    pub fn check(
        &self,
        key_id: &str,
        ip: IpAddr,
        class: KeyClass,
        key_limit_per_min: u32,
    ) -> Result<(), u64> {
        let now = Instant::now();
        let class_tag = match class {
            KeyClass::Read => 0u8,
            KeyClass::Broadcast => 1u8,
        };

        if key_limit_per_min == 0 {
            return Err(60);
        }

        // Check per-key bucket first
        {
            let mut map = self.key_buckets.lock().unwrap();
            let b = map
                .entry((key_id.to_string(), class_tag))
                .or_insert_with(|| Bucket::new(key_limit_per_min, now));
            b.take(now)?;
        }

        // Check per-IP bucket
        let ip_limit = match class {
            KeyClass::Read => self.ip_read_per_min,
            KeyClass::Broadcast => self.ip_broadcast_per_min,
        };
        if ip_limit > 0 {
            let mut map = self.ip_buckets.lock().unwrap();
            let b = map
                .entry((ip, class_tag))
                .or_insert_with(|| Bucket::new(ip_limit, now));
            b.take(now)?;
        }

        Ok(())
    }
}

/// Global in-flight request concurrency limiter.
#[derive(Clone)]
pub struct ConcurrencyLimiter {
    inflight: Arc<AtomicUsize>,
    max_inflight: usize,
}

pub struct InFlightGuard {
    inflight: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConcurrencyLimiter {
    pub fn new(max_inflight: usize) -> Self {
        Self {
            inflight: Arc::new(AtomicUsize::new(0)),
            max_inflight,
        }
    }

    pub fn try_acquire(&self) -> Option<InFlightGuard> {
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            if cur >= self.max_inflight {
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(InFlightGuard {
                        inflight: Arc::clone(&self.inflight),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_token_bucket_and_concurrency_cap() {
        let rl = RateLimiter::new(100, 100);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(rl.check("k1", ip, KeyClass::Broadcast, 2).is_ok());
        assert!(rl.check("k1", ip, KeyClass::Broadcast, 2).is_ok());
        let retry = rl.check("k1", ip, KeyClass::Broadcast, 2).unwrap_err();
        assert!(retry >= 1);

        let conc = ConcurrencyLimiter::new(1);
        let g1 = conc.try_acquire().unwrap();
        assert!(conc.try_acquire().is_none());
        drop(g1);
        assert!(conc.try_acquire().is_some());
    }
}
