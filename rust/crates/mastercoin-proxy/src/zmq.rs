//! Read-only ZMQ topic filter & slow-consumer-dropping fanout relay (`OMNILAB-EVAL.md` §2(a) #5).
//!
//! Only `rawblock` and `rawtx` topics are permitted, with per-topic message rate caps
//! and bounded subscriber queues (slow consumers drop rather than backpressuring the proxy).

use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Mutex;
use std::time::Instant;

pub const ALLOWED_ZMQ_TOPICS: &[&[u8]] = &[b"rawblock", b"rawtx"];

pub fn is_allowed_zmq_topic(topic: &[u8]) -> bool {
    ALLOWED_ZMQ_TOPICS.contains(&topic)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZmqMessage {
    pub topic: Vec<u8>,
    pub payload: Vec<u8>,
    pub sequence: u32,
}

/// Read-only fanout hub enforcing topic allowlist, per-topic rate cap, and slow-consumer drop.
pub struct ZmqRepublisher {
    max_msg_per_sec: u32,
    subscriber_queue_cap: usize,
    inner: Mutex<RepublisherInner>,
}

struct RepublisherInner {
    window_start: Instant,
    rawblock_count: u32,
    rawtx_count: u32,
    subscribers: Vec<SyncSender<ZmqMessage>>,
    dropped_slow: u64,
    dropped_rate: u64,
}

impl ZmqRepublisher {
    pub fn new(max_msg_per_sec: u32, subscriber_queue_cap: usize) -> Self {
        Self {
            max_msg_per_sec: max_msg_per_sec.max(1),
            subscriber_queue_cap: subscriber_queue_cap.max(1),
            inner: Mutex::new(RepublisherInner {
                window_start: Instant::now(),
                rawblock_count: 0,
                rawtx_count: 0,
                subscribers: Vec::new(),
                dropped_slow: 0,
                dropped_rate: 0,
            }),
        }
    }

    /// Attach a read-only subscriber with a bounded queue.
    pub fn subscribe(&self) -> mpsc::Receiver<ZmqMessage> {
        let (tx, rx) = mpsc::sync_channel(self.subscriber_queue_cap);
        self.inner.lock().unwrap().subscribers.push(tx);
        rx
    }

    /// Publish an incoming upstream ZMQ message. Returns `true` if accepted by topic & rate gate.
    pub fn publish(&self, msg: ZmqMessage) -> bool {
        if !is_allowed_zmq_topic(&msg.topic) {
            return false;
        }
        let mut guard = self.inner.lock().unwrap();
        let now = Instant::now();
        if now.saturating_duration_since(guard.window_start).as_secs() >= 1 {
            guard.window_start = now;
            guard.rawblock_count = 0;
            guard.rawtx_count = 0;
        }

        let counter = if msg.topic == b"rawblock" {
            &mut guard.rawblock_count
        } else {
            &mut guard.rawtx_count
        };
        if *counter >= self.max_msg_per_sec {
            guard.dropped_rate += 1;
            return false;
        }
        *counter += 1;

        let mut slow_drops = 0u64;
        guard.subscribers.retain(|sub| match sub.try_send(msg.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                slow_drops += 1;
                true // keep connected, drop message for slow consumer
            }
            Err(TrySendError::Disconnected(_)) => false,
        });
        guard.dropped_slow += slow_drops;
        true
    }

    pub fn stats(&self) -> (u64, u64) {
        let g = self.inner.lock().unwrap();
        (g.dropped_slow, g.dropped_rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zmq_topic_filter_rate_cap_and_slow_consumer_drop() {
        let hub = ZmqRepublisher::new(2, 1);
        let rx_fast = hub.subscribe();
        let _rx_slow = hub.subscribe(); // never drains

        // Disallowed topic rejected
        assert!(!hub.publish(ZmqMessage {
            topic: b"hashblock".to_vec(),
            payload: vec![1, 2, 3],
            sequence: 1,
        }));

        // Allowed topic accepted up to max_msg_per_sec = 2
        assert!(hub.publish(ZmqMessage {
            topic: b"rawtx".to_vec(),
            payload: vec![0xaa],
            sequence: 1,
        }));
        assert_eq!(rx_fast.try_recv().unwrap().sequence, 1);

        assert!(hub.publish(ZmqMessage {
            topic: b"rawtx".to_vec(),
            payload: vec![0xbb],
            sequence: 2,
        }));
        assert_eq!(rx_fast.try_recv().unwrap().sequence, 2);

        // 3rd message within same second hits rate cap
        assert!(!hub.publish(ZmqMessage {
            topic: b"rawtx".to_vec(),
            payload: vec![0xcc],
            sequence: 3,
        }));

        let (dropped_slow, dropped_rate) = hub.stats();
        assert_eq!(dropped_slow, 1); // _rx_slow queue cap 1 dropped msg #2
        assert_eq!(dropped_rate, 1); // msg #3 rate-capped
    }
}
