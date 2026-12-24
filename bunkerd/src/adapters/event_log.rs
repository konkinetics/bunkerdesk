//! In-memory RAM-only ring buffer for tunnel lifecycle events.
//!
//! Events are never persisted to disk to keep zero forensic footprint and avoid
//! unbounded memory growth inside `bunkerd`.

use bunker_ipc::{BunkerInstance, BunkerStatus, TunnelEvent, TunnelEventKind, MAX_TUNNEL_EVENTS};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Deduplication window in seconds for consecutive identical events per namespace.
const DEDUP_WINDOW_SECS: u64 = 2;

/// Fixed-capacity RAM-only FIFO ring buffer holding recent [`TunnelEvent`] records.
#[derive(Debug, Clone)]
pub struct EventRingBuffer {
    events: VecDeque<TunnelEvent>,
    capacity: usize,
}

impl Default for EventRingBuffer {
    fn default() -> Self {
        Self::new(MAX_TUNNEL_EVENTS)
    }
}

impl EventRingBuffer {
    /// Creates a new ring buffer with the specified maximum capacity.
    ///
    /// # Arguments
    ///
    /// * `capacity` - Maximum number of events retained before oldest entries are evicted.
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity.min(MAX_TUNNEL_EVENTS)),
            capacity,
        }
    }

    /// Appends a tunnel lifecycle event to the buffer with deduplication and FIFO eviction.
    ///
    /// Consecutive events matching both `netns_name` and `kind` within 2 seconds are
    /// ignored to prevent polling loops from flooding the ring buffer.
    ///
    /// # Arguments
    ///
    /// * `ev` - Event record to append.
    pub fn push(&mut self, ev: TunnelEvent) {
        if self.capacity == 0 {
            return;
        }
        if let Some(last) = self.events.back() {
            if last.netns_name == ev.netns_name
                && last.kind == ev.kind
                && ev.timestamp_unix.saturating_sub(last.timestamp_unix) <= DEDUP_WINDOW_SECS
            {
                return;
            }
        }
        while self.events.len() >= self.capacity {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    /// Returns matching events in chronological order, keeping at most the newest `limit` entries.
    ///
    /// # Arguments
    ///
    /// * `netns_filter` - Optional namespace filter; whitespace-only values are treated as unset.
    /// * `limit` - Optional maximum number of most recent events to return.
    ///
    /// # Returns
    ///
    /// Chronologically ordered list of matching [`TunnelEvent`] records.
    pub fn query(&self, netns_filter: Option<&str>, limit: Option<usize>) -> Vec<TunnelEvent> {
        if limit == Some(0) {
            return Vec::new();
        }
        let filter = netns_filter.map(str::trim).filter(|s| !s.is_empty());
        let mut matched: Vec<TunnelEvent> = self
            .events
            .iter()
            .filter(|ev| filter.is_none_or(|name| ev.netns_name == name))
            .cloned()
            .collect();

        if let Some(max_items) = limit {
            if matched.len() > max_items {
                matched = matched.split_off(matched.len() - max_items);
            }
        }
        matched
    }
}

static GLOBAL_EVENT_LOG: OnceLock<Mutex<EventRingBuffer>> = OnceLock::new();

fn global_event_log() -> &'static Mutex<EventRingBuffer> {
    GLOBAL_EVENT_LOG.get_or_init(|| Mutex::new(EventRingBuffer::default()))
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_healthy_up(inst: &BunkerInstance) -> bool {
    (inst.is_air_gapped && inst.netns_exists) || inst.is_secure()
}

/// Records a tunnel lifecycle event in the global RAM ring buffer using the current Unix time.
///
/// # Arguments
///
/// * `netns` - Network namespace associated with the event.
/// * `kind` - Classification of the lifecycle event.
/// * `detail` - Human-readable diagnostic message for the event.
pub fn record_tunnel_event(netns: &str, kind: TunnelEventKind, detail: impl Into<String>) {
    let ev = TunnelEvent {
        timestamp_unix: current_unix_timestamp(),
        netns_name: netns.to_string(),
        kind,
        detail: detail.into(),
    };
    if let Ok(mut guard) = global_event_log().lock() {
        guard.push(ev);
    }
}

/// Queries recent tunnel lifecycle events from the global RAM ring buffer.
///
/// # Arguments
///
/// * `netns_filter` - Optional namespace filter; whitespace-only values are ignored.
/// * `limit` - Optional maximum number of most recent matching events to return.
///
/// # Returns
///
/// Chronologically ordered list of matching [`TunnelEvent`] records.
pub fn query_tunnel_events(netns_filter: Option<&str>, limit: Option<usize>) -> Vec<TunnelEvent> {
    global_event_log()
        .lock()
        .map(|guard| guard.query(netns_filter, limit))
        .unwrap_or_default()
}

/// Compares two [`BunkerStatus`] snapshots and appends `Up`, `Degraded`, and `Down` transitions.
///
/// Air-Gapped bunkers are intentionally offline and never emit [`TunnelEventKind::Degraded`].
///
/// # Arguments
///
/// * `prev` - Previous status snapshot.
/// * `next` - Newly observed status snapshot.
/// * `buf` - Target ring buffer receiving emitted transition events.
/// * `now_unix` - Unix timestamp in seconds assigned to emitted events.
pub fn record_status_transition_events(
    prev: &BunkerStatus,
    next: &BunkerStatus,
    buf: &mut EventRingBuffer,
    now_unix: u64,
) {
    let prev_map: HashMap<&str, &BunkerInstance> = prev
        .instances
        .iter()
        .map(|inst| (inst.netns_name.as_str(), inst))
        .collect();
    let next_map: HashMap<&str, &BunkerInstance> = next
        .instances
        .iter()
        .map(|inst| (inst.netns_name.as_str(), inst))
        .collect();

    for inst in &next.instances {
        match prev_map.get(inst.netns_name.as_str()) {
            None => {
                if is_healthy_up(inst) {
                    let detail = if inst.is_air_gapped {
                        "Air-Gapped bunker is UP"
                    } else {
                        "Tunnel is UP and online"
                    };
                    buf.push(TunnelEvent {
                        timestamp_unix: now_unix,
                        netns_name: inst.netns_name.clone(),
                        kind: TunnelEventKind::Up,
                        detail: detail.to_string(),
                    });
                } else if inst.is_degraded() {
                    let detail = inst
                        .health_hint
                        .clone()
                        .unwrap_or_else(|| "Tunnel is degraded".to_string());
                    buf.push(TunnelEvent {
                        timestamp_unix: now_unix,
                        netns_name: inst.netns_name.clone(),
                        kind: TunnelEventKind::Degraded,
                        detail,
                    });
                }
            }
            Some(prev_inst) => {
                if !is_healthy_up(prev_inst) && is_healthy_up(inst) {
                    let detail = if inst.is_air_gapped {
                        "Air-Gapped bunker is UP"
                    } else {
                        "Tunnel recovered to online state"
                    };
                    buf.push(TunnelEvent {
                        timestamp_unix: now_unix,
                        netns_name: inst.netns_name.clone(),
                        kind: TunnelEventKind::Up,
                        detail: detail.to_string(),
                    });
                } else if inst.is_degraded() && !prev_inst.is_degraded() {
                    let detail = inst.health_hint.clone().unwrap_or_else(|| {
                        "Tunnel lost connectivity or interface state".to_string()
                    });
                    buf.push(TunnelEvent {
                        timestamp_unix: now_unix,
                        netns_name: inst.netns_name.clone(),
                        kind: TunnelEventKind::Degraded,
                        detail,
                    });
                }
            }
        }
    }

    for prev_inst in &prev.instances {
        let disappeared = match next_map.get(prev_inst.netns_name.as_str()) {
            None => prev_inst.netns_exists,
            Some(next_inst) => prev_inst.netns_exists && !next_inst.netns_exists,
        };
        if disappeared {
            buf.push(TunnelEvent {
                timestamp_unix: now_unix,
                netns_name: prev_inst.netns_name.clone(),
                kind: TunnelEventKind::Down,
                detail: "Bunker namespace went down".to_string(),
            });
        }
    }
}

/// Observes transitions between two [`BunkerStatus`] snapshots in the global RAM ring buffer.
///
/// # Arguments
///
/// * `prev` - Previous status snapshot.
/// * `next` - Newly observed status snapshot.
pub fn observe_status_transitions(prev: &BunkerStatus, next: &BunkerStatus) {
    if let Ok(mut guard) = global_event_log().lock() {
        record_status_transition_events(prev, next, &mut guard, current_unix_timestamp());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_event(ts: u64, netns: &str, kind: TunnelEventKind, detail: &str) -> TunnelEvent {
        TunnelEvent {
            timestamp_unix: ts,
            netns_name: netns.to_string(),
            kind,
            detail: detail.to_string(),
        }
    }

    fn make_instance(
        netns: &str,
        netns_exists: bool,
        interface_up: bool,
        is_online: bool,
        is_air_gapped: bool,
    ) -> BunkerInstance {
        BunkerInstance {
            netns_name: netns.to_string(),
            alias: String::new(),
            interface_name: if is_air_gapped {
                "lo".to_string()
            } else {
                "wg_vpn".to_string()
            },
            netns_exists,
            interface_exists: interface_up,
            interface_up,
            is_air_gapped,
            assigned_ip: None,
            external_ip: None,
            is_online,
            probe_target: None,
            health_hint: None,
            is_managed: true,
            has_preshared_key: false,
            processes: Vec::new(),
        }
    }

    fn make_status(instances: Vec<BunkerInstance>) -> BunkerStatus {
        BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: !instances.is_empty(),
            interface_exists: false,
            interface_up: false,
            assigned_ip: None,
            is_online: false,
            probe_target: None,
            active_bunkers: 0,
            online_bunkers: 0,
            air_gapped_bunkers: 0,
            degraded_bunkers: Vec::new(),
            instances,
        }
    }

    #[test]
    fn test_ring_buffer_fifo_eviction_at_128_cap() {
        let mut buf = EventRingBuffer::default();
        for i in 0..(MAX_TUNNEL_EVENTS as u64 + 10) {
            buf.push(make_event(
                i * 10,
                "vpn",
                TunnelEventKind::Up,
                &format!("ev-{i}"),
            ));
        }
        let all = buf.query(None, None);
        assert_eq!(all.len(), MAX_TUNNEL_EVENTS);
        assert_eq!(all.first().unwrap().detail, "ev-10");
        assert_eq!(all.last().unwrap().detail, "ev-137");
    }

    #[test]
    fn test_ring_buffer_dedup_within_two_seconds() {
        let mut buf = EventRingBuffer::default();
        buf.push(make_event(100, "vpn", TunnelEventKind::Degraded, "first"));
        // Same netns and kind at +2s -> ignored.
        buf.push(make_event(102, "vpn", TunnelEventKind::Degraded, "dup"));
        // Same netns and kind at +3s -> accepted.
        buf.push(make_event(103, "vpn", TunnelEventKind::Degraded, "third"));
        // Different kind within 2s -> accepted.
        buf.push(make_event(103, "vpn", TunnelEventKind::L2Healed, "healed"));
        // Different netns within 2s -> accepted.
        buf.push(make_event(
            103,
            "vpn-alt",
            TunnelEventKind::L2Healed,
            "other",
        ));

        let all = buf.query(None, None);
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].detail, "first");
        assert_eq!(all[1].detail, "third");
        assert_eq!(all[2].detail, "healed");
        assert_eq!(all[3].detail, "other");
    }

    #[test]
    fn test_ring_buffer_query_filter_and_limit() {
        let mut buf = EventRingBuffer::default();
        buf.push(make_event(10, "vpn", TunnelEventKind::Up, "vpn-1"));
        buf.push(make_event(20, "vpn-alt", TunnelEventKind::Up, "alt-1"));
        buf.push(make_event(30, "vpn", TunnelEventKind::Degraded, "vpn-2"));
        buf.push(make_event(40, "vpn", TunnelEventKind::Down, "vpn-3"));

        let filtered = buf.query(Some("  vpn  "), Some(2));
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].detail, "vpn-2");
        assert_eq!(filtered[1].detail, "vpn-3");

        let blank_filter = buf.query(Some("   "), None);
        assert_eq!(blank_filter.len(), 4);

        assert!(buf.query(None, Some(0)).is_empty());
    }

    #[test]
    fn test_status_transitions_up_degraded_down_and_airgap() {
        let mut buf = EventRingBuffer::default();

        // Empty -> vpn online + airgap active (airgap is UP, never Degraded).
        let s0 = make_status(vec![]);
        let s1 = make_status(vec![
            make_instance("vpn", true, true, true, false),
            make_instance("vault", true, false, false, true),
        ]);
        record_status_transition_events(&s0, &s1, &mut buf, 100);

        // vpn becomes degraded; vault remains offline air-gapped (must NOT emit Degraded).
        let s2 = make_status(vec![
            make_instance("vpn", true, true, false, false),
            make_instance("vault", true, false, false, true),
        ]);
        record_status_transition_events(&s1, &s2, &mut buf, 110);

        // vpn disappears -> Down; vault remains up.
        let s3 = make_status(vec![make_instance("vault", true, false, false, true)]);
        record_status_transition_events(&s2, &s3, &mut buf, 120);

        let all = buf.query(None, None);
        assert_eq!(all.len(), 4);
        assert_eq!(
            (all[0].netns_name.as_str(), all[0].kind),
            ("vpn", TunnelEventKind::Up)
        );
        assert_eq!(
            (all[1].netns_name.as_str(), all[1].kind),
            ("vault", TunnelEventKind::Up)
        );
        assert_eq!(
            (all[2].netns_name.as_str(), all[2].kind),
            ("vpn", TunnelEventKind::Degraded)
        );
        assert_eq!(
            (all[3].netns_name.as_str(), all[3].kind),
            ("vpn", TunnelEventKind::Down)
        );
        assert!(buf
            .query(Some("vault"), None)
            .iter()
            .all(|ev| ev.kind != TunnelEventKind::Degraded));
    }
}
