//! Data for the desktop traffic cards, sampled from the regular background snapshots.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use krot_udp_proto::metrics::DropReason;

use crate::{
    background::Snapshot,
    divert::link::HelperUdpStats,
    link::bytes_text,
    udp::{router::RuleMetrics, transport::TransportMetrics},
};

const RATE_WINDOW: Duration = Duration::from_millis(850);
const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(200);
const MAX_SAMPLE_GAP: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Directions {
    pub(super) sent: u64,
    pub(super) received: u64,
}

impl Directions {
    fn rate(self, previous: Self, elapsed: Duration) -> Self {
        let per_second = |current: u64, old: u64| {
            ((current.saturating_sub(old) as f64) / elapsed.as_secs_f64()).round() as u64
        };
        Self {
            sent: per_second(self.sent, previous.sent),
            received: per_second(self.received, previous.received),
        }
    }

    pub(super) fn plus(self, other: Self) -> Self {
        Self {
            sent: self.sent.saturating_add(other.sent),
            received: self.received.saturating_add(other.received),
        }
    }

    pub(super) fn rate_text(self) -> String {
        format!(
            "↑ {}/с · ↓ {}/с",
            bytes_text(self.sent),
            bytes_text(self.received)
        )
    }

    pub(super) fn volume_text(self) -> String {
        format!(
            "↑ {} · ↓ {}",
            bytes_text(self.sent),
            bytes_text(self.received)
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AppTraffic {
    pub(super) tcp: Directions,
    pub(super) udp: Directions,
}

impl AppTraffic {
    pub(super) fn from_snapshot(snapshot: &Snapshot, id: &str) -> Self {
        let tcp = snapshot
            .app_runtimes
            .get(id)
            .map_or_else(Directions::default, |runtime| Directions {
                sent: runtime.sent,
                received: runtime.received,
            });
        let routed = snapshot.udp_rules.get(id);
        let udp = Directions {
            sent: routed.map_or(0, |metrics| metrics.sent.bytes),
            received: snapshot.udp_helper.get(id).map_or_else(
                || routed.map_or(0, |metrics| metrics.received.bytes),
                |metrics| metrics.injected.bytes,
            ),
        };
        Self { tcp, udp }
    }

    pub(super) fn combined(self) -> Directions {
        self.tcp.plus(self.udp)
    }
}

struct Sample {
    at: Instant,
    apps: HashMap<String, AppTraffic>,
    tunnels: HashMap<String, (Option<f64>, Directions)>,
    divert_attached: bool,
}

#[derive(Default)]
pub(super) struct Rates {
    samples: VecDeque<Sample>,
}

impl Rates {
    pub(super) fn record(&mut self, snapshot: &Snapshot, now: Instant) {
        if let Some(last) = self.samples.back() {
            let gap = now.saturating_duration_since(last.at);
            if gap > MAX_SAMPLE_GAP || last.divert_attached != snapshot.divert_attached {
                self.samples.clear();
            } else if gap < MIN_SAMPLE_INTERVAL {
                return;
            }
        }
        let apps = snapshot
            .apps
            .iter()
            .map(|rule| {
                (
                    rule.id.clone(),
                    AppTraffic::from_snapshot(snapshot, &rule.id),
                )
            })
            .collect();
        let tunnels = snapshot
            .udp_metrics
            .iter()
            .map(|(id, metrics)| {
                (
                    id.clone(),
                    (
                        snapshot
                            .udp_runtimes
                            .get(id)
                            .and_then(|runtime| runtime.since),
                        Directions {
                            sent: metrics.sent.bytes,
                            received: metrics.received.bytes,
                        },
                    ),
                )
            })
            .collect();
        self.samples.push_back(Sample {
            at: now,
            apps,
            tunnels,
            divert_attached: snapshot.divert_attached,
        });
        while self
            .samples
            .get(1)
            .is_some_and(|sample| now.saturating_duration_since(sample.at) >= RATE_WINDOW)
        {
            self.samples.pop_front();
        }
    }

    pub(super) fn clear(&mut self) {
        self.samples.clear();
    }

    pub(super) fn app(&self, id: &str) -> AppTraffic {
        AppTraffic {
            tcp: self.measure(|sample| sample.apps.get(id).map(|app| app.tcp)),
            udp: self.measure(|sample| sample.apps.get(id).map(|app| app.udp)),
        }
    }

    pub(super) fn tunnel(&self, id: &str) -> Directions {
        let Some((generation, _)) = self
            .samples
            .back()
            .and_then(|sample| sample.tunnels.get(id))
        else {
            return Directions::default();
        };
        self.measure(|sample| {
            let (observed, traffic) = sample.tunnels.get(id)?;
            (observed == generation).then_some(*traffic)
        })
    }

    fn measure(&self, select: impl Fn(&Sample) -> Option<Directions>) -> Directions {
        let (Some(first), Some(last)) = (self.samples.front(), self.samples.back()) else {
            return Directions::default();
        };
        let elapsed = last.at.saturating_duration_since(first.at);
        if elapsed < RATE_WINDOW {
            return Directions::default();
        }
        let Some(before) = select(first) else {
            return Directions::default();
        };
        let mut previous = before;
        let mut sent_reset = false;
        let mut received_reset = false;
        for sample in self.samples.iter().skip(1) {
            let Some(current) = select(sample) else {
                return Directions::default();
            };
            sent_reset |= current.sent < previous.sent;
            received_reset |= current.received < previous.received;
            previous = current;
        }
        let mut rate = previous.rate(before, elapsed);
        if sent_reset {
            rate.sent = 0;
        }
        if received_reset {
            rate.received = 0;
        }
        rate
    }
}

pub(super) fn compact_count(value: u64) -> String {
    let units = [
        (1_000_000_000_000, "трлн"),
        (1_000_000_000, "млрд"),
        (1_000_000, "млн"),
        (1_000, "тыс."),
    ];
    for (divisor, suffix) in units {
        if value >= divisor {
            let amount = value as f64 / divisor as f64;
            return format!("{amount:.1} {suffix}").replace('.', ",");
        }
    }
    value.to_string()
}

/// Known drops at the measured stages, for the current counter lifetime.
pub(super) struct Loss {
    percent: f64,
    details: String,
}

impl Loss {
    pub(super) fn rule(
        helper: Option<&HelperUdpStats>,
        routed: Option<&RuleMetrics>,
    ) -> Option<Self> {
        let sent = routed.map_or(0, |metrics| metrics.sent.datagrams);
        let received = helper.map_or_else(
            || routed.map_or(0, |metrics| metrics.received.datagrams),
            |metrics| metrics.injected.datagrams,
        );
        Self::new(
            sent.saturating_add(received),
            helper
                .map(|metrics| &metrics.drops)
                .into_iter()
                .chain(routed.map(|metrics| &metrics.drops)),
        )
    }

    pub(super) fn tunnel(metrics: &TransportMetrics) -> Option<Self> {
        let passed = metrics
            .relay
            .to_network
            .datagrams
            .saturating_add(metrics.received.datagrams);
        Self::new(passed, [&metrics.drops, &metrics.relay.drops])
    }

    fn new<'a>(
        passed: u64,
        counters: impl IntoIterator<Item = &'a BTreeMap<String, u64>>,
    ) -> Option<Self> {
        let mut counts = [0u64; DropReason::ALL.len()];
        for map in counters {
            for (reason, count) in DropReason::ALL.iter().zip(&mut counts) {
                *count = count.saturating_add(map.get(reason.name()).copied().unwrap_or_default());
            }
        }
        let lost = counts.into_iter().fold(0u64, u64::saturating_add);
        if lost == 0 {
            return None;
        }
        let percent = 100.0 * lost as f64 / (passed as f64 + lost as f64);
        let reasons = [
            "Истёк срок передачи",
            "Переполнилась очередь",
            "Размер не поддерживается",
            "Ошибка канала",
            "QUIC заблокирован правилом",
        ];
        let details = reasons
            .into_iter()
            .zip(counts)
            .filter(|&(_, count)| count != 0)
            .map(|(reason, count)| format!("{reason} — {}", compact_count(count)))
            .collect::<Vec<_>>()
            .join("\n");
        Some(Self { percent, details })
    }

    pub(super) fn warning(&self) -> bool {
        self.percent > 1.0
    }

    pub(super) fn text(&self) -> String {
        if self.percent < 0.01 {
            "Потеряно < 0,01 %".into()
        } else {
            format!("Потеряно {:.2} %", self.percent).replace('.', ",")
        }
    }

    pub(super) fn details(&self) -> &str {
        &self.details
    }
}

/// The main label uses the median. The measurement and queue tails stay in the tooltip.
pub(super) fn latency(metrics: &TransportMetrics) -> Option<(String, String)> {
    let median = milliseconds(metrics.rtt.p50_us?);
    let label = format!("Задержка до сервера ≈ {median}");
    let detail = [
        ("Задержка до сервера p95", metrics.rtt.p95_us),
        ("Ожидание в очереди p95", metrics.to_channel_delay.p95_us),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| format!("{name} — {}", milliseconds(value))))
    .collect::<Vec<_>>()
    .join("\n");
    Some((label, detail))
}

fn milliseconds(micros: u64) -> String {
    if micros < 1_000 {
        format!("{:.1} мс", micros as f64 / 1_000.0).replace('.', ",")
    } else {
        format!("{} мс", micros / 1_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::AppRule;

    fn snapshot(sent: u64, received: u64) -> Snapshot {
        let mut snapshot = Snapshot {
            divert_attached: true,
            apps: vec![AppRule {
                id: "rule".into(),
                ..AppRule::default()
            }],
            ..Snapshot::default()
        };
        let runtime = snapshot.app_runtimes.entry("rule".into()).or_default();
        runtime.sent = sent;
        runtime.received = received;
        let rule = snapshot.udp_rules.entry("rule".into()).or_default();
        rule.sent.bytes = sent / 2;
        rule.received.bytes = received / 2;
        let mut tunnel = TransportMetrics::default();
        tunnel.sent.bytes = sent * 2;
        tunnel.received.bytes = received * 2;
        snapshot.udp_metrics.insert("tunnel".into(), tunnel);
        snapshot
    }

    #[test]
    fn rates_update_from_snapshots_and_reset_after_disconnection_or_counter_restart() {
        let start = Instant::now();
        let mut rates = Rates::default();
        rates.record(&snapshot(400, 200), start);
        rates.record(&snapshot(800, 400), start + Duration::from_millis(375));
        assert_eq!(rates.app("rule"), AppTraffic::default());
        rates.record(&snapshot(1400, 700), start + Duration::from_secs(1));
        assert_eq!(
            rates.app("rule"),
            AppTraffic {
                tcp: Directions {
                    sent: 1000,
                    received: 500
                },
                udp: Directions {
                    sent: 500,
                    received: 250
                }
            }
        );
        assert_eq!(
            rates.tunnel("tunnel"),
            Directions {
                sent: 2000,
                received: 1000
            }
        );
        rates.record(&snapshot(5, 5), start + Duration::from_secs(2));
        assert_eq!(rates.app("rule"), AppTraffic::default());
        rates.record(&snapshot(500, 300), start + Duration::from_secs(6));
        assert_eq!(rates.tunnel("tunnel"), Directions::default());
        rates.clear();
        assert_eq!(rates.app("rule"), AppTraffic::default());
    }

    #[test]
    fn a_reset_inside_the_sample_window_does_not_appear_as_traffic() {
        let start = Instant::now();
        let mut rates = Rates::default();
        rates.record(&snapshot(400, 200), start);
        rates.record(&snapshot(5, 400), start + Duration::from_millis(450));
        rates.record(&snapshot(1400, 700), start + Duration::from_secs(1));
        assert_eq!(
            rates.app("rule").tcp,
            Directions {
                sent: 0,
                received: 500
            }
        );
    }

    #[test]
    fn loss_displays_only_nonzero_counts_and_preserves_a_small_ratio() {
        let empty = BTreeMap::new();
        assert!(Loss::new(1_000_000, [&empty]).is_none());
        let drops = BTreeMap::from([("overflow".to_owned(), 1), ("expired".to_owned(), 0)]);
        let small = Loss::new(1_000_000, [&drops]).unwrap();
        assert_eq!(small.text(), "Потеряно < 0,01 %");
        assert_eq!(small.details(), "Переполнилась очередь — 1");
        let half = Loss::new(2, [&drops, &drops]).unwrap();
        assert_eq!(half.text(), "Потеряно 50,00 %");
        assert_eq!(
            Directions {
                sent: 1280,
                received: 6
            }
            .rate_text(),
            "↑ 1,2 КБ/с · ↓ 6 Б/с"
        );
        assert_eq!(compact_count(2_737_005), "2,7 млн");
    }

    #[test]
    fn a_replaced_udp_transport_starts_with_a_zero_rate() {
        let start = Instant::now();
        let mut rates = Rates::default();
        let mut first = snapshot(200, 300);
        first.udp_runtimes.entry("tunnel".into()).or_default().since = Some(1.0);
        rates.record(&first, start);
        let mut replacement = snapshot(2_000, 3_000);
        replacement
            .udp_runtimes
            .entry("tunnel".into())
            .or_default()
            .since = Some(2.0);
        rates.record(&replacement, start + Duration::from_secs(1));
        assert_eq!(rates.tunnel("tunnel"), Directions::default());
        assert_eq!(
            rates.app("rule").tcp,
            Directions {
                sent: 1800,
                received: 2700
            }
        );
    }
}
