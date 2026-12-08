//! Health and replacement policy use only observations and monotonic time.
use std::time::{Duration, Instant};

const SILENCE: Duration = Duration::from_secs(15);
const DEGRADATION: Duration = Duration::from_secs(60);
const RECOVERY: Duration = Duration::from_secs(5 * 60);
const IMMEDIATE_RETRY: Duration = Duration::from_secs(2 * 60);
const MAXIMUM_RETRY: Duration = Duration::from_secs(30 * 60);
const BUSY_RATE_FLOOR: u64 = 128_000;
pub(super) const PLANNED_ROTATION: Duration = Duration::from_secs(12 * 60 * 60);
pub(super) const DRAIN_TIME: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reason {
    Silence,
    Delay,
    Loss,
    Scheduled,
}

impl Reason {
    pub(super) fn detail(self) -> &'static str {
        match self {
            Self::Silence => "нет ответов SSH и входящего трафика 15 с",
            Self::Delay => "устойчивый рост задержки без нагрузки",
            Self::Loss => "устойчивые потери ответов SSH",
            Self::Scheduled => "плановая смена длительного соединения",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Health {
    #[default]
    Healthy,
    Suspect,
    Bad(Reason),
    Closed,
}

#[derive(Default)]
pub(super) struct Observation {
    pub(super) silence: Duration,
    pub(super) rtt: Option<Duration>,
    pub(super) consecutive_losses: u32,
    pub(super) recent_pings: u32,
    pub(super) recent_losses: u32,
    pub(super) rx_bps: u64,
    pub(super) tx_bps: u64,
    pub(super) closed: bool,
}

pub(super) struct Monitor {
    degradation: Duration,
    health: Health,
    best_rtt: Option<Duration>,
    peak_rx_bps: u64,
    peak_tx_bps: u64,
    abnormal_since: Option<(Instant, Reason)>,
    replacement: Option<Reason>,
    normal_since: Option<Instant>,
}

impl Default for Monitor {
    fn default() -> Self {
        Self {
            degradation: DEGRADATION,
            health: Health::Healthy,
            best_rtt: None,
            peak_rx_bps: 0,
            peak_tx_bps: 0,
            abnormal_since: None,
            replacement: None,
            normal_since: None,
        }
    }
}

impl Monitor {
    pub(super) fn for_tunnel() -> Self {
        let degradation =
            if std::env::var(crate::config::EPHEMERAL_PORTS_VARIABLE).as_deref() == Ok("1") {
                std::env::var("KROT_TEST_ROTATION_DEGRADATION_MS")
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(Duration::from_millis)
                    .filter(|value| !value.is_zero() && *value < DEGRADATION)
            } else {
                None
            };
        Self {
            degradation: degradation.unwrap_or(DEGRADATION),
            ..Self::default()
        }
    }
    pub(super) fn observe(&mut self, now: Instant, sample: Observation) -> Health {
        self.replacement = None;
        if sample.closed || self.health == Health::Closed {
            self.health = Health::Closed;
            return self.health;
        }
        self.peak_rx_bps = self.peak_rx_bps.max(sample.rx_bps);
        self.peak_tx_bps = self.peak_tx_bps.max(sample.tx_bps);
        let busy = near_peak(sample.rx_bps, self.peak_rx_bps)
            || near_peak(sample.tx_bps, self.peak_tx_bps);
        let slow = !busy
            && sample.rtt.is_some_and(|rtt| {
                let best = self.best_rtt.get_or_insert(rtt);
                let slow = rtt >= best.saturating_mul(3) && rtt > *best;
                *best = (*best).min(rtt);
                slow
            });
        let lossy = !busy
            && (sample.consecutive_losses >= 2
                || (sample.recent_pings >= 10
                    && sample.recent_losses.saturating_mul(10) > sample.recent_pings));
        // Writes accepted into the local SSH send buffer are not a reply from the peer.
        let abnormal = if sample.silence >= SILENCE {
            Some(Reason::Silence)
        } else if slow {
            Some(Reason::Delay)
        } else if lossy {
            Some(Reason::Loss)
        } else {
            None
        };
        if let Some(reason) = abnormal {
            self.normal_since = None;
            let (since, previous) = self.abnormal_since.get_or_insert((now, reason));
            if reason != *previous {
                (*since, *previous) = (now, reason);
            }
            if reason == Reason::Silence || now.duration_since(*since) >= self.degradation {
                self.health = Health::Bad(reason);
                self.replacement = Some(reason);
            } else if self.health == Health::Healthy {
                self.health = Health::Suspect;
            }
        } else {
            self.abnormal_since = None;
            let since = self.normal_since.get_or_insert(now);
            if now.duration_since(*since) >= RECOVERY {
                self.health = Health::Healthy;
            }
        }
        self.health
    }

    pub(super) fn replacement_reason(&self) -> Option<Reason> {
        self.replacement
    }
}

fn near_peak(rate: u64, peak: u64) -> bool {
    rate >= BUSY_RATE_FLOOR && rate >= peak - peak / 4
}

/// One affected tunnel alone gives no independent evidence of a shared client problem.
pub(super) fn client_network_bad(health: impl IntoIterator<Item = Health>) -> bool {
    let mut health = health.into_iter();
    let bad = |health| matches!(health, Health::Bad(_));
    matches!((health.next(), health.next()), (Some(a), Some(b)) if bad(a) && bad(b))
        && health.all(bad)
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Action {
    Connect(Reason),
    AskToReconnect(Reason),
}

pub(super) struct Rotation {
    planned_age: Duration,
    next_attempt: Option<Instant>,
    cooldown: Duration,
    asked: bool,
}

impl Rotation {
    pub(super) fn new(planned_age: Duration) -> Self {
        Self {
            planned_age,
            next_attempt: None,
            cooldown: IMMEDIATE_RETRY,
            asked: false,
        }
    }

    pub(super) fn decide(
        &mut self,
        now: Instant,
        connected_at: Instant,
        reason: Option<Reason>,
        can_reconnect: bool,
        shared_problem: bool,
    ) -> Option<Action> {
        if reason.is_none() {
            self.asked = false;
        }
        if shared_problem {
            return None;
        }
        let age = now.duration_since(connected_at);
        if !can_reconnect {
            if !self.asked
                && let Some(reason) = reason
            {
                self.asked = true;
                return Some(Action::AskToReconnect(reason));
            }
            return None;
        }
        if self.next_attempt.is_some_and(|next| now < next) {
            return None;
        }
        let reason = reason.or_else(|| (age >= self.planned_age).then_some(Reason::Scheduled))?;
        self.cooldown = if self.next_attempt.is_some() && age < RECOVERY {
            (2 * self.cooldown).min(MAXIMUM_RETRY)
        } else {
            IMMEDIATE_RETRY
        };
        self.next_attempt = Some(now + self.cooldown);
        Some(Action::Connect(reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtt(millis: u64) -> Observation {
        Observation {
            rtt: Some(Duration::from_millis(millis)),
            ..Observation::default()
        }
    }

    #[test]
    fn two_consecutive_losses_raise_suspicion() {
        let at = Instant::now();
        let mut monitor = Monitor::default();
        assert_eq!(
            monitor.observe(
                at,
                Observation {
                    consecutive_losses: 1,
                    ..Observation::default()
                }
            ),
            Health::Healthy
        );
        assert_eq!(
            monitor.observe(
                at,
                Observation {
                    consecutive_losses: 2,
                    ..Observation::default()
                }
            ),
            Health::Suspect
        );
    }

    #[test]
    fn silence_reaches_bad_at_fifteen_seconds() {
        let at = Instant::now();
        let mut monitor = Monitor::default();
        let silence = |ms| Observation {
            silence: Duration::from_millis(ms),
            ..Observation::default()
        };
        assert_eq!(monitor.observe(at, silence(14_900)), Health::Healthy);
        assert_eq!(
            monitor.observe(at + Duration::from_millis(100), silence(15_000)),
            Health::Bad(Reason::Silence)
        );
        assert_eq!(monitor.replacement_reason(), Some(Reason::Silence));
    }

    #[test]
    fn buffered_writes_do_not_hide_an_unresponsive_peer() {
        let now = Instant::now();
        let mut monitor = Monitor::default();
        assert_eq!(
            monitor.observe(
                now,
                Observation {
                    silence: SILENCE,
                    tx_bps: 8_000_000,
                    ..Observation::default()
                }
            ),
            Health::Bad(Reason::Silence)
        );
    }

    #[test]
    fn idle_latency_only_becomes_bad_when_sustained() {
        let at = Instant::now();
        let mut monitor = Monitor::default();
        assert_eq!(monitor.observe(at, rtt(20)), Health::Healthy);
        assert_eq!(monitor.observe(at, rtt(60)), Health::Suspect);
        assert_eq!(
            monitor.observe(at + DEGRADATION - Duration::from_millis(1), rtt(60)),
            Health::Suspect
        );
        assert_eq!(
            monitor.observe(at + DEGRADATION, rtt(60)),
            Health::Bad(Reason::Delay)
        );
    }

    #[test]
    fn load_and_short_spikes_do_not_trigger_rotation() {
        let at = Instant::now();
        let mut monitor = Monitor::default();
        monitor.observe(at, rtt(20));
        assert_eq!(
            monitor.observe(
                at,
                Observation {
                    rx_bps: 8_000_000,
                    ..rtt(60)
                }
            ),
            Health::Healthy
        );
        assert_eq!(
            monitor.observe(
                at + DEGRADATION,
                Observation {
                    rx_bps: 6_000_000,
                    ..rtt(60)
                }
            ),
            Health::Healthy
        );
        let idle = at + 2 * DEGRADATION;
        monitor.observe(idle, rtt(60));
        assert_eq!(
            monitor.observe(idle + DEGRADATION - Duration::from_millis(1), rtt(20)),
            Health::Suspect
        );
        assert_eq!(monitor.replacement_reason(), None);
    }

    #[test]
    fn recovery_requires_five_continuous_minutes() {
        let at = Instant::now();
        let mut monitor = Monitor::default();
        monitor.observe(
            at,
            Observation {
                silence: SILENCE,
                ..Observation::default()
            },
        );
        let normal = at + SILENCE;
        assert_eq!(
            monitor.observe(normal, Observation::default()),
            Health::Bad(Reason::Silence)
        );
        assert_eq!(monitor.replacement_reason(), None);
        assert_eq!(
            monitor.observe(
                normal + RECOVERY - Duration::from_millis(1),
                Observation::default()
            ),
            Health::Bad(Reason::Silence)
        );
        assert_eq!(
            monitor.observe(normal + RECOVERY, Observation::default()),
            Health::Healthy
        );
        assert_eq!(
            monitor.observe(
                normal + RECOVERY,
                Observation {
                    closed: true,
                    ..Observation::default()
                }
            ),
            Health::Closed
        );
    }

    #[test]
    fn a_shared_failure_suppresses_rotation_without_hiding_a_single_failed_tunnel() {
        use Health::*;
        let bad = Bad(Reason::Silence);
        assert!(!client_network_bad([bad]));
        assert!(!client_network_bad([bad, Healthy]));
        assert!(client_network_bad([bad, Bad(Reason::Delay)]));
        let now = Instant::now();
        assert_eq!(
            Rotation::new(PLANNED_ROTATION).decide(now, now, Some(Reason::Silence), true, true),
            None
        );
    }

    #[test]
    fn a_quick_second_failure_lengthens_the_cooldown() {
        let at = Instant::now();
        let mut rotation = Rotation::new(PLANNED_ROTATION);
        let bad = Some(Reason::Silence);
        assert_eq!(
            rotation.decide(at, at, bad, true, false),
            Some(Action::Connect(Reason::Silence))
        );
        assert_eq!(
            rotation.decide(
                at + IMMEDIATE_RETRY - Duration::from_millis(1),
                at,
                bad,
                true,
                false
            ),
            None
        );
        let again = at + IMMEDIATE_RETRY;
        assert_eq!(
            rotation.decide(again, at, bad, true, false),
            Some(Action::Connect(Reason::Silence))
        );
        assert_eq!(
            rotation.decide(again + IMMEDIATE_RETRY, again, bad, true, false),
            None
        );
        assert_eq!(
            rotation.decide(again + 2 * IMMEDIATE_RETRY, again, bad, true, false),
            Some(Action::Connect(Reason::Silence))
        );
    }

    #[test]
    fn asks_once_for_interactive_login_and_rotates_on_schedule_for_silent_login() {
        let at = Instant::now();
        let mut rotation = Rotation::new(PLANNED_ROTATION);
        assert_eq!(
            rotation.decide(at, at, Some(Reason::Delay), false, false),
            Some(Action::AskToReconnect(Reason::Delay))
        );
        assert_eq!(
            rotation.decide(at, at, Some(Reason::Delay), false, false),
            None
        );
        assert_eq!(
            rotation.decide(at + PLANNED_ROTATION, at, None, false, false),
            None
        );
        assert_eq!(
            rotation.decide(
                at + PLANNED_ROTATION - Duration::from_millis(1),
                at,
                None,
                true,
                false
            ),
            None
        );
        assert_eq!(
            rotation.decide(at + PLANNED_ROTATION, at, None, true, false),
            Some(Action::Connect(Reason::Scheduled))
        );
    }
}
