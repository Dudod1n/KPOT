//! Elevated helper: reflects the TCP connections of chosen executables into a local relay
//! that carries them through a SOCKS5 tunnel. Packet logic is platform-neutral and tested
//! everywhere; capturing and injecting packets is Windows-only (WinDivert).
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use crate::apps::{DivertRule, path_key};
#[cfg(any(windows, test))]
use crate::journal::Level;

pub mod link;
#[cfg(any(windows, test))]
mod owners;
pub mod udp;
#[cfg(windows)]
mod windows;

/// Official WinDivert 2.2.2-A x64 files; anything else is refused before it is loaded.
pub const DLL_SHA256: &str = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
pub const SYS_SHA256: &str = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

/// A driver file that must sit next to the executable.
#[derive(Debug, PartialEq, Eq)]
pub struct Component {
    pub name: &'static str,
    pub sha256: &'static str,
    pub size: u64,
}

pub const COMPONENTS: [Component; 2] = [
    Component {
        name: "WinDivert.dll",
        sha256: DLL_SHA256,
        size: 47_616,
    },
    Component {
        name: "WinDivert64.sys",
        sha256: SYS_SHA256,
        size: 94_144,
    },
];

/// Components that are absent from `directory` or are not the pinned build.
pub fn missing_components(directory: &std::path::Path) -> Vec<&'static Component> {
    use sha2::Digest;
    COMPONENTS
        .iter()
        .filter(|component| {
            std::fs::read(directory.join(component.name))
                .map(|bytes| hex::encode(sha2::Sha256::digest(&bytes)) != component.sha256)
                .unwrap_or(true)
        })
        .collect()
}

const TCP: u8 = 6;
const UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const QUIC_PORT: u16 = 443;
/// How long the rest of a dropped fragmented datagram is expected.
const FRAGMENT_WINDOW: Duration = Duration::from_secs(2);
const CLOSED_FLOW: Duration = Duration::from_secs(60);
const IDLE_FLOW: Duration = Duration::from_secs(2 * 60 * 60);
const DECISION_TTL: Duration = Duration::from_secs(5);
const MAX_ANCESTORS: usize = 16;
/// How long a tunnel whose server failed an IPv6 connection is treated as IPv4-only.
pub const IPV6_REFUSAL: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Reinject unchanged.
    Pass,
    Drop,
    /// The packet was rewritten in place and must be injected as inbound.
    Reflect,
    /// A datagram of `rule` that goes through the tunnel's relay instead of the network.
    Capture {
        rule: String,
    },
    /// A datagram of `rule` that is dropped: its tunnel carries no UDP right now.
    Blocked {
        rule: String,
    },
    /// UDP 443 of `rule`, blocked so that the browser falls back to TCP.
    Quic {
        rule: String,
    },
    /// A fragmented datagram of `rule`: it cannot be carried and is dropped.
    Fragment {
        rule: String,
    },
    /// An IPv6 connection of `rule` whose tunnel cannot reach IPv6: the application gets
    /// [`reset`] at once and falls back to IPv4, instead of a connection that opens and drops.
    Refuse {
        rule: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Packet {
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    /// Offset of the IP addresses and of the transport header.
    addresses: usize,
    transport: usize,
    flags: u8,
}

fn parse(data: &[u8]) -> Option<Packet> {
    let (protocol, source, destination, addresses, transport) = match data.first()? >> 4 {
        4 => {
            let header = usize::from(data[0] & 0x0f) * 4;
            // Later fragments carry no transport header.
            if header < 20
                || data.len() < header
                || u16::from_be_bytes([data[6], data[7]]) & 0x1fff != 0
            {
                return None;
            }
            let address = |at: usize| {
                IpAddr::V4(Ipv4Addr::new(
                    data[at],
                    data[at + 1],
                    data[at + 2],
                    data[at + 3],
                ))
            };
            (data[9], address(12), address(16), 12, header)
        }
        6 if data.len() >= 40 => {
            let address = |at: usize| {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&data[at..at + 16]);
                IpAddr::V6(Ipv6Addr::from(octets))
            };
            // Extension headers are left alone: such packets pass unchanged. The exception is
            // the first fragment of a UDP datagram, whose ports decide the fate of the rest.
            let (protocol, transport) = match udp::fragment(data) {
                Some((_, Some(transport))) => (UDP, transport),
                _ => (data[6], 40),
            };
            (protocol, address(8), address(24), 8, transport)
        }
        _ => return None,
    };
    let needed = match protocol {
        TCP => 20,
        UDP => 8,
        _ => return None,
    };
    let header = data.get(transport..transport + needed)?;
    Some(Packet {
        protocol,
        source,
        destination,
        source_port: u16::from_be_bytes([header[0], header[1]]),
        destination_port: u16::from_be_bytes([header[2], header[3]]),
        addresses,
        transport,
        flags: if protocol == TCP { header[13] } else { 0 },
    })
}

/// How long apart failures of different IPv6 hosts still count as one outage.
const IPV6_FAILURE_WINDOW: Duration = Duration::from_secs(60);

/// What each tunnel's server has shown about IPv6, keyed by the tunnel's SOCKS address.
///
/// SSH reports every failed connection the same way, so a refused port on one host and a
/// server without an IPv6 route look alike. A tunnel counts as IPv4-only only when two
/// different IPv6 hosts failed and no IPv6 connection through it opened recently.
#[derive(Default)]
pub struct Ipv6Health {
    tunnels: HashMap<SocketAddr, Ipv6Seen>,
}

#[derive(Default)]
struct Ipv6Seen {
    opened: Option<Instant>,
    failed: HashMap<IpAddr, Instant>,
}

impl Ipv6Health {
    pub fn opened(&mut self, proxy: SocketAddr, now: Instant) {
        let seen = self.tunnels.entry(proxy).or_default();
        seen.opened = Some(now);
        seen.failed.clear();
    }

    /// Records a failed IPv6 connection; `true` when the tunnel has no IPv6.
    pub fn failed(&mut self, proxy: SocketAddr, host: IpAddr, now: Instant) -> bool {
        let seen = self.tunnels.entry(proxy).or_default();
        if seen
            .opened
            .is_some_and(|opened| now.duration_since(opened) < IPV6_REFUSAL)
        {
            return false;
        }
        seen.failed
            .retain(|_, at| now.duration_since(*at) < IPV6_FAILURE_WINDOW);
        seen.failed.insert(host, now);
        seen.failed.len() >= 2
    }
}

/// The TCP RST+ACK that answers the outbound SYN in `data`, as an inbound packet. Checksums
/// are left zero for the platform to fill in. `None` when `data` is not a TCP SYN.
pub fn reset(data: &[u8]) -> Option<Vec<u8>> {
    let packet =
        parse(data).filter(|packet| packet.protocol == TCP && packet.flags & 0x12 == 0x02)?;
    let syn = data.get(packet.transport..packet.transport + 20)?;
    let acknowledged = u32::from_be_bytes([syn[4], syn[5], syn[6], syn[7]]).wrapping_add(1);
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&packet.destination_port.to_be_bytes());
    tcp.extend_from_slice(&packet.source_port.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]);
    tcp.extend_from_slice(&acknowledged.to_be_bytes());
    // Header of five words, RST and ACK, empty window, checksum and urgent pointer zero.
    tcp.extend_from_slice(&[0x50, 0x14, 0, 0, 0, 0, 0, 0]);
    let mut out = match (packet.destination, packet.source) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let mut header = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, TCP, 0, 0];
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&to.octets());
            header
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let mut header = vec![0x60, 0, 0, 0, 0, 20, TCP, 64];
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&to.octets());
            header
        }
        _ => return None,
    };
    out.extend_from_slice(&tcp);
    Some(out)
}

fn rewrite(data: &mut [u8], packet: &Packet, source: (IpAddr, u16), destination: (IpAddr, u16)) {
    let mut at = packet.addresses;
    for address in [source.0, destination.0] {
        match address {
            IpAddr::V4(ip) => data[at..at + 4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => data[at..at + 16].copy_from_slice(&ip.octets()),
        }
        at += if address.is_ipv4() { 4 } else { 16 };
    }
    data[packet.transport..packet.transport + 2].copy_from_slice(&source.1.to_be_bytes());
    data[packet.transport + 2..packet.transport + 4].copy_from_slice(&destination.1.to_be_bytes());
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub remote_port: u16,
    pub rule: String,
    seen: Instant,
    app_finished: bool,
    relay_finished: bool,
    closed: Option<Instant>,
}

/// Reflected connections, keyed by the remote address and the application's local port:
/// exactly what the relay sees as the peer of an accepted connection.
#[derive(Default)]
pub struct Nat {
    flows: HashMap<(IpAddr, u16), Flow>,
    /// First fragments of covered datagrams that were dropped: their followers go too.
    fragments: HashMap<udp::FragmentKey, Instant>,
    /// Rules whose tunnel failed an IPv6 connection, until when their IPv6 is refused.
    ipv6_refused: HashMap<String, Instant>,
}

impl Nat {
    pub fn get(&self, remote: IpAddr, local_port: u16) -> Option<&Flow> {
        self.flows.get(&(remote, local_port))
    }
    fn touch(&mut self, key: (IpAddr, u16), flags: u8, from_app: bool, now: Instant) {
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        flow.seen = now;
        if flags & 0x01 != 0 {
            if from_app {
                flow.app_finished = true;
            } else {
                flow.relay_finished = true;
            }
        }
        if (flags & 0x04 != 0 || (flow.app_finished && flow.relay_finished))
            && flow.closed.is_none()
        {
            flow.closed = Some(now);
        }
    }
    /// The server behind `rules`' tunnel cannot open IPv6 connections. Rules already refused
    /// keep their deadline, so stragglers of the same failure do not extend it. `true` when
    /// some rule was not refused yet.
    pub fn refuse_ipv6<'a>(
        &mut self,
        rules: impl IntoIterator<Item = &'a str>,
        now: Instant,
    ) -> bool {
        let mut refused = false;
        for rule in rules {
            if !self.ipv6_refused(rule, now) {
                self.ipv6_refused
                    .insert(rule.to_owned(), now + IPV6_REFUSAL);
                refused = true;
            }
        }
        refused
    }
    /// Forgets the IPv6 refusal of every rule for which `keep` is false: its tunnel stopped,
    /// restarted or changed, and what was learned about the old server no longer holds.
    pub fn keep_ipv6_refusals(&mut self, keep: impl Fn(&str) -> bool) {
        self.ipv6_refused.retain(|rule, _| keep(rule));
    }
    fn ipv6_refused(&self, rule: &str, now: Instant) -> bool {
        self.ipv6_refused
            .get(rule)
            .is_some_and(|until| now < *until)
    }
    pub fn purge(&mut self, now: Instant) {
        self.ipv6_refused.retain(|_, until| now < *until);
        self.fragments
            .retain(|_, at| now.duration_since(*at) < FRAGMENT_WINDOW);
        self.flows.retain(|_, flow| match flow.closed {
            Some(closed) => now.duration_since(closed) < CLOSED_FLOW,
            None => now.duration_since(flow.seen) < IDLE_FLOW,
        });
    }
    pub fn len(&self) -> usize {
        self.flows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

/// Decides what happens to one outbound packet. `owner` names the rule of the process that
/// owns a local port, or `None` when the process is not covered by any rule. `udp` tells how
/// a rule's datagrams are handled right now.
pub fn handle(
    data: &mut [u8],
    relay_port: u16,
    nat: &mut Nat,
    now: Instant,
    owner: &mut dyn FnMut(u8, &Origin) -> Option<String>,
    udp: &dyn Fn(&str) -> udp::Policy,
) -> Verdict {
    // Later fragments carry no ports: they follow the fate of their first fragment.
    let first = match udp::fragment(data) {
        Some((key, None)) => {
            return if nat.fragments.contains_key(&key) {
                Verdict::Drop
            } else {
                Verdict::Pass
            };
        }
        first => first.map(|(key, _)| key),
    };
    let Some(packet) = parse(data) else {
        return Verdict::Pass;
    };
    let view = Origin {
        local: SocketAddr::new(packet.source, packet.source_port),
        remote: packet.destination,
        remote_port: packet.destination_port,
    };
    if packet.protocol == UDP {
        let Some(rule) = owner(UDP, &view) else {
            return Verdict::Pass;
        };
        let verdict = match udp(&rule) {
            udp::Policy::Direct => return Verdict::Pass,
            // Without the relay names are resolved by this computer; everything else would
            // bypass the tunnel.
            udp::Policy::Block if packet.destination_port == DNS_PORT => return Verdict::Pass,
            udp::Policy::Block => Verdict::Blocked { rule },
            udp::Policy::Tunnel { quic: false } if packet.destination_port == QUIC_PORT => {
                Verdict::Quic { rule }
            }
            udp::Policy::Tunnel { .. } if first.is_some() => Verdict::Fragment { rule },
            udp::Policy::Tunnel { .. } => return Verdict::Capture { rule },
        };
        // The datagram is dropped: so is the rest of it, whatever verdict dropped it.
        if let Some(key) = first {
            nat.fragments.insert(key, now);
        }
        return verdict;
    }
    if packet.source_port == relay_port {
        let key = (packet.destination, packet.destination_port);
        let Some(remote_port) = nat.flows.get(&key).map(|flow| flow.remote_port) else {
            return Verdict::Drop;
        };
        nat.touch(key, packet.flags, false, now);
        rewrite(
            data,
            &packet,
            (packet.destination, remote_port),
            (packet.source, packet.destination_port),
        );
        return Verdict::Reflect;
    }
    let key = (packet.destination, packet.source_port);
    if packet.flags & 0x12 == 0x02 {
        match owner(TCP, &view) {
            Some(rule) if packet.destination.is_ipv6() && nat.ipv6_refused(&rule, now) => {
                nat.flows.remove(&key);
                return Verdict::Refuse { rule };
            }
            Some(rule) => {
                nat.flows.insert(
                    key,
                    Flow {
                        remote_port: packet.destination_port,
                        rule,
                        seen: now,
                        app_finished: false,
                        relay_finished: false,
                        closed: None,
                    },
                );
            }
            None => {
                // The port now belongs to another process.
                nat.flows.remove(&key);
                return Verdict::Pass;
            }
        }
    } else if nat
        .flows
        .get(&key)
        .is_none_or(|flow| flow.remote_port != packet.destination_port)
    {
        return Verdict::Pass;
    }
    nat.touch(key, packet.flags, true, now);
    rewrite(
        data,
        &packet,
        (packet.destination, packet.source_port),
        (packet.source, relay_port),
    );
    Verdict::Reflect
}

/// Why a rule's UDP is dropped, for its log: blocking is otherwise silent, and the application
/// only reports that it cannot connect.
/// `linked` tells whether the helper reaches the background process.
#[cfg(any(windows, test))]
fn blocked_reason(rule: Option<&DivertRule>, linked: bool) -> (Level, &'static str) {
    let reason = match rule {
        // The helper gets no SOCKS port both for a stopped tunnel and for a running one whose
        // listening address it cannot connect to.
        Some(rule) if rule.proxy.is_none() => {
            "UDP заблокирован: туннель не работает или его адрес прослушивания — \
             не IP-адрес и не localhost"
        }
        Some(rule) if !rule.udp => {
            "UDP заблокирован: у туннеля не работает «UDP через сервер». \
             Включите его в карточке туннеля или проверьте его состояние"
        }
        Some(_) if !linked => "UDP заблокирован: нет связи с фоновым КРОТом",
        _ => "UDP заблокирован",
    };
    (Level::Warn, reason)
}

#[cfg(any(windows, test))]
const QUIC_BLOCKED: (Level, &str) = (
    Level::Warn,
    "QUIC (UDP 443) заблокирован: браузер перейдёт на TCP",
);
#[cfg(any(windows, test))]
const FRAGMENT_DROPPED: (Level, &str) = (Level::Warn, "Фрагментированная UDP-датаграмма отброшена");

/// Tells each rule's UDP block once per state of the rules and of the link to the background
/// process, not for every datagram: after either changes the block is told again.
#[cfg(any(windows, test))]
#[derive(Default)]
struct BlockedLog {
    state: Option<(u64, bool)>,
    told: std::collections::HashSet<String>,
}

#[cfg(any(windows, test))]
impl BlockedLog {
    /// Notes the rules' `generation` and the link for every packet, blocked or not: a link
    /// that comes back and goes down again between two blocks is still a new state.
    fn update(&mut self, generation: u64, linked: bool) {
        if self.state != Some((generation, linked)) {
            self.state = Some((generation, linked));
            self.told.clear();
        }
    }
    /// Whether a block of `rule` is to be told now.
    fn first(&mut self, rule: &str) -> bool {
        self.told.insert(rule.to_owned())
    }
}

/// What the owner lookup needs to know about a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    pub local: SocketAddr,
    pub remote: IpAddr,
    pub remote_port: u16,
}

pub trait Processes {
    fn path(&self, pid: u32) -> Option<String>;
    fn parent(&self, pid: u32) -> Option<u32>;
}

/// Maps a process to the rule that covers it, remembering recent answers.
pub struct Matcher {
    rules: Vec<(String, String, bool)>,
    own_path: String,
    decisions: HashMap<u32, (Option<String>, Instant)>,
}

impl Matcher {
    pub fn new(own_path: &str) -> Self {
        Self {
            rules: Vec::new(),
            own_path: path_key(own_path),
            decisions: HashMap::new(),
        }
    }
    pub fn set_rules(&mut self, rules: &[DivertRule]) -> bool {
        let next: Vec<_> = rules
            .iter()
            .map(|rule| (rule.id.clone(), path_key(&rule.path), rule.children))
            // КРОТ itself carries the tunnels and must never be captured.
            .filter(|(_, path, _)| *path != self.own_path)
            .collect();
        if next != self.rules {
            self.rules = next;
            self.decisions.clear();
            return true;
        }
        false
    }
    /// Whether rule `id` matches the same executables as it did with `before`, the rules this
    /// matcher had before its last `set_rules`.
    pub fn unchanged(&self, before: &[(String, String, bool)], id: &str) -> bool {
        let find =
            |rules: &[(String, String, bool)]| rules.iter().find(|rule| rule.0 == id).cloned();
        find(before).is_some_and(|rule| Some(rule) == find(&self.rules))
    }
    pub fn decide(&mut self, pid: u32, now: Instant, processes: &dyn Processes) -> Option<String> {
        if self.rules.is_empty() {
            return None;
        }
        if let Some((rule, at)) = self.decisions.get(&pid)
            && now.duration_since(*at) < DECISION_TTL
        {
            return rule.clone();
        }
        let rule = self.resolve(pid, processes);
        if self.decisions.len() > 4096 {
            self.decisions
                .retain(|_, (_, at)| now.duration_since(*at) < DECISION_TTL);
        }
        self.decisions.insert(pid, (rule.clone(), now));
        rule
    }
    fn resolve(&self, pid: u32, processes: &dyn Processes) -> Option<String> {
        let path = path_key(&processes.path(pid)?);
        if path == self.own_path {
            return None;
        }
        if let Some((id, _, _)) = self.rules.iter().find(|(_, rule, _)| *rule == path) {
            return Some(id.clone());
        }
        if !self.rules.iter().any(|(_, _, children)| *children) {
            return None;
        }
        let mut current = pid;
        for _ in 0..MAX_ANCESTORS {
            let parent = processes.parent(current)?;
            if parent == current || parent == 0 {
                return None;
            }
            if let Some(path) = processes.path(parent) {
                let path = path_key(&path);
                if let Some((id, _, _)) = self
                    .rules
                    .iter()
                    .find(|(_, rule, children)| *children && *rule == path)
                {
                    return Some(id.clone());
                }
            }
            current = parent;
        }
        None
    }
}

// Windows OWNER_PID tables contain a row count followed by fixed-size rows.
#[cfg(any(windows, test))]
fn owner_rows(table: &[u8], row_size: usize) -> impl Iterator<Item = &[u8]> {
    let (count, rows) = table.split_first_chunk::<4>().unwrap_or((&[0; 4], &[]));
    rows.chunks_exact(row_size)
        .take(u32::from_le_bytes(*count) as usize)
}

#[cfg(any(windows, test))]
fn table_port(row: &[u8], offset: usize) -> u16 {
    // The network-order port occupies the first two bytes of the 32-bit field.
    u16::from_be_bytes([row[offset], row[offset + 1]])
}

#[cfg(any(windows, test))]
fn table_pid(row: &[u8]) -> u32 {
    u32::from_le_bytes(*row.last_chunk::<4>().unwrap())
}

/// A TCP row that also matches the remote port wins over one that shares only the local port.
#[cfg(any(windows, test))]
fn tcp_table_owner(table: &[u8], v6: bool, local_port: u16, remote_port: u16) -> Option<u32> {
    let (size, local, remote) = if v6 { (56, 20, 44) } else { (24, 8, 16) };
    let mut fallback = None;
    for row in owner_rows(table, size) {
        if table_port(row, local) != local_port {
            continue;
        }
        let owner = table_pid(row);
        if table_port(row, remote) == remote_port {
            return Some(owner);
        }
        fallback.get_or_insert(owner);
    }
    fallback
}

/// When starting the helper may ask the user for administrator consent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prompt {
    /// Only without a question: from an elevated process or through the remembered task.
    Never,
    /// The remembered task first, then the consent prompt.
    IfNeeded,
    /// Straight to the consent prompt: the remembered task did not give the rights.
    Always,
}

/// Starts the helper with administrator rights: directly from an elevated process, through
/// the remembered task without a question, or after the user's consent as `prompt` allows.
pub fn launch(config: &std::path::Path, prompt: Prompt) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        windows::launch(config, prompt)
    }
    #[cfg(not(windows))]
    {
        let _ = (config, prompt);
        anyhow::bail!("Перехват трафика приложений работает только в Windows.")
    }
}

/// Runs the helper until the background КРОТ goes away. With `remember` set to the SID of the
/// user who started it, an elevated helper of that same user registers its task first.
pub fn run(store: crate::config::Store, remember: Option<String>) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        let registration = if let Some(sid) = remember
            && crate::tasks::elevated()
            && crate::tasks::user_sid().is_ok_and(|own| own == sid)
        {
            // Without the task the helper still works; the next start asks again. Every
            // consent registers anew, which also repairs a task that does not give the rights.
            // Apart from interception: registering lists every task of the system.
            let path = store.path.clone();
            Some(std::thread::spawn(move || {
                let _ = crate::tasks::register_after_consent(&path, &sid);
            }))
        } else {
            None
        };
        windows::run(store, windows::Registration(registration))
    }
    #[cfg(not(windows))]
    {
        let _ = (store, remember);
        anyhow::bail!("Перехват трафика приложений работает только в Windows.")
    }
}

/// Runs the helper that the interception service started: its assignment comes on standard
/// input, and it reads nothing from the user's directory.
pub fn run_assigned() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use anyhow::Context;
        use std::io::Read;
        let mut data = zeroize::Zeroizing::new(Vec::new());
        std::io::stdin().take(4097).read_to_end(&mut data)?;
        anyhow::ensure!(data.len() <= 4096, "Слишком длинное задание помощника.");
        let assignment: crate::service::Assignment =
            serde_json::from_slice(&data).context("Некорректное задание помощника.")?;
        windows::run_assigned(assignment)
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("Перехват трафика приложений работает только в Windows.")
    }
}

/// Removes the firewall rules of the service's helpers; the service and the uninstaller call it.
#[cfg(windows)]
pub(crate) fn clear_service_firewall() {
    windows::clear_service_firewall();
}

/// Removes firewall rules belonging to the helpers that the service ended.
#[cfg(windows)]
pub(crate) fn close_service_firewall(ids: &[[u8; 16]]) {
    windows::close_service_firewall(ids);
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: u16 = 40000;

    fn tcp(source: &str, destination: &str, flags: u8) -> Vec<u8> {
        let source: std::net::SocketAddr = source.parse().unwrap();
        let destination: std::net::SocketAddr = destination.parse().unwrap();
        let mut data = match (source.ip(), destination.ip()) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, TCP, 0, 0];
                ip.extend(from.octets());
                ip.extend(to.octets());
                ip
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                let mut ip = vec![0x60, 0, 0, 0, 0, 20, TCP, 64];
                ip.extend(from.octets());
                ip.extend(to.octets());
                ip
            }
            _ => unreachable!(),
        };
        data.extend(source.port().to_be_bytes());
        data.extend(destination.port().to_be_bytes());
        data.extend([0; 9]);
        data.push(flags);
        data.extend([0; 6]);
        data
    }
    fn endpoints(data: &[u8]) -> (String, String) {
        let packet = parse(data).unwrap();
        (
            std::net::SocketAddr::new(packet.source, packet.source_port).to_string(),
            std::net::SocketAddr::new(packet.destination, packet.destination_port).to_string(),
        )
    }
    fn covered(_: u8, _: &Origin) -> Option<String> {
        Some("rule".into())
    }
    fn foreign(_: u8, _: &Origin) -> Option<String> {
        None
    }
    fn blocked(_: &str) -> udp::Policy {
        udp::Policy::Block
    }
    fn direct(_: &str) -> udp::Policy {
        udp::Policy::Direct
    }
    fn tunnel(_: &str) -> udp::Policy {
        udp::Policy::Tunnel { quic: false }
    }
    fn tunnel_quic(_: &str) -> udp::Policy {
        udp::Policy::Tunnel { quic: true }
    }

    #[test]
    fn ipv6_of_a_tunnel_without_ipv6_is_refused_at_once_and_only_for_a_while() {
        let mut nat = Nat::default();
        let now = Instant::now();
        let ipv6 = "[2001:db8::2]:50000";
        let server = "[2600:9000::1]:443";
        // Before any failure IPv6 is reflected as usual.
        let mut syn = tcp(ipv6, server, 0x02);
        assert_eq!(
            handle(&mut syn, RELAY, &mut nat, now, &mut covered, &blocked),
            Verdict::Reflect
        );
        assert!(nat.refuse_ipv6(["rule"], now));
        // A second failure of the same outage neither reports nor extends the refusal.
        assert!(!nat.refuse_ipv6(["rule"], now + Duration::from_secs(60)));
        let mut syn = tcp(ipv6, server, 0x02);
        assert_eq!(
            handle(&mut syn, RELAY, &mut nat, now, &mut covered, &blocked),
            Verdict::Refuse {
                rule: "rule".into()
            }
        );
        // IPv4 of the same rule and IPv6 of other rules are untouched.
        let mut syn = tcp("10.0.0.2:50001", "93.184.216.34:443", 0x02);
        assert_eq!(
            handle(&mut syn, RELAY, &mut nat, now, &mut covered, &blocked),
            Verdict::Reflect
        );
        let mut other = |_: u8, _: &Origin| Some("other".to_owned());
        let mut syn = tcp("[2001:db8::2]:50002", server, 0x02);
        assert_eq!(
            handle(&mut syn, RELAY, &mut nat, now, &mut other, &blocked),
            Verdict::Reflect
        );
        // The server may get an IPv6 route later: the refusal expires.
        let later = now + IPV6_REFUSAL;
        nat.purge(later);
        let mut syn = tcp("[2001:db8::2]:50003", server, 0x02);
        assert_eq!(
            handle(&mut syn, RELAY, &mut nat, later, &mut covered, &blocked),
            Verdict::Reflect
        );
        // A restarted or stopped tunnel forgets the refusal at once.
        assert!(nat.refuse_ipv6(["rule"], later));
        nat.keep_ipv6_refusals(|_| false);
        let mut syn = tcp("[2001:db8::2]:50004", server, 0x02);
        assert_eq!(
            handle(&mut syn, RELAY, &mut nat, later, &mut covered, &blocked),
            Verdict::Reflect
        );
    }

    #[test]
    fn a_tunnel_is_ipv4_only_after_two_ipv6_hosts_fail_and_none_opened() {
        let proxy: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:1081".parse().unwrap();
        let a: IpAddr = "2a02:26f0:3400::5f64:9e08".parse().unwrap();
        let b: IpAddr = "2600:9000:20b4:8600:a:f92d:7840:93a1".parse().unwrap();
        let now = Instant::now();
        // One host refusing its port says nothing about the route.
        let mut health = Ipv6Health::default();
        assert!(!health.failed(proxy, a, now));
        assert!(!health.failed(proxy, a, now));
        assert!(!health.failed(other, b, now));
        // A second host failing within the window does.
        assert!(health.failed(proxy, b, now + Duration::from_secs(1)));
        // Failures too far apart are separate events.
        let mut health = Ipv6Health::default();
        assert!(!health.failed(proxy, a, now));
        assert!(!health.failed(proxy, b, now + IPV6_FAILURE_WINDOW));
        // A server that opened IPv6 recently has IPv6, whatever fails afterwards.
        let mut health = Ipv6Health::default();
        health.opened(proxy, now);
        assert!(!health.failed(proxy, a, now));
        assert!(!health.failed(proxy, b, now));
        let later = now + IPV6_REFUSAL;
        assert!(!health.failed(proxy, a, later));
        assert!(health.failed(proxy, b, later));
    }

    #[test]
    fn reset_answers_the_syn_with_rst_ack_from_the_remote_end() {
        for (app, remote) in [
            ("[2001:db8::2]:50000", "[2600:9000::1]:443"),
            ("10.0.0.2:50000", "93.184.216.34:443"),
        ] {
            let mut syn = tcp(app, remote, 0x02);
            let at = syn.len() - 16;
            syn[at..at + 4].copy_from_slice(&0xffff_fffeu32.to_be_bytes());
            let answer = reset(&syn).unwrap();
            let packet = parse(&answer).unwrap();
            assert_eq!(endpoints(&answer), (remote.to_owned(), app.to_owned()));
            assert_eq!(packet.flags, 0x14);
            assert_eq!(answer.len(), packet.transport + 20);
            let tcp = &answer[packet.transport..];
            assert_eq!(&tcp[4..8], &[0; 4]);
            assert_eq!(&tcp[8..12], &0xffff_ffffu32.to_be_bytes());
            assert_eq!(tcp[12], 0x50);
        }
        // Only a SYN is answered.
        assert!(reset(&tcp("[2001:db8::2]:50000", "[2600:9000::1]:443", 0x10)).is_none());
    }

    #[test]
    fn covered_connection_is_reflected_into_the_relay_and_back_for_both_families() {
        for (app, remote, relay) in [
            (
                "192.168.1.5:50000",
                "93.184.216.34:443",
                "192.168.1.5:40000",
            ),
            ("[fd00::5]:50000", "[2001:db8::1]:443", "[fd00::5]:40000"),
        ] {
            let remote_ip = remote.parse::<std::net::SocketAddr>().unwrap().ip();
            let as_peer = std::net::SocketAddr::new(remote_ip, 50000).to_string();
            let (mut nat, now) = (Nat::default(), Instant::now());
            let mut syn = tcp(app, remote, 0x02);
            assert_eq!(
                handle(&mut syn, RELAY, &mut nat, now, &mut covered, &blocked),
                Verdict::Reflect
            );
            // The relay accepts a connection that seems to come from the remote address.
            assert_eq!(endpoints(&syn), (as_peer.clone(), relay.to_owned()));
            let flow = nat.get(remote_ip, 50000).unwrap();
            assert_eq!((flow.remote_port, flow.rule.as_str()), (443, "rule"));

            let mut answer = tcp(relay, &as_peer, 0x12);
            assert_eq!(
                handle(&mut answer, RELAY, &mut nat, now, &mut foreign, &blocked),
                Verdict::Reflect
            );
            // The application sees the answer as coming from the real destination.
            assert_eq!(endpoints(&answer), (remote.to_owned(), app.to_owned()));

            // Later packets follow the table, not the process lookup.
            let mut data = tcp(app, remote, 0x18);
            assert_eq!(
                handle(&mut data, RELAY, &mut nat, now, &mut foreign, &blocked),
                Verdict::Reflect
            );
            assert_eq!(endpoints(&data).1, relay);
        }
    }

    #[test]
    fn foreign_traffic_passes_untouched_and_stray_relay_packets_are_dropped() {
        let (mut nat, now) = (Nat::default(), Instant::now());
        for flags in [0x02, 0x10, 0x18] {
            let original = tcp("192.168.1.5:50001", "10.0.0.1:22", flags);
            let mut packet = original.clone();
            assert_eq!(
                handle(&mut packet, RELAY, &mut nat, now, &mut foreign, &blocked),
                Verdict::Pass
            );
            assert_eq!(packet, original);
        }
        assert!(nat.is_empty());
        let mut stray = tcp("192.168.1.5:40000", "10.0.0.1:50001", 0x12);
        assert_eq!(
            handle(&mut stray, RELAY, &mut nat, now, &mut covered, &blocked),
            Verdict::Drop
        );
        // A reused local port that now belongs to a foreign process leaves the table.
        let mut syn = tcp("192.168.1.5:50002", "10.0.0.1:80", 0x02);
        handle(&mut syn, RELAY, &mut nat, now, &mut covered, &blocked);
        let mut reused = tcp("192.168.1.5:50002", "10.0.0.1:80", 0x02);
        assert_eq!(
            handle(&mut reused, RELAY, &mut nat, now, &mut foreign, &blocked),
            Verdict::Pass
        );
        assert!(nat.is_empty());
        // Same port and address, other destination port: not this flow.
        handle(
            &mut syn.clone(),
            RELAY,
            &mut nat,
            now,
            &mut covered,
            &blocked,
        );
        let mut syn = tcp("192.168.1.5:50002", "10.0.0.1:80", 0x02);
        handle(&mut syn, RELAY, &mut nat, now, &mut covered, &blocked);
        let mut other = tcp("192.168.1.5:50002", "10.0.0.1:8080", 0x10);
        assert_eq!(
            handle(&mut other, RELAY, &mut nat, now, &mut foreign, &blocked),
            Verdict::Pass
        );
        for garbage in [&[][..], &[0x45, 0, 0], &[0x10; 40]] {
            let mut packet = garbage.to_vec();
            assert_eq!(
                handle(&mut packet, RELAY, &mut nat, now, &mut covered, &blocked),
                Verdict::Pass
            );
        }
    }

    #[test]
    fn a_blocked_rule_is_told_what_to_turn_on() {
        let stopped = rule("rule", "app.exe", false);
        let running = DivertRule {
            proxy: Some("127.0.0.1:1080".parse().unwrap()),
            ..stopped.clone()
        };
        let relayed = DivertRule {
            udp: true,
            ..running.clone()
        };
        for ((level, message), reason) in [
            (blocked_reason(Some(&stopped), true), "туннель не работает"),
            (blocked_reason(Some(&running), true), "«UDP через сервер»"),
            (blocked_reason(Some(&relayed), false), "нет связи"),
            (blocked_reason(None, false), "UDP заблокирован"),
            (QUIC_BLOCKED, "QUIC (UDP 443) заблокирован"),
            (
                FRAGMENT_DROPPED,
                "Фрагментированная UDP-датаграмма отброшена",
            ),
        ] {
            assert_eq!(level, Level::Warn, "{message}");
            assert!(message.contains(reason), "{message}");
        }
    }

    #[test]
    fn a_block_is_told_once_per_state_of_the_rules_and_the_link() {
        let mut log = BlockedLog::default();
        log.update(1, true);
        assert!(log.first("a"));
        assert!(!log.first("a"));
        assert!(log.first("b"), "every rule is told");
        log.update(1, true);
        assert!(!log.first("a"), "nothing changed");
        log.update(1, false);
        assert!(log.first("a"), "the link went down");
        // The link comes back and goes down again with no block in between.
        log.update(1, true);
        log.update(1, false);
        assert!(log.first("a"));
        log.update(2, false);
        assert!(log.first("a"), "the rules changed");
    }

    #[test]
    fn covered_udp_is_dropped_except_name_resolution() {
        let (mut nat, now) = (Nat::default(), Instant::now());
        let udp = |port: u16| {
            let mut packet = tcp("192.168.1.5:50003", &format!("8.8.8.8:{port}"), 0);
            packet[9] = UDP;
            packet
        };
        assert_eq!(
            handle(&mut udp(443), RELAY, &mut nat, now, &mut covered, &blocked),
            Verdict::Blocked {
                rule: "rule".into()
            }
        );
        assert_eq!(
            handle(&mut udp(53), RELAY, &mut nat, now, &mut covered, &blocked),
            Verdict::Pass
        );
        assert_eq!(
            handle(&mut udp(443), RELAY, &mut nat, now, &mut foreign, &blocked),
            Verdict::Pass
        );
    }

    #[test]
    fn covered_udp_goes_direct_while_the_rule_bypasses_a_stopped_tunnel() {
        let (mut nat, now) = (Nat::default(), Instant::now());
        for (source, destination) in [
            ("192.168.1.5:50003", "8.8.8.8:443"),
            ("[fd00::5]:50003", "[2001:db8::8]:3478"),
        ] {
            let mut packet = tcp(source, destination, 0);
            packet[if source.starts_with('[') { 6 } else { 9 }] = UDP;
            let original = packet.clone();
            assert_eq!(
                handle(&mut packet, RELAY, &mut nat, now, &mut covered, &direct),
                Verdict::Pass
            );
            assert_eq!(packet, original);
            assert_eq!(
                handle(&mut packet, RELAY, &mut nat, now, &mut covered, &blocked),
                Verdict::Blocked {
                    rule: "rule".into()
                }
            );
        }
        assert!(nat.is_empty());
    }

    #[test]
    fn covered_udp_goes_to_the_relay_with_dns_and_quic_only_when_chosen() {
        let (mut nat, now) = (Nat::default(), Instant::now());
        let capture = Verdict::Capture {
            rule: "rule".into(),
        };
        for (source, port) in [("192.168.1.5:50003", 3478), ("[fd00::5]:50003", 53)] {
            let destination = if source.starts_with('[') {
                format!("[2001:db8::8]:{port}")
            } else {
                format!("8.8.8.8:{port}")
            };
            let mut packet = tcp(source, &destination, 0);
            packet[if source.starts_with('[') { 6 } else { 9 }] = UDP;
            let original = packet.clone();
            assert_eq!(
                handle(&mut packet, RELAY, &mut nat, now, &mut covered, &tunnel),
                capture
            );
            assert_eq!(packet, original, "captured packets are not rewritten");
        }
        let udp = |port: u16| {
            let mut packet = tcp("192.168.1.5:50004", &format!("8.8.8.8:{port}"), 0);
            packet[9] = UDP;
            packet
        };
        assert_eq!(
            handle(&mut udp(443), RELAY, &mut nat, now, &mut covered, &tunnel),
            Verdict::Quic {
                rule: "rule".into()
            }
        );
        assert_eq!(
            handle(
                &mut udp(443),
                RELAY,
                &mut nat,
                now,
                &mut covered,
                &tunnel_quic
            ),
            capture
        );
        assert_eq!(
            handle(&mut udp(443), RELAY, &mut nat, now, &mut foreign, &tunnel),
            Verdict::Pass
        );
        assert!(nat.is_empty());
    }

    #[test]
    fn fragmented_datagrams_of_tunnelled_rules_are_dropped_whole() {
        let (mut nat, now) = (Nat::default(), Instant::now());
        let first = |more: bool, offset: u16| {
            let mut packet = tcp("192.168.1.5:50003", "8.8.8.8:3478", 0);
            packet[9] = UDP;
            packet[4..6].copy_from_slice(&900u16.to_be_bytes());
            let field = offset | if more { 0x2000 } else { 0 };
            packet[6..8].copy_from_slice(&field.to_be_bytes());
            packet
        };
        assert_eq!(
            handle(
                &mut first(true, 0),
                RELAY,
                &mut nat,
                now,
                &mut covered,
                &tunnel
            ),
            Verdict::Fragment {
                rule: "rule".into()
            }
        );
        assert_eq!(
            handle(
                &mut first(false, 185),
                RELAY,
                &mut nat,
                now,
                &mut covered,
                &tunnel
            ),
            Verdict::Drop
        );
        // Followers of datagrams that were not dropped pass, and the memory fades.
        let mut other = first(false, 185);
        other[4..6].copy_from_slice(&901u16.to_be_bytes());
        assert_eq!(
            handle(&mut other, RELAY, &mut nat, now, &mut covered, &tunnel),
            Verdict::Pass
        );
        nat.purge(now + FRAGMENT_WINDOW);
        assert_eq!(
            handle(
                &mut first(false, 185),
                RELAY,
                &mut nat,
                now,
                &mut covered,
                &tunnel
            ),
            Verdict::Pass
        );
    }

    #[test]
    fn fragmented_datagrams_of_blocked_rules_and_quic_are_dropped_whole() {
        // IPv4: the fragment field; IPv6: a fragment header after a destination options one.
        let fragment = |destination: &str, id: u16, more: bool, offset: u16| {
            let ipv6 = destination.starts_with('[');
            let source = if ipv6 {
                "[fd00::5]:50003"
            } else {
                "192.168.1.5:50003"
            };
            let mut packet = tcp(source, destination, 0);
            let field =
                offset << if ipv6 { 3 } else { 0 } | u16::from(more) << if ipv6 { 0 } else { 13 };
            if ipv6 {
                packet[6] = 60;
                let mut headers = vec![44, 0, 0, 0, 0, 0, 0, 0, UDP, 0];
                headers.extend(field.to_be_bytes());
                headers.extend(u32::from(id).to_be_bytes());
                packet.splice(40..40, headers);
            } else {
                packet[9] = UDP;
                packet[4..6].copy_from_slice(&id.to_be_bytes());
                packet[6..8].copy_from_slice(&field.to_be_bytes());
            }
            packet
        };
        type Policy = fn(&str) -> udp::Policy;
        let cases: [(&str, Policy, Verdict); 5] = [
            (
                "8.8.8.8:3478",
                blocked,
                Verdict::Blocked {
                    rule: "rule".into(),
                },
            ),
            (
                "[2001:db8::8]:3478",
                blocked,
                Verdict::Blocked {
                    rule: "rule".into(),
                },
            ),
            (
                "8.8.8.8:443",
                tunnel,
                Verdict::Quic {
                    rule: "rule".into(),
                },
            ),
            (
                "[2001:db8::8]:443",
                tunnel,
                Verdict::Quic {
                    rule: "rule".into(),
                },
            ),
            (
                "[2001:db8::8]:3478",
                tunnel,
                Verdict::Fragment {
                    rule: "rule".into(),
                },
            ),
        ];
        for (destination, policy, verdict) in cases {
            let (mut nat, now) = (Nat::default(), Instant::now());
            let mut send =
                |packet: &mut Vec<u8>, owner: &mut dyn FnMut(u8, &Origin) -> Option<String>| {
                    handle(packet, RELAY, &mut nat, now, owner, &policy)
                };
            assert_eq!(
                send(&mut fragment(destination, 900, true, 0), &mut covered),
                verdict,
                "{destination}"
            );
            for offset in [185, 370] {
                assert_eq!(
                    send(
                        &mut fragment(destination, 900, offset == 185, offset),
                        &mut covered
                    ),
                    Verdict::Drop,
                    "{destination}"
                );
            }
            // Datagrams of other processes and their followers pass.
            assert_eq!(
                send(&mut fragment(destination, 901, true, 0), &mut foreign),
                Verdict::Pass
            );
            assert_eq!(
                send(&mut fragment(destination, 901, false, 185), &mut covered),
                Verdict::Pass,
                "{destination}"
            );
        }
        // Blocked name resolution passes whole.
        let (mut nat, now) = (Nat::default(), Instant::now());
        for (more, offset) in [(true, 0), (false, 185)] {
            assert_eq!(
                handle(
                    &mut fragment("8.8.8.8:53", 902, more, offset),
                    RELAY,
                    &mut nat,
                    now,
                    &mut covered,
                    &blocked
                ),
                Verdict::Pass
            );
        }
    }

    #[test]
    fn finished_and_idle_connections_leave_the_table() {
        let (mut nat, start) = (Nat::default(), Instant::now());
        let open = |nat: &mut Nat, port: u16| {
            let mut syn = tcp(&format!("192.168.1.5:{port}"), "10.0.0.1:443", 0x02);
            handle(&mut syn, RELAY, nat, start, &mut covered, &blocked);
        };
        open(&mut nat, 1);
        open(&mut nat, 2);
        open(&mut nat, 3);
        // 1: both sides finish. 2: reset. 3: stays idle.
        let mut fin = tcp("192.168.1.5:1", "10.0.0.1:443", 0x11);
        handle(&mut fin, RELAY, &mut nat, start, &mut foreign, &blocked);
        nat.purge(start + CLOSED_FLOW * 2);
        assert_eq!(nat.len(), 3, "a half-closed connection is still alive");
        let mut fin = tcp("192.168.1.5:40000", "10.0.0.1:1", 0x11);
        handle(&mut fin, RELAY, &mut nat, start, &mut foreign, &blocked);
        let mut reset = tcp("192.168.1.5:2", "10.0.0.1:443", 0x04);
        handle(&mut reset, RELAY, &mut nat, start, &mut foreign, &blocked);
        nat.purge(start + CLOSED_FLOW / 2);
        assert_eq!(nat.len(), 3);
        nat.purge(start + CLOSED_FLOW * 2);
        assert_eq!(nat.len(), 1);
        nat.purge(start + IDLE_FLOW * 2);
        assert!(nat.is_empty());
    }

    struct Tree(HashMap<u32, (&'static str, u32)>);
    impl Processes for Tree {
        fn path(&self, pid: u32) -> Option<String> {
            self.0.get(&pid).map(|(path, _)| (*path).to_owned())
        }
        fn parent(&self, pid: u32) -> Option<u32> {
            self.0.get(&pid).map(|(_, parent)| *parent)
        }
    }
    fn rule(id: &str, path: &str, children: bool) -> DivertRule {
        DivertRule {
            id: id.into(),
            path: path.into(),
            children,
            direct: false,
            proxy: None,
            udp: false,
            quic: false,
        }
    }

    #[test]
    fn rule_changes_are_told_apart_from_unchanged_rules() {
        let mut matcher = Matcher::new(r"C:\KROT\krot.exe");
        assert!(matcher.set_rules(&[
            rule("kept", r"C:\Apps\kept.exe", true),
            rule("edited", r"C:\Apps\old.exe", true),
            rule("removed", r"C:\Apps\gone.exe", true),
        ]));
        let before = matcher.rules.clone();
        assert!(matcher.set_rules(&[
            rule("kept", r"C:\Apps\kept.exe", true),
            rule("edited", r"C:\Apps\new.exe", true),
            rule("added", r"C:\Apps\added.exe", true),
        ]));
        assert!(matcher.unchanged(&before, "kept"));
        for id in ["edited", "removed", "added", "unknown"] {
            assert!(!matcher.unchanged(&before, id), "{id}");
        }
        // The same rules again are no change at all.
        let same = matcher.rules.clone();
        assert!(!matcher.set_rules(&[
            rule("kept", r"C:\Apps\kept.exe", true),
            rule("edited", r"C:\Apps\new.exe", true),
            rule("added", r"C:\Apps\added.exe", true),
        ]));
        assert_eq!(matcher.rules, same);
    }

    #[test]
    fn matcher_follows_paths_children_and_never_captures_krot_itself() {
        let tree = Tree(HashMap::from([
            (10, (r"C:\Apps\Browser.exe", 1)),
            (11, (r"C:\Apps\helper.exe", 10)),
            (12, (r"C:\Apps\deep.exe", 11)),
            (20, (r"C:\Apps\solo.exe", 1)),
            (21, (r"C:\Apps\child.exe", 20)),
            (30, (r"C:\KROT\krot.exe", 1)),
            (31, (r"C:\Apps\spawned.exe", 30)),
            (40, (r"C:\Apps\loop.exe", 40)),
        ]));
        let now = Instant::now();
        let mut matcher = Matcher::new(r"c:\krot\KROT.exe");
        assert_eq!(matcher.decide(10, now, &tree), None, "no rules, no capture");
        matcher.set_rules(&[
            rule("browser", r"c:\apps\browser.exe", true),
            rule("solo", r"C:\Apps\solo.exe", false),
            rule("self", r"C:\KROT\krot.exe", true),
        ]);
        for (pid, expected) in [
            (10, Some("browser")),
            (11, Some("browser")),
            (12, Some("browser")),
            (20, Some("solo")),
            (21, None),
            (30, None),
            (31, None),
            (40, None),
            (99, None),
        ] {
            assert_eq!(
                matcher.decide(pid, now, &tree).as_deref(),
                expected,
                "pid {pid}"
            );
        }
        // Answers are remembered briefly and forgotten when the rules change.
        let empty = Tree(HashMap::new());
        assert_eq!(matcher.decide(10, now, &empty).as_deref(), Some("browser"));
        assert_eq!(matcher.decide(10, now + DECISION_TTL * 2, &empty), None);
        assert_eq!(matcher.decide(11, now, &empty).as_deref(), Some("browser"));
        matcher.set_rules(&[rule("solo", r"C:\Apps\solo.exe", false)]);
        assert_eq!(matcher.decide(11, now, &tree), None);
    }

    #[test]
    fn only_the_pinned_driver_files_count_as_present() {
        let directory = tempfile::tempdir().unwrap();
        let names = |missing: Vec<&Component>| -> Vec<_> {
            missing.iter().map(|component| component.name).collect()
        };
        assert_eq!(
            names(missing_components(directory.path())),
            ["WinDivert.dll", "WinDivert64.sys"]
        );
        // A file with the right name and other content is still missing.
        std::fs::write(directory.path().join("WinDivert.dll"), b"other build").unwrap();
        assert_eq!(missing_components(directory.path()).len(), 2);
    }

    fn owner_table(rows: &[Vec<u8>]) -> Vec<u8> {
        let mut table = (rows.len() as u32).to_le_bytes().to_vec();
        table.extend(rows.iter().flatten());
        table
    }

    #[test]
    fn tcp_owner_is_read_from_both_system_table_layouts() {
        fn row(size: usize, fields: &[(usize, u32)], ports: &[(usize, u16)]) -> Vec<u8> {
            let mut row = vec![0u8; size];
            for (at, value) in fields {
                row[*at..*at + 4].copy_from_slice(&value.to_le_bytes());
            }
            for (at, port) in ports {
                row[*at..*at + 2].copy_from_slice(&port.to_be_bytes());
            }
            row
        }
        let tcp4 = owner_table(&[
            row(24, &[(20, 100)], &[(8, 50000), (16, 80)]),
            row(24, &[(20, 200)], &[(8, 50000), (16, 443)]),
            row(24, &[(20, 300)], &[(8, 50001), (16, 443)]),
        ]);
        assert_eq!(tcp_table_owner(&tcp4, false, 50000, 443), Some(200));
        assert_eq!(tcp_table_owner(&tcp4, false, 50000, 22), Some(100));
        assert_eq!(tcp_table_owner(&tcp4, false, 50002, 443), None);
        let tcp6 = owner_table(&[row(56, &[(52, 400)], &[(20, 50000), (44, 443)])]);
        assert_eq!(tcp_table_owner(&tcp6, true, 50000, 443), Some(400));
        // A count larger than the buffer and a truncated buffer are both harmless.
        let mut short = tcp4.clone();
        short[0] = 200;
        short.truncate(4 + 24 + 10);
        assert_eq!(tcp_table_owner(&short, false, 50000, 80), Some(100));
        assert_eq!(tcp_table_owner(&[1, 0], false, 1, 1), None);
    }
}
