//! One owner per configuration; the desktop talks to it over authenticated loopback JSON.
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore},
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(windows, test))]
use crate::apps::DivertRule;
use crate::{
    apps::{AppRule, AppRuntime, Apps, DivertReport, DivertStats, Interceptor},
    config::{Config, Store, Tunnel, atomic_json},
    journal::Level,
    ssh::{Manager, PendingPrompt, Runtime},
};

const MAX_MESSAGE: usize = 8 * 1024 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const LINK_JOURNAL_INTERVAL: Duration = Duration::from_secs(60);
const CONFIG_CHANGED: &str = "Конфигурация изменилась. Обновите состояние и повторите сохранение.";

#[derive(Debug)]
struct StaleConfig;

impl std::fmt::Display for StaleConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(CONFIG_CHANGED)
    }
}

impl std::error::Error for StaleConfig {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedSave {
    before: Config,
    config: Config,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub version: Option<String>,
    pub config: Config,
    pub runtimes: HashMap<String, Runtime>,
    pub prompts: HashMap<String, PendingPrompt>,
    #[serde(default)]
    pub activation: u64,
    #[serde(default)]
    pub apps: Vec<AppRule>,
    #[serde(default)]
    pub app_runtimes: HashMap<String, AppRuntime>,
    /// Why application traffic cannot be intercepted; empty when it can.
    #[serde(default)]
    pub apps_unavailable: String,
    /// The elevated helper is running and intercepts traffic.
    #[serde(default)]
    pub divert_attached: bool,
    /// Why the helper last failed to start.
    #[serde(default)]
    pub divert_error: String,
    /// The user's UDP choices: relay consent per tunnel, QUIC per rule.
    #[serde(default)]
    pub udp: crate::udp::consent::UdpSettings,
    /// Why the UDP settings file could not be read; UDP stays off meanwhile.
    #[serde(default)]
    pub udp_error: String,
    #[serde(default)]
    pub udp_runtimes: HashMap<String, crate::ssh::UdpRuntime>,
    #[serde(default)]
    pub udp_metrics: HashMap<String, crate::udp::transport::TransportMetrics>,
    /// Background-side routing metrics per tunnel.
    #[serde(default)]
    pub udp_routing: HashMap<String, crate::udp::router::TunnelRouting>,
    /// UDP traffic per rule through the tunnel.
    #[serde(default)]
    pub udp_rules: HashMap<String, crate::udp::router::RuleMetrics>,
    /// The helper's part of each rule's UDP path, while it is attached.
    #[serde(default)]
    pub udp_helper: HashMap<String, crate::divert::link::HelperUdpStats>,
    /// Delay, losses, reconnects and traffic of each started tunnel's SSH session.
    #[serde(default)]
    pub links: HashMap<String, crate::link::LinkStats>,
    /// The last speed or stability test of each tunnel, by tunnel.
    #[serde(default)]
    pub tests: HashMap<String, crate::quality::TestStatus>,
}

const DIVERT_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause between attempts to start the helper without asking the user; it doubles after
/// every failed attempt, up to 32 times. An attempt has failed until the helper attaches:
/// a started task says nothing about the helper it starts.
const DIVERT_RETRY: Duration = Duration::from_secs(60);
/// Starts in a row after which a helper that never attaches is reported as failed, so the
/// window asks for consent again instead of running the remembered task. The starts go on:
/// what kept the helper away may pass.
const DIVERT_SILENT_STARTS: u32 = 3;
/// A helper that stays attached this long has started well. One that goes away sooner counts
/// as a start that failed, so a helper that attaches and crashes is not started again at once.
const DIVERT_STABLE: Duration = Duration::from_secs(60);
const DIVERT_SILENT_ERROR: &str =
    "Помощник перехвата запускается, но не остаётся подключённым. Нажмите «Предоставить права…».";
const MAX_APP_LOGS: usize = 200;
const MAX_REPORT_LOGS: usize = 1000;

/// The last word from the elevated helper and what it has reported so far.
#[derive(Default)]
struct Divert {
    seen: Option<Instant>,
    stats: HashMap<String, DivertStats>,
    udp: HashMap<String, crate::divert::link::HelperUdpStats>,
    logs: HashMap<String, Vec<(String, Option<Level>)>>,
    error: String,
    /// Whether the journal last recorded the helper as attached.
    journaled: bool,
}

impl Divert {
    /// Records when the helper attaches and when its reports stop: a helper killed, for
    /// example by an antivirus, leaves no record of its own. Returns whether it recorded.
    fn journal_presence(&mut self) -> bool {
        let attached = self.attached();
        if attached == self.journaled {
            return false;
        }
        self.journaled = attached;
        if attached {
            crate::journal::write(crate::journal::Level::Info, "Помощник перехвата подключён.");
        } else {
            crate::journal::write(
                crate::journal::Level::Warn,
                "Помощник перехвата отключился: отчёты больше не приходят.",
            );
        }
        true
    }
    fn attached(&self) -> bool {
        self.seen
            .is_some_and(|seen| seen.elapsed() < DIVERT_TIMEOUT)
    }
    /// Enabled rules wait for a helper that has not failed: start it without a question.
    fn wanted(&self, apps: &Apps) -> bool {
        cfg!(windows)
            && apps.rules.iter().any(|rule| rule.enabled)
            && !self.attached()
            && (self.error.is_empty() || self.error == DIVERT_SILENT_ERROR)
    }
}

/// Paces the starts of the helper that ask the user nothing by how they end.
struct DivertRetry {
    at: Instant,
    /// Failed attempts in a row; the blocking start adds its own failures.
    failures: Arc<AtomicU64>,
    /// A start went through and the helper has not attached since.
    started: Arc<AtomicBool>,
    /// Starts in a row that went through without the helper attaching for long.
    silent: u32,
    /// The current attachment: when it began and when the helper was last seen attached.
    session: Option<(Instant, Instant)>,
}

impl DivertRetry {
    fn new(now: Instant) -> Self {
        Self {
            at: now,
            failures: Arc::default(),
            started: Arc::default(),
            silent: 0,
            session: None,
        }
    }
    /// The helper is attached. Once it has stayed for `DIVERT_STABLE`, every count starts
    /// over and a helper that goes away later is started again at once.
    fn attached(&mut self, now: Instant) {
        // The helper went away unnoticed, while it was not wanted: this is another one.
        if self
            .session
            .is_some_and(|(_, last)| now.saturating_duration_since(last) > DIVERT_TIMEOUT)
        {
            self.end_session();
        }
        let (since, last) = self.session.get_or_insert((now, now));
        *last = now;
        self.started.store(false, Ordering::Relaxed);
        if now.saturating_duration_since(*since) >= DIVERT_STABLE {
            self.at = now;
            self.failures.store(0, Ordering::Relaxed);
            self.silent = 0;
        }
    }
    /// A helper that went away before it proved stable is a start that failed: the next start
    /// waits for the pause of the failures so far, counted from its going away at the latest,
    /// and the pause after it is longer.
    fn end_session(&mut self) {
        if let Some((since, last)) = self.session.take()
            && last.saturating_duration_since(since) < DIVERT_STABLE
        {
            self.started.store(true, Ordering::Relaxed);
            let failures = self.failures.load(Ordering::Relaxed).min(5) as u32;
            self.at = self.at.max(last + DIVERT_RETRY * 2u32.pow(failures));
        }
    }
    /// For a wanted helper that is not attached: `None` to wait, otherwise start it now, with
    /// `true` when the starts so far went through and the helper never attached for long.
    fn due(&mut self, now: Instant) -> Option<bool> {
        self.end_session();
        if now < self.at {
            return None;
        }
        if self.started.swap(false, Ordering::Relaxed) {
            self.failures.fetch_add(1, Ordering::Relaxed);
            self.silent += 1;
        }
        let failures = self.failures.load(Ordering::Relaxed).min(5) as u32;
        self.at = now + DIVERT_RETRY * 2u32.pow(failures);
        Some(self.silent >= DIVERT_SILENT_STARTS)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckedApps {
    before: Vec<AppRule>,
    rules: Vec<AppRule>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    port: u16,
    token: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Owner(Metadata);

/// Shared by the client and the owner check, so both read the address the same way.
fn read_metadata(store: &Store) -> Result<Option<Metadata>> {
    let stream = match std::fs::File::open(store.sidecar(".background.json")) {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut raw = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(stream, 4097), &mut raw)?;
    ensure!(raw.len() <= 4096, "Некорректный адрес фонового процесса.");
    let metadata: Metadata =
        serde_json::from_slice(&raw).context("Некорректный адрес фонового процесса.")?;
    metadata.validate()?;
    Ok(Some(metadata))
}

pub(crate) fn observe_owner(store: &Store) -> Result<Option<Owner>> {
    Ok(read_metadata(store)?.map(Owner))
}

#[cfg(windows)]
/// Port and token of the running background КРОТ, which the interception service passes to
/// its helper: the service itself never reads the user's files.
pub(crate) fn endpoint(store: &Store) -> Result<Option<(u16, Zeroizing<String>)>> {
    Ok(read_metadata(store)?.map(|metadata| (metadata.port, Zeroizing::new(metadata.token))))
}

impl Metadata {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.port != 0 && hex_token(&self.token),
            "Некорректный адрес фонового процесса."
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    proof: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    token: String,
    command: String,
    #[serde(default)]
    payload: Value,
}

fn hex_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn proof(token: &str, nonce: &str) -> Hmac<Sha256> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC accepts any key size");
    mac.update(nonce.as_bytes());
    mac
}

async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    (&mut *reader)
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut data)
        .await?;
    ensure!(
        data.len() <= limit && data.last() == Some(&b'\n'),
        "Неверный размер или незавершённое сообщение."
    );
    Ok(data)
}

fn scrub_answer(command: &str, payload: &mut Value) {
    if command == "answer"
        && let Some(Value::String(secret)) = payload.get_mut("value")
    {
        secret.zeroize();
    }
}

#[derive(Clone)]
pub struct Client {
    pub path: PathBuf,
    /// The address given by the service instead of one read from `path`.
    endpoint: Option<Metadata>,
}

/// Test helper: waits up to 3 s until the daemon answers.
#[cfg(test)]
pub(crate) async fn wait_until_serving(client: &Client) {
    timeout(Duration::from_secs(3), async {
        while client.snapshot().await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the daemon did not start");
}

impl Client {
    pub fn new(store: &Store) -> Self {
        Self {
            path: store.path.clone(),
            endpoint: None,
        }
    }

    /// A client of the background process at a known address, for the helper that the
    /// interception service starts: it has no configuration path to read the address from.
    pub fn fixed(port: u16, token: &str) -> Result<Self> {
        let metadata = Metadata {
            port,
            token: token.to_owned(),
        };
        metadata.validate()?;
        Ok(Self {
            path: PathBuf::new(),
            endpoint: Some(metadata),
        })
    }

    pub async fn snapshot(&self) -> Result<Snapshot> {
        serde_json::from_value(self.request("snapshot", Value::Null).await?)
            .context("Некорректное состояние КРОТ.")
    }

    pub async fn request(&self, command: &str, payload: Value) -> Result<Value> {
        self.request_to(command, payload, None).await
    }

    async fn request_to(
        &self,
        command: &str,
        payload: Value,
        owner: Option<&Owner>,
    ) -> Result<Value> {
        timeout(REQUEST_TIMEOUT, self.request_inner(command, payload, owner))
            .await
            .context("Фоновый КРОТ не ответил вовремя.")?
    }

    /// Opens the helper's binary UDP channel: an authenticated request whose connection then
    /// carries frames in both directions.
    pub async fn attach_udp(&self) -> Result<BufReader<TcpStream>> {
        let version = json!({"version": krot_udp_proto::VERSION});
        let (value, stream) = timeout(
            REQUEST_TIMEOUT,
            self.exchange("udp_attach", version.clone(), None),
        )
        .await
        .context("Фоновый КРОТ не ответил вовремя.")??;
        ensure!(value == version, "Фоновый КРОТ другой версии.");
        Ok(stream)
    }

    async fn request_inner(
        &self,
        command: &str,
        payload: Value,
        owner: Option<&Owner>,
    ) -> Result<Value> {
        Ok(self.exchange(command, payload, owner).await?.0)
    }

    fn metadata(&self) -> Result<Metadata> {
        match &self.endpoint {
            Some(metadata) => Ok(metadata.clone()),
            None => read_metadata(&Store::new(&self.path)?)?.context("Фоновый КРОТ не запущен."),
        }
    }

    async fn exchange(
        &self,
        command: &str,
        mut payload: Value,
        owner: Option<&Owner>,
    ) -> Result<(Value, BufReader<TcpStream>)> {
        let metadata = self.metadata()?;
        ensure!(
            owner.is_none_or(|owner| owner.0 == metadata),
            "Предыдущий КРОТ уже сменился. Проверьте новый процесс и повторите выбор."
        );
        let stream = timeout(
            AUTH_TIMEOUT,
            TcpStream::connect(("127.0.0.1", metadata.port)),
        )
        .await??;
        stream.set_nodelay(true)?;
        let nonce = hex::encode(rand::random::<[u8; 32]>());
        let challenge = serde_json::to_vec(&json!({"nonce":nonce}))?;
        let mut reader = BufReader::new(stream);
        timeout(AUTH_TIMEOUT, async {
            reader.get_mut().write_all(&challenge).await?;
            reader.get_mut().write_all(b"\n").await?;
            let answer: Proof = serde_json::from_slice(&read_line(&mut reader, 4096).await?)?;
            ensure!(
                hex_token(&answer.proof),
                "Не удалось подтвердить фоновый процесс КРОТ."
            );
            proof(&metadata.token, &nonce)
                .verify_slice(&hex::decode(answer.proof)?)
                .map_err(|_| anyhow::anyhow!("Не удалось подтвердить фоновый процесс КРОТ."))?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let mut request = Request {
            token: metadata.token,
            command: command.to_owned(),
            payload: std::mem::take(&mut payload),
        };
        let encoded = serde_json::to_vec(&request);
        scrub_answer(command, &mut request.payload);
        let mut encoded = Zeroizing::new(encoded?);
        ensure!(
            encoded.len() < MAX_MESSAGE,
            "Запрос превышает допустимый размер."
        );
        encoded.push(b'\n');
        reader.get_mut().write_all(&encoded).await?;
        encoded.zeroize();
        let response: Value = serde_json::from_slice(&read_line(&mut reader, MAX_MESSAGE).await?)?;
        match response.get("ok").and_then(Value::as_bool) {
            Some(true)
                if response.as_object().is_some_and(|o| o.len() == 2)
                    && response.get("value").is_some() =>
            {
                Ok((response["value"].clone(), reader))
            }
            Some(false) if response.as_object().is_some_and(|o| o.len() == 2) => {
                let message = response
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() <= 4096)
                    .context("Некорректный ответ фонового процесса.")?;
                bail!("{message}")
            }
            _ => bail!("Некорректный ответ фонового процесса."),
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Default)]
pub(crate) struct DivertSync {
    owner: Option<Metadata>,
    send_levels: bool,
    pending: Vec<(String, String, Level)>,
}

#[cfg(any(windows, test))]
impl DivertSync {
    /// Keep one report in flight. Any overflow waits in the bounded producer queue.
    pub(crate) fn collect_logs(&mut self, incoming: &mut Vec<(String, String, Level)>) {
        let count = incoming.len().min(MAX_REPORT_LOGS - self.pending.len());
        self.pending.extend(incoming.drain(..count));
    }

    /// One report per tick. The first reply from each owner supplies both the current
    /// rules and the journal format. Only a valid rules reply acknowledges a batch.
    pub(crate) async fn send(
        &mut self,
        client: &Client,
        mut report: DivertReport,
    ) -> Result<Option<Vec<DivertRule>>> {
        let owner = Owner(client.metadata()?);
        let known = self.owner.as_ref() == Some(&owner.0);
        if known {
            report.set_logs(&self.pending, self.send_levels);
        }
        let reply = client
            .request_to("divert_sync", json!(report), Some(&owner))
            .await?;
        if reply["stop"].as_bool() == Some(true) {
            return Ok(None);
        }
        let rules = serde_json::from_value(reply["rules"].clone())
            .context("Некорректный ответ фонового процесса.")?;
        if known {
            self.pending.clear();
        }
        self.owner = Some(owner.0);
        self.send_levels = reply["log_levels"].as_bool() == Some(true);
        Ok(Some(rules))
    }
}

pub(crate) fn try_lease(store: &Store) -> Result<Option<File>> {
    match store.lock() {
        Ok(lease) => Ok(Some(lease)),
        Err(error)
            if error.downcast_ref::<std::io::Error>().is_some_and(|cause| {
                cause.raw_os_error() == fs2::lock_contended_error().raw_os_error()
            }) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Stop only the authenticated owner, then wait for both the daemon and its window.
pub async fn stop_and_wait(store: &Store) -> Result<()> {
    let owner = if try_lease(store)?.is_none() {
        observe_owner(store)?
    } else {
        None
    };
    stop_selected_and_wait(store, owner.as_ref()).await
}

pub(crate) async fn stop_selected_and_wait(store: &Store, owner: Option<&Owner>) -> Result<()> {
    if try_lease(store)?.is_none() {
        let owner = owner.context(
            "Владелец конфигурации сменился или недоступен. Повторите выбор предыдущего КРОТа.",
        )?;
        timeout(
            REQUEST_TIMEOUT,
            Client::new(store).request_inner("shutdown", Value::Null, Some(owner)),
        )
        .await
        .context("Фоновый КРОТ не ответил вовремя.")?
        .context(
            "Не удалось штатно завершить предыдущий КРОТ. Процессы не остановлены принудительно.",
        )?;
    }
    let ui = Store::new(store.sidecar(".ui"))?;
    // The elevated helper runs the old executable until it notices the daemon is gone.
    let divert = Store::new(store.sidecar(".divert"))?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(_daemon) = try_lease(store)?
            && let Some(_window) = try_lease(&ui)?
            && let Some(_helper) = try_lease(&divert)?
        {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "Предыдущий КРОТ ещё завершает работу. Дождитесь закрытия его окна и повторите запуск."
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn ensure_running(store: &Store) -> Result<Client> {
    let guard = crate::update::startup_guard().await?;
    let client = Client::new(store);
    if timeout(Duration::from_millis(300), client.snapshot())
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return Ok(client);
    }
    store.load()?;
    let mut command = tokio::process::Command::new(std::env::current_exe()?);
    command
        .arg("--config")
        .arg(&store.path)
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        command.creation_flags(0x0800_0000 | 0x0000_0200);
    }
    let mut child = command
        .spawn()
        .context("Не удалось запустить фоновый КРОТ.")?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    drop(guard);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if timeout(Duration::from_millis(300), client.snapshot())
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return Ok(client);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if store.lock().is_err() {
        bail!(
            "Конфигурация занята другим экземпляром КРОТ. Остановите прежний процесс и повторите запуск."
        );
    }
    bail!("Не удалось запустить фоновый КРОТ. Проверьте конфигурацию и права доступа.")
}

struct Owned {
    config: Config,
    apps: Apps,
    divert: Divert,
    manager: Manager,
    udp: crate::udp::consent::UdpSettings,
    udp_error: String,
}

const UDP_BROKEN: &str = "Файл настроек UDP повреждён. Исправьте или удалите его, затем повторите.";

impl Owned {
    /// SOCKS tunnels whose user agreed to the relay.
    fn udp_tunnels(&self) -> HashSet<String> {
        self.config
            .tunnels
            .iter()
            .filter(|tunnel| tunnel.kind == "D" && self.udp.consented(tunnel))
            .map(|tunnel| tunnel.id.clone())
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UdpTunnelChoice {
    id: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UdpRuleChoice {
    id: String,
    quic: bool,
}

struct Service {
    store: Store,
    token: String,
    router: Arc<crate::udp::router::Router>,
    owned: Mutex<Owned>,
    shutdown: CancellationToken,
    closed: CancellationToken,
    activation: AtomicU64,
    tests: crate::quality::Tests,
}

impl Service {
    async fn execute(&self, command: &str, payload: Value) -> Result<Value> {
        ensure!(
            !self.shutdown.is_cancelled(),
            "Фоновый КРОТ завершает работу."
        );
        let mut owned = self.owned.lock().await;
        match command {
            "snapshot" if payload.is_null() => {
                let (runtimes, prompts) = owned.manager.snapshot().await;
                let states = runtimes
                    .iter()
                    .map(|(id, runtime)| (id.clone(), runtime.state.clone()))
                    .collect();
                let unavailable = crate::apps::unavailable();
                let attached = owned.divert.attached();
                let interceptor = if attached {
                    Interceptor::Attached
                } else if unavailable.is_empty() {
                    Interceptor::Detached
                } else {
                    Interceptor::Unavailable
                };
                let app_runtimes = owned
                    .apps
                    .rules
                    .iter()
                    .map(|rule| {
                        let state =
                            crate::apps::state(rule, &owned.config.tunnels, &states, interceptor);
                        let stats = owned
                            .divert
                            .stats
                            .get(&rule.id)
                            .filter(|_| attached)
                            .cloned()
                            .unwrap_or_default();
                        let (logs, log_levels) = owned
                            .divert
                            .logs
                            .get(&rule.id)
                            .into_iter()
                            .flatten()
                            .cloned()
                            .unzip();
                        (
                            rule.id.clone(),
                            AppRuntime {
                                state: state.into(),
                                connections: stats.connections,
                                total: stats.total,
                                sent: stats.sent,
                                received: stats.received,
                                logs,
                                log_levels,
                            },
                        )
                    })
                    .collect();
                let mut udp_runtimes = HashMap::new();
                let mut udp_metrics = HashMap::new();
                for (id, (runtime, metrics)) in owned.manager.udp_snapshot().await {
                    if let Some(metrics) = metrics {
                        udp_metrics.insert(id.clone(), metrics);
                    }
                    udp_runtimes.insert(id, runtime);
                }
                Ok(serde_json::to_value(Snapshot {
                    udp_routing: self.router.tunnel_metrics(),
                    udp_rules: self.router.rule_metrics(),
                    udp_helper: if attached {
                        owned.divert.udp.clone()
                    } else {
                        HashMap::new()
                    },
                    udp: owned.udp.clone(),
                    udp_error: owned.udp_error.clone(),
                    udp_runtimes,
                    udp_metrics,
                    links: owned.manager.link_snapshot().await,
                    tests: self.tests.snapshot(),
                    apps: owned.apps.rules.clone(),
                    app_runtimes,
                    apps_unavailable: unavailable.into(),
                    divert_attached: attached,
                    divert_error: owned.divert.error.clone(),
                    version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                    config: owned.config.clone(),
                    runtimes,
                    prompts,
                    activation: self.activation.load(Ordering::Relaxed),
                })?)
            }
            "activate" if payload.is_null() => {
                self.activation.fetch_add(1, Ordering::Relaxed);
                Ok(Value::Null)
            }
            "save" | "save_checked" => {
                let next = if command == "save_checked" {
                    let update: CheckedSave =
                        serde_json::from_value(payload).context("Некорректная конфигурация.")?;
                    if update.before != owned.config {
                        return Err(StaleConfig.into());
                    }
                    update.config
                } else {
                    serde_json::from_value::<Config>(payload)
                        .context("Некорректная конфигурация.")?
                };
                next.validate()?;
                self.store.save(&next)?;
                let next = self.store.load()?;
                // Consent ends with the tunnel, its SOCKS mode or its server: the relay leaves
                // the server it was given for, and the new server needs its own consent.
                let retired: Vec<Tunnel> = owned
                    .config
                    .tunnels
                    .iter()
                    .filter(|old| owned.udp.consented(old))
                    .filter(|old| {
                        next.tunnels
                            .iter()
                            .find(|new| new.id == old.id)
                            .is_none_or(|new| {
                                new.kind != "D"
                                    || crate::udp::consent::server(new)
                                        != crate::udp::consent::server(old)
                            })
                    })
                    .cloned()
                    .collect();
                if !retired.is_empty() {
                    let mut udp = owned.udp.clone();
                    for old in &retired {
                        udp.tunnels.remove(&old.id);
                    }
                    if owned.udp_error.is_empty() {
                        crate::udp::consent::save(&self.store, &udp)?;
                        owned.udp = udp;
                    }
                    let enabled = owned.udp_tunnels();
                    owned.manager.set_udp(enabled).await;
                }
                let changed: Vec<_> = owned
                    .config
                    .tunnels
                    .iter()
                    .filter(|old| !next.tunnels.iter().any(|new| *old == new))
                    .map(|t| t.id.clone())
                    .collect();
                // Removal talks to the server: it runs apart from this command and its lock,
                // with the secrets the tunnel holds before it stops.
                for old in retired {
                    owned.manager.retire_udp(old).await;
                }
                for id in &changed {
                    owned.manager.stop(id).await?;
                }
                for t in &next.tunnels {
                    if t.enabled && (!owned.config.tunnels.iter().any(|old| old == t)) {
                        owned.manager.start(t.clone()).await?;
                    }
                }
                owned.config = next;
                if owned.udp_error.is_empty() {
                    let mut udp = owned.udp.clone();
                    udp.retain_known(
                        owned.config.tunnels.iter().map(|tunnel| tunnel.id.as_str()),
                        owned.apps.rules.iter().map(|rule| rule.id.as_str()),
                    );
                    if udp != owned.udp && crate::udp::consent::save(&self.store, &udp).is_ok() {
                        owned.udp = udp;
                    }
                }
                let udp = owned.udp_tunnels();
                owned.manager.set_udp(udp).await;
                Ok(Value::Null)
            }
            "udp_tunnel" => {
                let choice: UdpTunnelChoice =
                    serde_json::from_value(payload).context("Некорректный выбор UDP.")?;
                ensure!(owned.udp_error.is_empty(), UDP_BROKEN);
                ensure!(
                    owned
                        .config
                        .tunnels
                        .iter()
                        .any(|tunnel| tunnel.id == choice.id && tunnel.kind == "D"),
                    "UDP через сервер доступен только для сохранённого туннеля типа D."
                );
                let tunnel = owned
                    .config
                    .tunnels
                    .iter()
                    .find(|tunnel| tunnel.id == choice.id)
                    .cloned()
                    .context("Сохранённый туннель не найден.")?;
                let mut next = owned.udp.clone();
                if choice.enabled {
                    next.tunnels.insert(
                        choice.id,
                        crate::udp::consent::TunnelUdp {
                            enabled: true,
                            server: crate::udp::consent::server(&tunnel),
                        },
                    );
                } else {
                    next.tunnels.remove(&choice.id);
                }
                next.retain_known(
                    owned.config.tunnels.iter().map(|tunnel| tunnel.id.as_str()),
                    owned.apps.rules.iter().map(|rule| rule.id.as_str()),
                );
                let was = owned.udp.consented(&tunnel);
                crate::udp::consent::save(&self.store, &next)?;
                owned.udp = next;
                let udp = owned.udp_tunnels();
                owned.manager.set_udp(udp).await;
                // Consent is revoked at once; taking the relay off the server runs apart.
                if was && !choice.enabled {
                    owned.manager.retire_udp(tunnel).await;
                }
                Ok(Value::Null)
            }
            "udp_rule" => {
                let choice: UdpRuleChoice =
                    serde_json::from_value(payload).context("Некорректный выбор UDP.")?;
                ensure!(owned.udp_error.is_empty(), UDP_BROKEN);
                ensure!(
                    owned.apps.rules.iter().any(|rule| rule.id == choice.id),
                    "Сохранённое правило не найдено."
                );
                let mut next = owned.udp.clone();
                next.rules.insert(
                    choice.id,
                    crate::udp::consent::RuleUdp { quic: choice.quic },
                );
                next.retain_known(
                    owned.config.tunnels.iter().map(|tunnel| tunnel.id.as_str()),
                    owned.apps.rules.iter().map(|rule| rule.id.as_str()),
                );
                crate::udp::consent::save(&self.store, &next)?;
                owned.udp = next;
                Ok(Value::Null)
            }
            "start" | "stop" => {
                let id = payload
                    .as_str()
                    .context("Укажите ID сохранённого туннеля.")?;
                let index = owned
                    .config
                    .tunnels
                    .iter()
                    .position(|t| t.id == id)
                    .context("Сохранённый туннель не найден.")?;
                let mut next = owned.config.clone();
                next.tunnels[index].enabled = command == "start";
                self.store.save(&next)?;
                owned.config = next;
                if command == "start" {
                    owned
                        .manager
                        .start(owned.config.tunnels[index].clone())
                        .await?;
                } else {
                    owned.manager.stop(id).await?;
                }
                Ok(Value::Null)
            }
            "apps_save" => {
                let update: CheckedApps =
                    serde_json::from_value(payload).context("Некорректные правила приложений.")?;
                if update.before != owned.apps.rules {
                    return Err(StaleConfig.into());
                }
                for rule in &update.rules {
                    // Untouched rules may wait for a deleted tunnel; new and edited ones may not.
                    if !owned.apps.rules.contains(rule) {
                        crate::apps::validate_rule(rule, &update.rules, &owned.config.tunnels)?;
                    }
                }
                let next = Apps {
                    version: 1,
                    rules: update.rules,
                };
                crate::apps::save(&self.store, &next)?;
                owned.apps = crate::apps::load(&self.store)?;
                Ok(Value::Null)
            }
            "divert_sync" => {
                let report: DivertReport =
                    serde_json::from_value(payload).context("Некорректный отчёт перехвата.")?;
                ensure!(
                    report.log_levels.is_empty() || report.log_levels.len() == report.logs.len(),
                    "Число уровней не совпадает с числом записей журнала."
                );
                ensure!(
                    report.error.chars().count() <= 400
                        && report.logs.len() <= MAX_REPORT_LOGS
                        && report.events.len() <= crate::journal::MAX_PANICS,
                    "Отчёт перехвата превышает допустимый размер."
                );
                if report.version != env!("CARGO_PKG_VERSION") {
                    return Ok(json!({"rules": [], "stop": true}));
                }
                let divert = &mut owned.divert;
                if !report.error.is_empty() {
                    if divert.error != report.error {
                        let text = format!("Помощник перехвата: {}", report.error);
                        crate::journal::write(crate::journal::Level::Error, &text);
                    }
                    divert.error = report.error;
                    divert.seen = None;
                    return Ok(json!({"rules": []}));
                }
                divert.error.clear();
                divert.seen = Some(Instant::now());
                divert.journal_presence();
                for event in &report.events {
                    let text = format!("Помощник перехвата: {event}");
                    crate::journal::write(crate::journal::Level::Error, &text);
                }
                divert.stats = report.stats;
                divert.udp = report.udp;
                for (index, (rule, line)) in report.logs.into_iter().enumerate() {
                    if owned.apps.rules.iter().any(|saved| saved.id == rule) {
                        let lines = owned.divert.logs.entry(rule).or_default();
                        lines.push((
                            line.chars().take(200).collect(),
                            report.log_levels.get(index).copied(),
                        ));
                        if lines.len() > MAX_APP_LOGS {
                            lines.drain(..lines.len() - MAX_APP_LOGS);
                        }
                    }
                }
                let (states, _) = owned.manager.states().await;
                let udp_tunnels = owned.udp_tunnels();
                self.router.set_rules(
                    owned
                        .apps
                        .rules
                        .iter()
                        .filter(|rule| rule.enabled && udp_tunnels.contains(&rule.tunnel_id))
                        .map(|rule| (rule.id.clone(), rule.tunnel_id.clone()))
                        .collect(),
                );
                let udp_up: HashSet<String> = udp_tunnels
                    .into_iter()
                    .filter(|tunnel| self.router.up(tunnel))
                    .collect();
                let rules = crate::apps::divert_rules(
                    &owned.apps.rules,
                    &owned.config.tunnels,
                    &states,
                    &udp_up,
                    &owned.udp,
                );
                Ok(json!({"rules": rules, "log_levels": true}))
            }
            "app_start" | "app_stop" => {
                let id = payload
                    .as_str()
                    .context("Укажите ID сохранённого правила.")?;
                let mut next = owned.apps.clone();
                let rule = next
                    .rules
                    .iter_mut()
                    .find(|rule| rule.id == id)
                    .context("Сохранённое правило не найдено.")?;
                rule.enabled = command == "app_start";
                crate::apps::save(&self.store, &next)?;
                owned.apps = next;
                Ok(Value::Null)
            }
            "answer" => {
                let mut payload = payload;
                ensure!(
                    payload.as_object().is_some_and(|o| o.len() == 2),
                    "Некорректный ответ на запрос подключения."
                );
                let id = payload
                    .get("id")
                    .and_then(Value::as_str)
                    .context("Укажите ID запроса подключения.")?
                    .to_owned();
                let value = payload
                    .get_mut("value")
                    .map(std::mem::take)
                    .context("Укажите ответ на запрос подключения.")?;
                owned.manager.answer(&id, value).await?;
                Ok(Value::Null)
            }
            "test_start" | "test_status" | "test_cancel" => {
                self.tests.execute(&owned.manager, command, payload).await
            }
            "shutdown" if payload.is_null() => {
                self.shutdown.cancel();
                Ok(Value::Null)
            }
            _ => bail!("Неизвестная команда или неверные параметры фонового процесса."),
        }
    }

    async fn handle(&self, stream: TcpStream) -> Result<()> {
        let mut reader = BufReader::new(stream);
        let request = timeout(AUTH_TIMEOUT, async {
            let challenge: Challenge = serde_json::from_slice(&read_line(&mut reader, 4096).await?)?;
            ensure!(hex_token(&challenge.nonce), "Некорректный запрос подтверждения.");
            let answer = json!({"proof":hex::encode(proof(&self.token, &challenge.nonce).finalize().into_bytes())});
            reader.get_mut().write_all(&serde_json::to_vec(&answer)?).await?;
            reader.get_mut().write_all(b"\n").await?;
            let request: Request = serde_json::from_slice(&read_line(&mut reader, MAX_MESSAGE).await?)?;
            ensure!(hex_token(&request.token) && bool::from(request.token.as_bytes().ct_eq(self.token.as_bytes())), "Не удалось подтвердить доступ.");
            Ok::<_, anyhow::Error>(request)
        }).await;
        if let Ok(Ok(request)) = &request
            && request.command == "udp_attach"
        {
            ensure!(
                request.payload == json!({"version": krot_udp_proto::VERSION})
                    && reader.buffer().is_empty(),
                "Некорректный запрос UDP-канала."
            );
            let answer = json!({"ok": true, "value": {"version": krot_udp_proto::VERSION}});
            let mut encoded = serde_json::to_vec(&answer)?;
            encoded.push(b'\n');
            timeout(AUTH_TIMEOUT, reader.get_mut().write_all(&encoded)).await??;
            let stream = reader.into_inner();
            stream.set_nodelay(true)?;
            let (read, write) = stream.into_split();
            self.router.clone().serve(read, write).await;
            return Ok(());
        }
        let is_snapshot = matches!(&request, Ok(Ok(request)) if request.command == "snapshot");
        let (response, shutdown) = match request {
            Ok(Ok(mut request)) => {
                let shutdown = request.command == "shutdown" && request.payload.is_null();
                let payload = std::mem::take(&mut request.payload);
                let result = self.execute(&request.command, payload).await;
                // Only locally authored messages leave this boundary, never serde/SSH/OS details.
                let response = match result {
                    Ok(value) => json!({"ok":true,"value":value}),
                    Err(error) if error.is::<StaleConfig>() => {
                        json!({"ok":false,"error":CONFIG_CHANGED})
                    }
                    Err(error) if error.is::<crate::quality::Refusal>() => {
                        json!({"ok":false,"error":error.to_string()})
                    }
                    Err(error) => {
                        // The reason stays in the owner-only journal; values are hidden there too.
                        crate::journal::write(
                            crate::journal::Level::Warn,
                            &crate::journal::hide_values(&format!(
                                "Команда «{}» не выполнена: {error:#}",
                                request.command.chars().take(40).collect::<String>()
                            )),
                        );
                        json!({"ok":false,"error":"Не удалось выполнить команду. Проверьте данные и обновите состояние КРОТ."})
                    }
                };
                (response, shutdown)
            }
            _ => (
                json!({"ok":false,"error":"Некорректный запрос или доступ к фоновому процессу."}),
                false,
            ),
        };
        if shutdown {
            self.closed.cancelled().await;
        }
        let encoded = encode_response(response, is_snapshot, MAX_MESSAGE)?;
        timeout(AUTH_TIMEOUT, reader.get_mut().write_all(&encoded)).await??;
        Ok(())
    }
}

fn encode_response(mut response: Value, is_snapshot: bool, limit: usize) -> Result<Vec<u8>> {
    let mut encoded = serde_json::to_vec(&response)?;
    if is_snapshot && encoded.len() >= limit {
        // Include the JSON envelope and reserve the newline read_line counts.
        trim_snapshot_logs(&mut response["value"], encoded.len() + 1 - limit)?;
        encoded.clear();
        serde_json::to_writer(&mut encoded, &response)?;
    }
    if encoded.len() >= limit {
        encoded =
            serde_json::to_vec(&json!({"ok":false,"error":"Ответ превышает допустимый размер."}))?;
    }
    encoded.push(b'\n');
    Ok(encoded)
}

/// Remove the oldest pairs from the longest histories first. Work only on the outgoing
/// snapshot and drain each array once, even when many rows have to go.
fn trim_snapshot_logs(snapshot: &mut Value, mut excess: usize) -> Result<()> {
    let mut journals = Vec::new();
    let mut longest = 0;
    for (field, runtimes) in snapshot.as_object_mut().into_iter().flatten() {
        if !matches!(field.as_str(), "runtimes" | "app_runtimes") {
            continue;
        }
        for (_, runtime) in runtimes.as_object_mut().into_iter().flatten() {
            if let Some(len) = runtime["logs"].as_array().map(Vec::len) {
                longest = longest.max(len);
                journals.push((runtime, len, 0usize));
            }
        }
    }
    let mut bytes = Vec::new();
    'rows: for keep in (0..longest).rev() {
        for (runtime, len, dropped) in &mut journals {
            if *len <= keep {
                continue;
            }
            bytes.clear();
            for field in ["logs", "log_levels"] {
                if let Some(item) = runtime[field].get(*dropped) {
                    serde_json::to_writer(&mut bytes, item)?;
                    if keep > 0 {
                        bytes.push(b',');
                    }
                }
            }
            *dropped += 1;
            excess = excess.saturating_sub(bytes.len());
            if excess == 0 {
                break 'rows;
            }
        }
    }
    for (runtime, _, dropped) in journals {
        for field in ["logs", "log_levels"] {
            if let Some(rows) = runtime.get_mut(field).and_then(Value::as_array_mut) {
                rows.drain(..dropped.min(rows.len()));
            }
        }
    }
    Ok(())
}

fn link_journal_timer(interval: Duration) -> tokio::time::Interval {
    let mut timer = tokio::time::interval_at(Instant::now() + interval, interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer
}

pub async fn serve(store: Store) -> Result<()> {
    let guard = crate::update::startup_guard().await?;
    let _lease: File = store.lock()?;
    crate::journal::started("Фоновый процесс");
    let config = store.load()?;
    // Broken application rules must not keep the tunnels from starting.
    let apps = crate::apps::load(&store).unwrap_or_default();
    // Broken UDP settings keep UDP off and the file untouched; tunnels still start.
    let (udp, udp_error) = match crate::udp::consent::load(&store) {
        Ok(udp) => (udp, String::new()),
        Err(error) => (Default::default(), format!("{error:#}")),
    };
    let manager = Manager::new(store.known_hosts_path());
    let router = Arc::new(crate::udp::router::Router::default());
    let (notices, notices_receive) = tokio::sync::mpsc::unbounded_channel();
    manager.set_udp_sink(notices);
    tokio::spawn(router.clone().run(notices_receive));
    let service = Arc::new(Service {
        store: store.clone(),
        token: hex::encode(rand::random::<[u8; 32]>()),
        router,
        owned: Mutex::new(Owned {
            config: config.clone(),
            apps,
            divert: Divert::default(),
            manager: manager.clone(),
            udp,
            udp_error,
        }),
        shutdown: CancellationToken::new(),
        closed: CancellationToken::new(),
        activation: AtomicU64::new(0),
        tests: crate::quality::Tests::new(Some(store.sidecar(".tests.json"))),
    });
    // SIGTERM closes tunnels like Ctrl+C; registered before the address is published.
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let metadata = Metadata {
        port: listener.local_addr()?.port(),
        token: service.token.clone(),
    };
    let endpoint = store.sidecar(".background.json");
    atomic_json(&endpoint, &metadata, Some(4096))?;
    drop(guard);
    let path = store.path.clone();
    tokio::task::spawn_blocking(move || crate::autostart::migrate(&path));
    {
        let owned = service.owned.lock().await;
        manager.set_udp(owned.udp_tunnels()).await;
    }
    for tunnel in config.tunnels {
        if tunnel.enabled {
            manager.start(tunnel).await?;
        }
    }
    let permits = Arc::new(Semaphore::new(64));
    let mut handlers = JoinSet::new();
    let (tray, mut tray_actions) = crate::tray::Tray::start(service.shutdown.child_token());
    let mut tray_poll = tokio::time::interval(Duration::from_secs(1));
    // Integration tests exercise the normal recording path without waiting a minute.
    let link_journal_interval = if std::env::var("KROT_TEST_LINK_JOURNAL").as_deref() == Ok("1") {
        Duration::from_secs(1)
    } else {
        LINK_JOURNAL_INTERVAL
    };
    let mut link_journal = link_journal_timer(link_journal_interval);
    let mut journal_write = None::<tokio::task::JoinHandle<()>>;
    let mut backoff = crate::ssh::AcceptBackoff::default();
    let mut divert_retry = DivertRetry::new(Instant::now());
    loop {
        let terminated = async {
            #[cfg(unix)]
            terminate.recv().await;
            #[cfg(not(unix))]
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = service.shutdown.cancelled() => break,
            _ = tokio::signal::ctrl_c() => { service.shutdown.cancel(); break; },
            _ = terminated => { service.shutdown.cancel(); break; },
            Some(_) = handlers.join_next(), if !handlers.is_empty() => {},
            _ = link_journal.tick() => {
                // A slow journal must not delay accepts or queue another batch of writes.
                if journal_write.as_ref().is_none_or(tokio::task::JoinHandle::is_finished) {
                    let manager = manager.clone();
                    let runtime = tokio::runtime::Handle::current();
                    journal_write = Some(tokio::task::spawn_blocking(move || {
                        runtime.block_on(manager.journal_link_samples());
                    }));
                }
            },
            Some(action) = tray_actions.recv() => match action {
                crate::tray::Action::Open => {
                    if crate::app::open_desktop(&store).await.is_err() {
                        eprintln!("КРОТ: не удалось открыть окно из трея.");
                        crate::journal::write(crate::journal::Level::Warn, "Не удалось открыть окно из трея.");
                    }
                }
                crate::tray::Action::Stop => { service.shutdown.cancel(); break; }
            },
            _ = tray_poll.tick() => {
                // Keep the previous icon while a command holds the state.
                if let Ok(mut owned) = service.owned.try_lock() {
                    owned.divert.journal_presence();
                    let (states, waiting) = owned.manager.states().await;
                    tray.update(crate::tray::Status::count(&owned.config.tunnels, &states, &waiting));
                    if owned.divert.attached() {
                        divert_retry.attached(Instant::now());
                    } else if owned.divert.wanted(&owned.apps)
                        && let Some(silent) = divert_retry.due(Instant::now())
                    {
                        if silent {
                            owned.divert.error = DIVERT_SILENT_ERROR.into();
                        }
                        let (path, failures, started) = (store.path.clone(), divert_retry.failures.clone(), divert_retry.started.clone());
                        tokio::task::spawn_blocking(move || {
                            let ready = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| crate::divert::missing_components(dir).is_empty()));
                            if ready == Some(true) && crate::divert::launch(&path, crate::divert::Prompt::Never).is_ok() {
                                started.store(true, Ordering::Relaxed);
                            } else {
                                failures.fetch_add(1, Ordering::Relaxed);
                            }
                        });
                    }
                }
            },
            _ = tokio::time::sleep_until(backoff.resume_at()), if !backoff.ready() => backoff.resume(),
            accepted = listener.accept(), if backoff.ready() => match accepted {
                Ok((stream, _)) => {
                    backoff.succeeded();
                    if let Ok(permit) = permits.clone().try_acquire_owned() {
                        let service = service.clone();
                        handlers.spawn(async move { let _permit = permit; let _ = service.handle(stream).await; });
                    }
                }
                // A transient accept error must not stop the daemon.
                Err(_) => { backoff.failed(); }
            }
        }
    }
    drop(listener);
    let result = manager.close().await;
    tray.close().await;
    if std::fs::read(&endpoint)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Metadata>(&bytes).ok())
        .is_some_and(|m| m.token == service.token)
    {
        let _ = std::fs::remove_file(endpoint);
    }
    service.closed.cancel();
    if timeout(Duration::from_secs(3), async {
        while handlers.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        handlers.abort_all();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_regression_many_reconnecting_tunnels_still_fit_the_reply() {
        let mut snapshot = Snapshot::default();
        let mut runtime = Runtime::default();
        for _ in 0..150 {
            runtime.logs.push_back(
                "00:00:00  Конечный SSH-сервер: production-01.gateway.example.org:22".into(),
            );
            runtime.logs.push_back(
                "00:00:00  SSH-соединение прервано или узел недоступен. Повтор через 1 с.".into(),
            );
        }
        for id in 0..256 {
            snapshot
                .runtimes
                .insert(format!("{id:032x}"), runtime.clone());
        }
        assert!(
            serde_json::to_vec(&json!({"ok": true, "value": snapshot}))
                .unwrap()
                .len()
                < MAX_MESSAGE
        );
        for runtime in snapshot.runtimes.values_mut() {
            runtime
                .log_levels
                .extend([Level::Info, Level::Warn].repeat(150));
        }
        let response = json!({"ok": true, "value": snapshot});
        assert!(serde_json::to_vec(&response).unwrap().len() >= MAX_MESSAGE);
        let encoded = encode_response(response, true, MAX_MESSAGE).unwrap();
        assert!(encoded.len() <= MAX_MESSAGE && encoded.last() == Some(&b'\n'));
        let mut reply: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(reply["ok"], true);
        let received: Snapshot = serde_json::from_value(reply["value"].take()).unwrap();
        assert_eq!(received.runtimes.len(), 256);
        for (id, runtime) in received.runtimes {
            let original = &snapshot.runtimes[&id];
            assert_eq!(original.logs.len(), 300);
            assert_eq!(runtime.logs.len(), runtime.log_levels.len());
            assert!(!runtime.logs.is_empty());
            assert!(
                original
                    .log_entries()
                    .skip(300 - runtime.logs.len())
                    .eq(runtime.log_entries())
            );
        }
    }

    #[test]
    fn log_regression_snapshot_limit_includes_envelope_and_newline() {
        let mut response = json!({"ok": true, "value": {
            "runtimes": {"t": {"logs": ["last"], "log_levels": ["warn"]}},
            "app_runtimes": {"r": {
                "logs": ["старое\n\"сообщение\"", "new", "latest"],
                "log_levels": [null, "warn", "info"],
                "total": 42
            }}
        }});
        let mut original = serde_json::to_vec(&response).unwrap();
        let limit = original.len();
        original.push(b'\n');
        assert_eq!(
            encode_response(response.clone(), true, limit + 1).unwrap(),
            original
        );
        let encoded = encode_response(response.clone(), true, limit).unwrap();
        response["value"]["app_runtimes"]["r"]["logs"] = json!(["new", "latest"]);
        response["value"]["app_runtimes"]["r"]["log_levels"] = json!(["warn", "info"]);
        assert_eq!(serde_json::from_slice::<Value>(&encoded).unwrap(), response);
    }

    fn replace_background(store: &Store, listener: &TcpListener) {
        let metadata = Metadata {
            port: listener.local_addr().unwrap().port(),
            token: hex::encode(rand::random::<[u8; 32]>()),
        };
        atomic_json(&store.sidecar(".background.json"), &metadata, Some(4096)).unwrap();
    }

    /// Answer exactly one authenticated request per tick, including after a takeover.
    async fn helper_tick(
        listener: &TcpListener,
        client: &Client,
        sync: &mut DivertSync,
        report: DivertReport,
        reply: Value,
    ) -> (Result<Option<Vec<DivertRule>>>, Value) {
        let metadata = client.metadata().unwrap();
        let serve = async {
            let mut reader = BufReader::new(listener.accept().await.unwrap().0);
            let challenge: Challenge =
                serde_json::from_slice(&read_line(&mut reader, 4096).await.unwrap()).unwrap();
            let tag = hex::encode(
                proof(&metadata.token, &challenge.nonce)
                    .finalize()
                    .into_bytes(),
            );
            reader
                .get_mut()
                .write_all(format!("{}\n", json!({"proof": tag})).as_bytes())
                .await
                .unwrap();
            let request: Request =
                serde_json::from_slice(&read_line(&mut reader, MAX_MESSAGE).await.unwrap())
                    .unwrap();
            assert!(request.token == metadata.token);
            assert_eq!(request.command, "divert_sync");
            reader
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .unwrap();
            request.payload
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(sync.send(client, report), serve)
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn log_regression_pending_lines_follow_the_current_background_owner() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("config.json")).unwrap();
        let client = Client::new(&store);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut sync = DivertSync::default();
        // Even a reused port belongs to another instance when the token changes.
        for supports in [true, false, true] {
            replace_background(&store, &listener);
            let mut reply = json!({"ok": true, "value": {"rules": []}});
            if supports {
                reply["value"]["log_levels"] = json!(true);
            }
            let mut incoming = vec![("rule".into(), "Ошибка.example".into(), Level::Info)];
            sync.collect_logs(&mut incoming);
            let mut report = DivertReport {
                version: env!("CARGO_PKG_VERSION").into(),
                events: vec!["event".into()],
                ..Default::default()
            };
            let (result, first) =
                helper_tick(&listener, &client, &mut sync, report.clone(), reply.clone()).await;
            assert_eq!(result.unwrap(), Some(vec![]));
            assert_eq!(first["events"], json!(["event"]));
            assert_eq!(first["logs"], json!([]));
            assert!(first.get("log_levels").is_none());
            report.events.clear();
            let (result, next) = helper_tick(&listener, &client, &mut sync, report, reply).await;
            assert_eq!(result.unwrap(), Some(vec![]));
            assert!(next.get("events").is_none());
            assert_eq!(next["logs"], json!([["rule", "Ошибка.example"]]));
            if supports {
                assert_eq!(next["log_levels"], json!(["info"]));
            } else {
                assert!(
                    next.get("log_levels").is_none(),
                    "old process rejects unknown fields"
                );
            }
        }
    }

    #[tokio::test]
    async fn log_regression_takeover_after_two_failed_reports_keeps_rules_and_batches() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("config.json")).unwrap();
        let client = Client::new(&store);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut sync = DivertSync::default();
        replace_background(&store, &listener);
        let report = DivertReport {
            version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        };
        let mut reply = json!({"ok": true, "value": {"rules": [], "log_levels": true}});
        let (initial, _) =
            helper_tick(&listener, &client, &mut sync, report.clone(), reply.clone()).await;
        assert_eq!(initial.unwrap(), Some(vec![]));

        let mut incoming = Vec::new();
        for (start, failure) in [
            (0usize, json!({"ok": false, "error": "failed"})),
            (500, json!({"ok": true, "value": {"rules": [null]}})),
        ] {
            incoming.extend((start..start + 500).map(|i| ("r".into(), i.to_string(), Level::Warn)));
            sync.collect_logs(&mut incoming);
            let (result, sent) =
                helper_tick(&listener, &client, &mut sync, report.clone(), failure).await;
            assert!(result.is_err());
            assert_eq!(sent["logs"].as_array().unwrap().len(), start + 500);
        }

        replace_background(&store, &listener);
        incoming.push(("r".into(), "1000".into(), Level::Info));
        sync.collect_logs(&mut incoming);
        assert_eq!(incoming.len(), 1, "a full batch leaves overflow queued");
        let rules = json!([{"id":"r","path":"app.exe","children":false,"direct":false,
            "proxy":null,"udp":false,"quic":false}]);
        reply["value"]["rules"] = rules.clone();
        let mut takeover = report.clone();
        takeover.stats.insert(
            "r".into(),
            DivertStats {
                total: 17,
                ..Default::default()
            },
        );
        takeover.events.push("event".into());
        let (result, sent) =
            helper_tick(&listener, &client, &mut sync, takeover, reply.clone()).await;
        assert_eq!(json!(result.unwrap().unwrap()), rules);
        assert_eq!(sent["logs"], json!([]));
        assert_eq!(sent["stats"]["r"]["total"], 17);
        assert_eq!(sent["events"], json!(["event"]));

        for (start, count) in [(0usize, 1000usize), (1000, 1), (1001, 0)] {
            sync.collect_logs(&mut incoming);
            let (result, sent) =
                helper_tick(&listener, &client, &mut sync, report.clone(), reply.clone()).await;
            assert_eq!(json!(result.unwrap().unwrap()), rules);
            assert_eq!(sent["logs"].as_array().unwrap().len(), count);
            for offset in 0..count {
                let index = start + offset;
                assert_eq!(sent["logs"][offset], json!(["r", index.to_string()]));
                assert_eq!(
                    sent["log_levels"][offset],
                    if index == 1000 { "info" } else { "warn" }
                );
            }
        }
        let stop = json!({"ok":true, "value":{"rules":[],"stop":true}});
        let (result, _) = helper_tick(&listener, &client, &mut sync, report, stop).await;
        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn link_journal_waits_one_minute_between_samples() {
        let start = Instant::now();
        let mut timer = link_journal_timer(LINK_JOURNAL_INTERVAL);
        assert_eq!(timer.tick().await - start, Duration::from_secs(60));
        assert_eq!(timer.tick().await - start, Duration::from_secs(120));
    }

    #[test]
    fn helper_starts_back_off_until_it_attaches_and_report_silent_failures() {
        let now = Instant::now();
        let mut retry = DivertRetry::new(now);
        assert_eq!(retry.due(now), Some(false));
        assert_eq!(retry.due(now), None, "One start per pause");
        // The start itself fails (no remembered task): slower, but nothing to report.
        retry.failures.fetch_add(1, Ordering::Relaxed);
        assert_eq!(retry.due(now + DIVERT_RETRY), Some(false));
        assert_eq!(retry.due(now + DIVERT_RETRY * 2), None);
        // Starts that go through while the helper never attaches are failures too.
        let mut at = now + DIVERT_RETRY * 3;
        for silent in 1..=DIVERT_SILENT_STARTS + 1 {
            retry.started.store(true, Ordering::Relaxed);
            at += DIVERT_RETRY * 32;
            assert_eq!(
                retry.due(at),
                Some(silent >= DIVERT_SILENT_STARTS),
                "{silent}"
            );
        }
        assert_eq!(retry.due(at + DIVERT_RETRY * 31), None);
        assert_eq!(
            retry.due(at + DIVERT_RETRY * 32),
            Some(true),
            "The starts go on"
        );
        // A helper that stays attached clears everything; when it goes away it is started
        // at once.
        retry.started.store(true, Ordering::Relaxed);
        let attached = at + DIVERT_RETRY * 33;
        for second in 0..=DIVERT_STABLE.as_secs() {
            retry.attached(attached + Duration::from_secs(second));
        }
        assert_eq!(retry.due(attached + DIVERT_STABLE), Some(false));
        assert_eq!(retry.failures.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn helper_that_attaches_and_goes_away_at_once_backs_off() {
        let now = Instant::now();
        let mut retry = DivertRetry::new(now);
        let mut start = now;
        assert_eq!(retry.due(start), Some(false));
        let mut pauses = Vec::new();
        for crash in 1..=DIVERT_SILENT_STARTS + 1 {
            // The start goes through, the helper attaches for a few seconds and crashes.
            retry.started.store(true, Ordering::Relaxed);
            retry.attached(start + Duration::from_secs(2));
            retry.attached(start + Duration::from_secs(4));
            let gone = start + Duration::from_secs(4) + DIVERT_TIMEOUT;
            assert_eq!(
                retry.due(gone),
                None,
                "{crash}: no start right after a crash"
            );
            let next = retry.at;
            assert!(next > gone);
            assert_eq!(retry.due(next - Duration::from_secs(1)), None);
            assert_eq!(
                retry.due(next),
                Some(crash >= DIVERT_SILENT_STARTS),
                "{crash}: reported like a helper that never attaches"
            );
            pauses.push(next - start);
            start = next;
        }
        assert!(
            pauses.windows(2).all(|pair| pair[1] > pair[0]),
            "{pauses:?}"
        );
        assert_eq!(
            retry.failures.load(Ordering::Relaxed),
            u64::from(DIVERT_SILENT_STARTS + 1)
        );
    }

    #[test]
    fn an_earlier_attachment_does_not_make_a_new_one_stable() {
        let now = Instant::now();
        let mut retry = DivertRetry::new(now);
        assert_eq!(retry.due(now), Some(false));
        // Attached briefly, then it went away while nothing waited for it.
        retry.attached(now + Duration::from_secs(1));
        // Started by the user long after: it attaches and crashes at once.
        let later = now + DIVERT_STABLE * 10;
        retry.attached(later);
        retry.attached(later + Duration::from_secs(4));
        let gone = later + Duration::from_secs(4) + DIVERT_TIMEOUT;
        assert_eq!(retry.due(gone), None, "No start right after a crash");
        assert!(retry.at >= later + DIVERT_RETRY);
        assert_eq!(retry.due(retry.at), Some(false));
        assert_eq!(retry.failures.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn tokens_and_messages_are_strict() {
        for invalid in ["", "a", &"g".repeat(64), &"A".repeat(64)] {
            assert!(!hex_token(invalid));
        }
        assert!(hex_token(&"a0".repeat(32)));
        assert!(
            serde_json::from_value::<Metadata>(json!({"port":0,"token":"a".repeat(64)}))
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            serde_json::from_value::<Metadata>(json!({"port":22,"token":"a".repeat(64),"extra":0}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<Request>(json!({"token":0,"command":"shutdown"})).is_err()
        );
        assert!(
            serde_json::from_value::<Request>(
                json!({"token":"a".repeat(64),"command":"shutdown","extra":true})
            )
            .is_err()
        );
    }

    #[test]
    fn proof_pins_server_and_challenge() {
        let tag = proof("token", "nonce").finalize().into_bytes();
        assert!(proof("token", "nonce").verify_slice(&tag).is_ok());
        assert!(proof("wrong", "nonce").verify_slice(&tag).is_err());
        assert!(proof("token", "replayed").verify_slice(&tag).is_err());
        let mut answer = json!({"id":"request","value":"private-secret"});
        scrub_answer("answer", &mut answer);
        assert_eq!(answer["value"], "");
    }

    #[tokio::test]
    async fn framing_rejects_oversized_and_unterminated_input() {
        for data in [b"123456\n".as_slice(), b"abc".as_slice()] {
            let mut input = BufReader::new(data);
            assert!(read_line(&mut input, 4).await.is_err());
        }
        let mut input = BufReader::new(b"ok\nnext\n".as_slice());
        assert_eq!(&**read_line(&mut input, 4).await.unwrap(), b"ok\n");
        assert_eq!(&**read_line(&mut input, 8).await.unwrap(), b"next\n");
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[tokio::test]
    async fn stop_waits_for_the_old_window_after_daemon_is_gone() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(temp.path().join("config.json")).unwrap();
        let ui = Store::new(store.sidecar(".ui")).unwrap().lock().unwrap();
        let waiting = tokio::spawn({
            let store = store.clone();
            async move { stop_and_wait(&store).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !waiting.is_finished(),
            "the old window still owns its lease"
        );
        drop(ui);
        waiting.await.unwrap().unwrap();

        // The helper is waited for in the same way: an update must not start beside it.
        let helper = Store::new(store.sidecar(".divert"))
            .unwrap()
            .lock()
            .unwrap();
        let waiting = tokio::spawn({
            let store = store.clone();
            async move { stop_and_wait(&store).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "the helper still owns its lease");
        drop(helper);
        waiting.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unauthenticated_owner_is_left_running() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(temp.path().join("config.json")).unwrap();
        let owner = store.lock().unwrap();
        assert!(stop_and_wait(&store).await.is_err());
        assert!(
            store.lock().is_err(),
            "an unknown owner must keep its lease"
        );
        drop(owner);
    }

    #[test]
    fn old_snapshot_without_version_still_loads() {
        let snapshot: Snapshot = serde_json::from_value(json!({
            "config": Config::default(), "runtimes": {}, "prompts": {}
        }))
        .unwrap();
        assert!(snapshot.version.is_none());
        assert_eq!(snapshot.activation, 0);
    }

    #[tokio::test]
    async fn authenticated_stop_releases_the_daemon_before_returning() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(temp.path().join("config.json")).unwrap();
        let daemon = tokio::spawn(serve(store.clone()));
        let client = Client::new(&store);
        wait_until_serving(&client).await;
        stop_and_wait(&store).await.unwrap();
        assert!(store.lock().is_ok());
        daemon.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_helper_udp_channel_is_authenticated_and_carries_frames() {
        use krot_udp_proto::{self as proto, CloseReason, Frame};
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(temp.path().join("config.json")).unwrap();
        let daemon = tokio::spawn(serve(store.clone()));
        let client = Client::new(&store);
        wait_until_serving(&client).await;

        let mut channel = client.attach_udp().await.unwrap();
        // No tunnel carries UDP: a new flow is refused at once, in frames.
        let mut open = Vec::new();
        proto::encode(
            &Frame::Open {
                flow: 3,
                rule: "r1",
            },
            &mut open,
        );
        channel.get_mut().write_all(&open).await.unwrap();
        let mut answer = vec![0u8; 10];
        timeout(Duration::from_secs(3), channel.read_exact(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            proto::parse(&answer).unwrap().unwrap().0,
            Frame::Close {
                flow: 3,
                reason: CloseReason::Socket,
            }
        );
        let snapshot = client.snapshot().await.unwrap();
        assert_eq!(snapshot.udp_rules["r1"].flows_refused, 1);

        // A wrong protocol version gets the usual refusal and no binary channel.
        let refused = client
            .request(
                "udp_attach",
                json!({"version": krot_udp_proto::VERSION + 1}),
            )
            .await;
        assert!(refused.is_err());
        drop(channel);
        stop_and_wait(&store).await.unwrap();
        daemon.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_old_replacement_choice_cannot_stop_a_new_owner() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::new(temp.path().join("config.json")).unwrap();
        let client = Client::new(&store);
        let first = tokio::spawn(serve(store.clone()));
        wait_until_serving(&client).await;
        let previous = observe_owner(&store).unwrap();
        stop_and_wait(&store).await.unwrap();
        first.await.unwrap().unwrap();
        let second = tokio::spawn(serve(store.clone()));
        wait_until_serving(&client).await;
        assert!(
            stop_selected_and_wait(&store, previous.as_ref())
                .await
                .is_err()
        );
        assert!(
            client.snapshot().await.is_ok(),
            "a fresh owner needs a fresh replacement choice"
        );
        stop_and_wait(&store).await.unwrap();
        second.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn app_rules_are_saved_beside_the_config_and_survive_their_tunnel() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("tunnels.json")).unwrap();
        let socks = crate::config::Tunnel {
            id: "socks".into(),
            name: "socks".into(),
            kind: "D".into(),
            ..Default::default()
        };
        let config = Config {
            tunnels: vec![socks],
            ..Default::default()
        };
        let service = Service {
            store: store.clone(),
            token: String::new(),
            router: Default::default(),
            owned: Mutex::new(Owned {
                config: config.clone(),
                apps: Apps::default(),
                divert: Divert::default(),
                manager: Manager::new(store.known_hosts_path()),
                udp: Default::default(),
                udp_error: String::new(),
            }),
            shutdown: CancellationToken::new(),
            closed: CancellationToken::new(),
            activation: AtomicU64::new(0),
            tests: crate::quality::Tests::new(None),
        };
        let rule = AppRule {
            id: "rule".into(),
            name: "curl".into(),
            path: "/usr/bin/curl".into(),
            tunnel_id: "socks".into(),
            ..Default::default()
        };
        let stray = AppRule {
            id: "stray".into(),
            path: "/usr/bin/wget".into(),
            tunnel_id: "missing".into(),
            ..rule.clone()
        };
        assert!(
            service
                .execute("apps_save", json!({"before": [], "rules": [stray]}))
                .await
                .is_err(),
            "a new rule needs an existing SOCKS5 tunnel"
        );
        service
            .execute("apps_save", json!({"before": [], "rules": [rule]}))
            .await
            .unwrap();
        let stale = service
            .execute("apps_save", json!({"before": [], "rules": []}))
            .await
            .unwrap_err();
        assert!(stale.is::<StaleConfig>());
        service.execute("app_start", json!("rule")).await.unwrap();
        assert!(service.execute("app_start", json!("gone")).await.is_err());
        let saved = crate::apps::load(&store).unwrap();
        assert!(saved.rules[0].enabled);
        assert!(
            !store.path.exists(),
            "the main configuration is not rewritten"
        );

        // Deleting the tunnel keeps the rule and reports why it does nothing.
        service
            .execute(
                "save_checked",
                json!({"before": config, "config": Config::default()}),
            )
            .await
            .unwrap();
        let snapshot: Snapshot =
            serde_json::from_value(service.execute("snapshot", Value::Null).await.unwrap())
                .unwrap();
        assert_eq!(snapshot.apps, saved.rules);
        assert_eq!(snapshot.apps_unavailable, crate::apps::unavailable());
        assert!(!snapshot.divert_attached);
        assert_ne!(snapshot.app_runtimes["rule"].state, "running");
        // An untouched orphan does not block saving the rest.
        service
            .execute(
                "apps_save",
                json!({"before": saved.rules, "rules": saved.rules}),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn helper_reports_attach_it_and_carry_counters_journal_and_start_errors() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().join("tunnels.json")).unwrap();
        let socks = crate::config::Tunnel {
            id: "socks".into(),
            name: "socks".into(),
            kind: "D".into(),
            ..Default::default()
        };
        let rule = AppRule {
            id: "rule".into(),
            name: "curl".into(),
            path: "/usr/bin/curl".into(),
            tunnel_id: "socks".into(),
            enabled: true,
            ..Default::default()
        };
        let service = Service {
            store: store.clone(),
            token: String::new(),
            router: Default::default(),
            owned: Mutex::new(Owned {
                config: Config {
                    tunnels: vec![socks],
                    ..Default::default()
                },
                apps: Apps {
                    version: 1,
                    rules: vec![rule],
                },
                divert: Divert::default(),
                manager: Manager::new(store.known_hosts_path()),
                udp: Default::default(),
                udp_error: String::new(),
            }),
            shutdown: CancellationToken::new(),
            closed: CancellationToken::new(),
            activation: AtomicU64::new(0),
            tests: crate::quality::Tests::new(None),
        };
        async fn snapshot(service: &Service) -> Snapshot {
            serde_json::from_value(service.execute("snapshot", Value::Null).await.unwrap()).unwrap()
        }
        let version = env!("CARGO_PKG_VERSION");
        // A helper left over from another version is told to stop and never attaches.
        let stale = json!({"version": "0.0.1", "stats": {}});
        let reply = service.execute("divert_sync", stale).await.unwrap();
        assert_eq!(reply, json!({"rules": [], "stop": true}));
        assert!(!snapshot(&service).await.divert_attached);
        let failed = json!({"version": version, "error": "Драйвер не загрузился."});
        service.execute("divert_sync", failed).await.unwrap();
        let state = snapshot(&service).await;
        assert!(!state.divert_attached);
        assert_eq!(state.divert_error, "Драйвер не загрузился.");

        let report = json!({
            "version": version,
            "stats": {"rule": {"connections": 2, "total": 9, "sent": 10, "received": 20}},
            "logs": [["rule", "10:00:00 10.0.0.1:443 через туннель"], ["gone", "x"]],
            "events": ["Паника: panicked at src/x.rs:1:1: boom"],
        });
        let reply = service.execute("divert_sync", report).await.unwrap();
        assert_eq!(reply["log_levels"], true);
        // The tunnel is not running, so the application is cut off rather than proxied.
        assert_eq!(
            reply["rules"],
            json!([{"id": "rule", "path": "/usr/bin/curl", "children": true, "direct": false,
                     "proxy": null, "udp": false, "quic": false}])
        );
        let state = snapshot(&service).await;
        assert!(state.divert_attached && state.divert_error.is_empty());
        assert!(state.udp_helper.is_empty());
        let runtime = &state.app_runtimes["rule"];
        assert_eq!(runtime.state, "blocked");
        assert_eq!((runtime.connections, runtime.total), (2, 9));
        assert_eq!(runtime.logs, ["10:00:00 10.0.0.1:443 через туннель"]);
        assert_eq!(runtime.log_levels, [None]);

        // A helper with levels can take over without losing old lines or shifting levels
        // when a rule is removed between reports.
        let report = json!({
            "version": version,
            "logs": [["rule", "работает"], ["gone", "x"], ["rule", "не выполнено"]],
            "log_levels": ["info", "success", "warn"],
        });
        service.execute("divert_sync", report).await.unwrap();
        let state = snapshot(&service).await;
        let runtime = &state.app_runtimes["rule"];
        assert_eq!(
            runtime.logs,
            [
                "10:00:00 10.0.0.1:443 через туннель",
                "работает",
                "не выполнено"
            ]
        );
        assert_eq!(
            runtime.log_levels,
            [None, Some(Level::Info), Some(Level::Warn)]
        );
        let invalid =
            json!({"version": version, "logs": [["rule", "x"]], "log_levels": ["warn", "info"]});
        assert!(service.execute("divert_sync", invalid).await.is_err());
        // The report recorded the attach; the journal records the next change only.
        assert!(service.owned.lock().await.divert.journaled);
        assert!(!service.owned.lock().await.divert.journal_presence());

        // A helper that stopped reporting no longer counts as intercepting.
        service.owned.lock().await.divert.seen = Instant::now().checked_sub(DIVERT_TIMEOUT * 2);
        {
            // A killed helper says nothing: the background records that its reports stopped.
            let divert = &mut service.owned.lock().await.divert;
            assert!(divert.journal_presence() && !divert.journaled);
            assert!(!divert.journal_presence());
        }
        let too_many =
            json!({"version": version, "events": vec!["x"; crate::journal::MAX_PANICS + 1]});
        assert!(service.execute("divert_sync", too_many).await.is_err());
        let state = snapshot(&service).await;
        assert!(!state.divert_attached);
        assert_eq!(state.app_runtimes["rule"].connections, 0);
        assert!(
            service
                .execute("divert_sync", json!({"unknown": 1}))
                .await
                .is_err()
        );
    }
}
