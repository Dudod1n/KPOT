use super::rotation::{
    Action, DRAIN_TIME, Health, Monitor, Observation, PLANNED_ROTATION, Reason, Rotation,
    client_network_bad,
};
use super::*;
use crate::link::{Counters, Link};
use tokio::time::{Instant, MissedTickBehavior};

const CORRELATION_DELAY: Duration = Duration::from_millis(400);
const REMOTE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(2);
const REMOTE_PORT_UNCONFIRMED: Problem = Problem {
    message: "После смены SSH-сессии не удалось подтвердить удалённый порт.",
    retryable: true,
};

/// The listener belongs to the tunnel. A session owns only its SSH connection and streams.
pub(super) struct Forwarding<'a> {
    manager: &'a Manager,
    tunnel: &'a Tunnel,
    credentials: &'a Credentials,
    link: &'a Arc<Link>,
    cancel: &'a CancellationToken,
    listener: Option<TcpListener>,
    restore_remote_port: Option<u16>,
    rotation: Rotation,
}

impl<'a> Forwarding<'a> {
    pub(super) fn new(
        manager: &'a Manager,
        tunnel: &'a Tunnel,
        credentials: &'a Credentials,
        link: &'a Arc<Link>,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            manager,
            tunnel,
            credentials,
            link,
            cancel,
            listener: None,
            restore_remote_port: None,
            rotation: Rotation::new(PLANNED_ROTATION),
        }
    }

    pub(super) async fn run(&mut self, attempt: &mut Attempt) -> Result<(), Problem> {
        let tunnel = self.tunnel;
        let requested_port = self.restore_remote_port.take().unwrap_or(tunnel.port);
        let mut remote = self
            .reject_while(RemoteForward::connect(
                self.manager,
                tunnel,
                attempt,
                self.credentials,
                true,
            ))
            .await?;
        let mut connection = session(attempt)?;
        let port = if tunnel.kind == "R" {
            RemoteForward::listen(&remote.expected, tunnel, &connection, requested_port).await?
        } else {
            if self.listener.is_none() {
                let listener = timed(TcpListener::bind((unbracket(&tunnel.bind), tunnel.port)))
                    .await?
                    .map_err(bind_problem)?;
                self.listener = Some(listener);
            }
            self.listener
                .as_ref()
                .ok_or(NETWORK)?
                .local_addr()
                .map_err(bind_problem)?
                .port()
        };
        self.manager.running(&tunnel.id, port).await;
        attempt.started = true;
        let mut counters = start_watchers(attempt, self.link, &connection);
        let mut connected_at = Instant::now();
        let mut monitor = Monitor::for_tunnel();
        let mut unhealthy_since = None;
        let mut check = tokio::time::interval(Duration::from_millis(100));
        check.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut backoff = AcceptBackoff::default();
        let mut candidates = JoinSet::new();
        let remote_cancel_requested = Arc::new(AtomicBool::new(false));
        let mut retiring = JoinSet::new();

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return Err(CANCELLED),
                _ = check.tick() => {
                    if attempt.sessions.iter().any(|session| session.is_closed()) {
                        // The candidate may already be binding the port after our cancel.
                        // Let the handoff finish before applying the ordinary reconnect policy.
                        if remote_cancel_requested.load(Ordering::Acquire) {
                            continue;
                        }
                        return Err(attempt.failure.lock().unwrap().take().unwrap_or(NETWORK));
                    }
                    let now = Instant::now();
                    let health = monitor.observe(now.into_std(), self.observation());
                    let reason = monitor.replacement_reason();
                    // A previous bad state is retained for hysteresis. Correlation uses only
                    // currently bad sessions and gives peers time to observe the same outage.
                    let health = if matches!(health, Health::Bad(_)) && reason.is_none() {
                        Health::Healthy
                    } else {
                        health
                    };
                    let shared_problem = self.report_health(health).await;
                    let since = match reason {
                        Some(_) => *unhealthy_since.get_or_insert(now),
                        None => {
                            unhealthy_since = None;
                            now
                        }
                    };
                    if !tunnel.rotate_session || !candidates.is_empty() || !retiring.is_empty()
                        || (reason.is_some() && now - since < CORRELATION_DELAY) {
                        continue;
                    }
                    match self.rotation.decide(
                        now.into_std(), connected_at.into_std(), reason, attempt.silent_login, shared_problem
                    ) {
                        Some(Action::Connect(reason)) => {
                            let manager = self.manager.clone();
                            let tunnel = tunnel.clone();
                            let credentials = self.credentials.clone();
                            let cancel = self.cancel.child_token();
                            candidates.spawn(async move {
                                CandidateProgress::Connected(reason, Candidate::connect(&manager, &tunnel, &credentials, cancel).await)
                            });
                        }
                        Some(Action::AskToReconnect(reason)) => {
                            self.needs_reconnect(reason).await;
                        }
                        None => {}
                    }
                }
                Some(joined) = candidates.join_next() => {
                    let cancel_requested = remote_cancel_requested.swap(false, Ordering::AcqRel);
                    let Ok(progress) = joined else {
                        if cancel_requested {
                            self.manager.remote_handoff(&tunnel.id, None).await;
                            self.restore_remote_port = Some(port);
                            return Err(REMOTE_PORT_UNCONFIRMED);
                        }
                        continue;
                    };
                    let (reason, candidate) = match progress {
                        CandidateProgress::Connected(reason, result) => {
                            let candidate = match result {
                                Ok(candidate) => candidate,
                                Err(problem) => {
                                    if problem.message == NEEDS_USER.message {
                                        self.needs_reconnect(reason).await;
                                    } else {
                                        self.manager.log(&tunnel.id, Level::Warn, &format!(
                                            "Не удалось заменить SSH-сессию ({}). Текущая сессия продолжает работу. {}",
                                            reason.detail(), problem.message
                                        )).await;
                                    }
                                    continue;
                                }
                            };
                            if reason != Reason::Scheduled {
                                monitor.observe(Instant::now().into_std(), self.observation());
                                if monitor.replacement_reason().is_none() {
                                    // The old connection recovered before the candidate was ready.
                                    continue;
                                }
                            }
                            if tunnel.kind == "R" {
                                let cancel_requested = remote_cancel_requested.clone();
                                let manager = self.manager.clone();
                                let tunnel = tunnel.clone();
                                let expected = remote.expected.clone();
                                let old = connection.clone();
                                candidates.spawn(async move {
                                    let outcome = RemoteForward::transfer(
                                        &expected, &manager, &tunnel, &old, &candidate, port, &cancel_requested
                                    ).await;
                                    CandidateProgress::Transferred(reason, candidate, outcome)
                                });
                                continue;
                            }
                            (reason, candidate)
                        }
                        CandidateProgress::Transferred(reason, candidate, outcome) => {
                            match outcome {
                                RemoteTransfer::Moved if !candidate.attempt.sessions.iter().any(|session| session.is_closed()) => {
                                    self.manager.remote_handoff(&tunnel.id, Some(port)).await;
                                }
                                RemoteTransfer::Disconnected => return Err(NETWORK),
                                RemoteTransfer::Retained => {
                                    if attempt.sessions.iter().any(|session| session.is_closed()) {
                                        return Err(attempt.failure.lock().unwrap().take().unwrap_or(NETWORK));
                                    }
                                    self.manager.remote_handoff(&tunnel.id, Some(port)).await;
                                    self.manager.log(&tunnel.id, Level::Warn,
                                        "Не удалось перенести удалённый порт. Текущая SSH-сессия продолжает работу.").await;
                                    continue;
                                }
                                RemoteTransfer::Moved | RemoteTransfer::Unconfirmed => {
                                    // A rotation may have removed the remote listener itself. Roll
                                    // forward with the same port once even when external reconnects
                                    // are disabled. The attempt consumes the port below.
                                    self.restore_remote_port = Some(port);
                                    return Err(REMOTE_PORT_UNCONFIRMED);
                                }
                            }
                            (reason, candidate)
                        }
                    };
                    let before = self.link.signals();
                    let Candidate { attempt: replacement, remote: next_remote, connection: next_connection, rtt } = candidate;
                    let mut old = std::mem::replace(attempt, replacement);
                    old.watchers.shutdown().await;
                    retiring.spawn(drain(old));
                    remote = next_remote;
                    connection = next_connection;
                    connected_at = Instant::now();
                    unhealthy_since = None;
                    monitor = Monitor::for_tunnel();
                    counters = start_watchers(attempt, self.link, &connection);
                    self.report_health(Health::Healthy).await;
                    let previous_rtt = before.rtt.map_or_else(|| "—".into(), |rtt| rtt.as_micros().to_string());
                    self.manager.log(&tunnel.id, Level::Success, &format!(
                        "SSH-сессия заменена: {}. До: RTT {previous_rtt} мкс, потери {}/{}, приём {} бит/с, передача {} бит/с. После: RTT {} мкс.",
                        reason.detail(), before.recent_losses, before.recent_pings,
                        before.rx_bps, before.tx_bps, rtt.as_micros()
                    )).await;
                }
                Some(_) = retiring.join_next(), if !retiring.is_empty() => {}
                Some(_) = attempt.copies.join_next(), if !attempt.copies.is_empty() => {}
                _ = tokio::time::sleep_until(backoff.resume_at()), if !backoff.ready() => backoff.resume(),
                accepted = accept_optional(self.listener.as_ref()), if self.listener.is_some() && backoff.ready() => {
                    let Ok((socket, origin)) = accepted else {
                        match backoff.failed() {
                            1 => self.manager.log(&tunnel.id, Level::Warn,
                                "Ошибка приёма соединения на локальном порту; повторяем.").await,
                            ACCEPT_ATTEMPTS.. => {
                                self.listener.take();
                                return Err(ACCEPT_FAILED);
                            }
                            _ => {}
                        }
                        continue;
                    };
                    backoff.succeeded();
                    let connection = connection.clone();
                    let target = tunnel.target.clone();
                    let port = tunnel.target_port;
                    let dynamic = tunnel.kind == "D";
                    let counters = counters.clone();
                    attempt.copies.spawn(async move {
                        let _ = local_connection(socket, origin, connection, dynamic, target, port, counters).await;
                    });
                }
                Some((channel, reply)) = remote.incoming.recv(), if tunnel.kind == "R" => {
                    let target = tunnel.target.clone();
                    let port = tunnel.target_port;
                    let counters = counters.clone();
                    attempt.copies.spawn(async move {
                        match timed(TcpStream::connect((unbracket(&target), port))).await {
                            Ok(Ok(mut socket)) => {
                                reply.accept().await;
                                let mut stream = crate::link::Counted::new(channel.into_stream(), counters);
                                let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                            }
                            _ => reply.reject(ChannelOpenFailure::ConnectFailed).await,
                        }
                    });
                }
            }
        }
    }

    /// Keep ownership of the chosen L/D port across reconnects, but never queue a client
    /// behind SSH authentication. There is no listener to maintain before a first connection.
    pub(super) async fn reject_while<T>(&self, operation: impl Future<Output = T>) -> T {
        let Some(listener) = &self.listener else {
            return operation.await;
        };
        tokio::pin!(operation);
        let mut backoff = AcceptBackoff::default();
        let result = loop {
            tokio::select! {
                biased;
                result = &mut operation => break result,
                accepted = listener.accept(), if backoff.ready() => {
                    if accepted.is_err() {
                        backoff.failed();
                    } else {
                        backoff.succeeded();
                    }
                }
                _ = tokio::time::sleep_until(backoff.resume_at()), if !backoff.ready() => {
                    backoff.resume();
                }
            }
        };
        // Flush clients already queued when the operation finished. Mio's default TCP backlog
        // is 128 on our platforms. Cap the drain so new arrivals cannot delay readiness or stop.
        tokio::task::unconstrained(std::future::poll_fn(|cx| {
            for _ in 0..256 {
                if !matches!(listener.poll_accept(cx), Poll::Ready(Ok(_))) {
                    break;
                }
            }
            Poll::Ready(())
        }))
        .await;
        result
    }

    pub(super) fn restoring_remote(&self) -> bool {
        self.restore_remote_port.is_some()
    }

    fn observation(&self) -> Observation {
        let value = self.link.signals();
        Observation {
            silence: value.silence,
            rtt: value.rtt,
            consecutive_losses: value.consecutive_losses,
            recent_pings: value.recent_pings,
            recent_losses: value.recent_losses,
            rx_bps: value.rx_bps,
            tx_bps: value.tx_bps,
            closed: false,
        }
    }

    async fn report_health(&self, health: Health) -> bool {
        let mut state = self.manager.0.state.lock().await;
        if state.health.get(&self.tunnel.id) != Some(&health) {
            state.health.insert(self.tunnel.id.clone(), health);
        }
        client_network_bad(state.health.values().copied())
    }

    async fn needs_reconnect(&self, reason: Reason) {
        self.manager.log(&self.tunnel.id, Level::Warn, &format!(
            "Качество SSH-сессии ухудшилось ({}). Для входа нужен пользователь. Переподключите туннель вручную.",
            reason.detail()
        )).await;
    }
}

fn session(attempt: &Attempt) -> Result<Arc<client::Handle<Handler>>, Problem> {
    attempt.sessions.last().cloned().ok_or(NETWORK)
}

fn start_watchers(
    attempt: &mut Attempt,
    link: &Arc<Link>,
    connection: &Arc<client::Handle<Handler>>,
) -> Arc<Counters> {
    link.connected();
    let counters = link.session_counters();
    {
        let (link, connection, counters) = (link.clone(), connection.clone(), counters.clone());
        attempt.watchers.spawn(async move {
            link.probe_session(&counters, || {
                let connection = connection.clone();
                async move { connection.send_ping().await.is_ok() && !connection.is_closed() }
            })
            .await;
        });
    }
    {
        let (link, connection) = (link.clone(), connection.clone());
        attempt
            .watchers
            .spawn(async move { link.gate().serve(connection).await });
    }
    counters
}

async fn drain(mut old: Attempt) {
    let _ = tokio::time::timeout(DRAIN_TIME, async {
        while old.copies.join_next().await.is_some() {}
    })
    .await;
    old.cleanup().await;
}

enum CandidateProgress {
    Connected(Reason, Result<Candidate, Problem>),
    Transferred(Reason, Candidate, RemoteTransfer),
}

enum RemoteTransfer {
    Moved,
    Retained,
    Disconnected,
    Unconfirmed,
}

struct Candidate {
    attempt: Attempt,
    remote: RemoteForward,
    connection: Arc<client::Handle<Handler>>,
    rtt: Duration,
}

impl Candidate {
    async fn connect(
        manager: &Manager,
        tunnel: &Tunnel,
        credentials: &Credentials,
        cancel: CancellationToken,
    ) -> Result<Self, Problem> {
        let mut attempt = Attempt::new(cancel);
        let remote =
            RemoteForward::connect(manager, tunnel, &mut attempt, credentials, false).await?;
        let connection = session(&attempt)?;
        let probe = Instant::now();
        tokio::time::timeout(REMOTE_TRANSFER_TIMEOUT, connection.send_ping())
            .await
            .map_err(|_| NETWORK)??;
        if connection.is_closed() {
            return Err(NETWORK);
        }
        attempt.started = true;
        Ok(Self {
            attempt,
            remote,
            connection,
            rtt: probe.elapsed(),
        })
    }
}

/// Each connection validates incoming remote channels against its own active registration.
struct RemoteForward {
    expected: Arc<StdMutex<Option<RemoteRoute>>>,
    incoming: mpsc::Receiver<RemoteChannel>,
}

impl RemoteForward {
    async fn connect(
        manager: &Manager,
        tunnel: &Tunnel,
        attempt: &mut Attempt,
        credentials: &Credentials,
        interactive: bool,
    ) -> Result<Self, Problem> {
        let (remote, incoming) = mpsc::channel(64);
        let expected = Arc::new(StdMutex::new(None));
        manager
            .connect(
                tunnel,
                attempt,
                credentials,
                Purpose::Tunnel {
                    remote,
                    expected: expected.clone(),
                    interactive,
                },
            )
            .await?;
        Ok(Self { expected, incoming })
    }

    async fn listen(
        expected: &StdMutex<Option<RemoteRoute>>,
        tunnel: &Tunnel,
        connection: &client::Handle<Handler>,
        port: u16,
    ) -> Result<u16, Problem> {
        *expected.lock().unwrap() = Some(RemoteRoute {
            address: tunnel.bind.clone(),
            port,
        });
        let result = timed(connection.tcpip_forward(unbracket(&tunnel.bind), u32::from(port)))
            .await?
            .map_err(|error| match error {
                russh::Error::RequestDenied => {
                    Problem::terminal("SSH-сервер не разрешил удалённый порт или порт уже занят.")
                }
                _ => NETWORK,
            })?;
        if port != 0 {
            return Ok(port);
        }
        let assigned =
            u16::try_from(result)
                .ok()
                .filter(|port| *port > 0)
                .ok_or(Problem::terminal(
                    "SSH-сервер не сообщил выбранный удалённый порт.",
                ))?;
        if let Some(route) = expected.lock().unwrap().as_mut() {
            route.port = assigned;
        }
        Ok(assigned)
    }

    /// The server owns the port exclusively. Stop accepting there only after the new
    /// session is authenticated, and restore the old registration if the new one fails.
    async fn transfer(
        expected: &StdMutex<Option<RemoteRoute>>,
        manager: &Manager,
        tunnel: &Tunnel,
        old: &client::Handle<Handler>,
        next: &Candidate,
        port: u16,
        cancel_requested: &AtomicBool,
    ) -> RemoteTransfer {
        let address = unbracket(&tunnel.bind);
        // A silent old peer cannot acknowledge the exclusive listener handoff. Do not send a
        // late cancellation to it in that case, since it might still be serving old streams.
        let responsive = tokio::time::timeout(REMOTE_TRANSFER_TIMEOUT, old.send_ping()).await;
        if !matches!(responsive, Ok(Ok(()))) || old.is_closed() {
            return RemoteTransfer::Retained;
        }
        manager.remote_handoff(&tunnel.id, None).await;
        if old.is_closed() {
            return RemoteTransfer::Disconnected;
        }
        cancel_requested.store(true, Ordering::Release);
        // Global SSH replies are ordered within a connection. Keep waiting for this specific
        // request up to the normal network deadline. A denial leaves the old registration;
        // after an ACK only an affirmative reply to a new registration proves it exists.
        match timed(old.cancel_tcpip_forward(address, u32::from(port))).await {
            Ok(Ok(())) => *expected.lock().unwrap() = None,
            Ok(Err(russh::Error::RequestDenied)) => return RemoteTransfer::Retained,
            // russh never enqueued this request when sending it returned an error.
            Ok(Err(russh::Error::SendError)) => return RemoteTransfer::Disconnected,
            _ => return RemoteTransfer::Unconfirmed,
        }
        if Self::listen(&next.remote.expected, tunnel, &next.connection, port)
            .await
            .is_ok()
        {
            return RemoteTransfer::Moved;
        }
        // A timed-out candidate may still have installed the listener. Close its session
        // before restoring the old registration. A failed restore does not prove ownership.
        next.attempt.cancel.cancel();
        let _ = tokio::time::timeout(REMOTE_TRANSFER_TIMEOUT, async {
            while !next.connection.is_closed() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        if Self::listen(expected, tunnel, old, port).await.is_ok() {
            RemoteTransfer::Retained
        } else {
            RemoteTransfer::Unconfirmed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn an_old_session_stops_as_soon_as_its_last_stream_ends() {
        let cancel = CancellationToken::new();
        let mut old = Attempt::new(cancel.clone());
        let (finish, running) = oneshot::channel::<()>();
        old.copies.spawn(async move {
            let _ = running.await;
        });
        let draining = tokio::spawn(drain(old));

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!cancel.is_cancelled());
        finish.send(()).unwrap();
        draining.await.unwrap();
        assert!(cancel.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_session_aborts_streams_that_outlive_the_deadline() {
        let cancel = CancellationToken::new();
        let mut old = Attempt::new(cancel.clone());
        let (held, observer) = oneshot::channel::<()>();
        old.copies.spawn(async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        let draining = tokio::spawn(drain(old));

        tokio::time::sleep(DRAIN_TIME - Duration::from_millis(1)).await;
        assert!(!cancel.is_cancelled());
        let elapsed = Instant::now();
        draining.await.unwrap();
        assert_eq!(elapsed.elapsed(), Duration::from_millis(1));
        assert!(cancel.is_cancelled());
        assert!(observer.await.is_err());
    }
}
