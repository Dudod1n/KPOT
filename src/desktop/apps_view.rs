//! The «Приложения» tab: rules that send one executable through a SOCKS5 tunnel.
use super::card_metrics::{AppTraffic, Loss, compact_count, latency};
use super::*;
use crate::apps::{AppRule, Process};

pub(super) struct AppForm {
    pub(super) draft: AppRule,
    original: Value,
    pub(super) editing: bool,
    pub(super) error: String,
    pub(super) busy: bool,
    from_process: bool,
    filter: String,
    processes: Vec<Process>,
}

impl AppForm {
    pub(super) fn new(rule: Option<AppRule>) -> Self {
        let editing = rule.is_some();
        let mut form = Self {
            draft: rule.unwrap_or_default(),
            original: Value::Null,
            editing,
            error: String::new(),
            busy: false,
            from_process: false,
            filter: String::new(),
            processes: Vec::new(),
        };
        form.original = json!(form.draft);
        form
    }
    pub(super) fn dirty(&self) -> bool {
        self.original != json!(self.draft)
    }
    /// The full rule list to save, with this rule added or replaced in place.
    pub(super) fn candidate(
        &self,
        rules: &[AppRule],
        tunnels: &[Tunnel],
    ) -> anyhow::Result<Vec<AppRule>> {
        let mut rule = self.draft.clone();
        rule.name = rule.name.trim().into();
        rule.path = rule.path.trim().into();
        if let Some(current) = rules.iter().find(|current| current.id == rule.id) {
            rule.enabled = current.enabled;
        }
        crate::apps::validate_rule(&rule, rules, tunnels)?;
        let mut next = rules.to_vec();
        match next.iter_mut().find(|current| current.id == rule.id) {
            Some(current) => *current = rule,
            None => next.push(rule),
        }
        Ok(next)
    }
    pub(super) fn select_path(&mut self, path: String, name: &str) {
        self.draft.path = path;
        if self.draft.name.trim().is_empty() {
            let name = name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .unwrap_or(name);
            self.draft.name = name.into();
        }
    }
}

pub(super) fn app_state_label(state: &str) -> (&'static str, Tone) {
    match state {
        "running" => ("Работает", Tone::Ok),
        "blocked" => ("Туннель не работает, сеть приложения закрыта", Tone::Warn),
        "direct" => ("Туннель не работает, трафик идёт напрямую", Tone::Warn),
        "orphan" => ("Туннель удалён", Tone::Error),
        "elevation" => (
            "Нужны права администратора, трафик идёт напрямую",
            Tone::Warn,
        ),
        "unavailable" => ("Перехват недоступен", Tone::Dim),
        _ => ("Остановлено", Tone::Dim),
    }
}

impl Desktop {
    pub(super) fn app_state<'a>(&'a self, rule: &AppRule) -> &'a str {
        self.snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.app_runtimes.get(&rule.id))
            .map(|runtime| runtime.state.as_str())
            .unwrap_or("stopped")
    }
    fn app_in_filter(&self, rule: &AppRule) -> bool {
        self.snapshot.as_ref().is_some_and(|snapshot| {
            in_filter(
                snapshot.apps.len(),
                self.app_filter,
                Self::app_group(rule, self.app_state(rule)),
            )
        })
    }
    pub(super) fn selected_app(&self) -> Option<AppRule> {
        self.snapshot
            .as_ref()?
            .apps
            .iter()
            .find(|rule| Some(&rule.id) == self.selected_app.as_ref())
            .filter(|rule| self.app_in_filter(rule))
            .cloned()
    }
    pub(super) fn move_app_selection(&mut self, delta: isize) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let rows = snapshot
            .apps
            .iter()
            .map(|rule| (rule.id.as_str(), self.app_in_filter(rule)));
        let selected = move_in_filtered_list(rows, self.selected_app.as_deref(), delta);
        self.reveal_app_selection |= self.selected_app != selected;
        self.selected_app = selected;
    }
    pub(super) fn toggle_app(&mut self, ctx: &egui::Context, rule: &AppRule) {
        if !self.busy_apps.insert(rule.id.clone()) {
            return;
        }
        self.request(
            ctx,
            Operation::ToggleApp(rule.id.clone()),
            if rule.enabled {
                "app_stop"
            } else {
                "app_start"
            },
            json!(rule.id),
        );
    }
    /// Starts the elevated helper, first fetching its driver files if this copy lacks them.
    pub(super) fn grant_divert(&mut self, ctx: &egui::Context) {
        let Some(backend) = &self.backend else {
            return;
        };
        let directory = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(std::path::Path::to_path_buf));
        // The installer brings the driver files; nothing is written into its directory.
        let missing = match &directory {
            Some(directory) if cfg!(windows) && !crate::service::installed() => {
                crate::divert::missing_components(directory)
            }
            _ => Vec::new(),
        };
        let (Some(directory), false) = (directory, missing.is_empty()) else {
            self.launch_divert(ctx);
            return;
        };
        self.fetching_components = true;
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        backend.runtime.spawn(async move {
            let result = crate::update::fetch_components(&directory, &missing)
                .await
                .map_err(|_| COMPONENTS_ERROR.to_owned());
            let _ = tx.send(Event::ComponentsFetched(result));
            ctx.request_repaint();
        });
    }
    /// Starts the helper off the interface thread: the Task Scheduler may take a while.
    pub(super) fn launch_divert(&mut self, ctx: &egui::Context) {
        let Some(backend) = &self.backend else {
            return;
        };
        // A helper that failed after the remembered task asks for consent again.
        let prompt = if self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.divert_error.is_empty())
        {
            crate::divert::Prompt::Always
        } else {
            crate::divert::Prompt::IfNeeded
        };
        let (path, tx, ctx) = (backend.store.path.clone(), self.tx.clone(), ctx.clone());
        backend.runtime.spawn_blocking(move || {
            let result = crate::divert::launch(&path, prompt).map_err(|error| error.to_string());
            let _ = tx.send(Event::DivertLaunched(result));
            ctx.request_repaint();
        });
    }
    pub(super) fn new_socks_tunnel(&mut self) {
        let mut form = TunnelForm::new(None);
        form.draft.kind = "D".into();
        form.original = form.signature();
        self.view = View::Tunnels;
        self.dialog = Some(Dialog::Form(Box::new(form)));
    }
    /// A switched-on rule without interception is «без туннеля», not «выключено».
    pub(super) fn app_group(rule: &AppRule, state: &str) -> Group {
        match state {
            "running" => Group::Live,
            "blocked" | "direct" | "orphan" | "elevation" => Group::Attention,
            "unavailable" if rule.enabled => Group::Attention,
            _ => Group::Off,
        }
    }
    /// State lights of the rules and the number going through a tunnel.
    pub(super) fn app_lamps(&self) -> (Vec<style::Lamp>, usize) {
        let Some(snapshot) = &self.snapshot else {
            return (Vec::new(), 0);
        };
        let mut running = 0;
        let lamps = snapshot
            .apps
            .iter()
            .map(|rule| {
                let state = self.app_state(rule);
                let (label, tone) = app_state_label(state);
                running += usize::from(state == "running");
                style::Lamp {
                    tone,
                    selected: self.selected_app.as_ref() == Some(&rule.id)
                        && self.app_in_filter(rule),
                    name: format!("{}: {label}", rule.name),
                    group: Self::app_group(rule, state),
                }
            })
            .collect();
        (lamps, running)
    }
    pub(super) fn apps_side(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Pal) {
        let mut rules = self
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.apps.clone())
            .unwrap_or_default();
        let has_rules = !rules.is_empty();
        rules.retain(|rule| self.app_in_filter(rule));
        style::caps(ui, "Мои приложения", pal.dim);
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .id_salt("app_scroll")
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                if rules.is_empty() {
                    if has_rules {
                        ui.label(RichText::new("Нет правил в этой группе.").color(pal.dim));
                        return;
                    }
                    ui.add_space(16.0);
                    style::mole(ui, 3.0, style::Pose::default(), pal);
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(if self.snapshot.is_some() {
                            "Здесь появится первое правило.\nN — добавить приложение."
                        } else {
                            "Подключаемся к фоновому КРОТу…"
                        })
                        .color(pal.dim),
                    );
                }
                for rule in &rules {
                    let state = self.app_state(rule).to_owned();
                    let selected = self.selected_app.as_ref() == Some(&rule.id);
                    let (label, tone) = app_state_label(&state);
                    let color = tone_of(pal, tone);
                    let tunnel = self
                        .snapshot
                        .as_ref()
                        .and_then(|snapshot| {
                            snapshot
                                .config
                                .tunnels
                                .iter()
                                .find(|tunnel| tunnel.id == rule.tunnel_id)
                        })
                        .map(|tunnel| tunnel.name.clone())
                        .unwrap_or_else(|| "туннель удалён".into());
                    let initial = rule
                        .name
                        .chars()
                        .next()
                        .map(|first| first.to_uppercase().to_string())
                        .unwrap_or_default();
                    let busy = self.busy_apps.contains(&rule.id);
                    let motion = self.anim_ms().is_some();
                    let row = list_row(
                        ui,
                        pal,
                        &rule.id,
                        selected,
                        &initial,
                        &rule.name,
                        &format!("→ {tunnel}"),
                        label,
                        tone,
                        self.anim_ms(),
                        |ui| {
                            ui.add_enabled_ui(!busy, |ui| {
                                style::lever(
                                    ui,
                                    rule.enabled,
                                    false,
                                    if rule.enabled { color } else { pal.dim },
                                    pal,
                                    &if rule.enabled {
                                        format!("Выключить правило «{}»", rule.name)
                                    } else {
                                        format!("Включить правило «{}»", rule.name)
                                    },
                                    motion,
                                )
                                .clicked()
                            })
                            .inner
                        },
                    );
                    if selected && std::mem::take(&mut self.reveal_app_selection) {
                        row.response.scroll_to_me(None);
                    }
                    if row.lever {
                        self.selected_app = Some(rule.id.clone());
                        self.toggle_app(ctx, rule);
                    }
                    if row.response.clicked() {
                        self.selected_app = Some(rule.id.clone());
                    }
                }
            });
    }
    pub(super) fn apps_main(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, pal: &Pal) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let unavailable = snapshot.apps_unavailable.clone();
        let has_socks = snapshot.config.tunnels.iter().any(|t| t.kind == "D");
        let has_rules = !snapshot.apps.is_empty();
        let detached = unavailable.is_empty() && !snapshot.divert_attached;
        let failure = snapshot.divert_error.clone();
        if !unavailable.is_empty() || detached {
            egui::Frame::new()
                .stroke(Stroke::new(1.0_f32, pal.warn))
                .corner_radius(4)
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if !unavailable.is_empty() {
                        ui.colored_label(pal.warn, &unavailable);
                    }
                    let installed = crate::service::installed();
                    if detached {
                        ui.colored_label(
                            pal.warn,
                            if installed {
                                "Перехват не запущен: приложения ходят в сеть напрямую. Перехват выполняет служба КРОТа."
                            } else {
                                "Перехват не запущен: приложения ходят в сеть напрямую. Для перехвата нужны права администратора."
                            },
                        );
                        if !failure.is_empty() {
                            ui.colored_label(pal.error, &failure);
                        }
                        if self.fetching_components {
                            ui.horizontal_wrapped(|ui| {
                                style::spinner(ui, self.anim_ms().is_some());
                                ui.label("Скачиваем файлы WinDivert…");
                            });
                        } else if ui
                            .add(style::primary(
                                if installed { "Запустить перехват" } else { "Предоставить права…" },
                                pal,
                            ))
                            .clicked()
                        {
                            self.grant_divert(ctx);
                        }
                        if !installed {
                            ui.label(
                                RichText::new("Если файлов WinDivert нет рядом с КРОТом, они будут скачаны из его релиза на GitHub.")
                                    .color(pal.dim),
                            );
                        }
                    }
                });
            ui.add_space(12.0);
        }
        let selected = self.selected_app();
        if selected.is_none() && has_rules {
            return;
        }
        style::card(pal).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if let Some(rule) = selected {
                self.app_detail(ui, ctx, &rule, pal);
                return;
            }
            style::caps(ui, "На участке", pal.dim);
            ui.add_space(8.0);
            // The action comes first so it stays visible in the smallest window.
            if has_socks {
                ui.label("Добавьте приложение, чтобы направить его трафик через туннель.");
                ui.label(
                    RichText::new("Через туннель идёт TCP. UDP идёт через туннель, если для него включён «UDP через сервер»; иначе блокируется.")
                        .color(pal.dim),
                );
            } else {
                ui.label("Приложения ходят через туннели типа D (SOCKS5). Таких туннелей пока нет.");
                if ui.add(style::primary("Создать туннель D", pal)).clicked() {
                    self.new_socks_tunnel();
                }
            }
            ui.add_space(12.0);
            style::mole(ui, 4.0, style::Pose::default(), pal);
        });
    }
    fn app_detail(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, rule: &AppRule, pal: &Pal) {
        let state = self.app_state(rule).to_owned();
        let (label, tone) = app_state_label(&state);
        let (tunnel, (connections, total)) = self
            .snapshot
            .as_ref()
            .map(|snapshot| {
                (
                    snapshot
                        .config
                        .tunnels
                        .iter()
                        .find(|tunnel| tunnel.id == rule.tunnel_id)
                        .cloned(),
                    snapshot
                        .app_runtimes
                        .get(&rule.id)
                        .map(|runtime| (runtime.connections, runtime.total))
                        .unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        let totals = self
            .snapshot
            .as_ref()
            .map_or_else(AppTraffic::default, |snapshot| {
                AppTraffic::from_snapshot(snapshot, &rule.id)
            });
        let speed = if matches!(state.as_str(), "running" | "direct") {
            self.card_rates.app(&rule.id)
        } else {
            AppTraffic::default()
        };
        ui.horizontal_wrapped(|ui| {
            style::caps(ui, "На участке · правило", pal.dim);
            if ui.add(style::secondary("L Журнал", pal)).clicked() {
                self.dialog = Some(Dialog::Logs(LogTarget::App(rule.id.clone())));
            }
        });
        ui.label(
            RichText::new(&rule.name)
                .family(style::bold())
                .size(30.0)
                .color(pal.ink),
        );
        ui.add(
            egui::Label::new(
                RichText::new(&rule.path)
                    .monospace()
                    .size(13.0)
                    .color(pal.dim),
            )
            .wrap(),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            style::status_label(ui, RichText::new(label).family(style::bold()), tone, self.anim_ms(), pal);
            ui.label(RichText::new(speed.combined().rate_text()).family(style::bold()))
                .on_hover_text(format!(
                    "Скорость перехваченного трафика. ↑ от приложения, ↓ к приложению.\nTCP {}\nUDP {}",
                    speed.tcp.rate_text(),
                    speed.udp.rate_text(),
                ));
        });
        ui.add_space(8.0);
        match (state.as_str(), &tunnel) {
            ("orphan", _) => {
                ui.label("Туннель этого правила удалён или больше не SOCKS5. Выберите другой туннель типа D.");
                if ui.add(style::primary("Выбрать туннель", pal)).clicked() {
                    self.dialog = Some(Dialog::AppForm(Box::new(AppForm::new(Some(rule.clone())))));
                }
            }
            ("blocked" | "direct", Some(tunnel)) => {
                ui.label(if state == "blocked" {
                    "Соединения приложения отклоняются: мимо туннеля ничего не уходит."
                } else {
                    "По настройке правила трафик приложения сейчас идёт напрямую."
                });
                let tunnel_state = self.state(tunnel).to_owned();
                if tunnel_state == "waiting" {
                    if ui
                        .add(style::primary("Разобраться с туннелем", pal))
                        .clicked()
                    {
                        self.resolve(tunnel);
                    }
                } else if !active(&tunnel_state)
                    && ui
                        .add_enabled(
                            !self.busy_tunnels.contains(&tunnel.id),
                            style::primary("Запустить туннель", pal),
                        )
                        .clicked()
                {
                    self.toggle(ctx, tunnel);
                }
            }
            _ => {}
        }
        ui.add_space(8.0);
        style::well(pal).show(ui, |ui| {
            ui.set_width(ui.available_width());
            match &tunnel {
                Some(tunnel) => {
                    let (tunnel_label, tunnel_tone) = state_label(self.state(tunnel));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Туннель: {} · {} · {}:{}",
                                tunnel.name, tunnel.kind, tunnel.bind, tunnel.port
                            ))
                            .monospace(),
                        );
                        style::status_label(ui, RichText::new(tunnel_label).monospace(), tunnel_tone, self.anim_ms(), pal);
                    });
                }
                None => {
                    style::status_label(ui, RichText::new("Туннель удалён"), Tone::Error, self.anim_ms(), pal);
                }
            }
            ui.weak(format!("Объём: {}", totals.combined().volume_text()))
                .on_hover_text(format!(
                    "↑ от приложения, ↓ к приложению.\nTCP с запуска перехвата: {}\nUDP с запуска фона: {}",
                    totals.tcp.volume_text(), totals.udp.volume_text(),
                ));
            ui.weak(format!(
                "TCP: {} активных · {} попыток с запуска перехвата",
                compact_count(connections), compact_count(total),
            ));
            self.rule_udp(ui, ctx, rule, tunnel.as_ref(), pal);
        });
        ui.add_space(8.0);
        for text in [
            if rule.on_tunnel_down == "direct" {
                "Без туннеля: пускать напрямую"
            } else {
                "Без туннеля: блокировать сеть приложения"
            },
            if rule.children {
                "Дочерние процессы: включены"
            } else {
                "Дочерние процессы: не включены"
            },
            "Способ: перехват по пути файла, включая уже запущенные процессы",
        ] {
            ui.label(RichText::new(text).color(pal.dim));
        }
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            let action = if rule.enabled {
                "Выключить правило"
            } else {
                "Включить правило"
            };
            if ui
                .add_enabled(
                    !self.busy_apps.contains(&rule.id),
                    style::primary(action, pal),
                )
                .clicked()
            {
                self.toggle_app(ctx, rule);
            }
            if ui.add(style::secondary("E Изменить", pal)).clicked() {
                self.dialog = Some(Dialog::AppForm(Box::new(AppForm::new(Some(rule.clone())))));
            }
            if ui.add(style::danger("Удалить", pal)).clicked() {
                self.confirm = Some(Confirm::DeleteApp {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                });
            }
        });
    }
}

impl Desktop {
    /// What happens to the rule's UDP right now, its numbers and the QUIC switch.
    fn rule_udp(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        rule: &AppRule,
        tunnel: Option<&crate::config::Tunnel>,
        pal: &Pal,
    ) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let quic = snapshot.udp.quic(&rule.id);
        let running = tunnel.is_some_and(|tunnel| {
            snapshot
                .udp_runtimes
                .get(&tunnel.id)
                .is_some_and(|runtime| runtime.state == "running")
        });
        let consent = tunnel.is_some_and(|tunnel| snapshot.udp.consented(tunnel));
        // What the rule does right now: a stopped rule or a missing helper moves nothing.
        let state = snapshot
            .app_runtimes
            .get(&rule.id)
            .map(|runtime| runtime.state.as_str())
            .unwrap_or("stopped");
        let text = match (state, running, consent) {
            ("direct", ..) => "UDP идёт напрямую",
            ("blocked", ..) => "UDP блокируется",
            ("running", true, _) if quic => "UDP через туннель, включая QUIC",
            ("running", true, _) => "UDP через туннель, QUIC блокируется",
            ("running", false, true) => "UDP блокируется до запуска помощника relay",
            ("running", false, false) => "UDP блокируется. Включите «UDP через сервер» в туннеле",
            _ => "Перехват UDP сейчас выключен",
        };
        ui.horizontal_wrapped(|ui| {
            ui.weak(text);
            ui.weak("DNS ?").on_hover_text(
                "Имена для приложения разрешает служба DNS-клиента Windows напрямую. Через туннель идут DNS-запросы, которые приложение отправляет само.",
            );
        });
        let helper = snapshot.udp_helper.get(&rule.id);
        let routed = snapshot.udp_rules.get(&rule.id);
        if let Some(stats) = routed {
            let received =
                helper.map_or(stats.received.datagrams, |helper| helper.injected.datagrams);
            ui.weak(format!(
                "UDP: {} активных потоков · ↑ {} · ↓ {} датаграмм",
                compact_count(stats.flows_active),
                compact_count(stats.sent.datagrams),
                compact_count(received),
            ))
            .on_hover_text("↑ от приложения, ↓ к приложению. Датаграммы за время работы фона.");
        }
        if let Some(loss) = Loss::rule(helper, routed) {
            ui.colored_label(if loss.warning() { pal.warn } else { pal.dim }, loss.text())
                .on_hover_text(loss.details());
        }
        if running
            && let Some((label, detail)) = tunnel
                .and_then(|tunnel| snapshot.udp_metrics.get(&tunnel.id))
                .and_then(latency)
        {
            ui.weak(label).on_hover_text(detail);
        }
        let mut wanted = quic;
        if ui
            .add_enabled(
                self.pending_operations == 0 && snapshot.udp_error.is_empty(),
                egui::Checkbox::new(&mut wanted, "Туннелировать QUIC (UDP 443)"),
            )
            .changed()
        {
            self.request(
                ctx,
                Operation::Udp,
                "udp_rule",
                json!({"id": rule.id, "quic": wanted}),
            );
        }
    }
}

pub(super) fn app_form_view(
    ui: &mut egui::Ui,
    form: &mut AppForm,
    tunnels: &[Tunnel],
    max_height: f32,
) -> DialogAction {
    let pal = style::pal(ui.ctx());
    let mut action = DialogAction::None;
    ui.heading(if form.editing {
        "Изменить правило"
    } else {
        "Новое правило"
    });
    if !form.error.is_empty() {
        ui.colored_label(pal.error, &form.error);
    }
    let content_height = max_height - if form.error.is_empty() { 0.0 } else { 45.0 };
    let small = |text: &str| RichText::new(text).size(13.0).color(pal.dim);
    ui.add_enabled_ui(!form.busy, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("app_form_scroll")
            .max_height(content_height)
            .show(ui, |ui| {
                ui.label(small("Источник"));
                ui.columns(2, |columns| {
                    if columns[0]
                        .add_sized(
                            [columns[0].available_width(), 44.0],
                            style::choice("Исполняемый файл", !form.from_process, &pal),
                        )
                        .clicked()
                    {
                        form.from_process = false;
                    }
                    if columns[1]
                        .add_sized(
                            [columns[1].available_width(), 44.0],
                            style::choice("Запущенный процесс", form.from_process, &pal),
                        )
                        .clicked()
                    {
                        form.from_process = true;
                        form.processes = crate::apps::processes();
                    }
                });
                if form.from_process {
                    ui.horizontal(|ui| {
                        if ui.add(style::secondary("Обновить", &pal)).clicked() {
                            form.processes = crate::apps::processes();
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut form.filter)
                                .hint_text("имя, PID или путь")
                                .font(egui::TextStyle::Monospace)
                                .margin(egui::vec2(10.0, 9.0))
                                .desired_width(f32::INFINITY),
                        );
                    });
                    let filter = form.filter.trim().to_lowercase();
                    let mut picked = None;
                    style::well(&pal)
                        .inner_margin(egui::Margin::same(6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::ScrollArea::vertical()
                                .id_salt("process_scroll")
                                .max_height(150.0)
                                .show(ui, |ui| {
                                    let mut shown = 0;
                                    for process in &form.processes {
                                        let line = format!(
                                            "{:>6}  {}  {}",
                                            process.pid, process.name, process.path
                                        );
                                        if !filter.is_empty()
                                            && !line.to_lowercase().contains(&filter)
                                        {
                                            continue;
                                        }
                                        shown += 1;
                                        if ui
                                            .selectable_label(
                                                form.draft.path == process.path,
                                                RichText::new(line).monospace().size(13.0),
                                            )
                                            .clicked()
                                        {
                                            picked = Some(process.clone());
                                        }
                                    }
                                    if shown == 0 {
                                        ui.label(RichText::new("Ничего не найдено.").color(pal.dim));
                                    }
                                });
                        });
                    if let Some(process) = picked {
                        form.select_path(process.path, &process.name);
                    }
                }
                ui.label(small("Путь к исполняемому файлу"));
                ui.horizontal(|ui| {
                    let browse = cfg!(not(target_os = "linux"));
                    let reserved = if browse { 110.0 } else { 0.0 };
                    ui.add(
                        egui::TextEdit::singleline(&mut form.draft.path)
                            .font(egui::TextStyle::Monospace)
                            .margin(egui::vec2(10.0, 9.0))
                            .desired_width((ui.available_width() - reserved).max(80.0)),
                    );
                    if browse && ui.add(style::secondary("Обзор…", &pal)).clicked() {
                        action = DialogAction::BrowseApp;
                    }
                });
                field(ui, "Название правила", &mut form.draft.name);
                ui.label(small("Туннель"));
                let socks: Vec<&Tunnel> = tunnels.iter().filter(|t| t.kind == "D").collect();
                if socks.is_empty() {
                    ui.colored_label(
                        pal.warn,
                        "Нет туннелей типа D. Сначала создайте SOCKS5-туннель.",
                    );
                } else {
                    if !socks.iter().any(|tunnel| tunnel.id == form.draft.tunnel_id) {
                        ui.label(small("выберите туннель D"));
                    }
                    for tunnel in socks {
                        let selected = form.draft.tunnel_id == tunnel.id;
                        let text = format!("{} · {}:{}", tunnel.name, tunnel.bind, tunnel.port);
                        if ui
                            .add_sized(
                                [ui.available_width(), 44.0],
                                style::choice(&text, selected, &pal),
                            )
                            .clicked()
                        {
                            form.draft.tunnel_id = tunnel.id.clone();
                        }
                    }
                }
                ui.add_space(4.0);
                style::group(ui, "Если туннель не работает", pal.ink, &pal, |ui| {
                    ui.radio_value(
                        &mut form.draft.on_tunnel_down,
                        "block".into(),
                        "Блокировать сеть приложения",
                    );
                    ui.radio_value(
                        &mut form.draft.on_tunnel_down,
                        "direct".into(),
                        "Пускать напрямую",
                    );
                    ui.label(small(if form.draft.on_tunnel_down == "direct" {
                        "По настройке правила трафик приложения сейчас идёт напрямую."
                    } else {
                        "Соединения приложения отклоняются: мимо туннеля ничего не уходит."
                    }));
                });
                ui.checkbox(&mut form.draft.children, "Включая дочерние процессы");
                ui.label(small("Через туннель идёт TCP, а UDP — если для туннеля включён «UDP через сервер»; иначе UDP блокируется. QUIC (UDP 443) блокируется, пока в карточке правила не включено его туннелирование. «Пускать напрямую» без туннеля пропускает и TCP, и UDP."));
            });
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Ctrl+S — сохранить · Esc — отмена")
                    .monospace()
                    .size(13.0)
                    .color(pal.dim),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(style::primary("Сохранить", &pal)).clicked() {
                    action = DialogAction::SaveApp;
                }
                if ui.add(style::secondary("Отмена", &pal)).clicked() {
                    action = DialogAction::Close;
                }
            });
        });
    });
    if form.busy {
        ui.label(RichText::new("Сохраняем…").color(pal.dim));
    }
    action
}
