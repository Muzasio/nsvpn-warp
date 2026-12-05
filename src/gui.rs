//! Small window with a button for each action. Runs as the normal user.
//! Root work goes to one helper started with pkexec (one password prompt).
//! New namespaces open with every setting filled with its default; change
//! only what you want.

use crate::config::{Settings, Tunnel, DNS_PRESETS, MASQUE_SNIS, WARP_PORTS};
use crate::netns::ENV_KEEP;
use eframe::egui;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(5);
/// Error text when the helper quit after being idle.
const LOCKED: &str = "locked";

#[derive(Deserialize, Default)]
struct State {
    namespaces: Vec<NsState>,
    #[serde(default)]
    watchdog: String,
}

#[derive(Deserialize, Clone)]
struct NsState {
    name: String,
    up: bool,
    handshake_age: Option<u64>,
    /// Real traffic test through the tunnel (None: not tested / no tunnel).
    #[serde(default)]
    traffic: Option<bool>,
    /// Why there is no traffic, in plain words.
    #[serde(default)]
    problem: Option<String>,
    pids: usize,
    #[serde(default)]
    has_warp: bool,
    #[serde(default)]
    has_masque: bool,
    #[serde(default)]
    changed: bool,
    #[serde(default)]
    settings: BTreeMap<String, String>,
    apps: Vec<AppState>,
}

#[derive(Deserialize, Clone)]
struct AppState {
    name: String,
    cmd: String,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
    out: String,
    err: String,
}

enum Job {
    State,
    Action(String),
}

struct Req {
    job: Job,
    args: Vec<String>,
    /// May this request open the password prompt?
    may_prompt: bool,
}

enum Resp {
    State(Result<State, String>),
    Action(String, Result<Reply, String>),
}

// ---------- settings form ----------

/// Every setting in an easy-to-edit shape for the window.
#[derive(Clone, PartialEq)]
struct Form {
    tunnel: Tunnel,
    wg_file: String,
    dns_preset: usize, // DNS_PRESETS index, or DNS_PRESETS.len() = custom
    dns_custom: String,
    ipv6: bool,
    mtu: u16,
    warp_port: u16,
    masque_mode: String,
    masque_sni: String,
    lan: bool,
    forward: String,
    block_incoming: bool,
    block_ports: String,
    block_ips: String,
    upload_mbit: f32,
    download_mbit: f32,
    auto_start: bool,
    auto_stop: bool,
    watchdog: bool,
    watchdog_interval: u32,
    private_home: bool,
    hide: String,
}

impl Form {
    fn defaults() -> Form {
        let pairs: BTreeMap<String, String> = Settings::default().to_pairs().into_iter().collect();
        Form::from_pairs(&pairs)
    }

    fn from_pairs(p: &BTreeMap<String, String>) -> Form {
        let get = |k: &str| p.get(k).cloned().unwrap_or_default();
        let on = |k: &str| get(k) == "on";
        let dns = get("dns");
        let preset = DNS_PRESETS.iter().position(|(_, ips)| ips.join(",") == dns).unwrap_or(DNS_PRESETS.len());
        Form {
            tunnel: match get("tunnel").as_str() {
                "masque" => Tunnel::Masque,
                "wireguard" => Tunnel::Wireguard,
                "none" => Tunnel::None,
                _ => Tunnel::Warp,
            },
            wg_file: String::new(),
            dns_preset: preset,
            dns_custom: dns,
            ipv6: on("ipv6"),
            mtu: get("mtu").parse().unwrap_or(1280),
            warp_port: get("warp_port").parse().unwrap_or(2408),
            masque_mode: if get("masque_mode") == "http3" { "http3".into() } else { "http2".into() },
            masque_sni: get("masque_sni"),
            lan: on("lan"),
            forward: get("forward"),
            block_incoming: on("block_incoming"),
            block_ports: get("block_ports"),
            block_ips: get("block_ips"),
            upload_mbit: get("upload_kbit").parse::<f32>().unwrap_or(0.0) / 1000.0,
            download_mbit: get("download_kbit").parse::<f32>().unwrap_or(0.0) / 1000.0,
            auto_start: on("auto_start"),
            auto_stop: on("auto_stop"),
            watchdog: on("watchdog"),
            watchdog_interval: get("watchdog_interval").parse().unwrap_or(30),
            private_home: on("private_home"),
            hide: get("hide"),
        }
    }

    /// "key=value" list for `ns add --set` / `ns set`.
    fn to_pairs(&self) -> Vec<String> {
        let b = |v: bool| if v { "on" } else { "off" };
        let dns = if self.dns_preset < DNS_PRESETS.len() {
            DNS_PRESETS[self.dns_preset].1.join(",")
        } else {
            self.dns_custom.clone()
        };
        let mut v = vec![
            format!("tunnel={}", self.tunnel.as_str()),
            format!("dns={dns}"),
            format!("ipv6={}", b(self.ipv6)),
            format!("mtu={}", self.mtu),
            format!("warp_port={}", self.warp_port),
            format!("masque_mode={}", self.masque_mode),
            format!("masque_sni={}", self.masque_sni.trim()),
            format!("lan={}", b(self.lan)),
            format!("forward={}", self.forward.trim()),
            format!("block_incoming={}", b(self.block_incoming)),
            format!("block_ports={}", self.block_ports.trim()),
            format!("block_ips={}", self.block_ips.trim()),
            format!("upload_kbit={}", (self.upload_mbit * 1000.0).round() as u32),
            format!("download_kbit={}", (self.download_mbit * 1000.0).round() as u32),
            format!("auto_start={}", b(self.auto_start)),
            format!("auto_stop={}", b(self.auto_stop)),
            format!("watchdog={}", b(self.watchdog)),
            format!("watchdog_interval={}", self.watchdog_interval),
            format!("private_home={}", b(self.private_home)),
            format!("hide={}", self.hide.trim()),
        ];
        if self.tunnel == Tunnel::Wireguard && !self.wg_file.trim().is_empty() {
            v.push(format!("wg_file={}", self.wg_file.trim()));
        }
        v
    }
}

fn hint(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).weak().size(12.0));
}

fn row(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.add_sized([130.0, 20.0], egui::Label::new(label));
        add(ui);
    });
}

/// All settings, grouped. `id` keeps each form's widgets apart.
fn form_ui(ui: &mut egui::Ui, f: &mut Form, id: &str) {
    egui::CollapsingHeader::new("🌐 Tunnel").id_salt((id, "t")).default_open(true).show(ui, |ui| {
        row(ui, "Tunnel type", |ui| {
            ui.radio_value(&mut f.tunnel, Tunnel::Warp, "WARP (free)");
            ui.radio_value(&mut f.tunnel, Tunnel::Masque, "WARP stealth (HTTPS)");
            ui.radio_value(&mut f.tunnel, Tunnel::Wireguard, "My WireGuard file");
            ui.radio_value(&mut f.tunnel, Tunnel::None, "None (offline)");
        });
        match f.tunnel {
            Tunnel::Warp => {
                row(ui, "WARP port", |ui| {
                    egui::ComboBox::from_id_salt((id, "port")).selected_text(f.warp_port.to_string()).show_ui(ui, |ui| {
                        for p in WARP_PORTS {
                            ui.selectable_value(&mut f.warp_port, p, p.to_string());
                        }
                    });
                });
                hint(ui, "Change the port if your Wi-Fi or ISP blocks WARP.");
            }
            Tunnel::Masque => {
                row(ui, "Disguise", |ui| {
                    ui.radio_value(&mut f.masque_mode, "http2".to_string(), "HTTP/2 (TCP 443)");
                    ui.radio_value(&mut f.masque_mode, "http3".to_string(), "HTTP/3 (UDP 443)");
                });
                hint(ui, "Free WARP that looks like normal HTTPS. Use it when your ISP blocks or slows WARP. HTTP/2 is the hardest to block. Needs usque installed.");
                row(ui, "Server name", |ui| {
                    egui::ComboBox::from_id_salt((id, "sni"))
                        .selected_text(f.masque_sni.clone())
                        .show_ui(ui, |ui| {
                            for n in MASQUE_SNIS {
                                ui.selectable_value(&mut f.masque_sni, n.to_string(), n);
                            }
                        });
                    ui.add(egui::TextEdit::singleline(&mut f.masque_sni).desired_width(200.0));
                });
                hint(ui, "The name the link shows (SNI). Some ISPs cut cloudflareclient.com names; Repair tries the others.");
            }
            Tunnel::Wireguard => {
                row(ui, "WireGuard file", |ui| {
                    ui.add(egui::TextEdit::singleline(&mut f.wg_file).hint_text("/home/you/proton.conf").desired_width(260.0));
                });
                hint(ui, "Full path to a .conf from Proton, Mullvad, etc. Leave empty to keep the imported one.");
            }
            Tunnel::None => hint(ui, "Apps in this box get no internet at all. Good for untrusted or offline apps."),
        }
    });
    egui::CollapsingHeader::new("🔤 DNS and IP").id_salt((id, "d")).show(ui, |ui| {
        row(ui, "DNS server", |ui| {
            let name = DNS_PRESETS.get(f.dns_preset).map_or("Custom", |p| p.0);
            egui::ComboBox::from_id_salt((id, "dns")).selected_text(name).width(230.0).show_ui(ui, |ui| {
                for (i, (n, _)) in DNS_PRESETS.iter().enumerate() {
                    ui.selectable_value(&mut f.dns_preset, i, *n);
                }
                ui.selectable_value(&mut f.dns_preset, DNS_PRESETS.len(), "Custom");
            });
        });
        if f.dns_preset == DNS_PRESETS.len() {
            row(ui, "Custom DNS", |ui| {
                ui.add(egui::TextEdit::singleline(&mut f.dns_custom).hint_text("1.1.1.1,9.9.9.9").desired_width(220.0));
            });
        }
        hint(ui, "Who turns site names into addresses. AdGuard blocks ads, 1.1.1.2 blocks malware.");
        row(ui, "IPv6", |ui| {
            ui.checkbox(&mut f.ipv6, "on");
        });
        hint(ui, "Turn off if a site or torrent won't connect.");
        row(ui, "MTU", |ui| {
            ui.add(egui::DragValue::new(&mut f.mtu).range(576..=1500));
        });
        hint(ui, "Packet size. Lower it (e.g. 1200) if pages load halfway or stall.");
    });
    egui::CollapsingHeader::new("🏠 Access").id_salt((id, "a")).show(ui, |ui| {
        row(ui, "LAN access", |ui| {
            ui.checkbox(&mut f.lan, "reach home devices");
        });
        hint(ui, "Router, TV, NAS. Internet still goes only through the tunnel.");
        row(ui, "Port forward", |ui| {
            ui.add(egui::TextEdit::singleline(&mut f.forward).hint_text("11470, 8080").desired_width(160.0));
        });
        hint(ui, "Open the app's web page from your normal browser at localhost:<port>.");
    });
    egui::CollapsingHeader::new("🛡 Firewall").id_salt((id, "f")).show(ui, |ui| {
        row(ui, "Block incoming", |ui| {
            ui.checkbox(&mut f.block_incoming, "on");
        });
        hint(ui, "Nothing from outside can connect in.");
        row(ui, "Block ports", |ui| {
            ui.add(egui::TextEdit::singleline(&mut f.block_ports).hint_text("25, 6881").desired_width(160.0));
        });
        row(ui, "Block IPs", |ui| {
            ui.add(egui::TextEdit::singleline(&mut f.block_ips).hint_text("1.2.3.4, 10.0.0.0/8").desired_width(220.0));
        });
        hint(ui, "Apps inside can't reach these ports or addresses.");
    });
    egui::CollapsingHeader::new("🚦 Speed").id_salt((id, "s")).show(ui, |ui| {
        row(ui, "Upload limit", |ui| {
            ui.add(egui::DragValue::new(&mut f.upload_mbit).range(0.0..=10000.0).speed(0.1).suffix(" Mbit/s"));
        });
        row(ui, "Download limit", |ui| {
            ui.add(egui::DragValue::new(&mut f.download_mbit).range(0.0..=10000.0).speed(0.1).suffix(" Mbit/s"));
        });
        hint(ui, "0 = no limit. Keep torrent upload low (1-2 Mbit/s) so games and calls don't lag.");
    });
    egui::CollapsingHeader::new("⏱ Automation").id_salt((id, "m")).show(ui, |ui| {
        row(ui, "Auto-start", |ui| {
            ui.checkbox(&mut f.auto_start, "start at boot");
        });
        row(ui, "Auto-stop", |ui| {
            ui.checkbox(&mut f.auto_stop, "stop when the last app closes");
        });
        row(ui, "Watchdog", |ui| {
            ui.checkbox(&mut f.watchdog, "repair a dead tunnel");
            ui.label("every");
            ui.add(egui::DragValue::new(&mut f.watchdog_interval).range(10..=3600).suffix(" s"));
        });
        hint(ui, "These need the watchdog service turned on (top bar).");
    });
    egui::CollapsingHeader::new("📦 Sandbox").id_salt((id, "x")).show(ui, |ui| {
        row(ui, "Private home", |ui| {
            ui.checkbox(&mut f.private_home, "own empty home folder");
        });
        hint(ui, "Separate app profile; the app can't see your real home.");
        row(ui, "Hide folders", |ui| {
            ui.add(egui::TextEdit::singleline(&mut f.hide).hint_text("/home/you/Documents, /home/you/.ssh").desired_width(260.0));
        });
        hint(ui, "These look empty to the app. Inside your home, /mnt, /media, /srv or /opt.");
    });
}

// ---------- worker ----------

/// Background thread: owns the pkexec helper and talks to it line by line.
fn worker(rx: Receiver<Req>, tx: Sender<Resp>, ctx: egui::Context) {
    let mut helper: Option<(Child, BufReader<std::process::ChildStdout>)> = None;
    let mut started_once = false;
    for req in rx {
        if let Some((c, _)) = helper.as_mut() {
            if !matches!(c.try_wait(), Ok(None)) {
                helper = None;
            }
        }
        let res = (|| -> Result<Reply, String> {
            if helper.is_none() {
                if started_once && !req.may_prompt {
                    return Err(LOCKED.into());
                }
                started_once = true;
                let exe = crate::trust::trusted_exe()?;
                let mut child = Command::new("pkexec")
                    .arg(exe)
                    .arg("helper")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .map_err(|e| format!("cannot start pkexec: {e}"))?;
                let out = BufReader::new(child.stdout.take().ok_or("no helper stdout")?);
                helper = Some((child, out));
            }
            let (child, out) = helper.as_mut().ok_or("no helper")?;
            let line = serde_json::to_string(&req.args).map_err(|e| e.to_string())?;
            let stdin = child.stdin.as_mut().ok_or("no helper stdin")?;
            writeln!(stdin, "{line}")
                .and_then(|_| stdin.flush())
                .map_err(|_| "helper stopped (password prompt cancelled?)".to_string())?;
            let mut buf = String::new();
            let n = out.read_line(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("helper stopped (password prompt cancelled?)".into());
            }
            serde_json::from_str(&buf).map_err(|e| format!("bad helper reply: {e}"))
        })();
        if res.is_err() {
            if let Some((mut c, _)) = helper.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        let resp = match req.job {
            Job::State => Resp::State(res.and_then(|r| {
                if r.ok {
                    serde_json::from_str(&r.out).map_err(|e| e.to_string())
                } else {
                    Err(r.err.trim().to_string())
                }
            })),
            Job::Action(label) => Resp::Action(label, res),
        };
        if tx.send(resp).is_err() {
            break;
        }
        ctx.request_repaint();
    }
}

// ---------- app ----------

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Namespaces,
    New,
}

struct App {
    tab: Tab,
    tx: Sender<Req>,
    rx: Receiver<Resp>,
    state: State,
    loaded: bool,
    locked: bool,
    busy: usize,
    last_refresh: Instant,
    log: Vec<(bool, String)>,
    new_ns: String,
    new_form: Form,
    accept_tos: bool,
    new_app: HashMap<String, (String, String)>,
    editing: HashMap<String, Form>,
    confirm_del: Option<String>,
    /// Last "ip sites see" from Check, per namespace.
    ips: HashMap<String, String>,
    /// IPs are masked on screen unless this is on (privacy for screenshots).
    show_ips: bool,
    /// Namespaces already auto-checked since they connected.
    auto_checked: std::collections::HashSet<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (tx, wrx) = channel();
        let (wtx, rx) = channel();
        let ctx = cc.egui_ctx.clone();
        std::thread::spawn(move || worker(wrx, wtx, ctx));
        cc.egui_ctx.all_styles_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(10.0, 5.0);
        });
        let mut app = App {
            tab: Tab::Namespaces,
            tx,
            rx,
            state: State::default(),
            loaded: false,
            locked: false,
            busy: 0,
            last_refresh: Instant::now(),
            log: vec![],
            new_ns: String::new(),
            new_form: Form::defaults(),
            accept_tos: false,
            new_app: HashMap::new(),
            editing: HashMap::new(),
            confirm_del: None,
            ips: HashMap::new(),
            show_ips: false,
            auto_checked: Default::default(),
        };
        app.unlock();
        app
    }

    fn send(&mut self, job: Job, args: Vec<String>) {
        self.send_req(job, args, true);
    }

    fn send_req(&mut self, job: Job, args: Vec<String>, may_prompt: bool) {
        if may_prompt {
            self.locked = false;
        }
        if self.tx.send(Req { job, args, may_prompt }).is_ok() {
            self.busy += 1;
        }
    }

    /// Background refresh: never opens the password prompt.
    fn refresh(&mut self) {
        self.last_refresh = Instant::now();
        self.send_req(Job::State, vec!["state".into()], false);
    }

    /// Refresh that may open the password prompt (start and "Unlock").
    fn unlock(&mut self) {
        self.last_refresh = Instant::now();
        self.send_req(Job::State, vec!["state".into()], true);
    }

    fn action(&mut self, label: &str, args: Vec<String>) {
        self.log(true, format!("{label}..."));
        self.send(Job::Action(label.into()), args);
        self.refresh();
    }

    fn act(&mut self, label: &str, args: &[&str]) {
        self.action(label, args.iter().map(|s| s.to_string()).collect());
    }

    fn run_app(&mut self, ns: &str, app: &str) {
        let mut args = vec!["run".to_string(), ns.to_string(), app.to_string()];
        for k in ENV_KEEP {
            if let Ok(v) = std::env::var(k) {
                args.push(format!("--env={k}={v}"));
            }
        }
        self.action(&format!("Run {app}"), args);
    }

    /// Run Check once by itself when a namespace becomes Connected, so its
    /// IP shows without a click. Forget it again when it stops.
    fn auto_check(&mut self) {
        let mut todo = vec![];
        for ns in &self.state.namespaces {
            let connected = ns.up && ns.traffic == Some(true);
            if !ns.up {
                self.auto_checked.remove(&ns.name);
                self.ips.remove(&ns.name);
            } else if connected && !self.auto_checked.contains(&ns.name) && !self.ips.contains_key(&ns.name) {
                todo.push(ns.name.clone());
            }
        }
        for name in todo {
            self.auto_checked.insert(name.clone());
            self.act(&format!("Check {name}"), &["check", &name]);
        }
    }

    fn log(&mut self, ok: bool, msg: String) {
        for line in msg.lines().filter(|l| !l.trim().is_empty()) {
            self.log.push((ok, line.to_string()));
        }
        let n = self.log.len();
        if n > 300 {
            self.log.drain(..n - 300);
        }
    }

    fn poll(&mut self) {
        while let Ok(r) = self.rx.try_recv() {
            self.busy = self.busy.saturating_sub(1);
            match r {
                Resp::State(Ok(s)) => {
                    self.state = s;
                    self.loaded = true;
                    self.auto_check();
                }
                Resp::State(Err(e)) if e == LOCKED => {
                    if !self.locked {
                        self.log(true, "Locked after 10 minutes idle. Click Unlock to continue.".into());
                    }
                    self.locked = true;
                }
                Resp::State(Err(e)) => {
                    self.locked = true;
                    self.log(false, e);
                }
                Resp::Action(label, Ok(rep)) => {
                    // A new namespace was made: show it in the list.
                    if rep.ok && label.starts_with("Create ") {
                        self.tab = Tab::Namespaces;
                    }
                    if let Some(ns) = label.strip_prefix("Check ") {
                        match rep.out.lines().find_map(|l| l.strip_prefix("ip sites see  : ")) {
                            Some(ip) if rep.ok => self.ips.insert(ns.to_string(), ip.trim().to_string()),
                            _ => self.ips.remove(ns),
                        };
                    }
                    let text = if rep.ok { rep.out } else { format!("{}{}", rep.out, rep.err) };
                    self.log(rep.ok, format!("{label}: {}", if rep.ok { "OK" } else { "FAILED" }));
                    if label.starts_with("Diagnose ") || label.starts_with("Repair ") {
                        // Color each step by its own result.
                        for line in text.lines() {
                            let bad = line.starts_with('✖') || line.starts_with("→ Problem") || line.starts_with("error:");
                            self.log(!bad, line.to_string());
                        }
                    } else {
                        self.log(rep.ok, text);
                    }
                }
                Resp::Action(label, Err(e)) => self.log(false, format!("{label}: {e}")),
            }
        }
    }
}

/// Replace every IP address in the text with dots, keeping the punctuation
/// around it. Used while "IPs hidden" is on.
fn mask_ips(text: &str) -> String {
    text.split(' ')
        .map(|word| {
            let core = word.trim_matches(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'));
            let is_ip = core.contains(['.', ':']) && core.parse::<std::net::IpAddr>().is_ok();
            if is_ip {
                let masked = if core.contains(':') { "••••:••••" } else { "•••.•••.•••.•••" };
                word.replacen(core, masked, 1)
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn status_of(ns: &NsState) -> (egui::Color32, String) {
    let offline = ns.settings.get("tunnel").is_some_and(|t| t == "none");
    let red = egui::Color32::from_rgb(220, 70, 70);
    match (ns.up, ns.handshake_age) {
        (false, _) => (egui::Color32::GRAY, "Stopped".into()),
        (true, _) if offline => (egui::Color32::from_rgb(90, 140, 220), "Running (offline box)".into()),
        // The real traffic test wins over "the client runs".
        (true, _) if ns.traffic == Some(true) => (egui::Color32::from_rgb(60, 180, 90), "Connected".into()),
        (true, _) if ns.traffic == Some(false) => (red, "No internet".into()),
        (true, None) => (egui::Color32::from_rgb(230, 160, 40), "Connecting...".into()),
        (true, Some(a)) if a > 180 => (red, format!("No reply for {a}s")),
        (true, Some(_)) => (egui::Color32::from_rgb(60, 180, 90), "Connected".into()),
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.poll();
        if !self.locked && self.busy == 0 && self.last_refresh.elapsed() >= REFRESH {
            self.refresh();
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("nsvpn-warp");
                ui.label(egui::RichText::new("per-app tunnels").weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.locked {
                        if ui.button("🔓 Unlock").on_hover_text("Asks for your password").clicked() {
                            self.unlock();
                        }
                    } else if ui.button("⟳ Refresh").clicked() {
                        self.refresh();
                    }
                    self.watchdog_button(ui);
                    let (txt, tip) = if self.show_ips {
                        ("👁 IPs shown", "Click to hide IP addresses (for screenshots)")
                    } else {
                        ("🙈 IPs hidden", "Click to show IP addresses")
                    };
                    if ui.selectable_label(self.show_ips, txt).on_hover_text(tip).clicked() {
                        self.show_ips = !self.show_ips;
                    }
                    if self.busy > 0 {
                        ui.spinner();
                    }
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let count = self.state.namespaces.len();
                let up = self.state.namespaces.iter().filter(|n| n.up).count();
                ui.selectable_value(&mut self.tab, Tab::Namespaces, format!("📋 Namespaces ({up}/{count} up)"));
                ui.selectable_value(&mut self.tab, Tab::New, "＋ New namespace");
            });
            ui.add_space(4.0);
        });

        egui::Panel::bottom("log").resizable(true).default_size(120.0).show(ui, |ui| {
            ui.add_space(4.0);
            ui.label(egui::RichText::new("Activity").strong());
            egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                for (ok, l) in &self.log {
                    let shown = if self.show_ips { l.clone() } else { mask_ips(l) };
                    let t = egui::RichText::new(shown).monospace().size(12.0);
                    ui.label(if *ok { t } else { t.color(egui::Color32::from_rgb(220, 80, 80)) });
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                if !self.loaded && !self.locked {
                    ui.label("Waiting for the password prompt...");
                }
                if self.locked {
                    ui.label(egui::RichText::new("🔒 Locked. Tunnels and apps keep running. Click Unlock to change anything.").weak());
                }
                match self.tab {
                    Tab::Namespaces => {
                        let list = self.state.namespaces.clone();
                        for ns in &list {
                            self.ns_card(ui, ns);
                            ui.add_space(6.0);
                        }
                        if self.loaded && list.is_empty() {
                            ui.label("No namespaces yet.");
                            if ui.button("＋ Create your first namespace").clicked() {
                                self.tab = Tab::New;
                            }
                        }
                    }
                    Tab::New => self.new_ns_card(ui),
                }
            });
        });

        self.confirm_window(ctx);
    }
}

impl App {
    fn watchdog_button(&mut self, ui: &mut egui::Ui) {
        match self.state.watchdog.as_str() {
            "on" => {
                if ui
                    .button(egui::RichText::new("🐕 Watchdog ON").color(egui::Color32::from_rgb(60, 180, 90)))
                    .on_hover_text("Click to turn the watchdog service off")
                    .clicked()
                {
                    self.act("Watchdog off", &["watchdog", "off"]);
                }
            }
            "off" => {
                if ui
                    .button("🐕 Watchdog OFF")
                    .on_hover_text("Click to turn the watchdog service on (also starts at boot)")
                    .clicked()
                {
                    self.act("Watchdog on", &["watchdog", "on"]);
                }
            }
            "not installed" => {
                ui.add_enabled(false, egui::Button::new("🐕 Watchdog not installed"))
                    .on_disabled_hover_text("Install data/nsvpn-warp.service (see README)");
            }
            _ => {}
        }
    }

    fn ns_card(&mut self, ui: &mut egui::Ui, ns: &NsState) {
        egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let (color, text) = status_of(ns);
            let tunnel = ns.settings.get("tunnel").cloned().unwrap_or_default();
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("●").color(color).size(18.0));
                ui.label(egui::RichText::new(&ns.name).strong().size(17.0));
                ui.label(egui::RichText::new(&tunnel).weak());
                ui.label(egui::RichText::new(&text).color(color));
                if ns.pids > 0 {
                    ui.label(egui::RichText::new(format!("· {} running", ns.pids)).weak());
                }
                if let Some(ip) = self.ips.get(&ns.name).filter(|_| ns.up).cloned() {
                    let shown = if self.show_ips { ip } else { mask_ips(&ip) };
                    ui.label(egui::RichText::new(format!("· 🌍 {shown}")).monospace())
                        .on_hover_text("The IP sites and torrent peers see (from the last Check)");
                    let eye = if self.show_ips { "🙈" } else { "👁" };
                    if ui.small_button(eye).on_hover_text("Show / hide IPs").clicked() {
                        self.show_ips = !self.show_ips;
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ns.up {
                    if ui.button("⏸ Stop").on_hover_text("Take the tunnel down (closes apps inside)").clicked() {
                        self.act(&format!("Stop {}", ns.name), &["down", &ns.name, "--force"]);
                    }
                    if ui.button("✔ Check").on_hover_text("Test where the traffic goes").clicked() {
                        self.act(&format!("Check {}", ns.name), &["check", &ns.name]);
                    }
                } else if ui.button("▶ Start").on_hover_text("Bring the tunnel up").clicked() {
                    self.act(&format!("Start {}", ns.name), &["up", &ns.name]);
                }
                let has_id = (tunnel == "warp" && ns.has_warp) || (tunnel == "masque" && ns.has_masque);
                if tunnel != "none" {
                    if ui.button("🩺 Diagnose").on_hover_text("Test each part and show which one fails").clicked() {
                        self.act(&format!("Diagnose {}", ns.name), &["diagnose", &ns.name]);
                    }
                    let tip = "Fix the tunnel, apps keep running: restart, other mode/server, then new identity";
                    if ns.up && ui.button("🔧 Repair").on_hover_text(tip).clicked() {
                        let mut args = vec!["repair", ns.name.as_str()];
                        if has_id {
                            args.push("--accept-tos");
                        }
                        self.act(&format!("Repair {}", ns.name), &args);
                    }
                }
                if has_id && ui.button("🎲 New IP").on_hover_text("New free WARP identity").clicked() {
                    self.act(&format!("New IP {}", ns.name), &["ns", "renew", &ns.name, "--accept-tos"]);
                }
                let open = self.editing.contains_key(&ns.name);
                if ui.selectable_label(open, "⚙ Settings").clicked() {
                    if open {
                        self.editing.remove(&ns.name);
                    } else {
                        self.editing.insert(ns.name.clone(), Form::from_pairs(&ns.settings));
                    }
                }
                if ui.button("🗑 Delete").on_hover_text("Delete namespace and its WARP account").clicked() {
                    self.confirm_del = Some(ns.name.clone());
                }
            });
            if ns.up && ns.traffic == Some(false) {
                let why = ns.problem.clone().unwrap_or_else(|| "no traffic through the tunnel".into());
                ui.label(egui::RichText::new(format!("⚠ {why}. Click Repair, or Diagnose to see where it fails.")).color(egui::Color32::from_rgb(220, 70, 70)));
            }
            if ns.changed {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("⚠ Settings changed. Restart to use them.").color(egui::Color32::from_rgb(230, 160, 40)));
                    if ui.button("↻ Restart").clicked() {
                        self.act(&format!("Stop {}", ns.name), &["down", &ns.name, "--force"]);
                        self.act(&format!("Start {}", ns.name), &["up", &ns.name]);
                    }
                });
            }

            if let Some(mut form) = self.editing.remove(&ns.name) {
                ui.separator();
                form_ui(ui, &mut form, &ns.name);
                let mut keep = true;
                ui.horizontal(|ui| {
                    if ui.button("💾 Save").clicked() {
                        let mut args = vec!["ns".to_string(), "set".into(), ns.name.clone()];
                        args.extend(form.to_pairs());
                        let no_id = (form.tunnel == Tunnel::Warp && !ns.has_warp)
                            || (form.tunnel == Tunnel::Masque && !ns.has_masque);
                        if no_id {
                            args.push("--accept-tos".into());
                        }
                        self.action(&format!("Save {}", ns.name), args);
                        keep = false;
                    }
                    if ui.button("Defaults").on_hover_text("Fill every field with its default").clicked() {
                        form = Form::defaults();
                    }
                    if ui.button("Cancel").clicked() {
                        keep = false;
                    }
                });
                if keep {
                    self.editing.insert(ns.name.clone(), form);
                }
            }

            ui.separator();
            if ns.apps.is_empty() {
                ui.label(egui::RichText::new("No apps yet.").weak());
            }
            for app in &ns.apps {
                ui.horizontal(|ui| {
                    if ui.button("▶ Run").clicked() {
                        self.run_app(&ns.name, &app.name);
                    }
                    ui.label(egui::RichText::new(&app.name).strong());
                    ui.label(egui::RichText::new(&app.cmd).monospace().weak());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕").on_hover_text("Remove app").clicked() {
                            self.act(&format!("Remove {}", app.name), &["app", "del", &ns.name, &app.name]);
                        }
                    });
                });
            }

            let (name, cmd) = self.new_app.entry(ns.name.clone()).or_default();
            let mut add = false;
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(name).hint_text("app name").desired_width(110.0));
                ui.add(egui::TextEdit::singleline(cmd).hint_text("command, e.g. stremio").desired_width(220.0));
                add = ui.add_enabled(!name.trim().is_empty() && !cmd.trim().is_empty(), egui::Button::new("＋ Add app")).clicked();
            });
            if add {
                let (name, cmd) = self.new_app.remove(&ns.name).unwrap_or_default();
                let mut args = vec!["app".to_string(), "add".into(), ns.name.clone(), name.trim().to_string(), "--".into()];
                args.extend(cmd.split_whitespace().map(str::to_owned));
                self.action(&format!("Add {}", name.trim()), args);
            }
        });
    }

    fn new_ns_card(&mut self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new("＋ New namespace").strong().size(16.0));
            row(ui, "Name", |ui| {
                ui.add(egui::TextEdit::singleline(&mut self.new_ns).hint_text("e.g. warp, torrent").desired_width(140.0).char_limit(11));
            });
            ui.add_space(4.0);
            ui.label(egui::RichText::new("Settings: defaults already filled, change only what you want.").weak());
            egui::CollapsingHeader::new("Settings")
                .id_salt("new-settings")
                .default_open(true)
                .show(ui, |ui| {
                    form_ui(ui, &mut self.new_form, "new");
                    if ui.button("Reset to defaults").clicked() {
                        self.new_form = Form::defaults();
                    }
                });
            let needs_tos = matches!(self.new_form.tunnel, Tunnel::Warp | Tunnel::Masque);
            let mut create = false;
            ui.horizontal(|ui| {
                if needs_tos {
                    ui.checkbox(&mut self.accept_tos, "I accept the");
                    ui.hyperlink_to("WARP terms", "https://www.cloudflare.com/application/terms/");
                }
                let ok = !self.new_ns.trim().is_empty() && (!needs_tos || self.accept_tos);
                create = ui.add_enabled(ok, egui::Button::new("＋ Create")).clicked();
            });
            if needs_tos {
                hint(ui, "Each WARP namespace gets its own free WARP account.");
            }
            if create {
                let n = self.new_ns.trim().to_string();
                let mut args = vec!["ns".to_string(), "add".into(), n.clone()];
                for p in self.new_form.to_pairs() {
                    args.push("--set".into());
                    args.push(p);
                }
                if needs_tos {
                    args.push("--accept-tos".into());
                }
                self.action(&format!("Create {n}"), args);
                self.new_ns.clear();
                self.new_form = Form::defaults();
            }
        });
    }

    fn confirm_window(&mut self, ctx: &egui::Context) {
        let Some(name) = self.confirm_del.clone() else { return };
        let mut close = false;
        egui::Window::new("Delete namespace?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Delete '{name}', its apps and its WARP account?\nApps running inside will be closed."));
                ui.horizontal(|ui| {
                    if ui.button("Delete").clicked() {
                        self.act(&format!("Delete {name}"), &["ns", "del", &name, "--force"]);
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.confirm_del = None;
        }
    }
}

pub fn run() -> Result<(), String> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("nsvpn-warp")
            .with_app_id("nsvpn-warp")
            .with_inner_size([680.0, 720.0])
            .with_min_inner_size([520.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native("nsvpn-warp", opts, Box::new(|cc| Ok(Box::new(App::new(cc))))).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_defaults_roundtrip() {
        // The window's default form must produce exactly the default settings.
        let mut s = Settings::default();
        for p in Form::defaults().to_pairs() {
            s.set(&p).unwrap();
        }
        assert_eq!(s, Settings::default());
        assert_eq!(Form::defaults().dns_preset, 0);
    }

    #[test]
    fn masks_ips() {
        assert_eq!(
            mask_ips("hidden : yes (sites see 192.0.2.7, not 192.0.2.9)"),
            "hidden : yes (sites see •••.•••.•••.•••, not •••.•••.•••.•••)"
        );
        assert_eq!(mask_ips("ip sites see  : 2a09:bac1::1"), "ip sites see  : ••••:••••");
        assert_eq!(mask_ips("warp : on, server 1280 MTU"), "warp : on, server 1280 MTU");
        assert_eq!(mask_ips("v1.2 build"), "v1.2 build");
    }

    #[test]
    fn form_custom_values() {
        let mut f = Form::defaults();
        f.upload_mbit = 1.5;
        f.dns_preset = DNS_PRESETS.len();
        f.dns_custom = "9.9.9.9".into();
        f.tunnel = Tunnel::Wireguard;
        f.wg_file = "/x/p.conf".into();
        let p = f.to_pairs();
        assert!(p.contains(&"upload_kbit=1500".to_string()));
        assert!(p.contains(&"dns=9.9.9.9".to_string()));
        assert!(p.contains(&"wg_file=/x/p.conf".to_string()));
    }
}
