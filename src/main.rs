//! nsvpn-warp: run chosen apps inside Linux network namespaces whose only
//! way out is a tunnel (free Cloudflare WARP over WireGuard or MASQUE, your own WireGuard, or none).

mod config;
mod doctor;
mod forward;
mod gui;
mod helper;
mod lan;
mod launch;
mod masque;
mod netns;
mod trust;
mod warp;
mod watchdog;
mod wgfile;

use clap::{Parser, Subcommand};
use config::{Config, Namespace, Settings, Tunnel};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "nsvpn-warp", version, about = "Per-app WARP tunnels with Linux network namespaces")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create, change, show, renew, delete or list namespaces
    #[command(subcommand)]
    Ns(NsCmd),
    /// Add, delete or list apps in a namespace
    #[command(subcommand)]
    App(AppCmd),
    /// Build the namespace and bring its tunnel up
    Up { ns: String },
    /// Take the namespace down (pause)
    Down {
        ns: String,
        /// Close apps still running inside first
        #[arg(long)]
        force: bool,
    },
    /// Show every namespace and its tunnel state
    Status,
    /// Check from inside the namespace where its traffic goes
    Check { ns: String },
    /// Test each part (your internet, server, tunnel, DNS) and say which fails
    Diagnose { ns: String },
    /// Fix the tunnel without closing apps: restart, other mode/server, new identity
    Repair {
        ns: String,
        /// Allow a new WARP identity as the last step
        #[arg(long)]
        accept_tos: bool,
    },
    /// Start an app inside its namespace (brings the tunnel up if needed)
    Run {
        ns: String,
        app: String,
        /// Session variable to pass on (filled in automatically)
        #[arg(long = "env", hide = true)]
        env: Vec<String>,
    },
    /// Turn the watchdog service on or off, or show its state
    Watchdog {
        #[arg(value_parser = ["on", "off", "status"])]
        action: String,
    },
    /// Open the window (buttons for every action)
    Gui,
    #[command(hide = true)]
    Helper,
    #[command(hide = true)]
    State,
    #[command(hide = true)]
    WatchdogRun,
    #[command(hide = true)]
    ForwardRun { ns: String },
    #[command(hide = true)]
    Launch {
        ns: String,
        uid: u32,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum NsCmd {
    /// Create a namespace. Every setting has a default; change any with --set
    Add {
        name: String,
        /// key=value (see `ns show`), e.g. --set dns=9.9.9.9 --set lan=on
        #[arg(long = "set")]
        set: Vec<String>,
        /// You accept Cloudflare's WARP terms (needed for tunnel=warp and tunnel=masque)
        #[arg(long)]
        accept_tos: bool,
    },
    /// Change settings: ns set <name> key=value [key=value ...]
    Set {
        name: String,
        #[arg(required = true)]
        pairs: Vec<String>,
        #[arg(long)]
        accept_tos: bool,
    },
    /// Show all settings of a namespace
    Show { name: String },
    /// New WARP identity (new IP) for a namespace
    Renew {
        name: String,
        #[arg(long)]
        accept_tos: bool,
    },
    /// Delete a namespace, its apps and its WARP account
    Del {
        name: String,
        #[arg(long)]
        force: bool,
    },
    /// List namespaces
    List,
}

#[derive(Subcommand)]
enum AppCmd {
    /// Add an app: app add <ns> <app> -- <command> [args...]
    Add {
        ns: String,
        app: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Remove an app from a namespace
    Del { ns: String, app: String },
    /// List apps (of one namespace, or all)
    List { ns: Option<String> },
}

const TOS_MSG: &str = "this makes a free Cloudflare WARP account. Read the terms at \
                       https://www.cloudflare.com/application/terms/ and add --accept-tos";

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Cmd::Gui = cli.cmd {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("error: open the window as your normal user, not root");
            return ExitCode::FAILURE;
        }
        return finish(gui::run());
    }
    if unsafe { libc::geteuid() } != 0 {
        return reexec_with_sudo(&cli);
    }
    finish(dispatch(cli.cmd))
}

fn finish(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Every command needs root (namespaces, root-only config). Run again with
/// sudo; for `run`, pass on the GUI session variables sudo would drop.
fn reexec_with_sudo(cli: &Cli) -> ExitCode {
    let exe = match trust::trusted_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let Cmd::Run { .. } = cli.cmd {
        let extra: Vec<String> = netns::ENV_KEEP
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| format!("--env={k}={v}")))
            .collect();
        let pos = args.iter().position(|a| a == "--").unwrap_or(args.len());
        args.splice(pos..pos, extra);
    }
    let err = std::process::Command::new("sudo").arg("--").arg(exe).args(args).exec();
    eprintln!("error: cannot run sudo: {err}");
    ExitCode::FAILURE
}

/// Split off "wg_file=..." (an import, not a stored setting) and apply the
/// rest to `s`.
fn apply_pairs(s: &mut Settings, pairs: &[String]) -> Result<Option<String>, String> {
    let mut wg_file = None;
    for p in pairs {
        match p.strip_prefix("wg_file=") {
            Some(f) if !f.trim().is_empty() => wg_file = Some(f.trim().to_string()),
            Some(_) => {}
            None => s.set(p)?,
        }
    }
    s.validate()?;
    Ok(wg_file)
}

/// Make sure the chosen tunnel has keys: register WARP or import the file.
fn ensure_tunnel(n: &mut Namespace, wg_file: Option<String>, accept_tos: bool, uid: u32) -> Result<(), String> {
    if let Some(f) = wg_file {
        n.wg = Some(wgfile::import_file(&f, uid)?);
        println!("Imported WireGuard file.");
    }
    match n.settings.tunnel {
        Tunnel::Warp if n.warp.is_none() => {
            if !accept_tos {
                return Err(TOS_MSG.into());
            }
            println!("Registering a free WARP account...");
            n.warp = Some(warp::register()?);
        }
        Tunnel::Masque if n.masque.is_none() => {
            if !accept_tos {
                return Err(TOS_MSG.into());
            }
            println!("Registering a free WARP account for MASQUE (usque)...");
            n.masque = Some(masque::register()?);
        }
        Tunnel::Wireguard if n.wg.is_none() => {
            return Err("tunnel=wireguard needs your file: add wg_file=/full/path/to/file.conf".into());
        }
        _ => {}
    }
    Ok(())
}

fn dispatch(cmd: Cmd) -> Result<(), String> {
    let dir = Path::new(config::CONFIG_DIR);
    match cmd {
        Cmd::Ns(NsCmd::Add { name, set, accept_tos }) => {
            config::validate_ns_name(&name)?;
            let mut cfg = Config::load(dir)?;
            if cfg.namespaces.contains_key(&name) {
                return Err(format!("namespace '{name}' already exists"));
            }
            let (uid, ..) = netns::calling_user()?;
            let mut settings = Settings::default();
            let wg_file = apply_pairs(&mut settings, &set)?;
            let mut n = Namespace { owner_uid: uid, slot: cfg.free_slot()?, settings, warp: None, wg: None, masque: None, apps: Default::default() };
            ensure_tunnel(&mut n, wg_file, accept_tos, uid)?;
            cfg.namespaces.insert(name.clone(), n);
            cfg.save(dir)?;
            println!("Namespace '{name}' added. Next: nsvpn-warp app add {name} <app> -- <command>");
            Ok(())
        }
        Cmd::Ns(NsCmd::Set { name, pairs, accept_tos }) => {
            let (uid, ..) = netns::calling_user()?;
            let mut cfg = Config::load(dir)?;
            let n = cfg.ns_mut(&name)?;
            let mut copy = n.clone();
            let wg_file = apply_pairs(&mut copy.settings, &pairs)?;
            ensure_tunnel(&mut copy, wg_file, accept_tos, uid)?;
            *n = copy;
            cfg.save(dir)?;
            println!("Saved.");
            if netns::is_up(&name) {
                println!("'{name}' is running: Stop and Start it to use the new settings.");
            }
            Ok(())
        }
        Cmd::Ns(NsCmd::Show { name }) => {
            let cfg = Config::load(dir)?;
            let n = cfg.ns(&name)?;
            for (k, v) in n.settings.to_pairs() {
                println!("{k:<18} {}", if v.is_empty() { "-".into() } else { v });
            }
            println!("{:<18} {}", "warp_account", if n.warp.is_some() { "yes" } else { "no" });
            println!("{:<18} {}", "masque_account", if n.masque.is_some() { "yes" } else { "no" });
            println!("{:<18} {}", "wireguard_file", if n.wg.is_some() { "imported" } else { "no" });
            Ok(())
        }
        Cmd::Ns(NsCmd::Renew { name, accept_tos }) => renew(dir, &name, accept_tos),
        Cmd::Ns(NsCmd::Del { name, force }) => {
            let mut cfg = Config::load(dir)?;
            let acc = cfg.ns(&name)?.warp.clone();
            netns::down(&name, force)?;
            if let Some(acc) = acc {
                if let Err(e) = warp::deregister(&acc) {
                    eprintln!("warning: could not delete the WARP account at Cloudflare: {e}");
                }
            }
            cfg.namespaces.remove(&name);
            cfg.save(dir)?;
            println!("Namespace '{name}' deleted.");
            Ok(())
        }
        Cmd::Ns(NsCmd::List) => {
            let cfg = Config::load(dir)?;
            if cfg.namespaces.is_empty() {
                println!("No namespaces. Add one: nsvpn-warp ns add warp --accept-tos");
            }
            for (name, ns) in &cfg.namespaces {
                let state = if netns::is_up(name) { "up" } else { "down" };
                println!("{name:<12} {state:<5} {:<10} {} app(s)", ns.settings.tunnel.as_str(), ns.apps.len());
            }
            Ok(())
        }
        Cmd::App(AppCmd::Add { ns, app, mut command }) => {
            config::validate_app_name(&app)?;
            config::validate_args(&command)?;
            let path_var = format!(
                "{}:/usr/local/bin:/usr/bin:/bin:/var/lib/flatpak/exports/bin",
                std::env::var("PATH").unwrap_or_default()
            );
            command[0] = config::resolve_program(&command[0], &path_var)?.to_string_lossy().into_owned();
            let mut cfg = Config::load(dir)?;
            let n = cfg.ns_mut(&ns)?;
            if n.apps.contains_key(&app) {
                return Err(format!("app '{app}' already in '{ns}'. Remove it first: nsvpn-warp app del {ns} {app}"));
            }
            println!("Added '{app}' to '{ns}': {}", command.join(" "));
            n.apps.insert(app.clone(), command);
            cfg.save(dir)?;
            println!("Start it with: nsvpn-warp run {ns} {app}");
            Ok(())
        }
        Cmd::App(AppCmd::Del { ns, app }) => {
            let mut cfg = Config::load(dir)?;
            if cfg.ns_mut(&ns)?.apps.remove(&app).is_none() {
                return Err(format!("no app '{app}' in '{ns}'"));
            }
            cfg.save(dir)?;
            println!("Removed '{app}' from '{ns}'.");
            Ok(())
        }
        Cmd::App(AppCmd::List { ns }) => {
            let cfg = Config::load(dir)?;
            if let Some(w) = &ns {
                cfg.ns(w)?;
            }
            for (name, n) in &cfg.namespaces {
                if ns.as_deref().is_some_and(|w| w != name) {
                    continue;
                }
                for (app, argv) in &n.apps {
                    println!("{name:<12} {app:<16} {}", argv.join(" "));
                }
            }
            Ok(())
        }
        Cmd::Up { ns } => {
            let cfg = Config::load(dir)?;
            netns::up(&ns, cfg.ns(&ns)?)
        }
        Cmd::Down { ns, force } => {
            Config::load(dir)?.ns(&ns)?;
            netns::down(&ns, force)
        }
        Cmd::Status => {
            let cfg = Config::load(dir)?;
            println!("watchdog     {}", watchdog::service_state());
            if cfg.namespaces.is_empty() {
                println!("No namespaces.");
            }
            for (name, n) in &cfg.namespaces {
                println!("{}", netns::status_line(name, n));
            }
            Ok(())
        }
        Cmd::Check { ns } => {
            let cfg = Config::load(dir)?;
            let n = cfg.ns(&ns)?;
            if !netns::is_up(&ns) {
                return Err(format!("'{ns}' is down. Start it: nsvpn-warp up {ns}"));
            }
            netns::check(&ns, n)
        }
        Cmd::Diagnose { ns } => {
            let cfg = Config::load(dir)?;
            doctor::diagnose(&ns, cfg.ns(&ns)?)
        }
        Cmd::Repair { ns, accept_tos } => doctor::repair(dir, &ns, accept_tos),
        Cmd::Run { ns, app, env } => {
            let env = netns::clean_env(&env)?;
            let cfg = Config::load(dir)?;
            let n = cfg.ns(&ns)?;
            let argv = n
                .apps
                .get(&app)
                .ok_or_else(|| format!("no app '{app}' in '{ns}'. See: nsvpn-warp app list {ns}"))?
                .clone();
            netns::calling_user()?;
            netns::up(&ns, n)?;
            println!("Starting '{app}' in '{ns}'...");
            netns::run_app(&ns, &argv, &env)
        }
        Cmd::Watchdog { action } => match action.as_str() {
            "on" => watchdog::set_service(true),
            "off" => watchdog::set_service(false),
            _ => {
                println!("watchdog: {}", watchdog::service_state());
                Ok(())
            }
        },
        Cmd::Gui => unreachable!(),
        Cmd::Helper => helper::serve(),
        Cmd::State => {
            println!("{}", helper::state_json(&Config::load(dir)?));
            Ok(())
        }
        Cmd::WatchdogRun => watchdog::serve(),
        Cmd::ForwardRun { ns } => forward::serve(&ns),
        Cmd::Launch { ns, uid, command } => launch::launch(&ns, uid, &command),
    }
}

/// New WARP identity (new IP) for a namespace; live at once if it is up.
fn renew(dir: &Path, name: &str, accept_tos: bool) -> Result<(), String> {
    let mut cfg = Config::load(dir)?;
    let n = cfg.ns_mut(name)?;
    if !matches!(n.settings.tunnel, Tunnel::Warp | Tunnel::Masque) {
        return Err("renew is only for tunnel=warp or tunnel=masque".into());
    }
    if !accept_tos {
        return Err(TOS_MSG.into());
    }
    println!("Registering a new WARP identity...");
    if n.settings.tunnel == Tunnel::Masque {
        n.masque = Some(masque::register()?);
    } else {
        let new = warp::register()?;
        if let Some(old) = n.warp.replace(new) {
            if let Err(e) = warp::deregister(&old) {
                eprintln!("warning: could not delete the old WARP account: {e}");
            }
        }
    }
    let copy = n.clone();
    cfg.save(dir)?;
    if netns::is_up(name) {
        netns::refresh_tunnel(name, &copy)?;
        println!("New identity is live.");
    } else {
        println!("New identity saved. It is used on the next Start.");
    }
    Ok(())
}
