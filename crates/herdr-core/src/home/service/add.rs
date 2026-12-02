use super::{InviteArgs, Location, Outbound, book, manage, ttl};
use crate::home::net::error;
use crate::machines::{self, Reach};
use crate::paths::Paths;
use clap::Args;
use serde_json::{Value, json};
use std::io::{self, IsTerminal};

#[derive(Args)]
pub struct HomeAddArgs {
    /// How ssh reaches it: `vps`, `can@10.0.0.7`, `can@10.0.0.7:2222`, a Host from ~/.ssh/config.
    #[arg(required_unless_present = "via", conflicts_with = "via")]
    pub(super) target: Option<String>,
    /// Reach it with this command instead of ssh (same as `hc machine add --via`).
    #[arg(long, value_name = "COMMAND")]
    pub(super) via: Option<String>,
    /// Name other Home members will see (default: the target's core name).
    #[arg(long)]
    pub(super) name: Option<String>,
    /// Copy this hc there when it has none, without asking (for scripts; in a terminal you are asked).
    #[arg(long)]
    pub(super) install: bool,
    /// The hc session on that machine (default: its default).
    #[arg(long)]
    pub(super) session: Option<String>,
    /// Enroll a temporary sandbox (outbound off: helpers here can only report to their parent agent).
    #[arg(long, requires = "ttl")]
    pub(super) temp: bool,
    /// Sandbox lifetime from joining, e.g. 30m or 4h.
    #[arg(long, requires = "temp", value_parser = ttl)]
    pub(super) ttl: Option<u64>,
    /// Who can open terminals there: everyone, nobody, or comma-separated members.
    #[arg(long, value_delimiter = ',')]
    pub(super) inbound: Vec<String>,
    /// Whether this member can open, read, or control terminals on other machines (when off, helpers started on it can only send reports to their parent agent).
    #[arg(long)]
    pub(super) outbound: Option<Outbound>,
}

enum HomeControl {
    Local,
    Remote { host_machine: String },
}

fn at_terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn resolve_home_control(location: &Location, paths: &Paths) -> io::Result<HomeControl> {
    if manage(location, json!({"method": "status"})).is_ok() {
        return Ok(HomeControl::Local);
    }
    if let Some(host) = super::super::member::home_host_info(paths)? {
        let host_core_id = host.host_core_id;
        let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
        let listed = crate::client::call(&stream, "machine.list", json!({})).map_err(|e| error(e.message))?;
        if let Some(name) = listed["machines"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["id"].as_str() == Some(host_core_id.as_str()))
            .and_then(|m| m["name"].as_str())
        {
            return Ok(HomeControl::Remote { host_machine: name.to_owned() });
        }
    }
    Err(error(
        "no local Home runs here and no reachable Home host core was found; run this on the Home machine or on a device connected to it",
    ))
}

fn exec_on_home(paths: &Paths, host_machine: &str, hc_args: &[String]) -> io::Result<Value> {
    let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
    let mut argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        "p=$(command -v herdr-core) || p=$HOME/.local/bin/herdr-core; \
         [ -x \"$p\" ] || p=$(command -v hc) || p=$HOME/.local/bin/hc; \
         [ -x \"$p\" ] || { echo \"hc: command not found\" >&2; exit 127; }; \
         exec \"$p\" \"$@\""
            .to_string(),
        "--".to_string(),
    ];
    argv.extend(hc_args.iter().cloned());
    let run = |argv: Vec<String>| -> io::Result<Value> {
        crate::client::call(&stream, "machine.exec", json!({"on": host_machine, "argv": argv}))
            .map_err(|e| error(e.message))
    };
    let decode = |field: &Value| -> String {
        field
            .as_str()
            .and_then(crate::put::decode)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    let res = match run(argv) {
        Ok(res) if res["code"] == 0 => res,
        Ok(res) => {
            let stderr = decode(&res["stderr"]);
            if stderr.contains("not found") || stderr.contains("is not recognized") {
                let mut direct = vec!["herdr-core".to_string()];
                direct.extend(hc_args.iter().cloned());
                run(direct)?
            } else {
                res
            }
        }
        Err(_) => {
            let mut direct = vec!["herdr-core".to_string()];
            direct.extend(hc_args.iter().cloned());
            run(direct)?
        }
    };
    if res["code"] != 0 {
        let stderr = decode(&res["stderr"]);
        let stderr = stderr.trim();
        for line in stderr.lines().rev() {
            if let Ok(val) = serde_json::from_str::<Value>(line.trim())
                && let Some(msg) = val.pointer("/error/message").and_then(Value::as_str)
            {
                return Err(error(format!("{host_machine}: {msg}")));
            }
        }
        let detail = if stderr.is_empty() { "remote Home command failed" } else { stderr };
        return Err(error(format!("{host_machine}: {detail}")));
    }
    let stdout = decode(&res["stdout"]);
    for line in stdout.lines().rev() {
        if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
            return Ok(val);
        }
    }
    Err(error(format!("{host_machine}: unexpected reply from Home command")))
}

fn mint_invite(location: &Location, paths: &Paths, control: &HomeControl, args: &HomeAddArgs) -> io::Result<String> {
    let reply = match control {
        HomeControl::Local => manage(
            location,
            json!({
                "method": "invite",
                "args": InviteArgs {
                    temp: args.temp,
                    ttl: args.ttl,
                    inbound: args.inbound.clone(),
                    outbound: args.outbound,
                    list: false,
                    cancel: None,
                },
            }),
        )?,
        HomeControl::Remote { host_machine } => {
            let mut cmd = vec!["--json".into(), "home".into(), "invite".into()];
            if args.temp {
                cmd.push("--temp".into());
                if let Some(secs) = args.ttl {
                    cmd.push("--ttl".into());
                    cmd.push(format!("{secs}s"));
                }
            }
            if !args.inbound.is_empty() {
                cmd.push("--inbound".into());
                cmd.push(args.inbound.join(","));
            }
            exec_on_home(paths, host_machine, &cmd)?
        }
    };
    reply["token"].as_str().map(str::to_owned).ok_or_else(|| error("Home did not return an invitation token"))
}

fn cancel_unused_invite(location: &Location, paths: &Paths, control: &HomeControl, token_payload: &str) {
    let Ok(decoded) = book::Invite::decode(token_payload) else { return };
    let hash: String = book::hash(&decoded.token).iter().map(|b| format!("{b:02x}")).collect();
    let prefix = &hash[..hash.len().min(16)];
    match control {
        HomeControl::Local => {
            let _ = manage(
                location,
                json!({
                    "method": "invite",
                    "args": InviteArgs { cancel: Some(prefix.to_owned()), ..InviteArgs::default() },
                }),
            );
        }
        HomeControl::Remote { host_machine } => {
            let cmd = vec!["--json".into(), "home".into(), "invite".into(), "--cancel".into(), prefix.to_owned()];
            let _ = exec_on_home(paths, host_machine, &cmd);
        }
    }
}

fn set_outbound_off(location: &Location, paths: &Paths, control: &HomeControl, member_key: &str) -> io::Result<()> {
    match control {
        HomeControl::Local => {
            manage(location, json!({"method": "access", "member": member_key, "inbound": [], "outbound": "off"}))?;
        }
        HomeControl::Remote { host_machine } => {
            let cmd = vec![
                "--json".into(),
                "home".into(),
                "access".into(),
                member_key.to_owned(),
                "--outbound".into(),
                "off".into(),
            ];
            exec_on_home(paths, host_machine, &cmd)?;
        }
    }
    Ok(())
}

pub(super) fn run(location: &Location, args: HomeAddArgs) -> io::Result<Value> {
    if args.temp != args.ttl.is_some() || args.ttl == Some(0) {
        return Err(error("give --temp and --ttl together"));
    }
    if args.temp && matches!(args.outbound, Some(Outbound::On)) {
        return Err(error("sandboxes cannot open terminals on other machines"));
    }
    if let Some(name) = &args.name {
        crate::addr::check_name(name).map_err(|e| error(e.message))?;
    }
    if let Some(session) = &args.session {
        crate::addr::check_name(session).map_err(|e| error(e.message))?;
    }
    let paths = Paths::from_env().map_err(|e| error(e.message))?;
    let target = args.via.clone().or_else(|| args.target.clone().map(machines::ssh_target)).unwrap_or_default();
    let reach = Reach { target: &target, via: args.via.is_some() };
    machines::check_target(reach).map_err(|e| error(e.message))?;

    // Check we can manage the Home before touching the target machine.
    let control = resolve_home_control(location, &paths)?;

    if at_terminal() && !reach.via {
        machines::login(&paths, reach).map_err(|e| error(e.message))?;
    }
    match machines::probe_hc(&paths, reach, args.session.as_deref()) {
        Ok(()) => {}
        Err(e) if (args.install || at_terminal()) && e.kind == "hc_missing" => {
            if !args.install {
                eprint!("{target} has no hc. Copy this hc ({}) there? [Y/n] ", env!("CARGO_PKG_VERSION"));
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                if answer.trim().to_lowercase().starts_with('n') {
                    return Err(error(e.message));
                }
            }
            let version =
                machines::install(&paths, reach, args.session.as_deref()).map_err(|err| error(err.message))?;
            eprintln!("{target} now has {version}");
        }
        Err(e) => return Err(error(e.message)),
    }

    let token = mint_invite(location, &paths, &control, &args)?;
    let joined = match machines::join_over_ssh(&paths, reach, args.session.as_deref(), args.name.as_deref(), &token) {
        Ok(res) => res,
        Err(err) => {
            cancel_unused_invite(location, &paths, &control, &token);
            return Err(error(err.message));
        }
    };
    let name = joined["joined"].as_str().unwrap_or_default().to_owned();
    let key = joined["key"].as_str().unwrap_or_default().to_owned();
    if !args.temp && matches!(args.outbound, Some(Outbound::Off)) {
        set_outbound_off(location, &paths, &control, &key)?;
    }
    let mut out = json!({
        "added": name,
        "key": key,
        "target": target,
        "temp": args.temp,
        "outbound": if args.temp || matches!(args.outbound, Some(Outbound::Off)) { "off" } else { "on" },
    });
    if let Some(ttl) = args.ttl {
        out["ttl"] = ttl.into();
    }
    Ok(out)
}
