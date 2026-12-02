use super::{InviteArgs, Location, Outbound, book, invoke_invite, manage, ttl};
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
    Remote { host_machine: String, expected_home: book::HomeAddr },
}

fn at_terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

fn format_remote_err(target: &str, err: crate::rpc::RpcError) -> io::Error {
    let msg = if err.message.starts_with(&format!("{target}: ")) {
        err.message
    } else {
        format!("{target}: {}", err.message)
    };
    if err.hint.trim().is_empty() { error(msg) } else { error(format!("{msg} ({})", err.hint.trim())) }
}

fn resolve_home_control(location: &Location, paths: &Paths) -> io::Result<HomeControl> {
    if manage(location, json!({"method": "status"})).is_ok() {
        return Ok(HomeControl::Local);
    }
    if let Some(host) = super::super::member::home_host_info(paths)? {
        let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
        let listed = crate::client::call(&stream, "machine.list", json!({})).map_err(|e| error(e.message))?;
        let expected_target = format!("home:{}", host.host_key);
        let mut machines = listed["machines"].as_array().into_iter().flatten();
        if let Some(name) = machines
            .clone()
            .find(|m| {
                m["home"] == true
                    && m["id"].as_str() == Some(host.host_core_id.as_str())
                    && m["target"].as_str() == Some(expected_target.as_str())
            })
            .and_then(|m| m["name"].as_str())
        {
            return Ok(HomeControl::Remote { host_machine: name.to_owned(), expected_home: host.addr });
        }
        if let Some(ssh_name) = machines
            .find(|m| m["home"] != true && m["id"].as_str() == Some(host.host_core_id.as_str()))
            .and_then(|m| m["name"].as_str())
        {
            return Err(error(format!(
                "Home host core is shadowed by private SSH machine {ssh_name}; run `hc machine rm {ssh_name}` to manage Home over Home, or run `hc home add` on the Home machine"
            )));
        }
    }
    Err(error(
        "no local Home runs here and no reachable Home host core was found; run this on the Home machine or on a device connected to it",
    ))
}

fn is_definitive_shell_missing(err: &crate::rpc::RpcError) -> bool {
    let lower = err.message.to_ascii_lowercase();
    matches!(err.kind.as_str(), "not_found" | "spawn_failed")
        && (lower.contains("no such file")
            || lower.contains("not found")
            || lower.contains("cannot find the file")
            || lower.contains("os error 2"))
}

fn windows_cmd_quote(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"', '&', '|', '<', '>', '^']) {
        format!("\"{}\"", arg.replace('"', "\"\""))
    } else {
        arg.to_owned()
    }
}

fn exec_on_home(paths: &Paths, host_machine: &str, hc_args: &[String]) -> io::Result<Value> {
    let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
    let mut unix_argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!(
            "{}; [ -x \"$p\" ] || {{ echo \"hc: command not found\" >&2; exit 127; }}; exec \"$p\" \"$@\"",
            machines::UNIX_FIND_HC
        ),
        "--".to_string(),
    ];
    unix_argv.extend(hc_args.iter().cloned());
    let run = |argv: Vec<String>| -> Result<Value, crate::rpc::RpcError> {
        crate::client::call(&stream, "machine.exec", json!({"on": host_machine, "argv": argv}))
    };
    let decode = |field: &Value| -> String {
        field
            .as_str()
            .and_then(crate::put::decode)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    let run_windows = || -> io::Result<Value> {
        let joined = hc_args.iter().map(|a| windows_cmd_quote(a)).collect::<Vec<_>>().join(" ");
        let script = format!(
            "if exist \"%LOCALAPPDATA%\\Programs\\herdr-core\\herdr-core.exe\" (\"%LOCALAPPDATA%\\Programs\\herdr-core\\herdr-core.exe\" {joined}) \
             else if exist \"%LOCALAPPDATA%\\herdr\\herdr-core.exe\" (\"%LOCALAPPDATA%\\herdr\\herdr-core.exe\" {joined}) \
             else (herdr-core {joined})"
        );
        run(vec!["cmd".into(), "/d".into(), "/c".into(), script]).map_err(|e| error(e.message))
    };
    let res = match run(unix_argv) {
        Ok(res) if res["code"] == 0 => res,
        Ok(res) => {
            let stderr = decode(&res["stderr"]);
            if (res["code"] == 127 && !stderr.contains("hc: command not found"))
                || stderr.contains("is not recognized")
                || stderr.contains("CommandNotFoundException")
            {
                run_windows()?
            } else {
                res
            }
        }
        // Only fall back to Windows cmd on a definitive `sh` executable-not-found error,
        // never on an ambiguous transport failure where the first call may already have run.
        Err(e) if is_definitive_shell_missing(&e) => run_windows()?,
        Err(e) => return Err(error(e.message)),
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

struct MintedInvite {
    token: String,
    id: String,
}

fn mint_invite(
    location: &Location,
    paths: &Paths,
    control: &HomeControl,
    args: &HomeAddArgs,
) -> io::Result<MintedInvite> {
    let want_outbound_off = args.temp || matches!(args.outbound, Some(Outbound::Off));
    let reply = match control {
        HomeControl::Local => invoke_invite(
            location,
            InviteArgs {
                temp: args.temp,
                ttl: args.ttl,
                inbound: args.inbound.clone(),
                outbound: args.outbound,
                list: false,
                cancel: None,
            },
        )?,
        HomeControl::Remote { host_machine, .. } => {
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
            if !args.temp
                && let Some(outbound) = args.outbound
            {
                cmd.push("--outbound".into());
                cmd.push(match outbound {
                    Outbound::On => "on".into(),
                    Outbound::Off => "off".into(),
                });
            }
            exec_on_home(paths, host_machine, &cmd)?
        }
    };
    let token =
        reply["token"].as_str().map(str::to_owned).ok_or_else(|| error("Home did not return an invitation token"))?;
    let decoded = book::Invite::decode(&token)?;
    if let HomeControl::Remote { expected_home, .. } = control
        && !decoded.home.identity_matches(expected_home)
    {
        return Err(error(
            "remote Home returned an invitation for a different Home identity; refusing to enroll the target",
        ));
    }
    if want_outbound_off && reply["outbound_off"] != true {
        let hash: String = book::hash(&decoded.token).iter().map(|b| format!("{b:02x}")).collect();
        let _ = cancel_unused_invite(location, paths, control, &hash[..hash.len().min(16)]);
        return Err(error("Home service did not confirm --outbound off on the invitation; update the Home service"));
    }
    let hash: String = book::hash(&decoded.token).iter().map(|b| format!("{b:02x}")).collect();
    Ok(MintedInvite { token, id: hash[..hash.len().min(16)].to_owned() })
}

fn cancel_unused_invite(location: &Location, paths: &Paths, control: &HomeControl, prefix: &str) -> io::Result<()> {
    match control {
        HomeControl::Local => {
            let out = manage(location, json!({"method": "invite_cancel", "prefix": prefix}))?;
            if !out["cancelled"].is_u64() {
                return Err(error("unexpected response cancelling invitation"));
            }
        }
        HomeControl::Remote { host_machine, .. } => {
            let cmd = vec!["--json".into(), "home".into(), "invite".into(), "--cancel".into(), prefix.to_owned()];
            let out = exec_on_home(paths, host_machine, &cmd)?;
            if !out["cancelled"].is_u64() {
                return Err(error("unexpected response cancelling invitation"));
            }
        }
    }
    Ok(())
}

fn check_invite_status(location: &Location, paths: &Paths, control: &HomeControl, invite_id: &str) -> Option<Value> {
    match control {
        HomeControl::Local => manage(location, json!({"method": "invite_status", "id": invite_id})).ok(),
        HomeControl::Remote { host_machine, .. } => {
            // Remote Home verification via `home ls` when direct invite_status is not exposed as a CLI subcommand.
            exec_on_home(paths, host_machine, &["--json".into(), "home".into(), "ls".into()]).ok()
        }
    }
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
        machines::login(&paths, reach).map_err(|e| format_remote_err(&target, e))?;
    }
    match machines::probe_hc(&paths, reach) {
        Ok(()) => {}
        Err(e) if (args.install || at_terminal()) && e.kind == "hc_missing" => {
            if !args.install {
                eprint!("{target} has no hc. Copy this hc ({}) there? [Y/n] ", env!("CARGO_PKG_VERSION"));
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                if answer.trim().to_lowercase().starts_with('n') {
                    return Err(format_remote_err(&target, e));
                }
            }
            let version = machines::install(&paths, reach, args.session.as_deref())
                .map_err(|err| format_remote_err(&target, err))?;
            eprintln!("{target} now has {version}");
        }
        Err(e) => return Err(format_remote_err(&target, e)),
    }

    // Verify Home support and explicit opt-in on the target BEFORE minting any invitation.
    machines::probe_home_ready(&paths, reach, args.session.as_deref()).map_err(|e| format_remote_err(&target, e))?;

    let want_outbound_off = args.temp || matches!(args.outbound, Some(Outbound::Off));
    let minted = mint_invite(location, &paths, &control, &args)?;
    let joined = match machines::join_over_ssh(
        &paths,
        reach,
        args.session.as_deref(),
        args.name.as_deref(),
        &minted.token,
    ) {
        Ok(res) => res,
        Err(err) => {
            let remote_err = format_remote_err(&target, err);
            // Distinguish a failed redemption from a lost/errored SSH reply after enrollment.
            if let HomeControl::Local = control
                && let Some(status) = check_invite_status(location, &paths, &control, &minted.id)
                && status["used"] == true
            {
                let name = status["member"]["name"].as_str().unwrap_or("?");
                let key = status["key"].as_str().unwrap_or("?");
                return Err(error(format!(
                    "{target} already enrolled in Home as {name} (key {key}), but the SSH command failed afterward: {remote_err}"
                )));
            }
            if let Err(cancel_err) = cancel_unused_invite(location, &paths, &control, &minted.id) {
                return Err(error(format!(
                    "{remote_err}; also failed to cancel unused invitation {}: {cancel_err}",
                    minted.id
                )));
            }
            return Err(remote_err);
        }
    };
    let claimed_name = joined["joined"].as_str().unwrap_or_default().to_owned();
    let claimed_key = joined["key"].as_str().unwrap_or_default().to_owned();

    // Confirm the redeemed member and its policy against the Home's authoritative state.
    let (name, key, outbound_off) = match (&control, check_invite_status(location, &paths, &control, &minted.id)) {
        (HomeControl::Local, Some(status)) => {
            if status["used"] != true || status["key"].as_str() != Some(claimed_key.as_str()) {
                return Err(error(format!(
                    "{target} reported joining as {claimed_name} ({claimed_key}), which does not match Home's redemption record"
                )));
            }
            let member = &status["member"];
            let actual_name = member["name"].as_str().unwrap_or(&claimed_name).to_owned();
            let actual_outbound_off = member["policy"]["outbound_off"].as_bool().unwrap_or(false);
            if want_outbound_off && !actual_outbound_off {
                return Err(error(format!(
                    "{target} enrolled as {actual_name} without outbound off; check `hc home ls`"
                )));
            }
            (actual_name, claimed_key, actual_outbound_off)
        }
        (HomeControl::Remote { .. }, Some(ls)) => {
            let member = ls["members"]
                .as_array()
                .and_then(|arr| arr.iter().find(|m| m["key"].as_str() == Some(claimed_key.as_str())));
            let Some(member) = member else {
                return Err(error(format!(
                    "{target} reported joining as {claimed_name} ({claimed_key}), but that key is not enrolled in Home"
                )));
            };
            let actual_name = member["name"].as_str().unwrap_or(&claimed_name).to_owned();
            let actual_outbound_off = member["policy"]["outbound_off"].as_bool().unwrap_or(false);
            if want_outbound_off && !actual_outbound_off {
                return Err(error(format!(
                    "{target} enrolled as {actual_name} without outbound off; check `hc home ls`"
                )));
            }
            (actual_name, claimed_key, actual_outbound_off)
        }
        _ => (claimed_name, claimed_key, want_outbound_off),
    };

    let mut out = json!({
        "added": name,
        "key": key,
        "target": target,
        "temp": args.temp,
        "outbound": if outbound_off { "off" } else { "on" },
    });
    if let Some(ttl) = args.ttl {
        out["ttl"] = ttl.into();
    }
    Ok(out)
}
