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
    /// Enroll a temporary sandbox (defaults to outbound off; override with `--outbound on`).
    #[arg(long, requires = "ttl")]
    pub(super) temp: bool,
    /// Sandbox lifetime from joining, e.g. 30m or 4h.
    #[arg(long, requires = "temp", value_parser = ttl)]
    pub(super) ttl: Option<u64>,
    /// Who can open terminals there: everyone, nobody, or comma-separated members.
    #[arg(long, value_delimiter = ',')]
    pub(super) inbound: Vec<String>,
    /// Whether this member can open, read, or control terminals on other machines (when off, helpers started on it can only send reports to their parent terminal).
    #[arg(long)]
    pub(super) outbound: Option<Outbound>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoteShell {
    Unix,
    Windows,
}

enum HomeControl {
    Local,
    Remote { host_machine: String, expected_home: book::HomeAddr, shell: RemoteShell },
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

fn resolve_home_control(location: &Location, paths: &Paths) -> io::Result<(HomeControl, Option<Value>)> {
    if manage(location, json!({"method": "status"})).is_ok() {
        return Ok((HomeControl::Local, None));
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
            let (shell, roster) = probe_remote_shell(paths, name)?;
            return Ok((
                HomeControl::Remote { host_machine: name.to_owned(), expected_home: host.addr, shell },
                Some(roster),
            ));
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

pub(super) fn validate_inbound_selectors(selectors: &[String]) -> io::Result<()> {
    for selector in selectors {
        if selector == "everyone"
            || selector == "nobody"
            || crate::addr::check_name(selector).is_ok()
            || selector.parse::<iroh::EndpointId>().is_ok()
        {
            continue;
        }
        return Err(error(format!(
            "invalid --inbound selector {selector:?}; use everyone, nobody, a member name, or a member key"
        )));
    }
    Ok(())
}

fn windows_cmd_quote(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"', '&', '|', '<', '>', '^']) {
        format!("\"{}\"", arg.replace('"', "\"\""))
    } else {
        arg.to_owned()
    }
}

/// Builds the 5-argument `cmd.exe /d /s /c <script>` shape recognized by `platform::is_shell_line`
/// on Windows so `machine.exec` passes the script raw without MSVC CRT argument quoting.
fn build_windows_home_exec_argv(hc_args: &[String]) -> Vec<String> {
    let joined = hc_args.iter().map(|a| windows_cmd_quote(a)).collect::<Vec<_>>().join(" ");
    let script = format!(
        "if exist \"%LOCALAPPDATA%\\Programs\\herdr-core\\herdr-core.exe\" (\"%LOCALAPPDATA%\\Programs\\herdr-core\\herdr-core.exe\" {joined}) \
         else if exist \"%LOCALAPPDATA%\\herdr\\herdr-core.exe\" (\"%LOCALAPPDATA%\\herdr\\herdr-core.exe\" {joined}) \
         else (herdr-core {joined})"
    );
    vec!["cmd.exe".into(), "/d".into(), "/s".into(), "/c".into(), script]
}

fn build_unix_home_exec_argv(hc_args: &[String]) -> Vec<String> {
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
    unix_argv
}

fn decode_exec_field(field: &Value) -> String {
    field.as_str().and_then(crate::put::decode).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn parse_exec_result(host_machine: &str, res: Value) -> io::Result<Value> {
    if res["code"] != 0 {
        let stderr = decode_exec_field(&res["stderr"]);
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
    let stdout = decode_exec_field(&res["stdout"]);
    for line in stdout.lines().rev() {
        if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
            return Ok(val);
        }
    }
    Err(error(format!("{host_machine}: unexpected reply from Home command")))
}

/// Probes the remote Home host's launcher using a pure read-only `home ls` call so
/// mutating commands (`invite`, `--cancel`) run strictly once on the detected shell.
fn probe_remote_shell(paths: &Paths, host_machine: &str) -> io::Result<(RemoteShell, Value)> {
    let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
    let probe_args = ["--json".to_string(), "home".to_string(), "ls".to_string()];
    let run = |argv: Vec<String>| -> Result<Value, crate::rpc::RpcError> {
        crate::client::call(&stream, "machine.exec", json!({"on": host_machine, "argv": argv}))
    };
    let (shell, res) = match run(build_unix_home_exec_argv(&probe_args)) {
        Ok(res) if res["code"] == 0 => (RemoteShell::Unix, res),
        Ok(res) => {
            let stderr = decode_exec_field(&res["stderr"]);
            let code = res["code"].as_i64().and_then(|c| i32::try_from(c).ok());
            if (code == Some(127) && !stderr.contains("hc: command not found") && !stderr.contains("{\"error\":"))
                || machines::looks_like_windows_shell_error(code, &stderr)
            {
                (RemoteShell::Windows, run(build_windows_home_exec_argv(&probe_args)).map_err(|e| error(e.message))?)
            } else {
                (RemoteShell::Unix, res)
            }
        }
        Err(e) if is_definitive_shell_missing(&e) => {
            (RemoteShell::Windows, run(build_windows_home_exec_argv(&probe_args)).map_err(|e| error(e.message))?)
        }
        Err(e) => return Err(error(e.message)),
    };
    let roster = parse_exec_result(host_machine, res)?;
    Ok((shell, roster))
}

pub(super) fn remote_manage(paths: &Paths, hc_args: &[String], local_err: io::Error) -> io::Result<Value> {
    let Some(host) = super::super::member::home_host_info(paths)? else {
        return Err(local_err);
    };
    let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
    let hello = crate::client::call(&stream, "hello", json!({})).map_err(|e| error(e.message))?;
    if hello["core"]["id"].as_str() == Some(host.host_core_id.as_str()) {
        return Err(local_err);
    }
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
        let (shell, roster) = probe_remote_shell(paths, name)?;
        if hc_args == ["--json", "home", "ls"] {
            return Ok(roster);
        }
        let reply = exec_on_home(paths, name, shell, hc_args)?;
        if let Some(token) = reply["token"].as_str() {
            let decoded = book::Invite::decode(token)?;
            if !decoded.home.identity_matches(&host.addr) {
                return Err(error("remote Home returned an invitation for a different Home identity"));
            }
        }
        return Ok(reply);
    }
    if let Some(ssh_name) = machines
        .find(|m| m["home"] != true && m["id"].as_str() == Some(host.host_core_id.as_str()))
        .and_then(|m| m["name"].as_str())
    {
        return Err(error(format!(
            "Home host core is shadowed by private SSH machine {ssh_name}; run `hc machine rm {ssh_name}` to manage Home over Home, or run this on the Home machine"
        )));
    }
    Err(error("no local Home runs here and this device cannot reach the Home host core"))
}

fn exec_on_home(paths: &Paths, host_machine: &str, shell: RemoteShell, hc_args: &[String]) -> io::Result<Value> {
    let stream = crate::client::connect_or_start(paths).map_err(|e| error(e.message))?;
    let argv = match shell {
        RemoteShell::Unix => build_unix_home_exec_argv(hc_args),
        RemoteShell::Windows => build_windows_home_exec_argv(hc_args),
    };
    let res = crate::client::call(&stream, "machine.exec", json!({"on": host_machine, "argv": argv}))
        .map_err(|e| error(e.message))?;
    parse_exec_result(host_machine, res)
}

struct MintedInvite {
    token: String,
    id: String,
}

fn inbound_args_for_mint(expected_inbound: &book::Inbound) -> Vec<String> {
    match expected_inbound {
        book::Inbound::Everyone => Vec::new(),
        book::Inbound::Nobody => vec!["nobody".into()],
        book::Inbound::Selected(keys) => keys.iter().map(ToString::to_string).collect(),
    }
}

fn mint_invite(
    location: &Location,
    paths: &Paths,
    control: &HomeControl,
    args: &HomeAddArgs,
    expected_inbound: &book::Inbound,
) -> io::Result<MintedInvite> {
    let want_outbound_off = match args.outbound {
        Some(Outbound::On) => false,
        Some(Outbound::Off) => true,
        None => args.temp,
    };
    let explicit_outbound_off = !args.temp && want_outbound_off;
    let resolved_inbound = inbound_args_for_mint(expected_inbound);
    let reply = match control {
        HomeControl::Local => invoke_invite(
            location,
            InviteArgs {
                temp: args.temp,
                ttl: args.ttl,
                inbound: resolved_inbound,
                outbound: args.outbound,
                list: false,
                cancel: None,
                status: None,
            },
        )?,
        HomeControl::Remote { host_machine, shell, .. } => {
            let mut cmd = vec!["--json".into(), "home".into(), "invite".into()];
            if args.temp {
                cmd.push("--temp".into());
                if let Some(secs) = args.ttl {
                    cmd.push("--ttl".into());
                    cmd.push(format!("{secs}s"));
                }
            }
            if !resolved_inbound.is_empty() {
                cmd.push("--inbound".into());
                cmd.push(resolved_inbound.join(","));
            }
            if let Some(outbound) = args.outbound {
                cmd.push("--outbound".into());
                cmd.push(match outbound {
                    Outbound::On => "on".into(),
                    Outbound::Off => "off".into(),
                });
            }
            exec_on_home(paths, host_machine, *shell, &cmd)?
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
    let hash: String = book::hash(&decoded.token).iter().map(|b| format!("{b:02x}")).collect();
    let id = hash[..hash.len().min(16)].to_owned();
    if explicit_outbound_off && reply["outbound_off"] != true {
        let base = "Home service did not confirm --outbound off on the invitation; update the Home service";
        return Err(match cancel_unused_invite(location, paths, control, &id) {
            Ok(()) => error(base),
            Err(cancel_err) => error(format!("{base}; also failed to cancel unused invitation {id}: {cancel_err}")),
        });
    }
    Ok(MintedInvite { token, id })
}

fn cancel_unused_invite(location: &Location, paths: &Paths, control: &HomeControl, prefix: &str) -> io::Result<()> {
    match control {
        HomeControl::Local => {
            let out = manage(location, json!({"method": "invite_cancel", "prefix": prefix}))?;
            if !out["cancelled"].is_u64() {
                return Err(error("unexpected response cancelling invitation"));
            }
        }
        HomeControl::Remote { host_machine, shell, .. } => {
            let cmd = vec!["--json".into(), "home".into(), "invite".into(), "--cancel".into(), prefix.to_owned()];
            let out = exec_on_home(paths, host_machine, *shell, &cmd)?;
            if !out["cancelled"].is_u64() {
                return Err(error("unexpected response cancelling invitation"));
            }
        }
    }
    Ok(())
}

fn check_invite_status(
    location: &Location,
    paths: &Paths,
    control: &HomeControl,
    invite_id: &str,
) -> io::Result<Value> {
    let out = match control {
        HomeControl::Local => manage(location, json!({"method": "invite_status", "id": invite_id}))?,
        HomeControl::Remote { host_machine, shell, .. } => exec_on_home(
            paths,
            host_machine,
            *shell,
            &["--json".into(), "home".into(), "invite".into(), "--status".into(), invite_id.to_owned()],
        )?,
    };
    if !out["used"].is_boolean() {
        return Err(error("Home service returned an unexpected invitation status (update the Home service)"));
    }
    Ok(out)
}

/// Probes read-only `invite_status` capability on the actual manager BEFORE touching the target
/// or minting any invitation so older Home daemons / remote CLIs fail fast with an upgrade hint.
fn probe_invite_status_capability(location: &Location, paths: &Paths, control: &HomeControl) -> io::Result<()> {
    match check_invite_status(location, paths, control, "0000000000000000") {
        Ok(_) => Ok(()),
        Err(err) => match control {
            HomeControl::Local => Err(error(format!(
                "local Home service does not support enrollment verification ({err}); update hc (`hc update`) and restart Home, or run `hc home invite` and `hc join` manually"
            ))),
            HomeControl::Remote { host_machine, .. } => Err(error(format!(
                "Home host {host_machine} does not support enrollment verification ({err}); update hc on {host_machine} (`hc update`) and restart Home, or run `hc home invite` and `hc join` manually"
            ))),
        },
    }
}

/// Resolves `--inbound` selectors against the authenticated Home's member roster so post-join
/// verification compares the complete key set even if an older `invite_status` omits `expected_inbound`.
fn resolve_expected_inbound_from_roster(selectors: &[String], roster: &Value) -> io::Result<book::Inbound> {
    match selectors {
        [] => Ok(book::Inbound::Everyone),
        [one] if one == "everyone" => Ok(book::Inbound::Everyone),
        [one] if one == "nobody" => Ok(book::Inbound::Nobody),
        selected => {
            let members = roster["members"]
                .as_array()
                .ok_or_else(|| error("Home did not return a member list to resolve --inbound selectors"))?;
            let mut keys = std::collections::BTreeSet::new();
            for sel in selected {
                let matched = members
                    .iter()
                    .find(|m| m["name"].as_str() == Some(sel.as_str()) || m["key"].as_str() == Some(sel.as_str()))
                    .and_then(|m| m["key"].as_str())
                    .and_then(|k| k.parse::<iroh::EndpointId>().ok())
                    .ok_or_else(|| error(format!("no Home member named {sel}")))?;
                keys.insert(matched);
            }
            Ok(book::Inbound::Selected(keys))
        }
    }
}

fn resolve_expected_inbound(
    location: &Location,
    control: &HomeControl,
    selectors: &[String],
    remote_roster: Option<&Value>,
) -> io::Result<book::Inbound> {
    match selectors {
        [] => Ok(book::Inbound::Everyone),
        [one] if one == "everyone" => Ok(book::Inbound::Everyone),
        [one] if one == "nobody" => Ok(book::Inbound::Nobody),
        _ => {
            let owned;
            let roster = match (control, remote_roster) {
                (HomeControl::Local, _) => {
                    owned = manage(location, json!({"method": "ls"}))?;
                    &owned
                }
                (HomeControl::Remote { .. }, Some(roster)) => roster,
                (HomeControl::Remote { .. }, None) => {
                    return Err(error("missing Home member list to resolve --inbound selectors"));
                }
            };
            resolve_expected_inbound_from_roster(selectors, roster)
        }
    }
}

struct ConfirmedMember {
    name: String,
    key: String,
    outbound_off: bool,
    expires_at: Option<u64>,
}

fn verify_enrolled_policy(
    status: &Value,
    args: &HomeAddArgs,
    expected_inbound: &book::Inbound,
    target: &str,
) -> io::Result<ConfirmedMember> {
    let member = status.get("member").filter(|v| v.is_object()).ok_or_else(|| {
        error(format!("{target} redeemed the invitation, but Home has no member record; check `hc home ls`"))
    })?;
    let actual_name = member["name"]
        .as_str()
        .filter(|s| crate::addr::check_name(s).is_ok())
        .ok_or_else(|| error(format!("{target} enrolled with an invalid member name on Home; check `hc home ls`")))?
        .to_owned();
    let actual_key = status["key"]
        .as_str()
        .filter(|k| k.parse::<iroh::EndpointId>().is_ok())
        .ok_or_else(|| error(format!("{target} enrolled with an invalid member key on Home; check `hc home ls`")))?
        .to_owned();
    let policy: book::Policy = if member["policy"].is_null() {
        book::Policy::default()
    } else {
        serde_json::from_value(member["policy"].clone()).map_err(|_| {
            error(format!("{target} enrolled as {actual_name} with an unreadable policy; check `hc home ls`"))
        })?
    };
    let want_outbound_off = match args.outbound {
        Some(Outbound::On) => false,
        Some(Outbound::Off) => true,
        None => args.temp,
    };
    if want_outbound_off != policy.outbound_off {
        let state = if want_outbound_off { "without outbound off" } else { "with unexpected outbound off" };
        return Err(error(format!("{target} enrolled as {actual_name} {state}; check `hc home ls`")));
    }
    if args.temp && policy.expires_at.is_none() {
        return Err(error(format!("{target} enrolled as {actual_name} without temporary expiry; check `hc home ls`")));
    }
    if !args.temp && policy.expires_at.is_some() {
        return Err(error(format!(
            "{target} enrolled as {actual_name} with unexpected temporary expiry; check `hc home ls`"
        )));
    }
    if let Some(expected_val) = status.get("expected_inbound").filter(|v| !v.is_null()) {
        let status_expected: book::Inbound = serde_json::from_value(expected_val.clone()).map_err(|_| {
            error(format!(
                "{target} enrolled as {actual_name} with unreadable expected inbound policy; check `hc home ls`"
            ))
        })?;
        if policy.inbound != status_expected {
            return Err(error(format!(
                "{target} enrolled as {actual_name} with an unexpected inbound policy; check `hc home ls`"
            )));
        }
    }
    if policy.inbound != *expected_inbound {
        return Err(error(format!(
            "{target} enrolled as {actual_name} without the requested --inbound policy; check `hc home ls`"
        )));
    }
    Ok(ConfirmedMember {
        name: actual_name,
        key: actual_key,
        outbound_off: policy.outbound_off,
        expires_at: policy.expires_at,
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_add(
    location: &Location,
    paths: &Paths,
    control: &HomeControl,
    args: &HomeAddArgs,
    expected_inbound: &book::Inbound,
    target: &str,
    reach: Reach<'_>,
    minted: &MintedInvite,
) -> io::Result<Value> {
    let joined = match machines::join_over_ssh(paths, reach, None, args.name.as_deref(), &minted.token) {
        Ok(res) => res,
        Err(err) => {
            let remote_err = format_remote_err(target, err);
            // Distinguish a failed redemption from a lost/errored SSH reply after enrollment
            // for both local and remote Home control.
            if let Ok(status) = check_invite_status(location, paths, control, &minted.id)
                && status["used"] == true
            {
                return match verify_enrolled_policy(&status, args, expected_inbound, target) {
                    Ok(confirmed) => Err(error(format!(
                        "{target} already enrolled in Home as {} (key {}), but the SSH command failed afterward: {remote_err}",
                        confirmed.name, confirmed.key
                    ))),
                    Err(policy_err) => Err(error(format!("{policy_err}; SSH command also failed: {remote_err}"))),
                };
            }
            if let Err(cancel_err) = cancel_unused_invite(location, paths, control, &minted.id) {
                return Err(error(format!(
                    "{remote_err}; also failed to cancel unused invitation {}: {cancel_err}",
                    minted.id
                )));
            }
            return Err(remote_err);
        }
    };
    let claimed_key = joined["key"].as_str().unwrap_or_default().to_owned();

    // Confirm redemption and full policy strictly against the Home's authoritative status.
    // Never fall back to untrusted target stdout if Home cannot confirm redemption.
    let status = match check_invite_status(location, paths, control, &minted.id) {
        Ok(status) => status,
        Err(status_err) => {
            return Err(error(format!(
                "{target} reported joining, but Home could not confirm invitation {} ({status_err}); check `hc home ls` and run `hc home invite --cancel {}` if unused",
                minted.id, minted.id
            )));
        }
    };
    if status["used"] != true {
        let base = format!("{target} reported joining, but invitation {} was not redeemed on Home", minted.id);
        return Err(match cancel_unused_invite(location, paths, control, &minted.id) {
            Ok(()) => error(base),
            Err(cancel_err) => {
                error(format!("{base}; also failed to cancel unused invitation {}: {cancel_err}", minted.id))
            }
        });
    }
    if status["key"].as_str() != Some(claimed_key.as_str()) {
        return Err(error(format!(
            "{target} reported a different key than Home's redemption record for invitation {}; check `hc home ls`",
            minted.id
        )));
    }
    let confirmed = verify_enrolled_policy(&status, args, expected_inbound, target)?;

    let mut out = json!({
        "added": confirmed.name,
        "key": confirmed.key,
        "target": target,
        "temp": args.temp,
        "outbound": if confirmed.outbound_off { "off" } else { "on" },
    });
    if let Some(ttl) = args.ttl {
        out["ttl"] = ttl.into();
    }
    if let Some(expires_at) = confirmed.expires_at {
        out["expires_at"] = expires_at.into();
    }
    Ok(out)
}

pub(super) fn run(location: &Location, args: HomeAddArgs) -> io::Result<Value> {
    if args.temp != args.ttl.is_some() || args.ttl == Some(0) {
        return Err(error("give --temp and --ttl together"));
    }
    validate_inbound_selectors(&args.inbound)?;
    if let Some(name) = &args.name {
        crate::addr::check_name(name).map_err(|e| error(e.message))?;
    }
    let paths = Paths::from_env().map_err(|e| error(e.message))?;
    let target = args.via.clone().or_else(|| args.target.clone().map(machines::ssh_target)).unwrap_or_default();
    let reach = Reach { target: &target, via: args.via.is_some() };
    machines::check_target(reach).map_err(|e| error(e.message))?;

    // Probe Home control, enrollment-verification support, and requested `--inbound` selectors
    // using read-only calls BEFORE touching the target machine or minting any invitation.
    let (control, remote_roster) = resolve_home_control(location, &paths)?;
    probe_invite_status_capability(location, &paths, &control)?;
    let expected_inbound = resolve_expected_inbound(location, &control, &args.inbound, remote_roster.as_ref())?;

    if at_terminal() && !reach.via {
        machines::login(&paths, reach).map_err(|e| format_remote_err(&target, e))?;
    }
    match machines::probe_hc(&paths, reach) {
        Ok(()) => {}
        Err(e) if matches!(e.kind.as_str(), "hc_missing" | "incompatible") => {
            if at_terminal() {
                let what = if e.kind == "hc_missing" { "has no hc" } else { "has an hc too old to talk to" };
                eprint!("{target} {what}. Copy this hc ({}) there? [Y/n] ", env!("CARGO_PKG_VERSION"));
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                if answer.trim().to_lowercase().starts_with('n') {
                    return Err(format_remote_err(&target, e));
                }
            }
            let version = machines::install(&paths, reach, None).map_err(|err| format_remote_err(&target, err))?;
            eprintln!("{target} now has {version}");
        }
        Err(e) => return Err(format_remote_err(&target, e)),
    }

    // Verify Home support and explicit opt-in on the target BEFORE minting any invitation.
    machines::probe_home_ready(&paths, reach, None).map_err(|e| format_remote_err(&target, e))?;

    let minted = mint_invite(location, &paths, &control, &args, &expected_inbound)?;
    finish_add(location, &paths, &control, &args, &expected_inbound, &target, reach, &minted)
        .map_err(|e| error(machines::redact_invite_secret(&e.to_string(), &minted.token)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn sample_args() -> HomeAddArgs {
        HomeAddArgs {
            target: Some("box1".into()),
            via: None,
            name: None,
            temp: false,
            ttl: None,
            inbound: Vec::new(),
            outbound: None,
        }
    }

    #[test]
    fn inbound_selector_validation_rejects_shell_metacharacters_and_accepts_valid_values() {
        let key = SecretKey::generate().public().to_string();
        assert!(validate_inbound_selectors(&[]).is_ok());
        assert!(validate_inbound_selectors(&["everyone".into()]).is_ok());
        assert!(validate_inbound_selectors(&["nobody".into()]).is_ok());
        assert!(validate_inbound_selectors(&["desk".into(), key]).is_ok());
        for bad in ["desk & calc", "desk%PATH%", "desk;id", "desk\"x", "", "t7", "UPPER"] {
            assert!(validate_inbound_selectors(&[bad.into()]).is_err(), "selector {bad:?} must be rejected");
        }
    }

    #[test]
    fn windows_home_exec_uses_five_arg_cmd_shell_line_shape() {
        let argv = build_windows_home_exec_argv(&[
            "--json".into(),
            "home".into(),
            "invite".into(),
            "--status".into(),
            "abcd".into(),
        ]);
        assert_eq!(argv.len(), 5, "must match platform::is_shell_line 5-arg form: {argv:?}");
        assert_eq!(&argv[..4], ["cmd.exe", "/d", "/s", "/c"]);
        assert!(argv[4].contains("--json home invite --status abcd"), "{}", argv[4]);
    }

    #[test]
    fn verify_enrolled_policy_checks_outbound_expiry_and_full_resolved_inbound_key_sets() {
        let key = SecretKey::generate().public();
        let owner = SecretKey::generate().public();
        let other = SecretKey::generate().public();
        let roster = json!({
            "members": [
                {"name": "owner", "key": owner},
                {"name": "other", "key": other},
            ]
        });
        let expected_owner = resolve_expected_inbound_from_roster(&["owner".into()], &roster).unwrap();
        assert_eq!(expected_owner, book::Inbound::Selected(std::collections::BTreeSet::from([owner])));
        assert_eq!(inbound_args_for_mint(&expected_owner), vec![owner.to_string()]);
        assert_eq!(inbound_args_for_mint(&book::Inbound::Nobody), vec!["nobody".to_string()]);
        assert!(inbound_args_for_mint(&book::Inbound::Everyone).is_empty());
        assert!(resolve_expected_inbound_from_roster(&["unknown".into()], &roster).is_err());

        let mut args = sample_args();
        args.temp = true;
        args.ttl = Some(300);
        args.inbound = vec!["owner".into()];

        // Even when an older Home's `invite_status` omits `expected_inbound`, named selectors are
        // verified against the complete resolved key set from the Home roster.
        let older_status = json!({
            "used": true,
            "key": key,
            "member": {
                "key": key,
                "name": "box1",
                "policy": {
                    "inbound": {"selected": [owner]},
                    "outbound_off": true,
                    "expires_at": 1_900_000_000u64,
                }
            }
        });
        let confirmed = verify_enrolled_policy(&older_status, &args, &expected_owner, "box1").unwrap();
        assert_eq!(confirmed.name, "box1");
        assert_eq!(confirmed.key, key.to_string());
        assert!(confirmed.outbound_off);
        assert_eq!(confirmed.expires_at, Some(1_900_000_000));

        // Different selected member (e.g. `other` instead of `owner`) MUST fail even when `expected_inbound` is absent!
        let mut wrong_selected = older_status.clone();
        wrong_selected["member"]["policy"]["inbound"] = json!({"selected": [other]});
        assert!(verify_enrolled_policy(&wrong_selected, &args, &expected_owner, "box1").is_err());

        // Missing temporary expiry is rejected for --temp.
        let mut no_expiry = older_status.clone();
        no_expiry["member"]["policy"]["expires_at"] = Value::Null;
        assert!(verify_enrolled_policy(&no_expiry, &args, &expected_owner, "box1").is_err());

        // Unexpected outbound_off = false is rejected.
        let mut out_on = older_status.clone();
        out_on["member"]["policy"]["outbound_off"] = false.into();
        assert!(verify_enrolled_policy(&out_on, &args, &expected_owner, "box1").is_err());

        // Inbound mismatch (everyone instead of selected owner) is rejected.
        let mut wrong_in = older_status.clone();
        wrong_in["member"]["policy"]["inbound"] = "everyone".into();
        assert!(verify_enrolled_policy(&wrong_in, &args, &expected_owner, "box1").is_err());

        // Non-temp add rejects unexpected temporary expiry.
        let non_temp = sample_args();
        assert!(verify_enrolled_policy(&older_status, &non_temp, &book::Inbound::Everyone, "box1").is_err());
    }
}
