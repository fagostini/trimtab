//! Daily agent: run the checks, compare with saved state, and tell the admin what got worse
//! plus a weekly summary. Two ways out:
//! - paired with the Trimtab app (`TRIMTAB_PAIR_CODE`): end-to-end encrypted, any ntfy relay,
//!   a full report every run so the app can spot a silent device;
//! - not paired: plain ntfy notifications to the admin's own server, for the stock ntfy app.
//!
//! Report-only: nothing here accepts commands.
use crate::checks::{ymd, Finding, Status};
use crate::{Msg, Note};
use hearth_core::client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

const DAY: u64 = 86_400;
/// The timer's random delay can land a few hours short of a full week.
const SUMMARY_EVERY: u64 = 7 * DAY - 6 * 3600;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
struct Entry {
    /// Status as the check returned it, before escalation.
    raw: Status,
    /// When `raw` last changed.
    since: u64,
    /// Status the admin last heard about.
    reported: Status,
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct State {
    findings: BTreeMap<String, Entry>,
    last_summary: u64,
}

fn rank(s: Status) -> u8 {
    match s {
        Status::Ok | Status::Unknown => 0,
        Status::Warn => 1,
        Status::Fail => 2,
    }
}

/// Escalates old warnings, records ages, and returns the indices of findings that are worse
/// than what the admin last heard. Everything else counts as reported at once, so a problem
/// that was fixed and comes back alerts again.
pub fn update(state: &mut State, findings: &mut [Finding], now: u64) -> Vec<usize> {
    let mut worse = Vec::new();
    for (i, f) in findings.iter_mut().enumerate() {
        // A check that couldn't run (fwupd timed out, say) changes nothing: no flapping alerts.
        if f.status == Status::Unknown {
            continue;
        }
        let e = state
            .findings
            .entry(f.id.to_string())
            .or_insert(Entry { raw: f.status, since: now, reported: Status::Ok });
        if e.raw != f.status {
            e.raw = f.status;
            e.since = now;
        }
        if let (Status::Warn, Some(days)) = (f.status, f.escalate_after_days) {
            let open = now.saturating_sub(e.since) / DAY;
            if open >= days {
                f.status = Status::Fail;
                f.detail += &format!(" (open {open} days)");
            }
        }
        if rank(f.status) > rank(e.reported) {
            worse.push(i);
        } else {
            e.reported = f.status;
        }
    }
    worse
}

/// After a successful push of `worse`, the admin knows.
pub fn mark_reported(state: &mut State, findings: &[Finding], worse: &[usize]) {
    for &i in worse {
        if let Some(e) = state.findings.get_mut(findings[i].id) {
            e.reported = findings[i].status;
        }
    }
}

pub fn summary_due(state: &State, now: u64) -> bool {
    now.saturating_sub(state.last_summary) >= SUMMARY_EVERY
}

pub struct Message {
    pub title: String,
    pub body: String,
    pub priority: u8,
    pub tags: &'static [&'static str],
}

fn line(f: &Finding, state: &State) -> String {
    let mark = match f.status {
        Status::Fail => "✗",
        Status::Warn => "!",
        Status::Unknown => "?",
        Status::Ok => "✓",
    };
    let since = state.findings.get(f.id).map(|e| format!(" (since {})", ymd(e.since))).unwrap_or_default();
    let mut s = format!("{mark} {}: {}{since}", f.title, f.detail);
    if matches!(f.status, Status::Warn | Status::Fail) {
        s += &format!("\n   → {}", f.fix_hint);
    }
    s
}

fn priority_tags(fs: &[&Finding]) -> (u8, &'static [&'static str]) {
    if fs.iter().any(|f| f.status == Status::Fail) {
        (4, &["rotating_light"])
    } else if fs.iter().any(|f| f.status == Status::Warn) {
        (3, &["warning"])
    } else {
        (2, &["white_check_mark"])
    }
}

/// Weekly: every finding that isn't ok, or "all good".
pub fn compose_summary(device: &str, findings: &[Finding], state: &State) -> Message {
    let open: Vec<&Finding> = findings.iter().filter(|f| f.status != Status::Ok).collect();
    let fails = open.iter().filter(|f| f.status == Status::Fail).count();
    let warns = open.iter().filter(|f| f.status == Status::Warn).count();
    let title = match (fails, warns) {
        (0, 0) => format!("{device}: all good"),
        (0, w) => format!("{device}: {w} warning{}", plural(w)),
        (p, 0) => format!("{device}: {p} problem{}", plural(p)),
        (p, w) => format!("{device}: {p} problem{}, {w} warning{}", plural(p), plural(w)),
    };
    let mut body: Vec<String> = open.iter().map(|f| line(f, state)).collect();
    if body.is_empty() {
        body.push(format!("All {} checks passed.", findings.len()));
    }
    body.push(format!("Weekly summary · trimtab {}", env!("CARGO_PKG_VERSION")));
    let (priority, tags) = priority_tags(&open);
    Message { title, body: body.join("\n"), priority, tags }
}

/// Between summaries: only what got worse.
pub fn compose_alert(device: &str, findings: &[Finding], worse: &[usize], state: &State) -> Message {
    let w: Vec<&Finding> = worse.iter().map(|&i| &findings[i]).collect();
    let title = match w.as_slice() {
        [one] => format!("{device}: {}", one.title),
        many => format!("{device}: {} new problems", many.len()),
    };
    let body = w.iter().map(|f| line(f, state)).collect::<Vec<_>>().join("\n");
    let (priority, tags) = priority_tags(&w);
    Message { title, body, priority, tags }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

// ---------- config and transport ----------

pub struct Config {
    pub server: String,
    pub topic: String,
    pub token: Option<String>,
}

fn host_of(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = if host.starts_with('[') { host.split(']').next()?.trim_start_matches('[') } else { host.split(':').next()? };
    Some((scheme, host))
}

/// Posture data is an attack map: own server only, HTTPS and a token unless it's this machine.
pub fn check_server(server: &str, has_token: bool) -> Result<(), String> {
    let (scheme, host) = host_of(server).ok_or("TRIMTAB_NTFY_URL is not a URL")?;
    if host == "ntfy.sh" || host.ends_with(".ntfy.sh") {
        return Err("refusing public ntfy.sh for plain reports: use your own ntfy server, or pair with the Trimtab app (TRIMTAB_PAIR_CODE) for end-to-end encryption".into());
    }
    let local = matches!(host, "localhost" | "127.0.0.1" | "::1");
    if scheme != "https" && !local {
        return Err("TRIMTAB_NTFY_URL must use https".into());
    }
    if !has_token && !local {
        return Err("no ntfy access token (TRIMTAB_NTFY_TOKEN or credential ntfy-token)".into());
    }
    Ok(())
}

impl Config {
    /// From the environment; under systemd from /etc/trimtab/agent.env plus the
    /// `ntfy-token` credential, so the token never sits in the environment file.
    pub fn from_env() -> Result<Config, String> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let server = var("TRIMTAB_NTFY_URL").ok_or("TRIMTAB_NTFY_URL not set")?;
        let topic = var("TRIMTAB_NTFY_TOPIC").ok_or("TRIMTAB_NTFY_TOPIC not set")?;
        let token = var("TRIMTAB_NTFY_TOKEN").or_else(|| {
            let dir = std::env::var("CREDENTIALS_DIRECTORY").ok()?;
            Some(std::fs::read_to_string(format!("{dir}/ntfy-token")).ok()?.trim().to_string())
        });
        check_server(&server, token.is_some())?;
        Ok(Config { server: server.trim_end_matches('/').to_string(), topic, token })
    }
}

/// JSON publishing, so device names and details can be any UTF-8.
pub fn push(cfg: &Config, msg: &Message) -> Result<(), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(30))).build().into();
    let body = json!({
        "topic": cfg.topic,
        "title": msg.title,
        "message": msg.body,
        "priority": msg.priority,
        "tags": msg.tags,
    });
    let mut req = agent.post(&format!("{}/", cfg.server)).header("Content-Type", "application/json");
    if let Some(t) = &cfg.token {
        req = req.header("Authorization", &format!("Bearer {t}"));
    }
    req.send(body.to_string()).map(drop).map_err(|e| format!("ntfy push failed: {e}"))
}

// ---------- state file ----------

/// `$STATE_DIRECTORY` under systemd (/var/lib/trimtab), else ~/.local/state/trimtab.
pub fn state_path() -> PathBuf {
    let dir = std::env::var_os("STATE_DIRECTORY").map(PathBuf::from).unwrap_or_else(|| {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/state"));
        base.join("trimtab")
    });
    dir.join("state.json")
}

pub fn load(path: &PathBuf) -> State {
    // ponytail: unreadable or corrupt state = start fresh; costs one repeat alert, never a silent miss
    std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save(path: &PathBuf, state: &State) -> Result<(), String> {
    let dir = path.parent().ok_or("bad state path")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(state).expect("state serialises")).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

/// One run. Unpaired: at most one ntfy message, the summary if due (it covers everything),
/// else an alert if anything got worse. Paired: the report every run, carrying that same
/// message for the app to show. State is saved even when sending fails, minus the
/// "reported" marks, so the next run tries again.
pub fn run(findings: &mut [Finding], now: u64, dry_run: bool) -> Result<(), String> {
    let path = state_path();
    let pairing = path.with_file_name("pairing.json");
    let mut state = load(&path);
    let device = var("TRIMTAB_DEVICE_NAME").unwrap_or_else(crate::hostname);

    if let (false, false, Some(code)) = (dry_run, client::is_paired(&pairing, None), var("TRIMTAB_PAIR_CODE")) {
        std::fs::create_dir_all(path.parent().ok_or("bad state path")?).map_err(|e| e.to_string())?;
        client::pair(&pairing, None, &crate::admin::decode_code(&code)?, &device).map_err(|e| format!("pairing failed: {e:#}"))?;
        println!("paired: reports now go end-to-end encrypted to the Trimtab app");
    }
    let paired = client::is_paired(&pairing, None);
    let cfg = if dry_run || paired { None } else { Some(Config::from_env()?) };

    let worse = update(&mut state, findings, now);
    let summary = summary_due(&state, now);
    let msg = if summary {
        Some(compose_summary(&device, findings, &state))
    } else if !worse.is_empty() {
        Some(compose_alert(&device, findings, &worse, &state))
    } else {
        None
    };

    if dry_run {
        match &msg {
            Some(m) => println!("[dry run, not sent, state not saved]\n{}\n{}", m.title, m.body),
            None => println!("nothing new to report"),
        }
        return Ok(());
    }
    let sent = if paired {
        let report = crate::fit(crate::report(&device, findings, now));
        let notify = msg.as_ref().map(|m| Note { title: m.title.clone(), priority: m.priority });
        // ponytail: no ntfy token on the encrypted path (hearth-core's client sends none); add when a paired relay needs auth
        client::send(&pairing, None, Msg::Report { report, notify }).map_err(|e| format!("send failed: {e:#}"))
    } else if let (Some(cfg), Some(m)) = (&cfg, &msg) {
        push(cfg, m)
    } else {
        println!("nothing new to report");
        return save(&path, &state);
    };
    if sent.is_ok() {
        mark_reported(&mut state, findings, &worse);
        if summary {
            state.last_summary = now;
        }
        println!("sent: {}", msg.as_ref().map_or("report", |m| m.title.as_str()));
    }
    save(&path, &state)?;
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &'static str, status: Status, esc: Option<u64>) -> Finding {
        Finding { id, status, title: id, detail: "d".into(), fix_hint: "hint", escalate_after_days: esc }
    }

    #[test]
    fn alerts_only_on_worse_and_again_after_a_fix() {
        let mut st = State::default();
        let mut run1 = vec![f("fw", Status::Ok, None), f("enc", Status::Fail, None)];
        let w = update(&mut st, &mut run1, 0);
        assert_eq!(w, vec![1]);
        mark_reported(&mut st, &run1, &w);

        let mut run2 = vec![f("fw", Status::Ok, None), f("enc", Status::Fail, None)];
        assert!(update(&mut st, &mut run2, DAY).is_empty(), "same state, no alert");

        let mut fixed = vec![f("fw", Status::Ok, None), f("enc", Status::Ok, None)];
        assert!(update(&mut st, &mut fixed, 2 * DAY).is_empty(), "improvement is silent");

        let mut back = vec![f("fw", Status::Ok, None), f("enc", Status::Fail, None)];
        assert_eq!(update(&mut st, &mut back, 3 * DAY), vec![1], "regression alerts again");
    }

    #[test]
    fn failed_push_alerts_next_run() {
        let mut st = State::default();
        let mut a = vec![f("fw", Status::Warn, None)];
        assert_eq!(update(&mut st, &mut a, 0), vec![0]);
        // push failed: no mark_reported
        let mut b = vec![f("fw", Status::Warn, None)];
        assert_eq!(update(&mut st, &mut b, DAY), vec![0]);
    }

    #[test]
    fn unknown_keeps_previous_state() {
        let mut st = State::default();
        let mut a = vec![f("fw", Status::Warn, None)];
        let w = update(&mut st, &mut a, 0);
        mark_reported(&mut st, &a, &w);
        let mut b = vec![f("fw", Status::Unknown, None)];
        assert!(update(&mut st, &mut b, DAY).is_empty());
        assert_eq!(st.findings["fw"].raw, Status::Warn);
        let mut c = vec![f("fw", Status::Warn, None)];
        assert!(update(&mut st, &mut c, 2 * DAY).is_empty(), "back from unknown is not news");
        assert_eq!(st.findings["fw"].since, 0, "age survives an unknown run");
    }

    #[test]
    fn old_warning_escalates_once() {
        let mut st = State::default();
        let mut a = vec![f("upd", Status::Warn, Some(7))];
        let w = update(&mut st, &mut a, 0);
        mark_reported(&mut st, &a, &w);
        let mut b = vec![f("upd", Status::Warn, Some(7))];
        assert!(update(&mut st, &mut b, 6 * DAY).is_empty());
        let mut c = vec![f("upd", Status::Warn, Some(7))];
        let w = update(&mut st, &mut c, 7 * DAY);
        assert_eq!((w.as_slice(), c[0].status, c[0].detail.as_str()), (&[0][..], Status::Fail, "d (open 7 days)"));
        mark_reported(&mut st, &c, &w);
        let mut d = vec![f("upd", Status::Warn, Some(7))];
        assert!(update(&mut st, &mut d, 8 * DAY).is_empty(), "escalated once, not daily");
    }

    #[test]
    fn summary_schedule_and_text() {
        let mut st = State::default();
        assert!(summary_due(&st, 1_000_000), "first run sends a summary");
        st.last_summary = 1_000_000;
        assert!(!summary_due(&st, 1_000_000 + 6 * DAY));
        assert!(summary_due(&st, 1_000_000 + 7 * DAY - 3600));

        let fs = vec![f("a", Status::Fail, None), f("b", Status::Warn, None), f("c", Status::Ok, None)];
        let m = compose_summary("Mum's PC", &fs, &st);
        assert_eq!(m.title, "Mum's PC: 1 problem, 1 warning");
        assert_eq!(m.priority, 4);
        assert!(m.body.contains("✗ a: d\n   → hint") && !m.body.contains("c:"));
        let ok = compose_summary("Dad's laptop", &[f("c", Status::Ok, None)], &st);
        assert_eq!((ok.title.as_str(), ok.priority), ("Dad's laptop: all good", 2));

        assert_eq!(compose_alert("X", &fs, &[1], &st).title, "X: b");
        assert_eq!(compose_alert("X", &fs, &[0, 1], &st).title, "X: 2 new problems");
    }

    #[test]
    fn server_rules() {
        assert!(check_server("https://ntfy.sh", true).is_err());
        assert!(check_server("https://eu.ntfy.sh/x", true).is_err());
        assert!(check_server("http://ntfy.example.org", true).is_err());
        assert!(check_server("https://ntfy.example.org", false).is_err());
        assert!(check_server("https://ntfy.example.org:8443/", true).is_ok());
        assert!(check_server("http://localhost:8080", false).is_ok());
        assert!(check_server("http://[::1]:8080", false).is_ok());
        assert!(check_server("http://user@127.0.0.1:80", false).is_ok());
        assert!(check_server("ntfy.example.org", true).is_err());
    }
}
