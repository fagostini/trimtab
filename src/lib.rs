//! Trimtab: read-only security checkup for family devices.
//! - `checks`: what `trimtab report` looks at.
//! - `agent`: the daily run on a relative's machine.
//! - `admin`: the admin's side (the app): pairing codes, receiving reports from many devices.
pub mod admin;
pub mod agent;
pub mod checks;

use checks::{Finding, Status};
/// Atomic, fsynced, owner-only file replace (from Hearth); the app saves its state with it.
pub use hearth_core::replace_file;
use serde::{Deserialize, Serialize};

/// One check result as it travels to the admin.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Item {
    pub id: String,
    pub status: Status,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix_hint: String,
}

/// What the agent sends. `trimtab report --json` prints exactly this, so the relative can see it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Report {
    pub device: String,
    pub os: String,
    pub agent_version: String,
    pub at: u64,
    pub findings: Vec<Item>,
}

/// A notification the agent decided the admin should get (an alert or the weekly summary).
/// Title only: the details are in the report it travels with, and ntfy caps messages at 4 KB.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Note {
    pub title: String,
    pub priority: u8,
}

/// Agent -> admin, end-to-end encrypted. Report-only: there is no admin -> agent message.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Msg {
    /// Sent every run (daily), so the admin can tell a quiet device from a dead one.
    Report { report: Report, notify: Option<Note> },
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string()
}

pub fn report(device: &str, findings: &[Finding], now: u64) -> Report {
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    Report {
        device: device.to_string(),
        os: checks::os_release_field(&os_release, "PRETTY_NAME").unwrap_or("unknown").to_string(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        at: now,
        findings: findings
            .iter()
            .map(|f| Item {
                id: f.id.into(),
                status: f.status,
                title: f.title.into(),
                detail: f.detail.clone(),
                fix_hint: if matches!(f.status, Status::Warn | Status::Fail) { f.fix_hint.into() } else { String::new() },
            })
            .collect(),
    }
}

/// ntfy refuses messages over 4096 bytes (or turns them into attachments the relay client
/// doesn't read). Encryption and base64 add about a third, so keep the plain report under this.
pub const MAX_PLAIN: usize = 2800;

/// Shrink a report until it fits: drop the details of passing checks, then the fix hints
/// (the relative still sees them with `trimtab report`).
pub fn fit(mut r: Report) -> Report {
    let size = |r: &Report| serde_json::to_string(r).map_or(usize::MAX, |s| s.len());
    if size(&r) > MAX_PLAIN {
        r.findings.iter_mut().filter(|i| i.status == Status::Ok).for_each(|i| i.detail.clear());
    }
    if size(&r) > MAX_PLAIN {
        r.findings.iter_mut().for_each(|i| i.fix_hint.clear());
    }
    // ponytail: still too big only with ~20+ checks; cut details to a length then
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_shrinks_in_steps() {
        let item = |status, n| Item { id: "x".into(), status, title: "t".into(), detail: "d".repeat(n), fix_hint: if status == Status::Ok { String::new() } else { "h".repeat(n) } };
        let r = |items| Report { device: "d".into(), os: "o".into(), agent_version: "0".into(), at: 0, findings: items };
        let small = r(vec![item(Status::Ok, 10), item(Status::Fail, 10)]);
        assert_eq!(fit(small.clone()), small, "small report untouched");
        let big = fit(r(vec![item(Status::Ok, 1500), item(Status::Fail, 600)]));
        assert_eq!((big.findings[0].detail.len(), big.findings[1].fix_hint.len()), (0, 600), "ok details go first");
        let huge = fit(r(vec![item(Status::Ok, 10), item(Status::Fail, 1500)]));
        assert_eq!((huge.findings[1].detail.len(), huge.findings[1].fix_hint.len()), (1500, 0), "then fix hints");
    }
}
