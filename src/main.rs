mod agent;
mod checks;

use checks::{Finding, Status};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// What the agent will send. `trimtab report` prints exactly this, so the relative can see it.
#[derive(Serialize)]
struct Report {
    device: String,
    os: String,
    agent_version: &'static str,
    at: u64,
    findings: Vec<Finding>,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |f: &str| args.iter().any(|a| a == f);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match args.first().map(String::as_str) {
        Some("report") => {}
        Some("run") => {
            let mut findings = checks::run_all(now);
            if let Err(e) = agent::run(&mut findings, now, flag("--dry-run")) {
                eprintln!("trimtab: {e}");
                std::process::exit(1);
            }
            return;
        }
        _ => {
            eprintln!("usage: trimtab report [--json]   print this machine's checks\n       trimtab run [--dry-run]    agent: push changes and the weekly summary to ntfy");
            std::process::exit(2);
        }
    }
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let report = Report {
        device: std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string(),
        os: checks::os_release_field(&os_release, "PRETTY_NAME").unwrap_or("unknown").to_string(),
        agent_version: env!("CARGO_PKG_VERSION"),
        at: now,
        findings: checks::run_all(now),
    };

    if flag("--json") {
        println!("{}", serde_json::to_string_pretty(&report).expect("report serialises"));
        return;
    }
    println!("{} ({}), {}\n", report.device, report.os, checks::ymd(now));
    for f in &report.findings {
        let tag = match f.status {
            Status::Ok => "ok",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Unknown => "?",
        };
        println!("{tag:<5} {:<32} {}", f.title, f.detail);
        if matches!(f.status, Status::Warn | Status::Fail) {
            println!("      → {}", f.fix_hint);
        }
    }
}
