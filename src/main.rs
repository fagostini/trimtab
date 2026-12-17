use std::time::{SystemTime, UNIX_EPOCH};
use trimtab::{agent, checks, checks::Status};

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
            eprintln!("usage: trimtab report [--json]   print this machine's checks\n       trimtab run [--dry-run]    agent: send the report to the admin");
            std::process::exit(2);
        }
    }
    let report = trimtab::report(&trimtab::hostname(), &checks::run_all(now), now);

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
        if !f.fix_hint.is_empty() {
            println!("      → {}", f.fix_hint);
        }
    }
}
