//! Stand-in for the Trimtab app's admin role, to try pairing and reports from a terminal.
//!   cargo run --example admin -- STATE new RELAY   start (e.g. https://ntfy.sh)
//!   cargo run --example admin -- STATE offer       print a pairing code for one device
//!   cargo run --example admin -- STATE poll        fetch new reports
//!   cargo run --example admin -- STATE list        devices and their last report
use std::time::{SystemTime, UNIX_EPOCH};
use trimtab::admin::{Admin, Event};

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(path), Some(cmd)) = (args.first(), args.get(1)) else {
        return Err("usage: admin STATE new RELAY | offer | poll | list".into());
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut admin: Admin = if cmd == "new" {
        Admin::new(args.get(2).ok_or("missing RELAY")?)
    } else {
        serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?).map_err(|e| e.to_string())?
    };
    match cmd.as_str() {
        "new" => {}
        "offer" => println!("TRIMTAB_PAIR_CODE={}", admin.offer(now)),
        "poll" => {
            for e in admin.poll(now)? {
                match e {
                    Event::Paired { device } => println!("paired: {device}"),
                    Event::Report { notify: Some(n), .. } => println!("{}", n.title),
                    Event::Report { device, notify: None } => println!("{device}: report, nothing new"),
                }
            }
        }
        "list" => {
            let silent: Vec<&str> = admin.silent(now).iter().map(|d| d.name.as_str()).collect();
            for d in &admin.devices {
                let flag = if silent.contains(&d.name.as_str()) { "  [SILENT > 10 days]" } else { "" };
                println!("{}{flag}", d.name);
                for f in d.report.iter().flat_map(|r| &r.findings) {
                    println!("  {:?} {}: {}", f.status, f.title, f.detail);
                }
            }
        }
        _ => return Err(format!("unknown command {cmd}")),
    }
    // ponytail: plain JSON with the private key; the app stores it encrypted
    hearth_core::replace_file(std::path::Path::new(path), serde_json::to_string_pretty(&admin).map_err(|e| e.to_string())?.as_bytes()).map_err(|e| e.to_string())
}
