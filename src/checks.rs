//! Read-only posture checks. Each check runs unprivileged and returns a `Finding`;
//! a check that can't run says `Unknown`, never `Ok`.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::process::{Command, Stdio};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Unknown,
}

#[derive(Serialize, Debug)]
pub struct Finding {
    pub id: &'static str,
    pub status: Status,
    pub title: &'static str,
    pub detail: String,
    /// Written for the relative at the keyboard, not for the admin.
    pub fix_hint: &'static str,
    /// A warning still open after this many days becomes a failure (the agent tracks the age).
    #[serde(skip)]
    pub escalate_after_days: Option<u64>,
}

fn finding(id: &'static str, title: &'static str, status: Status, detail: impl Into<String>, fix_hint: &'static str) -> Finding {
    Finding { id, status, title, detail: detail.into(), fix_hint, escalate_after_days: None }
}

impl Finding {
    fn escalate_after(mut self, days: u64) -> Self {
        self.escalate_after_days = Some(days);
        self
    }
}

/// Runs a command with a time limit and C locale. `None` if it is missing or timed out;
/// otherwise (exited 0?, stdout).
fn run_status(cmd: &str, args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new("timeout")
        .arg("120")
        .arg(cmd)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    match out.status.code() {
        Some(124..=127) | None => None,
        Some(c) => Some((c == 0, String::from_utf8_lossy(&out.stdout).into_owned())),
    }
}

/// Stdout whatever the exit code: pkcon and fwupdmgr use non-zero for "nothing to do".
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    run_status(cmd, args).map(|(_, out)| out)
}

/// fwupdmgr prints progress lines before its JSON.
fn json_after_progress(s: &str) -> Option<Value> {
    let start = if s.starts_with('{') { 0 } else { s.find("\n{")? + 1 };
    serde_json::from_str(&s[start..]).ok()
}

fn has_flag(attr: &Value, flag: &str) -> bool {
    attr["Flags"].as_array().is_some_and(|f| f.iter().any(|x| x == flag))
}

// ---------- firmware (fwupd) ----------

/// Same rule as fwupd: highest level N where every attribute of levels 1..=N succeeded.
pub fn hsi_level(attrs: &[Value]) -> u64 {
    let mut level = 0;
    for l in 1..=5 {
        let at: Vec<_> = attrs
            .iter()
            .filter(|a| a["HsiLevel"].as_u64() == Some(l) && !has_flag(a, "obsoleted"))
            .collect();
        if at.is_empty() || !at.iter().all(|a| has_flag(a, "success")) {
            break;
        }
        level = l;
    }
    level
}

pub fn check_hsi(security: Option<&Value>) -> Finding {
    let f = |s, d: String| finding("firmware-security", "Firmware security level", s, d, "Ask your family IT person: this needs firmware settings.");
    let Some(attrs) = security.and_then(|v| v["SecurityAttributes"].as_array()) else {
        return f(Status::Unknown, "fwupd not available".into());
    };
    let level = hsi_level(attrs);
    let issues: Vec<&str> = attrs
        .iter()
        .filter(|a| a["HsiLevel"].is_null() && !has_flag(a, "success"))
        .filter_map(|a| a["Name"].as_str())
        .collect();
    let mut detail = format!("HSI:{level}");
    if !issues.is_empty() {
        detail += &format!("; runtime issues: {}", issues.join(", "));
    }
    // ponytail: the agent alerts on status changes only, so HSI 3 → 2 (still ok) is silent;
    // keep the last level in state if that turns out to matter
    f(if level >= 1 { Status::Ok } else { Status::Warn }, detail)
}

pub fn check_firmware_updates(updates: Option<&Value>) -> Finding {
    let f = |s, d: String| finding("firmware-updates", "Firmware updates", s, d, "Open Software Updater (or GNOME Software / Discover) and install firmware updates while plugged in.");
    let Some(devs) = updates.and_then(|v| v["Devices"].as_array()) else {
        return f(Status::Unknown, "fwupd not available".into());
    };
    if devs.is_empty() {
        return f(Status::Ok, "none pending".into());
    }
    let names: Vec<&str> = devs.iter().filter_map(|d| d["Name"].as_str()).collect();
    f(Status::Warn, format!("{} pending: {}", names.len(), names.join(", "))).escalate_after(30)
}

// ---------- Secure Boot, UEFI certificates, TPM ----------

const EFIVARS: &str = "/sys/firmware/efi/efivars";
const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const DB_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// `None` on legacy BIOS.
pub fn secure_boot() -> Option<bool> {
    fs::metadata("/sys/firmware/efi").ok()?;
    let v = fs::read(format!("{EFIVARS}/SecureBoot-{GLOBAL_GUID}")).ok()?;
    Some(v.last() == Some(&1)) // 4-byte attribute header, then one data byte
}

pub fn check_secure_boot(sb: Option<bool>) -> Finding {
    let f = |s, d: &str| finding("secure-boot", "Secure Boot", s, d, "Ask your family IT person: Secure Boot is switched on in the firmware (BIOS) setup.");
    match sb {
        Some(true) => f(Status::Ok, "enabled"),
        Some(false) => f(Status::Warn, "disabled"),
        None => f(Status::Unknown, "not a UEFI system, or state unreadable"),
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Microsoft's 2011 Secure Boot CAs expired in 2026. Shims signed only by the 2023 CA won't
/// boot without it in `db`; future `db`/`dbx` updates need the 2023 KEK.
pub fn check_uefi_ca(db: Option<&[u8]>, kek: Option<&[u8]>, sb: Option<bool>) -> Finding {
    let f = |s, d: &str| finding("uefi-ca-2023", "Secure Boot certificates (2023)", s, d, "Install firmware updates (Software Updater, or the maker's BIOS update), then restart.");
    let (Some(db), Some(kek)) = (db, kek) else {
        return f(Status::Unknown, "UEFI key databases not readable");
    };
    let ca2023 = contains(db, "Microsoft UEFI CA 2023");
    let kek2023 = contains(kek, "KEK 2K CA 2023");
    if !ca2023 && !contains(db, "Microsoft Corporation UEFI CA 2011") {
        return f(Status::Ok, "no Microsoft third-party CA (custom keys)");
    }
    match (ca2023, kek2023) {
        (true, true) => f(Status::Ok, "2023 CA and KEK present"),
        (true, false) => f(Status::Warn, "2023 CA present, 2023 KEK missing: future Secure Boot updates can't be applied"),
        (false, _) if sb == Some(true) => f(Status::Fail, "2023 CA missing: newer Linux boot loaders won't start with Secure Boot on"),
        (false, _) => f(Status::Warn, "2023 CA missing (Secure Boot off, so it boots for now)"),
    }
}

pub fn read_uefi_db_kek() -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        fs::read(format!("{EFIVARS}/db-{DB_GUID}")).ok(),
        fs::read(format!("{EFIVARS}/KEK-{GLOBAL_GUID}")).ok(),
    )
}

pub fn check_tpm(version: Option<&str>) -> Finding {
    let f = |s, d: String| finding("tpm", "TPM", s, d, "Nothing to do; this computer has no TPM chip, or it is switched off in the firmware setup.");
    match version.map(str::trim) {
        Some(v) => f(Status::Ok, format!("TPM {v}.x")),
        None => f(Status::Warn, "no TPM found".into()),
    }
}

// ---------- disk encryption ----------

struct Mount {
    path: String,
    name: String,
    encrypted: bool,
}

fn walk(node: &Value, in_crypt: bool, out: &mut Vec<Mount>) {
    let crypt = in_crypt || node["type"] == "crypt";
    // `rm` is a bool in new lsblk, "0"/"1" in old.
    if node["rm"] == true || node["rm"] == "1" {
        return;
    }
    let name = node["name"].as_str().unwrap_or("").to_string();
    for m in node["mountpoints"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        out.push(Mount { path: m.to_string(), name: name.clone(), encrypted: crypt });
    }
    for c in node["children"].as_array().into_iter().flatten() {
        walk(c, crypt, out);
    }
}

/// `lsblk`: output of `lsblk --json -o NAME,TYPE,RM,MOUNTPOINTS`; `swaps`: /proc/swaps.
pub fn check_encryption(lsblk: Option<&Value>, swaps: &str) -> Finding {
    let f = |s, d: String| finding("disk-encryption", "Disk encryption", s, d, "Ask your family IT person: encrypting the disk means reinstalling with \"Encrypt the disk\" ticked.");
    let Some(devs) = lsblk.and_then(|v| v["blockdevices"].as_array()) else {
        return f(Status::Unknown, "lsblk not available".into());
    };
    let mut mounts = Vec::new();
    devs.iter().for_each(|d| walk(d, false, &mut mounts));
    if !mounts.iter().any(|m| m.path == "/") {
        return f(Status::Unknown, "root filesystem not found".into());
    }
    let boot = |p: &str| p == "/boot" || p == "/efi" || p.starts_with("/boot/");
    let plain: Vec<&str> = mounts
        .iter()
        .filter(|m| !m.encrypted && m.path.starts_with('/') && !boot(&m.path))
        .map(|m| m.path.as_str())
        .collect();

    let mut swap_plain = mounts.iter().any(|m| m.path == "[SWAP]" && !m.encrypted && !m.name.starts_with("zram"));
    for line in swaps.lines().skip(1) {
        let mut it = line.split_whitespace();
        if let (Some(file), Some("file")) = (it.next(), it.next()) {
            // A swap file is as encrypted as the filesystem it lives on (longest mount prefix).
            let host = mounts
                .iter()
                .filter(|m| m.path.starts_with('/') && file.starts_with(&m.path))
                .max_by_key(|m| m.path.len());
            swap_plain |= host.is_some_and(|m| !m.encrypted);
        }
    }

    match (plain.is_empty(), swap_plain) {
        (true, false) => f(Status::Ok, "all filesystems and swap encrypted".into()),
        (true, true) => f(Status::Warn, "filesystems encrypted, swap is not".into()),
        (false, s) => f(Status::Fail, format!("not encrypted: {}{}", plain.join(" "), if s { " + swap" } else { "" })),
    }
}

// ---------- firewall ----------

pub fn check_firewall(ufw_conf: Option<&str>, active: impl Fn(&str) -> bool) -> Finding {
    let f = |s, d: &str| finding("firewall", "Firewall", s, d, "Open Firewall Configuration and switch it on.");
    let ufw_on = ufw_conf.is_some_and(|c| c.lines().any(|l| l.trim() == "ENABLED=yes"));
    if ufw_on && active("ufw") {
        f(Status::Ok, "ufw enabled")
    } else if active("firewalld") {
        f(Status::Ok, "firewalld active")
    } else if active("nftables") {
        f(Status::Ok, "nftables service active (rules not inspected)")
    } else {
        f(Status::Warn, "no firewall active")
    }
}

pub fn unit_active(unit: &str) -> bool {
    run_status("systemctl", &["is-active", "--quiet", unit]).is_some_and(|(ok, _)| ok)
}

// ---------- OS updates ----------

pub struct Pending {
    pub total: usize,
    pub security: usize,
    pub blocked: usize,
}

/// `pkcon get-updates --plain`: lines after "Results:" are `<Info> <package-id>`.
pub fn parse_pkcon(out: &str) -> Option<Pending> {
    let results = out.split_once("Results:")?.1;
    let mut p = Pending { total: 0, security: 0, blocked: 0 };
    for line in results.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_whitespace().next() {
            Some("There") => {} // "There are no updates available at this time."
            Some("Blocked") => p.blocked += 1,
            Some("Security") => {
                p.security += 1;
                p.total += 1
            }
            _ => p.total += 1,
        }
    }
    Some(p)
}

pub fn check_os_updates(pending: Option<Pending>, list_age_days: Option<u64>) -> Finding {
    let f = |s, d: String| finding("os-updates", "System updates", s, d, "Open Software Updater (Update Manager) and press Install Updates.");
    let Some(p) = pending else {
        return f(Status::Unknown, "no PackageKit or checkupdates".into());
    };
    let mut detail = match (p.total, p.security) {
        (0, _) => "up to date".to_string(),
        (t, 0) => format!("{t} pending"),
        (t, s) => format!("{t} pending, {s} security"),
    };
    if p.blocked > 0 {
        detail += &format!(" ({} held back)", p.blocked);
    }
    let stale = list_age_days.filter(|&d| d > 7);
    if let Some(d) = stale {
        detail += &format!("; package list last refreshed {d} days ago");
    }
    let status = if p.total > 0 || stale.is_some() { Status::Warn } else { Status::Ok };
    // ponytail: the age counts from the first warning, so a security update that joins
    // older normal ones escalates early; per-package first-seen if that ever matters
    f(status, detail).escalate_after(if p.security > 0 { 7 } else { 30 })
}

pub fn pending_updates() -> Option<Pending> {
    if let Some(p) = run("pkcon", &["get-updates", "--plain"]).as_deref().and_then(parse_pkcon) {
        return Some(p);
    }
    // Arch without PackageKit: checkupdates (pacman-contrib) prints one update per line.
    let out = run("checkupdates", &[])?;
    Some(Pending { total: out.lines().filter(|l| !l.trim().is_empty()).count(), security: 0, blocked: 0 })
}

/// Days since the package index was refreshed (apt or pacman).
pub fn package_list_age_days(now: u64) -> Option<u64> {
    ["/var/lib/apt/lists", "/var/lib/pacman/sync"].iter().find_map(|p| {
        let m = fs::metadata(p).ok()?.modified().ok()?;
        let t = m.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        Some(now.saturating_sub(t) / 86_400)
    })
}

// ---------- Flatpak ----------

/// `None` when Flatpak isn't installed.
pub fn check_flatpak() -> Option<Finding> {
    let f = |s, d: String| finding("flatpak-updates", "App updates (Flatpak)", s, d, "Open Software Manager (or GNOME Software / Discover) and install updates.");
    let remotes = run("flatpak", &["remotes", "--columns=name,options"])?;
    let mut apps = Vec::new();
    let mut broken = Vec::new();
    for line in remotes.lines() {
        let mut cols = line.split('\t');
        let (Some(name), opts) = (cols.next(), cols.next().unwrap_or("")) else { continue };
        if opts.contains("disabled") {
            continue;
        }
        // Name the installation: a remote in both system and user otherwise prompts.
        let inst = if opts.contains("user") { "--user" } else { "--system" };
        match run_status("flatpak", &["remote-ls", "--updates", inst, name, "--columns=application"]) {
            Some((true, out)) => apps.extend(out.lines().map(str::to_string)),
            _ => broken.push(name.to_string()),
        }
    }
    // ponytail: end-of-life runtimes not detected yet; no flatpak CLI column exposes EOL (verify at M0)
    apps.sort();
    apps.dedup();
    let mut detail = if apps.is_empty() { "up to date".to_string() } else { format!("{} pending: {}", apps.len(), apps.join(", ")) };
    if !broken.is_empty() {
        detail += &format!("; unreachable remotes: {}", broken.join(", "));
    }
    Some(f(if apps.is_empty() { Status::Ok } else { Status::Warn }, detail).escalate_after(30))
}

// ---------- OS end of life ----------

/// ponytail: hand-kept table, only releases whose dates are well known. Verify against
/// endoflife.date before each release; unlisted releases report Unknown.
const EOL: &[(&str, &str, &str)] = &[
    ("ubuntu", "20.04", "2025-05-31"),
    ("ubuntu", "22.04", "2027-06-01"),
    ("ubuntu", "24.04", "2029-05-31"),
    ("debian", "11", "2026-08-31"),
    ("debian", "12", "2028-06-30"),
    ("debian", "13", "2030-06-30"),
    ("linuxmint", "20", "2025-04-30"),
    ("linuxmint", "21", "2027-04-30"),
    ("linuxmint", "22", "2029-04-30"),
];

pub fn os_release_field<'a>(os_release: &'a str, key: &str) -> Option<&'a str> {
    os_release
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim_matches('"'))
}

pub fn check_os_eol(os_release: &str, today: &str) -> Finding {
    let f = |s, d: String| finding("os-eol", "Operating system support", s, d, "Ask your family IT person: this system version no longer gets security fixes and needs upgrading.");
    let id = os_release_field(os_release, "ID").unwrap_or("");
    let ver = os_release_field(os_release, "VERSION_ID").unwrap_or("");
    if id == "arch" || os_release_field(os_release, "ID_LIKE").is_some_and(|l| l.contains("arch")) {
        return f(Status::Ok, "rolling release".into());
    }
    // Mint point releases (22.3) share their major's date; Ubuntu keys on the full "24.04".
    let major = ver.split('.').next().unwrap_or("");
    match EOL.iter().find(|(i, v, _)| *i == id && (*v == ver || *v == major)) {
        Some((_, _, eol)) if today > *eol => f(Status::Fail, format!("{id} {ver}: support ended {eol}")),
        Some((_, _, eol)) => f(Status::Ok, format!("{id} {ver}: supported until {eol}")),
        None => f(Status::Unknown, format!("{id} {ver}: not in end-of-life table")),
    }
}

/// Unix seconds → "YYYY-MM-DD" (UTC). Howard Hinnant's civil_from_days.
pub fn ymd(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

// ---------- all together ----------

pub fn run_all(now: u64) -> Vec<Finding> {
    let fw = |args: &[&str]| run("fwupdmgr", args).as_deref().and_then(json_after_progress);
    let security = fw(&["security", "--json"]);
    let fw_updates = fw(&["get-updates", "--json"]);
    let sb = secure_boot();
    let (db, kek) = read_uefi_db_kek();
    let lsblk = run("lsblk", &["--json", "-o", "NAME,TYPE,RM,MOUNTPOINTS"]).and_then(|s| serde_json::from_str(&s).ok());
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();

    let mut out = vec![
        check_os_eol(&os_release, &ymd(now)),
        check_os_updates(pending_updates(), package_list_age_days(now)),
    ];
    out.extend(check_flatpak());
    out.extend([
        check_firmware_updates(fw_updates.as_ref()),
        check_hsi(security.as_ref()),
        check_secure_boot(sb),
        check_uefi_ca(db.as_deref(), kek.as_deref(), sb),
        check_tpm(fs::read_to_string("/sys/class/tpm/tpm0/tpm_version_major").ok().as_deref()),
        check_encryption(lsblk.as_ref(), &fs::read_to_string("/proc/swaps").unwrap_or_default()),
        check_firewall(fs::read_to_string("/etc/ufw/ufw.conf").ok().as_deref(), unit_active),
    ]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn attr(level: Option<u64>, ok: bool, name: &str) -> Value {
        json!({ "HsiLevel": level, "Name": name, "Flags": if ok { vec!["success"] } else { vec![] } })
    }

    #[test]
    fn hsi_stops_at_first_failing_level() {
        let attrs = vec![
            attr(Some(1), true, "a"),
            attr(Some(2), true, "b"),
            attr(Some(3), false, "c"),
            attr(Some(4), true, "d"),
            attr(None, false, "Linux swap"),
        ];
        assert_eq!(hsi_level(&attrs), 2);
        let f = check_hsi(Some(&json!({ "SecurityAttributes": attrs })));
        assert_eq!(f.status, Status::Ok);
        assert_eq!(f.detail, "HSI:2; runtime issues: Linux swap");
        assert_eq!(hsi_level(&[attr(Some(1), false, "x")]), 0);
        assert_eq!(check_hsi(None).status, Status::Unknown);
    }

    #[test]
    fn fwupd_json_after_progress_lines() {
        let v = json_after_progress("Idle…: 0%\ncompile x 1.0\n{\n  \"Devices\" : []\n}\n").unwrap();
        assert_eq!(check_firmware_updates(Some(&v)).status, Status::Ok);
        let v = json!({ "Devices": [{ "Name": "System Firmware" }] });
        assert_eq!(check_firmware_updates(Some(&v)).detail, "1 pending: System Firmware");
    }

    fn part(name: &str, typ: &str, mount: &str, children: Vec<Value>) -> Value {
        json!({ "name": name, "type": typ, "rm": false, "mountpoints": [mount], "children": children })
    }

    #[test]
    fn plain_disk_fails_luks_lvm_passes() {
        let plain = json!({ "blockdevices": [ part("nvme0n1", "disk", "", vec![
            part("p1", "part", "/boot/efi", vec![]),
            part("p2", "part", "/", vec![]),
            part("p3", "part", "[SWAP]", vec![]),
        ])]});
        let f = check_encryption(Some(&plain), "");
        assert_eq!((f.status, f.detail.as_str()), (Status::Fail, "not encrypted: / + swap"));

        let luks = json!({ "blockdevices": [
            part("sda", "disk", "", vec![
                part("sda1", "part", "/boot", vec![]),
                part("sda2", "part", "", vec![ part("luks", "crypt", "", vec![
                    part("vg-root", "lvm", "/", vec![]),
                    part("vg-swap", "lvm", "[SWAP]", vec![]),
                ])]),
            ]),
            part("zram0", "disk", "[SWAP]", vec![]),
            json!({ "name": "sdb1", "type": "part", "rm": "1", "mountpoints": ["/media/usb"] }),
        ]});
        assert_eq!(check_encryption(Some(&luks), "Filename Type\n/dev/zram0 partition\n").status, Status::Ok);
        // A swap file on an unencrypted /data is a leak even when / is encrypted.
        let mut with_data = luks.clone();
        with_data["blockdevices"][0]["children"]
            .as_array_mut()
            .unwrap()
            .push(part("sda3", "part", "/data", vec![]));
        let f = check_encryption(Some(&with_data), "Filename Type\n/data/swapfile file 1 0 -2\n");
        assert_eq!((f.status, f.detail.as_str()), (Status::Fail, "not encrypted: /data + swap"));
        assert_eq!(check_encryption(None, "").status, Status::Unknown);
    }

    #[test]
    fn uefi_ca_states() {
        let db_old = b"....Microsoft Corporation UEFI CA 2011....";
        let db_new = b"..Microsoft Corporation UEFI CA 2011..Microsoft UEFI CA 2023..";
        let kek_old = b"..Microsoft Corporation KEK CA 2011..";
        let kek_new = b"..Microsoft Corporation KEK 2K CA 2023..";
        assert_eq!(check_uefi_ca(Some(db_new), Some(kek_new), Some(true)).status, Status::Ok);
        assert_eq!(check_uefi_ca(Some(db_new), Some(kek_old), Some(true)).status, Status::Warn);
        assert_eq!(check_uefi_ca(Some(db_old), Some(kek_old), Some(true)).status, Status::Fail);
        assert_eq!(check_uefi_ca(Some(db_old), Some(kek_old), Some(false)).status, Status::Warn);
        assert_eq!(check_uefi_ca(Some(b"own keys"), Some(b"own"), Some(true)).status, Status::Ok);
        assert_eq!(check_uefi_ca(None, None, None).status, Status::Unknown);
    }

    #[test]
    fn pkcon_parsing() {
        let out = "Transaction:\tGetting updates\nStatus: \tFinished\nResults:\n\
                   Security     openssl-3.0;amd64;ubuntu-security\n\
                   Normal       vim-9.1;amd64;ubuntu\n\
                   Blocked      crystal-1.22.0-1+1.45.all (local)\n";
        let p = parse_pkcon(out).unwrap();
        assert_eq!((p.total, p.security, p.blocked), (2, 1, 1));
        let f = check_os_updates(Some(p), Some(9));
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.detail, "2 pending, 1 security (1 held back); package list last refreshed 9 days ago");

        let none = parse_pkcon("Results:\nThere are no updates available at this time.\n").unwrap();
        assert_eq!(check_os_updates(Some(none), Some(0)).status, Status::Ok);
        assert!(parse_pkcon("garbage").is_none());
    }

    #[test]
    fn firewall_sources() {
        let conf = Some("# comment\nENABLED=yes\n");
        assert_eq!(check_firewall(conf, |u| u == "ufw").status, Status::Ok);
        assert_eq!(check_firewall(Some("ENABLED=no"), |u| u == "ufw").status, Status::Warn);
        assert_eq!(check_firewall(None, |u| u == "firewalld").detail, "firewalld active");
        assert_eq!(check_firewall(None, |_| false).status, Status::Warn);
    }

    #[test]
    fn os_eol_table() {
        let mint = "NAME=\"Linux Mint\"\nID=linuxmint\nVERSION_ID=\"22.3\"\nID_LIKE=\"ubuntu debian\"\n";
        assert_eq!(check_os_eol(mint, "2026-12-16").status, Status::Ok);
        assert_eq!(check_os_eol(mint, "2029-05-01").status, Status::Fail);
        let jammy = "ID=ubuntu\nVERSION_ID=\"22.04\"\n";
        assert_eq!(check_os_eol(jammy, "2026-12-16").detail, "ubuntu 22.04: supported until 2027-06-01");
        assert_eq!(check_os_eol("ID=ubuntu\nVERSION_ID=\"25.10\"\n", "2026-12-16").status, Status::Unknown);
        assert_eq!(check_os_eol("ID=arch\n", "2026-12-16").status, Status::Ok);
        assert_eq!(check_os_eol("ID=endeavouros\nID_LIKE=arch\n", "2026-12-16").status, Status::Ok);
    }

    #[test]
    fn civil_dates() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(951_782_400), "2000-02-29");
        assert_eq!(ymd(1_797_449_966), "2026-12-16");
    }
}
