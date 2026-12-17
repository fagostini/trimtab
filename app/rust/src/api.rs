//! What the Flutter app can call: thin wrappers over `trimtab::admin`. Dart passes the
//! state file's path (app-private storage) and the 32-byte key that encrypts it, which it
//! keeps in the platform keystore (Android Keystore, libsecret on Linux). The state holds
//! the admin's private key, so it is never written in the clear.
use anyhow::{anyhow, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use std::{path::Path, sync::Mutex, time::{SystemTime, UNIX_EPOCH}};
use trimtab::{admin, checks::Status};

/// The foreground app and the background check share one process (and this library):
/// one read-modify-write at a time, so neither loses the other's replay counters.
static LOCK: Mutex<()> = Mutex::new(());

/// Something new from the relay.
pub struct Event {
    /// True: a device just paired. False: a report arrived.
    pub paired: bool,
    pub device: String,
    /// Set when the agent asked for a notification (weekly summary or something got worse).
    pub title: Option<String>,
    pub priority: u8,
}

pub struct Finding {
    pub title: String,
    /// "ok", "warn", "fail" or "unknown".
    pub status: String,
    pub detail: String,
    /// For the relative at the keyboard; empty when there's nothing to do.
    pub fix_hint: String,
}

pub struct Device {
    /// Stable id (the device's relay topic): names needn't be unique.
    pub id: String,
    pub name: String,
    /// Unix seconds, admin's clock.
    pub last_seen: i64,
    /// No report for over 10 days.
    pub silent: bool,
    /// Empty until the first report.
    pub os: String,
    pub agent_version: String,
    pub findings: Vec<Finding>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305> {
    let key: [u8; 32] = key.try_into().map_err(|_| anyhow!("state key must be 32 bytes"))?;
    Ok(XChaCha20Poly1305::new(&key.into()))
}

fn load(path: &str, key: &[u8]) -> Result<admin::Admin> {
    let bytes = std::fs::read(path).context("not set up")?;
    anyhow::ensure!(bytes.len() > 24, "state file damaged");
    let (nonce, data) = bytes.split_at(24);
    let nonce: [u8; 24] = nonce.try_into()?;
    let plain = cipher(key)?.decrypt(&XNonce::from(nonce), data).map_err(|_| anyhow!("state can't be decrypted (wrong key or damaged)"))?;
    Ok(serde_json::from_slice(&plain)?)
}

fn save(path: &str, key: &[u8], a: &admin::Admin) -> Result<()> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("random: {e}"))?;
    let data = cipher(key)?.encrypt(&XNonce::from(nonce), serde_json::to_vec(a)?.as_slice()).map_err(|_| anyhow!("encrypt"))?;
    trimtab::replace_file(Path::new(path), &[nonce.as_slice(), &data].concat())?;
    Ok(())
}

fn with<T>(path: &str, key: &[u8], f: impl FnOnce(&mut admin::Admin) -> Result<T>) -> Result<T> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut a = load(path, key)?;
    let out = f(&mut a)?;
    save(path, key, &a)?;
    Ok(out)
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_set_up(state_path: String, state_key: Vec<u8>) -> bool {
    load(&state_path, &state_key).is_ok()
}

/// First start: a new admin identity using this relay (an ntfy server, e.g. https://ntfy.sh).
pub fn set_up(state_path: String, state_key: Vec<u8>, relay: String) -> Result<()> {
    let relay = relay.trim().trim_end_matches('/');
    anyhow::ensure!(relay.starts_with("https://") || relay.starts_with("http://localhost") || relay.starts_with("http://127.0.0.1"), "the relay must be an https:// address");
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    anyhow::ensure!(std::fs::metadata(&state_path).is_err(), "already set up");
    save(&state_path, &state_key, &admin::Admin::new(relay))
}

#[flutter_rust_bridge::frb(sync)]
pub fn relay(state_path: String, state_key: Vec<u8>) -> Result<String> {
    Ok(load(&state_path, &state_key)?.relay)
}

/// A one-time pairing code for one new device (valid 2 days).
pub fn new_code(state_path: String, state_key: Vec<u8>) -> Result<String> {
    with(&state_path, &state_key, |a| Ok(a.offer(now())))
}

/// Fetch what arrived since the last poll.
pub fn poll(state_path: String, state_key: Vec<u8>) -> Result<Vec<Event>> {
    // ponytail: holds the lock through the HTTP call (≤30 s); split load/fetch/save if the UI stalls
    with(&state_path, &state_key, |a| {
        Ok(a.poll(now())
            .map_err(|e| anyhow!(e))?
            .into_iter()
            .map(|e| match e {
                admin::Event::Paired { device } => Event { paired: true, device, title: None, priority: 3 },
                admin::Event::Report { device, notify } => Event {
                    paired: false,
                    device,
                    priority: notify.as_ref().map_or(0, |n| n.priority),
                    title: notify.map(|n| n.title),
                },
            })
            .collect())
    })
}

pub fn devices(state_path: String, state_key: Vec<u8>) -> Result<Vec<Device>> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let a = load(&state_path, &state_key)?;
    let silent: Vec<String> = a.silent(now()).iter().map(|d| d.topic.clone()).collect();
    Ok(a.devices
        .iter()
        .map(|d| Device {
            id: d.topic.clone(),
            name: d.name.clone(),
            last_seen: d.last_seen as i64,
            silent: silent.contains(&d.topic),
            os: d.report.as_ref().map(|r| r.os.clone()).unwrap_or_default(),
            agent_version: d.report.as_ref().map(|r| r.agent_version.clone()).unwrap_or_default(),
            findings: d
                .report
                .iter()
                .flat_map(|r| &r.findings)
                .map(|f| Finding {
                    title: f.title.clone(),
                    status: match f.status {
                        Status::Ok => "ok",
                        Status::Warn => "warn",
                        Status::Fail => "fail",
                        Status::Unknown => "unknown",
                    }
                    .into(),
                    detail: f.detail.clone(),
                    fix_hint: f.fix_hint.clone(),
                })
                .collect(),
        })
        .collect())
}

pub fn forget(state_path: String, state_key: Vec<u8>, id: String) -> Result<()> {
    with(&state_path, &state_key, |a| {
        a.forget(&id);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip_encrypted() {
        let dir = std::env::temp_dir().join(format!("trimtab-bridge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("admin.bin").to_string_lossy().into_owned();
        let key = vec![7u8; 32];
        assert!(!is_set_up(path.clone(), key.clone()));
        assert!(set_up(path.clone(), key.clone(), "http://example.org".into()).is_err(), "plain http refused");
        set_up(path.clone(), key.clone(), "https://ntfy.sh/".into()).unwrap();
        assert!(set_up(path.clone(), key.clone(), "https://ntfy.sh".into()).is_err(), "no silent reset");
        let code = new_code(path.clone(), key.clone()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap_or_default().contains("ntfy"), "state is encrypted");
        assert!(!is_set_up(path.clone(), vec![8u8; 32]), "wrong key");
        assert_eq!(relay(path.clone(), key.clone()).unwrap(), "https://ntfy.sh");
        assert!(code.len() > 100 && devices(path.clone(), key.clone()).unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
