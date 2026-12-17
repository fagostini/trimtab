//! The admin's side (the Trimtab app; `examples/admin.rs` for now): one identity, many
//! devices, each paired on its own relay topic with a one-time code.
//!
//! Pairing: `offer` makes a code; it goes in the device's /etc/trimtab/agent.env as
//! `TRIMTAB_PAIR_CODE`; on its next run the agent posts a pairing request (public keys,
//! its name, and an HMAC with the code's secret) on the code's topic. From then on it
//! sends end-to-end encrypted reports there. The relay sees public keys and, once, the
//! device name; never a report.
use crate::{Msg, Note, Report};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hearth_core::{Channel, Identity, PairOffer, PairRequest, Peer};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// A code is good for one device, for this long: the agent may only run on its daily timer.
pub const PAIR_WINDOW: u64 = 2 * 86_400;
/// Agents report daily; this much silence means the device is off, broken or uninstalled.
pub const SILENT_AFTER: u64 = 10 * 86_400;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Device {
    pub name: String,
    pub topic: String,
    pub peer: Peer,
    /// Admin's clock when the last report arrived.
    pub last_seen: u64,
    pub report: Option<Report>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Pending {
    offer: PairOffer,
    at: u64,
}

/// Everything the admin side keeps. It holds the private key: the app must store it
/// encrypted (as Hearth's client does), the example keeps plain JSON.
#[derive(Serialize, Deserialize, Debug)]
pub struct Admin {
    key: [u8; 32],
    pub relay: String,
    pub devices: Vec<Device>,
    pending: Vec<Pending>,
    last_poll: u64,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Paired { device: String },
    Report { device: String, notify: Option<Note> },
}

fn random_topic() -> String {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).expect("OS random number generator");
    format!("trimtab-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// The code is the pairing offer as one shell- and systemd-safe token.
pub fn decode_code(code: &str) -> Result<String, String> {
    let json = B64.decode(code.trim()).map_err(|_| "TRIMTAB_PAIR_CODE is not a Trimtab pairing code")?;
    String::from_utf8(json).map_err(|_| "TRIMTAB_PAIR_CODE is not a Trimtab pairing code".into())
}

impl Admin {
    pub fn new(relay: &str) -> Self {
        Self { key: Identity::generate().to_bytes(), relay: relay.trim_end_matches('/').into(), devices: vec![], pending: vec![], last_poll: 0 }
    }

    fn me(&self) -> Identity {
        Identity::from_bytes(self.key)
    }

    /// A one-time pairing code for one new device.
    pub fn offer(&mut self, now: u64) -> String {
        let offer = PairOffer::new(&self.me(), &self.relay, Some(random_topic()));
        let code = B64.encode(offer.to_qr());
        self.pending.push(Pending { offer, at: now });
        code
    }

    /// One message from the relay. A pairing request counts only on a pending topic and
    /// with that code's secret; a report only from the device paired on that topic, and
    /// only once. Anything else is dropped.
    pub fn handle(&mut self, topic: &str, text: &str, now: u64) -> Option<Event> {
        self.pending.retain(|p| now.saturating_sub(p.at) < PAIR_WINDOW);
        if let Some(i) = self.pending.iter().position(|p| p.offer.topic == topic) {
            let req: PairRequest = serde_json::from_str(text).ok()?;
            let peer = self.pending[i].offer.verify(&req).ok()?;
            self.pending.remove(i);
            self.devices.push(Device { name: req.name.clone(), topic: topic.into(), peer, last_seen: now, report: None });
            return Some(Event::Paired { device: req.name });
        }
        let me = self.me();
        let d = self.devices.iter_mut().find(|d| d.topic == topic)?;
        let Msg::Report { report, notify } = Channel::new(&me, &mut d.peer).ok()?.open::<Msg>(text).ok()?;
        d.last_seen = now;
        d.report = Some(report);
        Some(Event::Report { device: d.name.clone(), notify })
    }

    /// Fetch what arrived since the last poll. The relay keeps messages 12 hours, so poll
    /// at least that often (the app: hourly in the background).
    pub fn poll(&mut self, now: u64) -> Result<Vec<Event>, String> {
        let topics: Vec<&str> = self.devices.iter().map(|d| d.topic.as_str()).chain(self.pending.iter().map(|p| p.offer.topic.as_str())).collect();
        if topics.is_empty() {
            return Ok(vec![]);
        }
        // A minute of overlap; messages seen twice fail to open (replay) and drop.
        let since = if self.last_poll == 0 { "12h".to_string() } else { self.last_poll.saturating_sub(60).to_string() };
        let url = format!("{}/{}/json?poll=1&since={since}", self.relay, topics.join(","));
        let body = ureq::get(&url)
            .config()
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .call()
            .and_then(|r| r.into_body().read_to_string())
            .map_err(|e| format!("relay: {e}"))?;
        let mut out = vec![];
        for line in body.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
            if let ("message", Some(t), Some(m)) = (v["event"].as_str().unwrap_or_default(), v["topic"].as_str(), v["message"].as_str()) {
                out.extend(self.handle(t, m, now));
            }
        }
        self.last_poll = now;
        Ok(out)
    }

    /// Stop accepting reports from a device (sold, reinstalled, or paired again). By topic:
    /// names needn't be unique.
    pub fn forget(&mut self, topic: &str) {
        self.devices.retain(|d| d.topic != topic);
    }

    /// Devices that stopped reporting.
    pub fn silent(&self, now: u64) -> Vec<&Device> {
        self.devices.iter().filter(|d| now.saturating_sub(d.last_seen) > SILENT_AFTER).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        Report { device: "Mum's PC".into(), os: "Mint".into(), agent_version: "0".into(), at: 5, findings: vec![] }
    }

    #[test]
    fn pair_then_report() {
        let mut admin = Admin::new("https://ntfy.sh/");
        let code = admin.offer(0);
        assert!(!code.contains(['{', '"', '\'', ' ']), "code needs no quoting");
        let offer = PairOffer::from_qr(&decode_code(&code).unwrap()).unwrap();
        assert!(offer.topic.starts_with("trimtab-") && offer.relay == "https://ntfy.sh");

        // Agent side, as hearth_core::client::pair does it.
        let agent = Identity::generate();
        let (req, mut admin_on_agent) = PairRequest::new(&agent, &offer, "Mum's PC").unwrap();
        let mut renamed = req.clone();
        renamed.name = "Evil".into();
        assert_eq!(admin.handle(&offer.topic, &serde_json::to_string(&renamed).unwrap(), 1), None, "name is MAC'd");
        let req = serde_json::to_string(&req).unwrap();
        assert_eq!(admin.handle(&offer.topic, &req, 1), Some(Event::Paired { device: "Mum's PC".into() }));
        assert_eq!(admin.handle(&offer.topic, &req, 1), None, "code is one-time");

        let msg = Msg::Report { report: report(), notify: Some(Note { title: "t".into(), priority: 4 }) };
        let wire = Channel::new(&agent, &mut admin_on_agent).unwrap().seal(&msg, 2).unwrap();
        assert!(!wire.contains("Mint"), "relay can't read reports");
        let Msg::Report { notify, .. } = msg;
        assert_eq!(admin.handle(&offer.topic, &wire, 2), Some(Event::Report { device: "Mum's PC".into(), notify }));
        assert_eq!(admin.devices[0].report, Some(report()));
        assert_eq!(admin.handle(&offer.topic, &wire, 3), None, "replay dropped");

        // A stranger who saw the topic and public keys can't inject a report.
        let mut fake = admin_on_agent.clone();
        let forged = Channel::new(&Identity::generate(), &mut fake).unwrap().seal(Msg::Report { report: report(), notify: None }, 4).unwrap();
        assert_eq!(admin.handle(&offer.topic, &forged, 4), None);

        assert!(admin.silent(2 + SILENT_AFTER).is_empty());
        assert_eq!(admin.silent(3 + SILENT_AFTER).len(), 1);

        // State survives a save.
        let back: Admin = serde_json::from_str(&serde_json::to_string(&admin).unwrap()).unwrap();
        assert_eq!((back.devices.len(), back.me().public()), (1, admin.me().public()));
    }

    #[test]
    fn code_expires() {
        let mut admin = Admin::new("https://ntfy.sh");
        let offer = PairOffer::from_qr(&decode_code(&admin.offer(0)).unwrap()).unwrap();
        let (req, _) = PairRequest::new(&Identity::generate(), &offer, "late").unwrap();
        assert_eq!(admin.handle(&offer.topic, &serde_json::to_string(&req).unwrap(), PAIR_WINDOW), None);
        assert!(decode_code("not a code!").is_err());
    }
}
