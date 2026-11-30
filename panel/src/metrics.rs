//! The Prometheus metrics: the tokens that let a scraper read them on the
//! panel's port, and the text format the server's figures are written in.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};

use crate::files;
use crate::occtl::{Period, Session, Status};
use crate::secret;

/// A token as the file keeps it: the digest of the token, never the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub id: u64,
    /// What the owner named it for, such as the scraper that presents it.
    pub name: String,
    /// The SHA-256 digest of the token, in lower-case hex.
    digest: String,
    /// The owner who made it, and when, in Unix seconds.
    pub by: String,
    pub created: u64,
}

/// The tokens, kept in a file, and when each was last presented since the
/// helper started, which stays in memory so that a scrape writes nothing.
#[derive(Debug)]
pub struct Tokens {
    path: PathBuf,
    saved: Vec<Token>,
    used: BTreeMap<u64, u64>,
}

impl Tokens {
    /// Reads the file at `path`; a missing file means no token.
    pub fn open(path: &Path) -> Result<Tokens, String> {
        let saved: Vec<Token> = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Tokens {
            path: path.to_owned(),
            saved,
            used: BTreeMap::new(),
        })
    }

    pub fn list(&self) -> &[Token] {
        &self.saved
    }

    /// When the token `id` was last presented since the helper started.
    pub fn last_used(&self, id: u64) -> Option<u64> {
        self.used.get(&id).copied()
    }

    /// Makes a token named `name` for `by` at `now` and saves the tokens;
    /// the token as the file keeps it, and the token itself, which is shown
    /// this once.
    pub fn add(&mut self, name: &str, by: &str, now: u64) -> Result<(Token, String), String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("give the token a name, such as the scraper that presents it".to_owned());
        }
        if name.chars().any(char::is_control) {
            return Err("a token's name is one line of text".to_owned());
        }
        if self.saved.iter().any(|token| token.name == name) {
            return Err(format!("a token named {name} is there already"));
        }
        let token = secret::token()?;
        let id = self
            .saved
            .iter()
            .map(|token| token.id)
            .max()
            .map_or(1, |last| last + 1);
        let kept = Token {
            id,
            name: name.to_owned(),
            digest: HEXLOWER.encode(&secret::digest(&token)),
            by: by.to_owned(),
            created: now,
        };
        self.saved.push(kept.clone());
        self.save()?;
        Ok((kept, token))
    }

    /// Removes the token `id` and saves the tokens; the token, if there was
    /// one.
    pub fn remove(&mut self, id: u64) -> Result<Option<Token>, String> {
        let Some(index) = self.saved.iter().position(|token| token.id == id) else {
            return Ok(None);
        };
        let removed = self.saved.remove(index);
        self.used.remove(&id);
        self.save()?;
        Ok(Some(removed))
    }

    /// The id of the token `presented` is, noting that it was presented at
    /// `now`; none when it is no token. Every digest is compared in full, in
    /// time that does not depend on where the digests differ.
    pub fn check(&mut self, presented: &str, now: u64) -> Option<u64> {
        let digest = HEXLOWER.encode(&secret::digest(presented));
        let mut found = None;
        for token in &self.saved {
            if secret::equal(token.digest.as_bytes(), digest.as_bytes()) {
                found = Some(token.id);
            }
        }
        if let Some(id) = found {
            self.used.insert(id, now);
        }
        found
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.saved)
            .map_err(|error| format!("the metrics tokens could not be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

/// What the metrics are made of, read at one moment.
pub struct Figures<'a> {
    pub status: &'a Status,
    /// The current statistics period; none while the server is offline.
    pub period: Option<&'a Period>,
    pub sessions: &'a [Session],
    /// Whether each user's sessions and bytes are written too, by user name.
    pub per_user: bool,
    /// The addresses and networks the panel's firewall blocklist drops.
    pub blocked: u64,
    /// Packets and bytes the country rules dropped since the helper started;
    /// none while the rules are off and have dropped nothing.
    pub country_drops: Option<(u64, u64)>,
}

/// The figures in Prometheus's text format, version 0.0.4.
pub fn render(figures: &Figures) -> String {
    let mut text = Text::default();
    let up_help = "Whether occtl reached the VPN server: 1 when it did.";
    match figures.status {
        Status::Offline => text.one("ocserv_up", GAUGE, up_help, 0),
        Status::Online {
            up_since,
            active_sessions,
            total_sessions,
            auth_failures,
            banned_addresses,
        } => {
            text.one("ocserv_up", GAUGE, up_help, 1);
            text.one(
                "ocserv_start_time_seconds",
                GAUGE,
                "When the VPN server started, in Unix seconds.",
                *up_since,
            );
            text.one(
                "ocserv_sessions",
                GAUGE,
                "Sessions connected now.",
                *active_sessions,
            );
            text.one(
                "ocserv_sessions_closed_total",
                COUNTER,
                "Sessions closed since the VPN server started.",
                *total_sessions,
            );
            text.one(
                "ocserv_authentication_failures_total",
                COUNTER,
                "Failed VPN sign-ins since the VPN server started.",
                *auth_failures,
            );
            text.one(
                "ocserv_banned_addresses",
                GAUGE,
                "Addresses the VPN server bans now.",
                *banned_addresses,
            );
            let received = figures
                .sessions
                .iter()
                .filter_map(|session| session.received);
            let sent = figures.sessions.iter().filter_map(|session| session.sent);
            text.one(
                "ocserv_sessions_received_bytes",
                GAUGE,
                "Bytes the sessions connected now sent the server through their tunnels.",
                received.fold(0, u64::saturating_add),
            );
            text.one(
                "ocserv_sessions_sent_bytes",
                GAUGE,
                "Bytes the server sent the sessions connected now through their tunnels.",
                sent.fold(0, u64::saturating_add),
            );
        }
    }
    if let Some(period) = figures.period {
        period_figures(&mut text, period);
    }
    text.one(
        "ocpanel_blocked_networks",
        GAUGE,
        "Addresses and networks the panel's firewall blocklist drops.",
        figures.blocked,
    );
    if let Some((packets, bytes)) = figures.country_drops {
        text.one(
            "ocpanel_country_dropped_packets_total",
            COUNTER,
            "Packets the country rules dropped since the panel's helper started.",
            packets,
        );
        text.one(
            "ocpanel_country_dropped_bytes_total",
            COUNTER,
            "Bytes the country rules dropped since the panel's helper started.",
            bytes,
        );
    }
    if figures.per_user && matches!(figures.status, Status::Online { .. }) {
        user_figures(&mut text, figures.sessions);
    }
    text.0
}

/// The current statistics period's figures, which ocserv zeroes at every
/// stats-reset-time.
fn period_figures(text: &mut Text, period: &Period) {
    if let Some(since) = period.since {
        text.one(
            "ocserv_period_start_time_seconds",
            GAUGE,
            "When the current statistics period began, in Unix seconds.",
            since,
        );
    }
    let counts = [
        (
            "ocserv_period_sessions_closed",
            "Sessions closed in the current statistics period.",
            period.sessions,
        ),
        (
            "ocserv_period_sessions_timed_out",
            "Sessions closed in the current statistics period because they lasted too long.",
            period.timed_out,
        ),
        (
            "ocserv_period_sessions_idle_timed_out",
            "Sessions closed in the current statistics period because they sat idle.",
            period.idle_timed_out,
        ),
        (
            "ocserv_period_sessions_errored",
            "Sessions closed in the current statistics period by an error.",
            period.errored,
        ),
        (
            "ocserv_period_authentication_failures",
            "Failed VPN sign-ins in the current statistics period.",
            period.auth_failures,
        ),
        (
            "ocserv_period_authentication_average_seconds",
            "How long a sign-in took on average in the current statistics period.",
            period.auth_average,
        ),
        (
            "ocserv_period_authentication_longest_seconds",
            "The longest a sign-in took in the current statistics period.",
            period.auth_longest,
        ),
        (
            "ocserv_period_session_average_seconds",
            "How long a session lasted on average in the current statistics period, in whole minutes.",
            period.session_average,
        ),
        (
            "ocserv_period_session_longest_seconds",
            "The longest a session lasted in the current statistics period, in whole minutes.",
            period.session_longest,
        ),
    ];
    for (name, help, value) in counts {
        text.one(name, GAUGE, help, value);
    }
    if let Some(smallest) = period.mtu_smallest {
        text.one(
            "ocserv_period_mtu_smallest_bytes",
            GAUGE,
            "The smallest MTU a session settled on in the current statistics period.",
            smallest,
        );
    }
    if let Some(largest) = period.mtu_largest {
        text.one(
            "ocserv_period_mtu_largest_bytes",
            GAUGE,
            "The largest MTU a session settled on in the current statistics period.",
            largest,
        );
    }
    text.one(
        "ocserv_period_received_bytes",
        GAUGE,
        "Bytes the server received in the current statistics period, counted in thousands.",
        period.received,
    );
    text.one(
        "ocserv_period_sent_bytes",
        GAUGE,
        "Bytes the server sent in the current statistics period, counted in thousands.",
        period.sent,
    );
}

/// Each connected user's sessions and bytes, by user name.
fn user_figures(text: &mut Text, sessions: &[Session]) {
    let mut users: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
    for session in sessions {
        let entry = users.entry(session.user.as_str()).or_default();
        entry.0 = entry.0.saturating_add(1);
        if let Some(bytes) = session.received {
            entry.1 = entry.1.saturating_add(bytes);
        }
        if let Some(bytes) = session.sent {
            entry.2 = entry.2.saturating_add(bytes);
        }
    }
    let series = |pick: fn(&(u64, u64, u64)) -> u64| -> Vec<(&str, u64)> {
        users
            .iter()
            .map(|(user, figures)| (*user, pick(figures)))
            .collect()
    };
    text.labeled(
        "ocserv_user_sessions",
        "Sessions each user has connected now.",
        "user",
        &series(|figures| figures.0),
    );
    text.labeled(
        "ocserv_user_received_bytes",
        "Bytes each user's sessions connected now sent the server.",
        "user",
        &series(|figures| figures.1),
    );
    text.labeled(
        "ocserv_user_sent_bytes",
        "Bytes the server sent each user's sessions connected now.",
        "user",
        &series(|figures| figures.2),
    );
}

const GAUGE: &str = "gauge";
const COUNTER: &str = "counter";

/// Metric families in the text format, each after its help and type lines.
#[derive(Default)]
struct Text(String);

impl Text {
    fn head(&mut self, name: &str, kind: &str, help: &str) {
        self.0
            .push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
    }

    /// A family of one series without labels.
    fn one(&mut self, name: &str, kind: &str, help: &str, value: u64) {
        self.head(name, kind, help);
        self.0.push_str(&format!("{name} {value}\n"));
    }

    /// A family of gauges that differ by the one label `label`; nothing
    /// when there is no series.
    fn labeled(&mut self, name: &str, help: &str, label: &str, series: &[(&str, u64)]) {
        if series.is_empty() {
            return;
        }
        self.head(name, GAUGE, help);
        for (value, figure) in series {
            self.0.push_str(&format!(
                "{name}{{{label}=\"{}\"}} {figure}\n",
                escaped(value)
            ));
        }
    }
}

/// A label value as the text format writes it between double quotes.
fn escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::occtl::{Control, Fake};
    use crate::testdir::TestDir;

    #[test]
    fn a_token_is_shown_once_and_kept_as_its_digest() {
        let dir = TestDir::new();
        let path = dir.path().join("metrics-tokens.json");
        let mut tokens = Tokens::open(&path).unwrap();
        assert!(tokens.list().is_empty());
        let (kept, token) = tokens.add("  Prometheus  ", "admin", 100).unwrap();
        let id = kept.id;
        assert_eq!(
            (id, kept.name.as_str(), kept.by.as_str(), kept.created),
            (1, "Prometheus", "admin", 100)
        );
        assert_eq!(token.len(), 43);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&token), "{text}");
        assert!(
            text.contains(&HEXLOWER.encode(&secret::digest(&token))),
            "{text}"
        );
        assert_eq!(tokens.list()[0].name, "Prometheus");

        let mut again = Tokens::open(&path).unwrap();
        assert_eq!(again.last_used(id), None);
        assert_eq!(again.check(&token, 200), Some(id));
        assert_eq!(again.last_used(id), Some(200));
        assert_eq!(again.check("not the token", 300), None);
        assert_eq!(again.check("", 300), None);
        assert_eq!(again.last_used(id), Some(200));
    }

    #[test]
    fn a_token_needs_a_name_of_its_own() {
        let dir = TestDir::new();
        let mut tokens = Tokens::open(&dir.path().join("metrics-tokens.json")).unwrap();
        assert!(tokens.add(" ", "admin", 1).is_err());
        assert!(tokens.add("two\nlines", "admin", 1).is_err());
        tokens.add("Prometheus", "admin", 1).unwrap();
        let error = tokens.add("Prometheus", "admin", 2).unwrap_err();
        assert_eq!(error, "a token named Prometheus is there already");
        let (second, _token) = tokens.add("Grafana Agent", "admin", 2).unwrap();
        assert_eq!(second.id, 2);
    }

    #[test]
    fn a_revoked_token_is_no_token() {
        let dir = TestDir::new();
        let path = dir.path().join("metrics-tokens.json");
        let mut tokens = Tokens::open(&path).unwrap();
        let (kept, token) = tokens.add("Prometheus", "admin", 1).unwrap();
        let id = kept.id;
        assert_eq!(tokens.check(&token, 2), Some(id));
        let removed = tokens.remove(id).unwrap().unwrap();
        assert_eq!(removed.name, "Prometheus");
        assert_eq!(tokens.check(&token, 3), None);
        assert_eq!(tokens.last_used(id), None);
        assert!(tokens.remove(id).unwrap().is_none());
        assert!(Tokens::open(&path).unwrap().list().is_empty());
    }

    #[test]
    fn a_damaged_file_is_an_error() {
        let dir = TestDir::new();
        let path = dir.path().join("metrics-tokens.json");
        fs::write(&path, "[{").unwrap();
        assert!(Tokens::open(&path).is_err());
    }

    fn sample() -> (Status, Option<Period>, Vec<Session>) {
        let mut fake = Fake::sample(1_795_600_000);
        (
            fake.status().unwrap(),
            fake.period().unwrap(),
            fake.sessions().unwrap(),
        )
    }

    #[test]
    fn the_server_wide_figures() {
        let (status, period, sessions) = sample();
        let text = render(&Figures {
            status: &status,
            period: period.as_ref(),
            sessions: &sessions,
            per_user: false,
            blocked: 3,
            country_drops: Some((40, 2400)),
        });
        for line in [
            "# HELP ocserv_up Whether occtl reached the VPN server: 1 when it did.",
            "# TYPE ocserv_up gauge",
            "ocserv_up 1",
            "ocserv_start_time_seconds 1795600000",
            "ocserv_sessions 2",
            "# TYPE ocserv_sessions_closed_total counter",
            "ocserv_sessions_closed_total 12",
            "ocserv_authentication_failures_total 1",
            "ocserv_banned_addresses 2",
            "ocserv_sessions_received_bytes 51331891",
            "ocserv_sessions_sent_bytes 930225014",
            "ocserv_period_start_time_seconds 1795600000",
            "ocserv_period_sessions_closed 12",
            "ocserv_period_sessions_timed_out 2",
            "ocserv_period_sessions_idle_timed_out 3",
            "ocserv_period_sessions_errored 0",
            "ocserv_period_authentication_failures 1",
            "ocserv_period_authentication_average_seconds 4",
            "ocserv_period_authentication_longest_seconds 19",
            "ocserv_period_session_average_seconds 2700",
            "ocserv_period_session_longest_seconds 14400",
            "ocserv_period_mtu_smallest_bytes 1280",
            "ocserv_period_mtu_largest_bytes 1434",
            "ocserv_period_received_bytes 820114000",
            "ocserv_period_sent_bytes 9411027000",
            "ocpanel_blocked_networks 3",
            "# TYPE ocpanel_country_dropped_packets_total counter",
            "ocpanel_country_dropped_packets_total 40",
            "ocpanel_country_dropped_bytes_total 2400",
        ] {
            assert!(
                text.lines().any(|written| written == line),
                "{line}\n{text}"
            );
        }
        assert!(!text.contains("ocserv_user_"), "{text}");
        assert!(text.ends_with('\n'));
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let (name, value) = line.rsplit_once(' ').unwrap();
            assert!(value.parse::<u64>().is_ok(), "{line}");
            let family = name.split('{').next().unwrap();
            assert!(text.contains(&format!("# TYPE {family} ")), "{line}");
        }
    }

    #[test]
    fn each_users_figures_when_requested() {
        let (status, period, mut sessions) = sample();
        let mut second = sessions[0].clone();
        second.id = 300;
        second.received = Some(1);
        second.sent = None;
        sessions.push(second);
        sessions[1].user = "sam \"the\" \\admin\\\n".to_owned();
        let text = render(&Figures {
            status: &status,
            period: period.as_ref(),
            sessions: &sessions,
            per_user: true,
            blocked: 0,
            country_drops: None,
        });
        for line in [
            "# TYPE ocserv_user_sessions gauge",
            "ocserv_user_sessions{user=\"alex\"} 2",
            "ocserv_user_received_bytes{user=\"alex\"} 48211338",
            "ocserv_user_sent_bytes{user=\"alex\"} 912004113",
            "ocserv_user_sessions{user=\"sam \\\"the\\\" \\\\admin\\\\\\n\"} 1",
        ] {
            assert!(
                text.lines().any(|written| written == line),
                "{line}\n{text}"
            );
        }
        assert!(!text.contains("ocpanel_country_dropped"), "{text}");
    }

    #[test]
    fn an_offline_server_has_only_the_panels_figures() {
        let text = render(&Figures {
            status: &Status::Offline,
            period: None,
            sessions: &[],
            per_user: true,
            blocked: 1,
            country_drops: None,
        });
        assert_eq!(
            text,
            "# HELP ocserv_up Whether occtl reached the VPN server: 1 when it did.\n\
             # TYPE ocserv_up gauge\n\
             ocserv_up 0\n\
             # HELP ocpanel_blocked_networks Addresses and networks the panel's firewall \
             blocklist drops.\n\
             # TYPE ocpanel_blocked_networks gauge\n\
             ocpanel_blocked_networks 1\n"
        );
    }
}
