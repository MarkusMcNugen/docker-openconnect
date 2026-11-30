//! Data allowances and last days for VPN users: the server-wide rules on
//! the Settings page's Quotas tab, and each user's and group's allowance
//! and last day, which the panel keeps in /config/panel/quotas.json.
//!
//! A user's own allowance overrides their groups'; without one, every one
//! of their groups' allowances applies, each on its own, and the first one
//! reached cuts them off. A user's own last day overrides their groups' too;
//! without one, the earliest of their groups' applies. A GB is 10^9 bytes,
//! as data plans count them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tz::TimeZone;

use crate::occtl::Session;
use crate::protocol::LimitForm;
use crate::{clock, files};

/// The file in the panel's data directory that stores every allowance and
/// last day.
pub const FILE: &str = "quotas.json";

/// The file in the panel's data directory that stores what each VPN user
/// has used.
pub const USAGE_FILE: &str = "usage.json";

/// The file in the helper's runtime directory that names each VPN user an
/// allowance or a last day refuses, with why.
pub const REFUSED_FILE: &str = "quota-refused.json";

/// The file in the helper's runtime directory that stores this server's last
/// count of each of its VPN sessions' counters.
pub const COUNTED_FILE: &str = "quota-counted.json";

/// Bytes in a tenth of a GB, the step allowances are set in.
pub const TENTH_GB: u64 = 100_000_000;

/// Seconds between ocserv's reports of each session's byte counters while
/// any allowance is set, which is also as often as the usage file is
/// written.
pub const REPORT_SECONDS: u64 = 60;

/// The hours a rolling day sums, and the days a rolling month sums.
const ROLLING_HOURS: u64 = 24;
const ROLLING_DAYS: u64 = 30;

/// The days of usage kept: the longest calendar month.
const KEPT_DAYS: u64 = 31;

/// The time zone file the C library reads when TZ is unset.
const LOCALTIME: &str = "/etc/localtime";

/// How the key of an alert about a passed last day begins.
const EXPIRED: &str = "expired ";

/// QUOTA_WARN_PERCENT's default, lowest and highest value.
pub const WARN_PERCENT: (u8, u8, u8) = (80, 50, 99);

/// How periods run: QUOTA_PERIODS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Periods {
    /// Calendar days and months in the server's time zone.
    Calendar,
    /// The last 24 hours and the last 30 days.
    Rolling,
}

/// Which way traffic counts against an allowance, from the user's side:
/// QUOTA_COUNTS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counts {
    Both,
    /// What the server sends to the user.
    Download,
    /// What the user sends to the server.
    Upload,
}

/// The server-wide quota rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    pub periods: Periods,
    pub counts: Counts,
    /// QUOTA_WARN_PERCENT: the share of an allowance whose passing alerts,
    /// once a period.
    pub warn_percent: u8,
}

impl Rules {
    /// The rules the settings `get` reads give, each setting's default
    /// where it names none.
    pub fn read(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<Rules, String> {
        let periods = match setting(get, "QUOTA_PERIODS")?.as_deref() {
            None | Some("calendar") => Periods::Calendar,
            Some("rolling") => Periods::Rolling,
            Some(other) => {
                return Err(format!(
                    "QUOTA_PERIODS: '{other}' is not calendar or rolling"
                ));
            }
        };
        let counts = match setting(get, "QUOTA_COUNTS")?.as_deref() {
            None | Some("both") => Counts::Both,
            Some("download") => Counts::Download,
            Some("upload") => Counts::Upload,
            Some(other) => {
                return Err(format!(
                    "QUOTA_COUNTS: '{other}' is not both, download or upload"
                ));
            }
        };
        let (default, low, high) = WARN_PERCENT;
        let warn_percent = match setting(get, "QUOTA_WARN_PERCENT")? {
            None => default,
            Some(text) => {
                let value: u8 = text.parse().map_err(|error| {
                    format!("QUOTA_WARN_PERCENT: '{text}' is not a whole number: {error}")
                })?;
                if !(low..=high).contains(&value) {
                    return Err(format!(
                        "QUOTA_WARN_PERCENT: {value} is not from {low} to {high}"
                    ));
                }
                value
            }
        };
        Ok(Rules {
            periods,
            counts,
            warn_percent,
        })
    }
}

/// A setting's value with its spaces trimmed, none when it is empty.
fn setting(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
    name: &str,
) -> Result<Option<String>, String> {
    Ok(get(name)?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty()))
}

/// How long an allowance lasts before it starts over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Per {
    Day,
    Month,
}

impl Per {
    /// The period as the form's select sends it: "day" or "month".
    pub fn word(self) -> &'static str {
        match self {
            Per::Day => "day",
            Per::Month => "month",
        }
    }
}

/// So much data a day or a month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowance {
    /// Tenths of a GB, from 1.
    pub tenths: u32,
    pub per: Per,
}

impl Allowance {
    /// The allowance in bytes.
    pub fn bytes(self) -> u64 {
        u64::from(self.tenths) * TENTH_GB
    }

    /// The allowance in GB, as typed: 50 or 2.5.
    pub fn gb_text(self) -> String {
        tenths_text(u64::from(self.tenths))
    }

    /// The allowance in words: "50 GB a month" or "2.5 GB a day".
    pub fn words(self) -> String {
        format!("{} GB a {}", self.gb_text(), self.per.word())
    }
}

/// Tenths of a GB in words a field shows: 50 or 2.5.
pub fn tenths_text(tenths: u64) -> String {
    match tenths % 10 {
        0 => (tenths / 10).to_string(),
        rest => format!("{}.{rest}", tenths / 10),
    }
}

/// Reads an allowance typed in GB, with at most one decimal, from 0.1:
/// "50", "2.5" or "0.1".
pub fn parse_gb(text: &str) -> Result<u32, String> {
    let text = text.trim();
    let (whole, tenth) = match text.split_once('.') {
        Some((whole, tenth)) => (whole, tenth),
        None => (text, "0"),
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(whole) || !digits(tenth) || tenth.len() != 1 {
        return Err(format!(
            "'{text}' is not an amount of GB with at most one decimal, such as 50 or 2.5"
        ));
    }
    let whole: u32 = whole
        .parse()
        .map_err(|error| format!("'{text}' GB is too large for an allowance: {error}"))?;
    let tenths = whole
        .checked_mul(10)
        .and_then(|tens| tens.checked_add(u32::from(tenth.as_bytes()[0] - b'0')))
        .ok_or_else(|| format!("'{text}' GB is too large for an allowance"))?;
    if tenths == 0 {
        return Err("an allowance is at least 0.1 GB".to_owned());
    }
    Ok(tenths)
}

/// What one user or group is allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance: Option<Allowance>,
    /// The last day the account may sign in, as YYYY-MM-DD in the server's
    /// time zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_day: Option<String>,
}

impl Limit {
    fn is_empty(&self) -> bool {
        self.allowance.is_none() && self.last_day.is_none()
    }

    /// Reads the limit a settings form sends; an empty allowance or last
    /// day leaves that one unset.
    pub fn from_form(form: &LimitForm) -> Result<Limit, String> {
        let per = match form.per.trim() {
            "day" => Per::Day,
            "month" => Per::Month,
            other => {
                return Err(format!(
                    "an allowance is per day or per month, not '{other}'"
                ));
            }
        };
        let allowance = match form.allowance.trim() {
            "" => None,
            text => Some(Allowance {
                tenths: parse_gb(text)?,
                per,
            }),
        };
        let last_day = match form.last_day.trim() {
            "" => None,
            text => {
                clock::date_start(text)?;
                Some(text.to_owned())
            }
        };
        Ok(Limit {
            allowance,
            last_day,
        })
    }

    /// The limit as a settings form shows it, per month while no allowance
    /// is set.
    pub fn form(&self) -> LimitForm {
        let (allowance, per) = match self.allowance {
            Some(allowance) => (allowance.gb_text(), allowance.per),
            None => (String::new(), Per::Month),
        };
        LimitForm {
            allowance,
            per: per.word().to_owned(),
            last_day: match &self.last_day {
                Some(day) => day.clone(),
                None => String::new(),
            },
        }
    }

    /// The limit in words, for the audit log.
    pub fn describe(&self) -> String {
        let allowance = match self.allowance {
            Some(allowance) => allowance.words(),
            None => "no allowance".to_owned(),
        };
        match &self.last_day {
            Some(day) => format!("{allowance}, last day {day}"),
            None => format!("{allowance}, no last day"),
        }
    }
}

/// Where an allowance or a last day that applies to a user comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The user's own settings.
    Own,
    /// The group of this name.
    Group(String),
}

impl Source {
    /// Where the allowance or last day comes from, in words.
    pub fn words(&self) -> String {
        match self {
            Source::Own => "their own settings".to_owned(),
            Source::Group(name) => format!("the group {name}"),
        }
    }
}

/// One allowance that applies to a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applies {
    pub allowance: Allowance,
    pub from: Source,
}

/// Every allowance and last day the panel keeps, by user and by group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quotas {
    #[serde(default)]
    pub users: BTreeMap<String, Limit>,
    #[serde(default)]
    pub groups: BTreeMap<String, Limit>,
}

/// What the JSON file at `path` contains; the default when there is no file.
fn read_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Writes `value` to `path` as JSON, readable by root alone.
fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let json =
        serde_json::to_vec_pretty(value).map_err(|error| format!("{}: {error}", path.display()))?;
    files::write_private(path, &json)
}

impl Quotas {
    /// The quotas kept at `path`; none yet when the file does not exist.
    pub fn read(path: &Path) -> Result<Quotas, String> {
        read_json(path)
    }

    /// Writes these quotas to `path`, readable by root alone.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        write_json(path, self)
    }

    /// Sets the user's or group's limit, forgetting it once it is empty.
    pub fn set(map: &mut BTreeMap<String, Limit>, name: &str, limit: Limit) {
        if limit.is_empty() {
            map.remove(name);
        } else {
            map.insert(name.to_owned(), limit);
        }
    }

    /// Whether any user or group has an allowance, which is when traffic is
    /// counted and ocserv reports it every REPORT_SECONDS.
    pub fn any_allowance(&self) -> bool {
        self.users
            .values()
            .chain(self.groups.values())
            .any(|limit| limit.allowance.is_some())
    }

    /// Whether any user or group has an allowance or a last day.
    pub fn any_limit(&self) -> bool {
        self.users
            .values()
            .chain(self.groups.values())
            .any(|limit| !limit.is_empty())
    }

    /// The allowances that apply to `user`, a member of `groups`: their
    /// own, or else every one their groups set, in the groups' order.
    pub fn allowances(&self, user: &str, groups: &[String]) -> Vec<Applies> {
        if let Some(allowance) = self.users.get(user).and_then(|limit| limit.allowance) {
            return vec![Applies {
                allowance,
                from: Source::Own,
            }];
        }
        groups
            .iter()
            .filter_map(|group| {
                let allowance = self.groups.get(group)?.allowance?;
                Some(Applies {
                    allowance,
                    from: Source::Group(group.clone()),
                })
            })
            .collect()
    }

    /// The last day that applies to `user`, a member of `groups`: their
    /// own, or else the earliest their groups set.
    pub fn last_day(&self, user: &str, groups: &[String]) -> Option<(String, Source)> {
        if let Some(day) = self
            .users
            .get(user)
            .and_then(|limit| limit.last_day.clone())
        {
            return Some((day, Source::Own));
        }
        groups
            .iter()
            .filter_map(|group| {
                let day = self.groups.get(group)?.last_day.clone()?;
                Some((day, Source::Group(group.clone())))
            })
            .min_by(|(a, _), (b, _)| a.cmp(b))
    }
}

/// The server's time zone: the one TZ names, as a zone such as
/// America/New_York or a POSIX TZ string, else /etc/localtime's, else UTC.
pub fn server_zone(tz: Option<&str>) -> Result<TimeZone, String> {
    match tz.map(str::trim) {
        Some(name) if !name.is_empty() => TimeZone::from_posix_tz(name)
            .map_err(|error| format!("TZ: '{name}' names no time zone: {error}")),
        Some(_) | None => match fs::read(LOCALTIME) {
            Ok(bytes) => {
                TimeZone::from_tz_data(&bytes).map_err(|error| format!("{LOCALTIME}: {error}"))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(TimeZone::utc()),
            Err(error) => Err(format!("{LOCALTIME}: {error}")),
        },
    }
}

/// A moment as the periods count it: its hour since the Unix epoch, and its
/// day since the epoch in the server's time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct When {
    pub hour: u64,
    pub day: u64,
}

impl When {
    /// The moment `now`, in Unix seconds, in `zone`.
    pub fn at(zone: &TimeZone, now: u64) -> Result<When, String> {
        let seconds =
            i64::try_from(now).map_err(|error| format!("{now} is too far on: {error}"))?;
        let offset = zone
            .find_local_time_type(seconds)
            .map_err(|error| format!("the time zone has no offset for {now}: {error}"))?
            .ut_offset();
        let local = now
            .checked_add_signed(i64::from(offset))
            .ok_or_else(|| format!("{now} with an offset of {offset} s is out of range"))?;
        Ok(When {
            hour: now / 3600,
            day: local / 86_400,
        })
    }

    /// The local date, written YYYY-MM-DD.
    pub fn date(self) -> String {
        let (year, month, day) = clock::civil_from_days(self.day);
        format!("{year:04}-{month:02}-{day:02}")
    }

    /// The local month, written YYYY-MM.
    pub fn month(self) -> String {
        let (year, month, _day) = clock::civil_from_days(self.day);
        format!("{year:04}-{month:02}")
    }

    /// The day the local month began.
    fn month_start(self) -> u64 {
        let (_year, _month, day) = clock::civil_from_days(self.day);
        self.day - (day - 1)
    }
}

/// Bytes a user moved: down, what the server sent them, and up, what they
/// sent the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bytes {
    pub down: u64,
    pub up: u64,
}

impl Bytes {
    fn plus(self, other: Bytes) -> Bytes {
        Bytes {
            down: self.down.saturating_add(other.down),
            up: self.up.saturating_add(other.up),
        }
    }

    /// What these counters have counted beyond `before`. A counter below its
    /// value in `before` began again at zero, so all it has counted is new.
    fn since(self, before: Bytes) -> Bytes {
        let beyond = |counter: u64, base: u64| match counter.checked_sub(base) {
            Some(beyond) => beyond,
            None => counter,
        };
        Bytes {
            down: beyond(self.down, before.down),
            up: beyond(self.up, before.up),
        }
    }

    /// The bytes that count against an allowance, as QUOTA_COUNTS says.
    pub fn counted(self, counts: Counts) -> u64 {
        match counts {
            Counts::Both => self.down.saturating_add(self.up),
            Counts::Download => self.down,
            Counts::Upload => self.up,
        }
    }
}

/// The sum of `buckets`.
fn total<'a>(buckets: impl Iterator<Item = (&'a u64, &'a Bytes)>) -> Bytes {
    buckets.fold(Bytes::default(), |all, (_, bytes)| all.plus(*bytes))
}

/// What one user moved: by the hour over the last day, and by the day in
/// the server's time zone over the last month.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Used {
    /// By hour since the Unix epoch.
    #[serde(default)]
    pub hours: BTreeMap<u64, Bytes>,
    /// By day since the Unix epoch in the server's time zone.
    #[serde(default)]
    pub days: BTreeMap<u64, Bytes>,
}

impl Used {
    /// Adds `bytes` moved at `when`.
    pub fn add(&mut self, when: When, bytes: Bytes) {
        let hour = self.hours.entry(when.hour).or_default();
        *hour = hour.plus(bytes);
        let day = self.days.entry(when.day).or_default();
        *day = day.plus(bytes);
        self.forget_before(when);
    }

    /// Forgets the hours and days that no period counts at `when`.
    fn forget_before(&mut self, when: When) {
        let first_hour = when.hour.saturating_sub(ROLLING_HOURS - 1);
        self.hours.retain(|hour, _| *hour >= first_hour);
        let first_day = when.day.saturating_sub(KEPT_DAYS - 1);
        self.days.retain(|day, _| *day >= first_day);
    }

    /// What the user moved in the period `per` and `periods` name that
    /// `when` falls in.
    pub fn in_period(&self, per: Per, periods: Periods, when: When) -> Bytes {
        match (periods, per) {
            (Periods::Calendar, Per::Day) => total(self.days.range(when.day..=when.day)),
            (Periods::Calendar, Per::Month) => {
                total(self.days.range(when.month_start()..=when.day))
            }
            (Periods::Rolling, Per::Day) => {
                let first = when.hour.saturating_sub(ROLLING_HOURS - 1);
                total(self.hours.range(first..=when.hour))
            }
            (Periods::Rolling, Per::Month) => {
                let first = when.day.saturating_sub(ROLLING_DAYS - 1);
                total(self.days.range(first..=when.day))
            }
        }
    }
}

/// A session's counters as last counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub user: String,
    /// When the session connected, which tells it from a later session
    /// that ocserv gives the same ID.
    pub connected_at: u64,
    pub counted: Bytes,
    /// Whether its disconnect event has been counted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ended: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// This server's last count of each of its VPN sessions' counters, in the
/// ocserv run they belong to. It is the server's own, while the usage
/// counted from it is, in a cluster, every server's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counted {
    /// When the ocserv run the sessions below belong to started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_since: Option<u64>,
    /// The sessions counted, by their ID.
    #[serde(default)]
    pub sessions: BTreeMap<u64, Seen>,
}

impl Counted {
    /// The counts kept at `path`; none yet when the file does not exist.
    pub fn read(path: &Path) -> Result<Counted, String> {
        read_json(path)
    }

    /// Writes these counts to `path`, readable by root alone.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        write_json(path, self)
    }

    /// What each of `sessions` moved beyond its last count, by user, in the
    /// ocserv run that started at `up_since`, leaving out a user whose
    /// sessions moved nothing. A session missing from the list keeps its
    /// counters for its disconnect event, which counts the rest of it.
    pub fn count(&mut self, up_since: u64, sessions: &[Session]) -> BTreeMap<String, Bytes> {
        if self.up_since != Some(up_since) {
            self.sessions.clear();
            self.up_since = Some(up_since);
        }
        let listed: BTreeSet<u64> = sessions.iter().map(|session| session.id).collect();
        self.sessions
            .retain(|id, seen| !seen.ended || listed.contains(id));
        let mut moved: BTreeMap<String, Bytes> = BTreeMap::new();
        for session in sessions {
            let (Some(received), Some(sent)) = (session.received, session.sent) else {
                continue;
            };
            let counters = Bytes {
                down: sent,
                up: received,
            };
            let before = match self.sessions.get(&session.id) {
                Some(seen)
                    if seen.user == session.user && seen.connected_at == session.connected_at =>
                {
                    if seen.ended {
                        continue;
                    }
                    seen.counted
                }
                Some(_) | None => Bytes::default(),
            };
            self.sessions.insert(
                session.id,
                Seen {
                    user: session.user.clone(),
                    connected_at: session.connected_at,
                    counted: counters,
                    ended: false,
                },
            );
            let new = counters.since(before);
            if new != Bytes::default() {
                let total = moved.entry(session.user.clone()).or_default();
                *total = total.plus(new);
            }
        }
        moved
    }

    /// What the rest of `user`'s session `id` moved, from the final
    /// counters, received and sent, its disconnect event gives; nothing when
    /// its end was counted already or the counters are unknown.
    pub fn count_end(
        &mut self,
        id: Option<u64>,
        user: &str,
        (received, sent): (Option<u64>, Option<u64>),
    ) -> Bytes {
        let (Some(received), Some(sent)) = (received, sent) else {
            return Bytes::default();
        };
        let last = Bytes {
            down: sent,
            up: received,
        };
        let before = match id.and_then(|id| self.sessions.get_mut(&id)) {
            Some(seen) if seen.user == user && seen.ended => return Bytes::default(),
            Some(seen) if seen.user == user => {
                let before = seen.counted;
                seen.counted = last;
                seen.ended = true;
                before
            }
            Some(_) | None => Bytes::default(),
        };
        last.since(before)
    }
}

/// Every user's usage, when each was last reset, and the alerts sent about
/// it. In a cluster the primary keeps it for every server's sessions, and a
/// replica's file is the primary's copy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    #[serde(default)]
    pub users: BTreeMap<String, Used>,
    /// When each user's usage was last reset, in Unix seconds; bytes moved
    /// before it do not count.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resets: BTreeMap<String, u64>,
    /// The alerts sent, each with the day it was sent on.
    #[serde(default)]
    pub alerted: BTreeMap<String, u64>,
}

impl Usage {
    /// The usage kept at `path`; none yet when the file does not exist.
    pub fn read(path: &Path) -> Result<Usage, String> {
        read_json(path)
    }

    /// Writes this usage to `path`, readable by root alone.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        write_json(path, self)
    }

    /// Adds `bytes` that `user`'s sessions moved by `at`, in Unix seconds,
    /// which falls at `when`; whether they counted. Bytes moved before the
    /// user's last reset do not.
    pub fn add(&mut self, user: &str, at: u64, when: When, bytes: Bytes) -> bool {
        if bytes == Bytes::default() || self.resets.get(user).is_some_and(|reset| at < *reset) {
            return false;
        }
        self.users
            .entry(user.to_owned())
            .or_default()
            .add(when, bytes);
        true
    }

    /// Forgets what no period counts at `when`, each user left with nothing,
    /// and the resets older than every day kept.
    pub fn forget_before(&mut self, when: When) {
        for used in self.users.values_mut() {
            used.forget_before(when);
        }
        self.users
            .retain(|_, used| !used.hours.is_empty() || !used.days.is_empty());
        let first_hour = when.hour.saturating_sub(KEPT_DAYS * 24);
        self.resets.retain(|_, at| *at / 3600 >= first_hour);
    }

    /// Zeroes what was counted for `user` at `at`, in Unix seconds, so that
    /// only bytes moved from then on count, and forgets the allowance alerts
    /// sent about them, so the next crossing alerts again.
    pub fn reset(&mut self, user: &str, at: u64) {
        self.users.remove(user);
        self.resets.insert(user.to_owned(), at);
        let (warn, limit) = (format!("warn {user} "), format!("limit {user} "));
        self.alerted
            .retain(|key, _| !key.starts_with(&warn) && !key.starts_with(&limit));
    }

    /// Whether the alert `key` is still to be sent, recording it as sent
    /// on `day`.
    pub fn first_alert(&mut self, key: &str, day: u64) -> bool {
        if self.alerted.contains_key(key) {
            return false;
        }
        self.alerted.insert(key.to_owned(), day);
        true
    }

    /// Forgets the alerts whose period is over: about an allowance, those
    /// sent before the oldest day kept; about a last day, those not in
    /// `expired`, the keys of the last days still passed.
    pub fn forget_alerts(&mut self, when: When, expired: &BTreeSet<String>) {
        let first_day = when.day.saturating_sub(KEPT_DAYS - 1);
        self.alerted
            .retain(|key, day| match key.starts_with(EXPIRED) {
                true => expired.contains(key),
                false => *day >= first_day,
            });
    }
}

/// Where a user stands against one allowance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    pub applies: Applies,
    /// The bytes counted against it in its period.
    pub used: u64,
}

impl Standing {
    pub fn limit(&self) -> u64 {
        self.applies.allowance.bytes()
    }

    /// Whether the user used all of the allowance.
    pub fn reached(&self) -> bool {
        self.used >= self.limit()
    }

    /// Whether the user used `percent` of the allowance or more.
    pub fn passed(&self, percent: u8) -> bool {
        u128::from(self.used) * 100 >= u128::from(self.limit()) * u128::from(percent)
    }

    /// The period of the allowance at `when`, as an alert about it names
    /// it: the local day or month.
    pub fn period(&self, when: When) -> String {
        match self.applies.allowance.per {
            Per::Day => when.date(),
            Per::Month => when.month(),
        }
    }

    /// The key of an alert of `kind` about it for `user` at `when`, which
    /// goes once a period.
    pub fn alert_key(&self, kind: &str, user: &str, when: When) -> String {
        format!(
            "{kind} {user} {} {} {}",
            self.applies.from.words(),
            self.applies.allowance.words(),
            self.period(when)
        )
    }
}

/// The key of the alert about `user`'s last day `day` having passed.
pub fn expired_key(user: &str, day: &str) -> String {
    format!("{EXPIRED}{user} {day}")
}

/// What the allowances and last day make of one user at a moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub standings: Vec<Standing>,
    /// The last day that applies, with where it comes from, when it has
    /// passed.
    pub expired: Option<(String, Source)>,
}

impl Verdict {
    /// Why `user` is refused, if they are: their last day passed, or they
    /// used all of an allowance.
    pub fn refusal(&self, user: &str) -> Option<String> {
        if let Some((day, from)) = &self.expired {
            return Some(format!(
                "{user}'s last day, {day}, from {}, has passed",
                from.words()
            ));
        }
        self.standings
            .iter()
            .find(|standing| standing.reached())
            .map(|standing| {
                format!(
                    "{user} has used all of {}, from {}",
                    standing.applies.allowance.words(),
                    standing.applies.from.words()
                )
            })
    }
}

/// What the allowances and last day in `quotas` make of `user`, a member
/// of `groups`, at `when`, counting `usage` as `rules` say.
pub fn verdict(
    quotas: &Quotas,
    usage: &Usage,
    rules: &Rules,
    user: &str,
    groups: &[String],
    when: When,
) -> Verdict {
    let used = usage.users.get(user);
    let standings = quotas
        .allowances(user, groups)
        .into_iter()
        .map(|applies| {
            let used = match used {
                Some(used) => used
                    .in_period(applies.allowance.per, rules.periods, when)
                    .counted(rules.counts),
                None => 0,
            };
            Standing { applies, used }
        })
        .collect();
    let today = when.date();
    let expired = quotas
        .last_day(user, groups)
        .filter(|(day, _)| *day < today);
    Verdict { standings, expired }
}

/// Bytes in GB to one decimal, rounded down: 16.4.
pub fn gb_text(bytes: u64) -> String {
    tenths_text(bytes / TENTH_GB)
}

/// The period an allowance per `per` counts under `periods`, in words.
pub fn period_words(per: Per, periods: Periods) -> &'static str {
    match (periods, per) {
        (Periods::Calendar, Per::Day) => "today",
        (Periods::Calendar, Per::Month) => "this month",
        (Periods::Rolling, Per::Day) => "the last 24 hours",
        (Periods::Rolling, Per::Month) => "the last 30 days",
    }
}

/// Where the helper keeps the allowances and what it counts against them,
/// and the server's time zone, in which periods begin.
pub struct Place {
    /// The allowances and last days, quotas.json.
    pub limits: PathBuf,
    /// What each user used, usage.json.
    pub usage: PathBuf,
    /// This server's count of each of its sessions, in the runtime
    /// directory.
    pub counted: PathBuf,
    /// The users the session script refuses, in the runtime directory.
    pub refused: PathBuf,
    pub zone: TimeZone,
}

/// What the helper keeps of the allowances between samples.
pub struct Keeper {
    pub place: Place,
    pub usage: Usage,
    pub counted: Counted,
    /// Whether the usage or the counts changed since their files were last
    /// written.
    pub dirty: bool,
    /// When the files were last written, in Unix seconds.
    pub written: u64,
    /// The users the refused list names.
    pub refused: Refused,
}

impl Keeper {
    /// The keeper of the files at `place`, with the usage, the counts and
    /// the refused list as they were left.
    pub fn open(place: Place) -> Result<Keeper, String> {
        Ok(Keeper {
            usage: Usage::read(&place.usage)?,
            counted: Counted::read(&place.counted)?,
            refused: read_refused(&place.refused)?,
            place,
            dirty: false,
            written: 0,
        })
    }
}

/// The users an allowance or a last day refuses, with why.
pub type Refused = BTreeMap<String, String>;

/// The refused users listed at `path`; none when there is no list.
pub fn read_refused(path: &Path) -> Result<Refused, String> {
    read_json(path)
}

/// Lists `refused` at `path`, readable by root alone.
pub fn write_refused(path: &Path, refused: &Refused) -> Result<(), String> {
    write_json(path, refused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn rules(pairs: &[(&str, &str)]) -> Result<Rules, String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        Rules::read(&|name: &str| {
            Ok(owned
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone()))
        })
    }

    #[test]
    fn the_rules_default_to_calendar_periods_both_ways_and_80_percent() {
        assert_eq!(
            rules(&[]).unwrap(),
            Rules {
                periods: Periods::Calendar,
                counts: Counts::Both,
                warn_percent: 80,
            }
        );
        assert_eq!(
            rules(&[
                ("QUOTA_PERIODS", "rolling"),
                ("QUOTA_COUNTS", "download"),
                ("QUOTA_WARN_PERCENT", " 95 "),
            ])
            .unwrap(),
            Rules {
                periods: Periods::Rolling,
                counts: Counts::Download,
                warn_percent: 95,
            }
        );
    }

    #[test]
    fn the_rules_refuse_what_they_do_not_name() {
        for (name, value) in [
            ("QUOTA_PERIODS", "weekly"),
            ("QUOTA_COUNTS", "sideways"),
            ("QUOTA_WARN_PERCENT", "49"),
            ("QUOTA_WARN_PERCENT", "100"),
            ("QUOTA_WARN_PERCENT", "eighty"),
        ] {
            let error = rules(&[(name, value)]).unwrap_err();
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn allowances_are_typed_in_gb_to_one_decimal() {
        assert_eq!(parse_gb("50"), Ok(500));
        assert_eq!(parse_gb(" 2.5 "), Ok(25));
        assert_eq!(parse_gb("0.1"), Ok(1));
        for text in [
            "0",
            "0.0",
            "2.55",
            ".5",
            "5.",
            "-1",
            "1e3",
            "",
            "4294967296",
        ] {
            assert!(parse_gb(text).is_err(), "{text}");
        }
        let allowance = Allowance {
            tenths: 25,
            per: Per::Day,
        };
        assert_eq!(allowance.gb_text(), "2.5");
        assert_eq!(tenths_text(500), "50");
    }

    #[test]
    fn a_users_own_allowance_overrides_else_every_groups_applies() {
        let month = |tenths| Limit {
            allowance: Some(Allowance {
                tenths,
                per: Per::Month,
            }),
            last_day: None,
        };
        let mut quotas = Quotas::default();
        quotas.groups.insert("staff".to_owned(), month(1000));
        quotas.groups.insert(
            "contractors".to_owned(),
            Limit {
                allowance: Some(Allowance {
                    tenths: 50,
                    per: Per::Day,
                }),
                last_day: Some("2026-12-31".to_owned()),
            },
        );
        quotas.groups.insert(
            "interns".to_owned(),
            Limit {
                allowance: None,
                last_day: Some("2026-12-15".to_owned()),
            },
        );
        let groups = [
            "staff".to_owned(),
            "contractors".to_owned(),
            "interns".to_owned(),
        ];
        let applies = quotas.allowances("riley", &groups);
        assert_eq!(applies.len(), 2);
        assert_eq!(applies[0].from, Source::Group("staff".to_owned()));
        assert_eq!(applies[1].allowance.per, Per::Day);
        assert_eq!(
            quotas.last_day("riley", &groups),
            Some(("2026-12-15".to_owned(), Source::Group("interns".to_owned())))
        );
        quotas.users.insert("riley".to_owned(), month(5));
        let own = quotas.allowances("riley", &groups);
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].from, Source::Own);
    }

    #[test]
    fn a_form_is_read_into_a_limit_and_shown_again() {
        let form = |allowance: &str, per: &str, last_day: &str| LimitForm {
            allowance: allowance.to_owned(),
            per: per.to_owned(),
            last_day: last_day.to_owned(),
        };
        let limit = Limit::from_form(&form("2.5", "day", "2027-01-31")).unwrap();
        assert_eq!(
            limit.allowance,
            Some(Allowance {
                tenths: 25,
                per: Per::Day,
            })
        );
        assert_eq!(limit.describe(), "2.5 GB a day, last day 2027-01-31");
        assert_eq!(limit.form(), form("2.5", "day", "2027-01-31"));
        let empty = Limit::from_form(&form(" ", "month", "")).unwrap();
        assert_eq!(empty, Limit::default());
        assert_eq!(empty.form(), form("", "month", ""));
        for wrong in [
            form("50", "week", ""),
            form("0", "month", ""),
            form("", "month", "2027-02-30"),
            form("", "month", "31/01/2027"),
        ] {
            assert!(Limit::from_form(&wrong).is_err(), "{wrong:?}");
        }
        assert_eq!(Source::Own.words(), "their own settings");
        assert_eq!(Source::Group("staff".to_owned()).words(), "the group staff");
    }

    #[test]
    fn quotas_are_kept_in_a_file_and_an_empty_limit_is_forgotten() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        assert_eq!(Quotas::read(&path).unwrap(), Quotas::default());
        let mut quotas = Quotas::default();
        Quotas::set(
            &mut quotas.users,
            "alex",
            Limit {
                allowance: None,
                last_day: Some("2027-01-31".to_owned()),
            },
        );
        quotas.write(&path).unwrap();
        assert_eq!(Quotas::read(&path).unwrap(), quotas);
        Quotas::set(&mut quotas.users, "alex", Limit::default());
        assert!(quotas.users.is_empty());
        assert!(!quotas.any_limit());
    }

    fn zone(text: &str) -> TimeZone {
        server_zone(Some(text)).unwrap()
    }

    /// An evening in the middle of a November, in Unix seconds.
    const NOW: u64 = 1_700_000_000;

    /// The first second of that November.
    const NOVEMBER: u64 = 1_698_796_800;

    const GB: u64 = 1_000_000_000;

    #[test]
    fn a_moment_falls_on_the_local_day_of_the_servers_zone() {
        let next_morning = NOW + 5 * 3600 + 33 * 60;
        let utc = When::at(&zone("UTC0"), next_morning).unwrap();
        assert_eq!(utc.date(), "2023-11-15");
        let behind = When::at(&zone("<-05>5"), next_morning).unwrap();
        assert_eq!(behind.date(), "2023-11-14");
        assert_eq!(behind.month(), "2023-11");
        assert_eq!(behind.hour, utc.hour);
        let error = server_zone(Some("Mars/Base")).unwrap_err();
        assert!(error.contains("Mars/Base"), "{error}");
    }

    #[test]
    fn usage_sums_the_calendar_or_the_rolling_period() {
        let utc = zone("UTC0");
        let at = |seconds| When::at(&utc, seconds).unwrap();
        let gb = |count: u64| Bytes {
            down: count * GB,
            up: 0,
        };
        let mut used = Used::default();
        used.add(at(NOVEMBER - 3600), gb(1));
        used.add(at(NOVEMBER + 3600), gb(2));
        used.add(at(NOVEMBER + 20 * 3600), gb(4));
        let now = at(NOVEMBER + 26 * 3600);
        used.add(now, gb(8));
        let sum = |per, periods| used.in_period(per, periods, now).down / GB;
        assert_eq!(sum(Per::Day, Periods::Calendar), 8);
        assert_eq!(sum(Per::Month, Periods::Calendar), 14);
        assert_eq!(sum(Per::Day, Periods::Rolling), 12);
        assert_eq!(sum(Per::Month, Periods::Rolling), 15);
        used.add(at(NOVEMBER + 40 * 86_400), gb(1));
        assert_eq!((used.hours.len(), used.days.len()), (1, 1));
    }

    fn session(id: u64, connected_at: u64, received: u64, sent: u64) -> Session {
        Session {
            id,
            user: "riley".to_owned(),
            group: None,
            state: "connected".to_owned(),
            remote_ip: None,
            vpn_ipv4: None,
            vpn_ipv6: None,
            user_agent: None,
            hostname: None,
            connected_at,
            received: Some(received),
            sent: Some(sent),
            udp: false,
            method: None,
        }
    }

    fn today(usage: &Usage, user: &str, when: When) -> Bytes {
        usage.users[user].in_period(Per::Day, Periods::Calendar, when)
    }

    #[test]
    fn a_session_counts_once_from_its_counters_and_its_disconnect_event() {
        let riley = |down, up| BTreeMap::from([("riley".to_owned(), Bytes { down, up })]);
        let mut counted = Counted::default();
        assert_eq!(
            counted.count(100, &[session(7, 500, 10, 30)]),
            riley(30, 10)
        );
        assert!(counted.count(100, &[session(7, 500, 10, 30)]).is_empty());
        assert_eq!(counted.count(100, &[session(7, 500, 15, 50)]), riley(20, 5));
        assert_eq!(
            counted.count_end(Some(7), "riley", (Some(20), Some(70))),
            Bytes { down: 20, up: 5 }
        );
        assert_eq!(
            counted.count_end(Some(7), "riley", (Some(20), Some(70))),
            Bytes::default()
        );
        assert!(counted.count(100, &[session(7, 500, 20, 70)]).is_empty());
        assert_eq!(counted.count(100, &[session(7, 900, 1, 2)]), riley(2, 1));
        assert_eq!(counted.count(200, &[session(7, 900, 1, 2)]), riley(2, 1));
        assert_eq!(
            counted.count_end(Some(9), "sam", (Some(5), Some(6))),
            Bytes { down: 6, up: 5 }
        );
    }

    #[test]
    fn bytes_moved_before_a_reset_do_not_count() {
        let now = When::at(&zone("UTC0"), NOW).unwrap();
        let moved = Bytes { down: 70, up: 20 };
        let mut usage = Usage::default();
        assert!(usage.add("riley", NOW - 60, now, moved));
        usage.reset("riley", NOW);
        assert!(!usage.users.contains_key("riley"));
        assert!(!usage.add("riley", NOW - 30, now, moved));
        assert!(!usage.users.contains_key("riley"));
        assert!(usage.add("riley", NOW, now, moved));
        assert_eq!(today(&usage, "riley", now), moved);
        usage.forget_before(When::at(&zone("UTC0"), NOW + 40 * 86_400).unwrap());
        assert!(usage.resets.is_empty());
    }

    #[test]
    fn a_user_is_refused_past_an_allowance_or_their_last_day() {
        let now = When::at(&zone("UTC0"), NOW).unwrap();
        let rules = Rules {
            periods: Periods::Calendar,
            counts: Counts::Both,
            warn_percent: 80,
        };
        let mut quotas = Quotas::default();
        quotas.groups.insert(
            "staff".to_owned(),
            Limit {
                allowance: Some(Allowance {
                    tenths: 10,
                    per: Per::Day,
                }),
                last_day: Some("2023-11-14".to_owned()),
            },
        );
        let groups = ["staff".to_owned()];
        let mut usage = Usage::default();
        let mut add = |down: u64, up: u64| {
            usage
                .users
                .entry("sam".to_owned())
                .or_default()
                .add(now, Bytes { down, up });
        };
        add(600_000_000, 200_000_000);
        let first = verdict(&quotas, &usage, &rules, "sam", &groups, now);
        assert_eq!(first.standings[0].used, 800_000_000);
        assert!(first.standings[0].passed(80));
        assert!(!first.standings[0].passed(81));
        assert_eq!(first.refusal("sam"), None);
        let download = Rules {
            counts: Counts::Download,
            ..rules
        };
        let counted = verdict(&quotas, &usage, &download, "sam", &groups, now);
        assert!(!counted.standings[0].passed(80));
        let mut add = |down: u64, up: u64| {
            usage
                .users
                .entry("sam".to_owned())
                .or_default()
                .add(now, Bytes { down, up });
        };
        add(200_000_000, 0);
        assert_eq!(
            verdict(&quotas, &usage, &rules, "sam", &groups, now)
                .refusal("sam")
                .as_deref(),
            Some("sam has used all of 1 GB a day, from the group staff")
        );
        let tomorrow = When {
            hour: now.hour + 24,
            day: now.day + 1,
        };
        assert_eq!(
            verdict(&quotas, &usage, &rules, "sam", &groups, tomorrow)
                .refusal("sam")
                .as_deref(),
            Some("sam's last day, 2023-11-14, from the group staff, has passed")
        );
    }

    #[test]
    fn an_alert_goes_once_until_its_period_is_over() {
        let now = When::at(&zone("UTC0"), NOW).unwrap();
        let mut usage = Usage::default();
        assert!(usage.first_alert("warn sam", now.day));
        assert!(!usage.first_alert("warn sam", now.day));
        let expired = expired_key("riley", "2023-11-13");
        assert!(usage.first_alert(&expired, now.day));
        usage.forget_alerts(now, &BTreeSet::from([expired.clone()]));
        assert!(!usage.first_alert(&expired, now.day));
        usage.forget_alerts(now, &BTreeSet::new());
        assert!(usage.first_alert(&expired, now.day));
        let later = When {
            hour: now.hour + 31 * 24,
            day: now.day + 31,
        };
        usage.forget_alerts(later, &BTreeSet::from([expired]));
        assert!(usage.first_alert("warn sam", later.day));
    }

    #[test]
    fn the_refused_list_reads_back_and_is_empty_without_a_file() {
        let dir = TestDir::new();
        let path = dir.path().join(REFUSED_FILE);
        assert!(read_refused(&path).unwrap().is_empty());
        let refused = Refused::from([(
            "sam".to_owned(),
            "sam has used all of 1 GB a day, from the group staff".to_owned(),
        )]);
        write_refused(&path, &refused).unwrap();
        assert_eq!(read_refused(&path).unwrap(), refused);
    }
}
