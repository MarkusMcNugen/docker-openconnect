//! What happened on a replica that its primary must record: audit lines,
//! admins' sign-ins, the portal passkeys VPN users signed in with, and the
//! places accounts signed in from. Each event
//! waits in the outbox, `failover/outbox.jsonl` in the panel's data
//! directory, one JSON line per event, until the primary has taken it.
//! Events are numbered, and the primary keeps the highest number it has
//! taken from each server in `failover/taken.json`, which every server
//! shares, so an event sent twice, or sent again to a server promoted
//! meanwhile, is taken once.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::audit::Record;
use crate::files;
use crate::location::{Kind as AccountKind, Sighting};
use crate::quota::Bytes;

/// The version of taken.json this program reads and writes.
const TAKEN_VERSION: u32 = 1;

/// One thing that happened on a replica.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// A line of the audit log.
    Audit { record: Record },
    /// An admin signed in: their wrong passwords are forgiven, and the
    /// authenticator step or the passkey they used is recorded.
    SignedIn {
        admin: String,
        at: u64,
        step: Option<u64>,
        passkey: Option<PasskeyUse>,
    },
    /// An admin gave a wrong password or code.
    Mistake { admin: String, at: u64 },
    /// An account's sign-in from a place, for the location checks to record.
    Sighting {
        kind: AccountKind,
        name: String,
        sighting: Sighting,
    },
    /// ocserv banned an address, which counts toward blocking it.
    Ban { address: String, at: u64 },
    /// What the replica's VPN sessions moved by `at`, in Unix seconds, by
    /// user, which counts against the data allowances.
    Usage {
        at: u64,
        users: BTreeMap<String, Bytes>,
    },
    /// A VPN user signed in to the user portal with one of their passkeys
    /// at `at`, in Unix seconds, which records it as used.
    PortalPasskey {
        user: String,
        at: u64,
        passkey: PasskeyUse,
    },
}

/// A passkey an admin or a VPN user signed in with: its name, and its
/// credential as the sign-in left it, with the signature counter the
/// credential has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyUse {
    pub name: String,
    pub credential: String,
}

/// An event and its number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub number: u64,
    pub event: Event,
}

/// A replica's outbox.
pub struct Outbox {
    path: PathBuf,
    file: File,
    entries: Vec<Entry>,
    next: u64,
}

impl Outbox {
    /// Opens the outbox at `path`, creating it readable by root only.
    /// `taken` is the highest number the primary has said it took, so that
    /// no number is given twice even once every entry is gone.
    pub fn open(path: &Path, taken: u64) -> Result<Outbox, String> {
        let entries = read(path)?;
        let next = match entries.iter().map(|entry| entry.number).max() {
            Some(last) => last.max(taken) + 1,
            None => taken + 1,
        };
        Ok(Outbox {
            path: path.to_owned(),
            file: files::open_private_append(path)?,
            entries,
            next,
        })
    }

    /// Adds `event`, synced to disk before this returns, and gives its
    /// number.
    pub fn add(&mut self, event: Event) -> Result<u64, String> {
        let entry = Entry {
            number: self.next,
            event,
        };
        let line = line_of(&entry, &self.path)?;
        self.file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        self.next += 1;
        self.entries.push(entry);
        Ok(self.next - 1)
    }

    /// The events the primary has not taken yet, oldest first.
    pub fn pending(&self) -> &[Entry] {
        &self.entries
    }

    /// Drops every entry through `number`, which the primary took.
    pub fn taken(&mut self, number: u64) -> Result<(), String> {
        if !self.entries.iter().any(|entry| entry.number <= number) {
            return Ok(());
        }
        let kept: Vec<Entry> = self
            .entries
            .iter()
            .filter(|entry| entry.number > number)
            .cloned()
            .collect();
        let mut text = String::new();
        for entry in &kept {
            text.push_str(&line_of(entry, &self.path)?);
        }
        files::write_private(&self.path, text.as_bytes())?;
        self.file = files::open_private_append(&self.path)?;
        self.entries = kept;
        Ok(())
    }
}

/// `entry` as one line of the outbox.
fn line_of(entry: &Entry, path: &Path) -> Result<String, String> {
    let mut line =
        serde_json::to_string(entry).map_err(|error| format!("{}: {error}", path.display()))?;
    line.push('\n');
    Ok(line)
}

/// The entries in the outbox at `path`; none when there is no file. A last
/// line without its newline was cut short by a stop while it was written,
/// before the request it recorded got its reply, so it is left out with a
/// message rather than refused.
fn read(path: &Path) -> Result<Vec<Entry>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let complete = match text.rfind('\n') {
        Some(end) => &text[..=end],
        None => "",
    };
    if complete.len() < text.len() {
        eprintln!(
            "ocpanel: {}: the last line was cut short when it was written and is left out",
            path.display()
        );
    }
    complete
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line)
                .map_err(|error| format!("{} line {}: {error}", path.display(), index + 1))
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TakenFile {
    version: u32,
    servers: BTreeMap<String, u64>,
}

/// The highest outbox number the primary has taken from each server, in a
/// file every server shares.
pub struct Taken {
    path: PathBuf,
    numbers: BTreeMap<String, u64>,
}

impl Taken {
    /// Loads `path`, or starts empty when it does not exist.
    pub fn open(path: &Path) -> Result<Taken, String> {
        let numbers = match fs::read(path) {
            Ok(bytes) => {
                let file: TakenFile = serde_json::from_slice(&bytes)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                if file.version != TAKEN_VERSION {
                    return Err(format!(
                        "{}: format version {} is not the version {TAKEN_VERSION} this panel reads",
                        path.display(),
                        file.version
                    ));
                }
                file.servers
            }
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Taken {
            path: path.to_owned(),
            numbers,
        })
    }

    /// The highest number taken from `server`; 0 before its first.
    pub fn of(&self, server: &str) -> u64 {
        match self.numbers.get(server) {
            Some(number) => *number,
            None => 0,
        }
    }

    /// Records that the entry `number` from `server` is taken; false when
    /// it, or a later one, was taken already, so it must not be taken again.
    pub fn take(&mut self, server: &str, number: u64) -> bool {
        if number <= self.of(server) {
            return false;
        }
        self.numbers.insert(server.to_owned(), number);
        true
    }

    /// Writes the record, atomically and readable by root only.
    pub fn save(&self) -> Result<(), String> {
        let file = TakenFile {
            version: TAKEN_VERSION,
            servers: self.numbers.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        files::write_private(&self.path, &json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Outcome;
    use crate::location::Place;
    use crate::testdir::TestDir;

    fn events() -> Vec<Event> {
        vec![
            Event::Audit {
                record: Record {
                    time: "2026-01-01T00:00:00Z".to_owned(),
                    actor: "ana".to_owned(),
                    from: "192.0.2.1".to_owned(),
                    action: "login".to_owned(),
                    result: Outcome::Allowed,
                    detail: "with a passkey".to_owned(),
                    server: Some("beta".to_owned()),
                },
            },
            Event::Ban {
                address: "203.0.113.7".to_owned(),
                at: 13,
            },
            Event::SignedIn {
                admin: "ana".to_owned(),
                at: 10,
                step: Some(3),
                passkey: None,
            },
            Event::Mistake {
                admin: "ana".to_owned(),
                at: 11,
            },
            Event::Sighting {
                kind: AccountKind::Vpn,
                name: "sam".to_owned(),
                sighting: Sighting {
                    time: 12,
                    place: Some(Place {
                        lat: 52.5,
                        lon: 13.4,
                        country: Some("DE".to_owned()),
                        asn: Some(64_496),
                    }),
                    devices: vec!["linux".to_owned()],
                    device: Some(crate::location::Device {
                        platform: Some("linux".to_owned()),
                        ..crate::location::Device::default()
                    }),
                },
            },
            Event::Usage {
                at: 14,
                users: BTreeMap::from([(
                    "sam".to_owned(),
                    Bytes {
                        down: 7_000,
                        up: 2_000,
                    },
                )]),
            },
        ]
    }

    #[test]
    fn events_are_numbered_kept_across_opens_and_dropped_once_taken() {
        let dir = TestDir::new();
        let path = dir.path().join("outbox.jsonl");
        let mut outbox = Outbox::open(&path, 0).unwrap();
        for (index, event) in events().into_iter().enumerate() {
            assert_eq!(outbox.add(event).unwrap(), index as u64 + 1);
        }
        let reopened = Outbox::open(&path, 0).unwrap();
        assert_eq!(reopened.pending().len(), 6);
        assert_eq!(reopened.pending()[5].event, events()[5]);
        let mut outbox = reopened;
        outbox.taken(2).unwrap();
        assert_eq!(
            outbox
                .pending()
                .iter()
                .map(|entry| entry.number)
                .collect::<Vec<_>>(),
            vec![3, 4, 5, 6]
        );
        outbox.taken(6).unwrap();
        assert!(outbox.pending().is_empty());
        let mut after = Outbox::open(&path, 6).unwrap();
        assert_eq!(after.add(events().remove(2)).unwrap(), 7);
    }

    #[test]
    fn a_last_line_cut_short_is_left_out_and_a_bad_whole_line_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join("outbox.jsonl");
        let mut outbox = Outbox::open(&path, 0).unwrap();
        outbox.add(events().remove(2)).unwrap();
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("{\"number\":2,\"ev");
        fs::write(&path, &text).unwrap();
        let reopened = Outbox::open(&path, 0).unwrap();
        assert_eq!(reopened.pending().len(), 1);
        fs::write(&path, "{\"number\":1}\n").unwrap();
        let error = Outbox::open(&path, 0).err().unwrap();
        assert!(error.contains("line 1"), "{error}");
    }

    #[test]
    fn a_number_is_taken_once_and_the_record_is_kept() {
        let dir = TestDir::new();
        let path = dir.path().join("taken.json");
        let mut taken = Taken::open(&path).unwrap();
        assert_eq!(taken.of("beta"), 0);
        assert!(taken.take("beta", 1));
        assert!(taken.take("beta", 3));
        assert!(!taken.take("beta", 3));
        assert!(!taken.take("beta", 2));
        assert!(taken.take("gamma", 1));
        taken.save().unwrap();
        let reopened = Taken::open(&path).unwrap();
        assert_eq!(reopened.of("beta"), 3);
        assert_eq!(reopened.of("gamma"), 1);
    }
}
