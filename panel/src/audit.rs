//! The audit log: one JSON line per sign-in, refusal and change, appended to
//! audit.log in the panel's data directory and copied to standard output.
//!
//! A line is synced to disk before the request it records gets its reply, and a
//! line that cannot be written fails that request.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::outbox::{Event, Outbox};
use crate::{clock, files};

/// Whether an audited request was carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allowed,
    Denied,
}

/// One line of the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// RFC 3339 UTC.
    pub time: String,
    /// The admin who acted, or the name someone tried to sign in as.
    pub actor: String,
    /// The address the request came from.
    pub from: String,
    /// What was attempted, as `area.verb`.
    pub action: String,
    pub result: Outcome,
    /// What it applied to and how it went, in words, on one or more lines.
    pub detail: String,
    /// The server of a cluster that recorded it; left out of the line
    /// outside a cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// A page of the audit log, newest first, and the position to request the
/// next older page with, if there is one.
pub type Page = (Vec<Record>, Option<usize>);

/// The open audit log. In a cluster each line names the server that
/// recorded it, and a replica forwards its lines to the primary through its
/// outbox, so the one log every server shares contains them all.
pub struct Audit {
    file: File,
    path: PathBuf,
    /// This server's name in a cluster.
    server: Option<String>,
    /// The outbox a replica's lines go to instead of the file.
    outbox: Option<Outbox>,
}

impl Audit {
    /// Opens `path` for appending, creating it readable by root only.
    pub fn open(path: &Path) -> Result<Audit, String> {
        Ok(Audit {
            file: files::open_private_append(path)?,
            path: path.to_owned(),
            server: None,
            outbox: None,
        })
    }

    /// Names this server in every line from now on, as a member of a
    /// cluster.
    pub fn name_server(&mut self, name: &str) {
        self.server = Some(name.to_owned());
    }

    /// Sends this server's lines to `outbox` from now on, as a replica does.
    pub fn forward_to(&mut self, outbox: Outbox) {
        self.outbox = Some(outbox);
    }

    /// Stops forwarding, as a replica promoted to primary does, and gives
    /// the outbox back.
    pub fn stop_forwarding(&mut self) -> Option<Outbox> {
        self.outbox.take()
    }

    pub fn outbox(&self) -> Option<&Outbox> {
        self.outbox.as_ref()
    }

    pub fn outbox_mut(&mut self) -> Option<&mut Outbox> {
        self.outbox.as_mut()
    }

    /// Opens the file again, after the primary's copy replaced it.
    pub fn reopen(&mut self) -> Result<(), String> {
        self.file = files::open_private_append(&self.path)?;
        Ok(())
    }

    /// The lines this server recorded that its primary has not taken yet,
    /// oldest first.
    fn waiting(&self) -> Vec<Record> {
        match &self.outbox {
            None => Vec::new(),
            Some(outbox) => outbox
                .pending()
                .iter()
                .filter_map(|entry| match &entry.event {
                    Event::Audit { record } => Some(record.clone()),
                    Event::SignedIn { .. }
                    | Event::Mistake { .. }
                    | Event::Sighting { .. }
                    | Event::Ban { .. }
                    | Event::Usage { .. }
                    | Event::PortalPasskey { .. } => None,
                })
                .collect(),
        }
    }

    /// Up to `count` lines and `budget` bytes of them, newest first, from
    /// those before line `before`, or from the newest when it is none. The
    /// newest of them comes back whatever its size, so paging always moves.
    pub fn page(&self, before: Option<usize>, count: usize, budget: usize) -> Result<Page, String> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
        let end = match before {
            Some(before) => before.min(lines.len()),
            None => lines.len(),
        };
        let mut start = end;
        let mut bytes = 0;
        while start > 0 && end - start < count {
            let size = lines[start - 1].len();
            if start < end && bytes + size > budget {
                break;
            }
            bytes += size;
            start -= 1;
        }
        let mut records = lines[start..end]
            .iter()
            .rev()
            .map(|line| {
                serde_json::from_str(line)
                    .map_err(|error| format!("an audit line could not be read: {error}"))
            })
            .collect::<Result<Vec<Record>, String>>()?;
        if before.is_none() {
            let mut newest = self.waiting();
            newest.reverse();
            newest.append(&mut records);
            records = newest;
        }
        Ok((records, (start > 0).then_some(start)))
    }

    /// Records one line: appended, synced to disk and copied to standard
    /// output, or on a replica put in the outbox and copied.
    pub fn record(
        &mut self,
        now: u64,
        actor: &str,
        from: &str,
        action: &str,
        result: Outcome,
        detail: &str,
    ) -> Result<(), String> {
        let record = Record {
            time: clock::rfc3339(now),
            actor: actor.to_owned(),
            from: from.to_owned(),
            action: action.to_owned(),
            result,
            detail: detail.to_owned(),
            server: self.server.clone(),
        };
        match self.outbox.as_mut() {
            Some(outbox) => {
                outbox.add(Event::Audit {
                    record: record.clone(),
                })?;
                copy_out(&encode(&record)?)
            }
            None => self.append(&record),
        }
    }

    /// Appends `record`, a line this server recorded or one a replica
    /// forwarded, syncs it to disk and copies it to standard output.
    pub fn append(&mut self, record: &Record) -> Result<(), String> {
        let line = encode(record)?;
        self.file
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|error| format!("the audit log could not be written: {error}"))?;
        copy_out(&line)
    }
}

fn encode(record: &Record) -> Result<String, String> {
    serde_json::to_string(record)
        .map_err(|error| format!("an audit line could not be encoded: {error}"))
}

fn copy_out(line: &str) -> Result<(), String> {
    writeln!(std::io::stdout(), "audit: {line}")
        .map_err(|error| format!("an audit line could not be copied to standard output: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn pages_come_back_newest_first() {
        let dir = TestDir::new();
        let mut audit = Audit::open(&dir.path().join("audit.log")).unwrap();
        for second in 0..5 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let (first, older) = audit.page(None, 2, usize::MAX).unwrap();
        let times: Vec<&str> = first.iter().map(|record| record.time.as_str()).collect();
        assert_eq!(times, ["1970-01-01T00:00:04Z", "1970-01-01T00:00:03Z"]);
        assert_eq!(older, Some(3));
        let (second, older) = audit.page(older, 2, usize::MAX).unwrap();
        assert_eq!(second[0].time, "1970-01-01T00:00:02Z");
        let (last, end) = audit.page(older, 2, usize::MAX).unwrap();
        assert_eq!((last.len(), end), (1, None));
        assert_eq!(last[0].result, Outcome::Allowed);
    }

    #[test]
    fn pages_stop_at_the_byte_budget_but_always_move() {
        let dir = TestDir::new();
        let mut audit = Audit::open(&dir.path().join("audit.log")).unwrap();
        let long = "x".repeat(4000);
        audit
            .record(0, "alex", "local", "test.step", Outcome::Allowed, "short")
            .unwrap();
        audit
            .record(1, &long, "local", "login", Outcome::Denied, "long name")
            .unwrap();
        audit
            .record(2, "alex", "local", "test.step", Outcome::Allowed, "short")
            .unwrap();
        let (first, older) = audit.page(None, 100, 1000).unwrap();
        assert_eq!((first.len(), older), (1, Some(2)));
        let (second, older) = audit.page(older, 100, 1000).unwrap();
        assert_eq!((second[0].actor.len(), older), (4000, Some(1)));
        let (last, end) = audit.page(older, 100, 1000).unwrap();
        assert_eq!((last.len(), end), (1, None));
    }

    #[test]
    fn lines_are_appended_as_json() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        audit
            .record(
                0,
                "alex",
                "192.168.1.20",
                "login",
                Outcome::Allowed,
                "password only",
            )
            .unwrap();
        audit
            .record(
                60,
                "mallory\n{\"forged\":true}",
                "203.0.113.9",
                "login",
                Outcome::Denied,
                "no admin of that name",
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["time"], "1970-01-01T00:00:00Z");
        assert_eq!(first["actor"], "alex");
        assert_eq!(first["result"], "allowed");
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["actor"], "mallory\n{\"forged\":true}");
        assert_eq!(second["result"], "denied");
    }
}
