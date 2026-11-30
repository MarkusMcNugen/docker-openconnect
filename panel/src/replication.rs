//! The files every server of a cluster shares, read as one manifest of
//! names and digests, and how a replica's copy is brought to its primary's.
//! A name is the file's path under CONFIG_DIR with `/` between its parts,
//! except the VPN users' two files, which go by `ocpasswd` and `users.oath`
//! wherever each server's settings keep them. The rest of CONFIG_DIR stays
//! each server's own: its panel certificate, its failover state and
//! certificate, its location and country databases, and files written by
//! hand, such as ocserv-extra.conf.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{files, otpfile, store};

/// The VPN users' password file, by its name in a manifest.
pub const PASSWD: &str = "ocpasswd";

/// The VPN users' one-time password file, by its name in a manifest.
pub const CODES: &str = "users.oath";

/// The audit log, by its name in a manifest.
pub const LOG: &str = "panel/audit.log";

/// The admins, by their name in a manifest.
pub const ADMINS: &str = "panel/admins.json";

/// The places the location checks recorded, by their name in a manifest.
pub const LEARNED: &str = "panel/locations.json";

/// What every VPN user used, by its name in a manifest.
pub const USAGE: &str = "panel/usage.json";

/// What the panel keeps about each VPN user, by its name in a manifest.
pub const PROFILES: &str = "panel/vpn-users.json";

/// The setup links sent and not yet used, by their name in a manifest.
pub const SETUP_LINKS: &str = "panel/setup-links.json";

/// The shared files at fixed places under CONFIG_DIR that the primary's
/// copy replaces.
const FIXED: &[&str] = &[
    "geoip/maxmind.conf",
    ADMINS,
    "panel/alerts.json",
    "panel/blocklist.json",
    "panel/client-certificates.json",
    "panel/country-rules.json",
    "panel/failover/ca-key.pem",
    "panel/failover/ca.pem",
    "panel/failover/members.json",
    "panel/failover/taken.json",
    "panel/location-checks.json",
    LEARNED,
    "panel/metrics-tokens.json",
    "panel/quotas.json",
    "panel/settings.env",
    "panel/site-rules.json",
    USAGE,
    PROFILES,
    SETUP_LINKS,
];

/// The directories under CONFIG_DIR whose every file is shared.
const DIRECTORIES: &[&str] = &["certs", "config-per-group", "config-per-user"];

/// Endings of the files a writer makes on its way to replacing another,
/// which a manifest leaves out.
pub(crate) const PASSING: &[&str] = &[".lock", ".new", ".tmp"];

/// How many bytes at the end of a replica's audit log a primary compares
/// with its own at the same place, to tell a log that is the start of its
/// own from one that went its own way.
const LOG_WINDOW: usize = 4096;

/// How a shared file is kept in step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The primary's copy replaces the replica's.
    Whole,
    /// liboath's users file, which ocserv rewrites at each sign-in with a
    /// code: the primary's users and secrets with the later code either
    /// server took, so a code used on one stays used on both.
    Codes,
    /// The audit log, which only grows: a replica takes what it is missing
    /// from the end of the primary's, and its own lines reach the primary
    /// through its outbox.
    Log,
}

/// Where this server keeps the shared files: CONFIG_DIR, the panel's data
/// directory, where the names under `panel/` are, and the VPN users' files.
#[derive(Debug, Clone)]
pub struct Places {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub passwd_file: PathBuf,
    pub otp_file: PathBuf,
}

/// One shared file as this server has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub kind: Kind,
    pub path: PathBuf,
    pub mode: u32,
    /// The SHA-256 digest of its mode and bytes, in lower-case hex.
    pub digest: String,
}

/// Every shared file a server has, by name.
pub type Manifest = std::collections::BTreeMap<String, Held>;

/// The digest of each shared file a server has, by name: what a replica
/// tells its primary it has.
pub type Have = std::collections::BTreeMap<String, String>;

impl Places {
    /// Where the shared file `name` lives here and how it is kept in step.
    /// A name outside the shared files is refused, so no reply can make a
    /// replica write anywhere else.
    pub fn locate(&self, name: &str) -> Result<(PathBuf, Kind), String> {
        if name == PASSWD {
            return Ok((self.passwd_file.clone(), Kind::Whole));
        }
        if name == CODES {
            return Ok((self.otp_file.clone(), Kind::Codes));
        }
        if name == LOG {
            return Ok((self.under(name), Kind::Log));
        }
        if FIXED.contains(&name) {
            return Ok((self.under(name), Kind::Whole));
        }
        let in_directory = name.split_once('/').is_some_and(|(directory, rest)| {
            DIRECTORIES.contains(&directory) && is_plain_relative(rest)
        });
        match in_directory {
            true => Ok((self.under(name), Kind::Whole)),
            false => Err(format!(
                "'{name}' is not a file the servers of a cluster share"
            )),
        }
    }

    fn under(&self, name: &str) -> PathBuf {
        let (base, rest) = match name.strip_prefix("panel/") {
            Some(rest) => (&self.data_dir, rest),
            None => (&self.config_dir, name),
        };
        rest.split('/')
            .fold(base.clone(), |path, part| path.join(part))
    }

    /// Where this server's audit log is.
    pub fn log_path(&self) -> PathBuf {
        self.under(LOG)
    }

    /// Every shared file this server has but the audit log, which only
    /// grows and is brought into step by its end; see [`log_position`].
    pub fn manifest(&self) -> Result<Manifest, String> {
        let mut names = vec![PASSWD.to_owned(), CODES.to_owned()];
        names.extend(FIXED.iter().map(|name| (*name).to_owned()));
        for directory in DIRECTORIES {
            walk(&self.config_dir.join(directory), directory, &mut names)?;
        }
        let mut manifest = Manifest::new();
        for name in names {
            let (path, kind) = self.locate(&name)?;
            if let Some((mode, bytes)) = read_held(&path)? {
                let digest = file_digest(mode, &bytes);
                manifest.insert(
                    name,
                    Held {
                        kind,
                        path,
                        mode,
                        digest,
                    },
                );
            }
        }
        Ok(manifest)
    }
}

/// Whether `text` is a relative path of plain names: none empty, `.` or
/// `..`, and none containing a backslash or a NUL.
pub(crate) fn is_plain_relative(text: &str) -> bool {
    !text.is_empty()
        && text.split('/').all(|part| {
            !part.is_empty()
                && !part.contains('\\')
                && !part.contains('\0')
                && matches!(
                    Path::new(part).components().collect::<Vec<_>>().as_slice(),
                    [Component::Normal(_)]
                )
        })
}

/// Adds the name of every file under `dir`, whose name is `prefix`, to
/// `names`, leaving out those a writer is passing through; a directory that
/// does not exist adds none.
fn walk(dir: &Path, prefix: &str, names: &mut Vec<String>) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("{}: {error}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            return Err(format!(
                "{}: a file name that is not UTF-8 cannot be shared",
                path.display()
            ));
        };
        if PASSING.iter().any(|ending| file_name.ends_with(ending)) {
            continue;
        }
        let name = format!("{prefix}/{file_name}");
        let metadata =
            fs::metadata(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        if metadata.is_dir() {
            walk(&path, &name, names)?;
        } else if metadata.is_file() {
            names.push(name);
        }
    }
    Ok(())
}

/// The mode and bytes of the file at `path`; none when there is none.
fn read_held(path: &Path) -> Result<Option<(u32, Vec<u8>)>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let metadata = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(Some((mode_of(&metadata), bytes)))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn hex_digest(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

/// The digest of a shared file: its mode, then its bytes.
fn file_digest(mode: u32, bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(mode.to_be_bytes());
    hasher.update(bytes);
    HEXLOWER.encode(&hasher.finalize())
}

#[cfg(unix)]
fn mode_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(_metadata: &fs::Metadata) -> u32 {
    0o600
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777))
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

/// What a replica tells its primary it has: the digest of each file.
pub fn have(manifest: &Manifest) -> Have {
    manifest
        .iter()
        .map(|(name, held)| (name.clone(), held.digest.clone()))
        .collect()
}

/// The digest that tells whether two servers have the same changes: every
/// shared file but the audit log and the location checks' places, which
/// only record sign-ins, with users.oath counted without what sign-ins
/// rewrite in it and admins.json without its sign-in fields.
pub fn config_digest(manifest: &Manifest) -> Result<String, String> {
    let mut hasher = Sha256::new();
    for (name, held) in manifest {
        if name == LOG || name == LEARNED {
            continue;
        }
        let digest = if name == CODES {
            hex_digest(otpfile::fixed_view(&read_text(&held.path)?).as_bytes())
        } else if name == ADMINS {
            hex_digest(&store::config_view(&read(&held.path)?)?)
        } else {
            held.digest.clone()
        };
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update(digest.as_bytes());
        hasher.update([0]);
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

/// One shared file in a reply: its mode and bytes, or none when the
/// primary has no such file and the replica's copy goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub name: String,
    pub file: Option<Body>,
}

/// A shared file's mode and bytes, the bytes in base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub mode: u32,
    pub bytes: String,
}

/// What brings a replica with `have` to `ours`, this server's manifest:
/// each file it is missing or has in another version, and the removal of
/// each it has that `ours` does not. The audit log is left to
/// [`log_change`].
pub fn changes(ours: &Manifest, have: &Have) -> Result<Vec<Change>, String> {
    let mut changes = Vec::new();
    for (name, held) in ours {
        if held.kind == Kind::Log || have.get(name) == Some(&held.digest) {
            continue;
        }
        changes.push(Change {
            name: name.clone(),
            file: Some(Body {
                mode: held.mode,
                bytes: BASE64.encode(&read(&held.path)?),
            }),
        });
    }
    for name in have.keys() {
        if name != LOG && !ours.contains_key(name) {
            changes.push(Change {
                name: name.clone(),
                file: None,
            });
        }
    }
    Ok(changes)
}

/// Writes `changes` from the primary into this server's files and gives
/// the names written. When `keep` is given, the copy of each file the
/// changes replace or remove goes there first, under its name.
pub fn apply(
    places: &Places,
    changes: &[Change],
    now: u64,
    keep: Option<&Path>,
) -> Result<Vec<String>, String> {
    let mut written = Vec::new();
    for change in changes {
        let (path, kind) = places.locate(&change.name)?;
        if let Some(keep) = keep {
            keep_copy(&path, &keep_path(keep, &change.name))?;
        }
        match &change.file {
            None => remove(&path)?,
            Some(body) => {
                let bytes = BASE64.decode(body.bytes.as_bytes()).map_err(|error| {
                    format!("{}: the bytes are not base64: {error}", change.name)
                })?;
                match kind {
                    Kind::Codes => {
                        let text = String::from_utf8(bytes)
                            .map_err(|error| format!("{}: {error}", change.name))?;
                        otpfile::adopt(&path, &text, now)?;
                    }
                    Kind::Whole | Kind::Log => write(&path, &bytes, body.mode)?,
                }
            }
        }
        written.push(change.name.clone());
    }
    Ok(written)
}

/// Where the kept copy of `name` goes under `keep`.
fn keep_path(keep: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(keep.to_owned(), |path, part| path.join(part))
}

/// Copies the file at `path`, when there is one, to `to`.
fn keep_copy(path: &Path, to: &Path) -> Result<(), String> {
    let Some((mode, bytes)) = read_held(path)? else {
        return Ok(());
    };
    write(to, &bytes, mode)
}

/// Replaces the file at `path` with `bytes` and gives it `mode`, making
/// its directory, readable by root only, when it is missing.
fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        files::create_private_dir(parent)?;
    }
    files::write_private(path, bytes)?;
    set_mode(path, mode)
}

fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Where a replica's audit log stands: its length, and the digest of its
/// last bytes, up to [`LOG_WINDOW`] of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub length: u64,
    pub tail: String,
}

/// The audit log at `path`, open to read, and its length; none when there
/// is no log.
fn open_log(path: &Path) -> Result<Option<(fs::File, u64)>, String> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let length = file
        .metadata()
        .map_err(|error| format!("{}: {error}", path.display()))?
        .len();
    Ok(Some((file, length)))
}

/// The bytes of `file` from `start` to `end`.
fn read_range(file: &mut fs::File, start: u64, end: u64, path: &Path) -> Result<Vec<u8>, String> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(start))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(end - start)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(bytes)
}

/// Where a log of `length` bytes whose last bytes are `tail` stands.
fn position_of(length: u64, tail: &[u8]) -> Position {
    Position {
        length,
        tail: hex_digest(tail),
    }
}

/// The start of the window before `length` that a position's digest covers.
fn window_start(length: u64) -> Result<u64, String> {
    let window = u64::try_from(LOG_WINDOW)
        .map_err(|error| format!("the audit log window does not fit: {error}"))?;
    Ok(length.saturating_sub(window))
}

/// Where the audit log at `path` stands; an empty log when there is none.
pub fn log_position(path: &Path) -> Result<Position, String> {
    let Some((mut file, length)) = open_log(path)? else {
        return Ok(position_of(0, b""));
    };
    let tail = read_range(&mut file, window_start(length)?, length, path)?;
    Ok(position_of(length, &tail))
}

/// What a replica's audit log needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LogChange {
    /// It is the start of the primary's log, and `bytes`, in base64, follow
    /// it.
    Append { bytes: String },
    /// It went its own way, and the primary's whole log, in base64,
    /// replaces it.
    Replace { bytes: String },
}

/// What brings a replica's audit log, standing at `at`, to the primary's
/// at `path`; none when it has the same. Only the window `at` covers and
/// the bytes after it are read, unless the replica's log went its own way.
pub fn log_change(path: &Path, at: &Position) -> Result<Option<LogChange>, String> {
    let Some((mut file, length)) = open_log(path)? else {
        return Ok(match at.length {
            0 => None,
            _ => Some(LogChange::Replace {
                bytes: String::new(),
            }),
        });
    };
    if at.length <= length {
        let tail = read_range(&mut file, window_start(at.length)?, at.length, path)?;
        if position_of(at.length, &tail) == *at {
            if at.length == length {
                return Ok(None);
            }
            let rest = read_range(&mut file, at.length, length, path)?;
            return Ok(Some(LogChange::Append {
                bytes: BASE64.encode(&rest),
            }));
        }
    }
    let whole = read_range(&mut file, 0, length, path)?;
    Ok(Some(LogChange::Replace {
        bytes: BASE64.encode(&whole),
    }))
}

/// The lines of `own`, a log that went its own way, after the lines it
/// shares with the start of `primary`'s: what only this server recorded.
pub fn own_lines<'a>(own: &'a str, primary: &str) -> Vec<&'a str> {
    let mine: Vec<&str> = own.lines().collect();
    let shared = mine
        .iter()
        .zip(primary.lines())
        .take_while(|(line, theirs)| **line == *theirs)
        .count();
    mine[shared..]
        .iter()
        .filter(|line| !line.trim().is_empty())
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn places(dir: &Path) -> Places {
        Places {
            config_dir: dir.to_owned(),
            data_dir: dir.join("panel"),
            passwd_file: dir.join("ocpasswd"),
            otp_file: dir.join("users.oath"),
        }
    }

    fn put(dir: &Path, name: &str, text: &str) {
        let path = keep_path(dir, name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn only_the_shared_files_can_be_named() {
        let dir = TestDir::new();
        let places = places(dir.path());
        for name in [
            "ocpasswd",
            "users.oath",
            "panel/audit.log",
            "panel/settings.env",
            "certs/ca.pem",
            "config-per-user/alex",
            "certs/revoked/1.pem",
        ] {
            assert!(places.locate(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "panel/other.json",
            "panel/tls/key.pem",
            "certs",
            "certs/",
            "certs/../ocserv.conf",
            "certs/./ca.pem",
            "certs//ca.pem",
            "config-per-user/a\\b",
            "/etc/passwd",
            "../etc/passwd",
            "other/file",
        ] {
            let error = places.locate(name).unwrap_err();
            assert!(error.contains("not a file the servers"), "{name}: {error}");
        }
        assert_eq!(
            places.locate("certs/revoked/1.pem").unwrap().0,
            dir.path().join("certs").join("revoked").join("1.pem")
        );
    }

    #[test]
    fn the_manifest_lists_the_shared_files_and_leaves_out_the_rest() {
        let dir = TestDir::new();
        put(dir.path(), "ocpasswd", "alex:*:$5$x\n");
        put(dir.path(), "panel/settings.env", "DNS=1.1.1.1\n");
        put(dir.path(), "panel/tls/key.pem", "own\n");
        put(dir.path(), "certs/ca.pem", "ca\n");
        put(dir.path(), "certs/revoked/1.pem", "one\n");
        put(dir.path(), "certs/ca.pem.tmp", "half\n");
        put(dir.path(), "config-per-user/alex", "route = 10.0.0.0/8\n");
        put(dir.path(), "ocserv-extra.conf", "mine\n");
        let manifest = places(dir.path()).manifest().unwrap();
        assert_eq!(
            manifest.keys().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "certs/ca.pem",
                "certs/revoked/1.pem",
                "config-per-user/alex",
                "ocpasswd",
                "panel/settings.env",
            ]
        );
    }

    #[test]
    fn a_replica_given_the_changes_has_what_its_primary_has() {
        let primary = TestDir::new();
        let replica = TestDir::new();
        put(primary.path(), "ocpasswd", "alex:*:$5$x\n");
        put(primary.path(), "panel/settings.env", "DNS=1.1.1.1\n");
        put(primary.path(), "certs/ca.pem", "ca\n");
        put(primary.path(), "config-per-user/alex", "route = 10.0.0.0/8");
        put(primary.path(), "panel/audit.log", "{}\n");
        put(replica.path(), "panel/settings.env", "DNS=9.9.9.9\n");
        put(replica.path(), "config-per-user/gone", "route = 10.1.0/16");
        let ours = places(primary.path()).manifest().unwrap();
        let theirs = places(replica.path()).manifest().unwrap();
        let sent = changes(&ours, &have(&theirs)).unwrap();
        assert!(sent.iter().all(|change| change.name != LOG));
        let kept = replica.path().join("kept");
        let written = apply(&places(replica.path()), &sent, 0, Some(&kept)).unwrap();
        assert_eq!(written.len(), 5, "{written:?}");
        let after = places(replica.path()).manifest().unwrap();
        let mut expected = ours.clone();
        expected.remove(LOG);
        assert_eq!(have(&after), have(&expected));
        assert_eq!(
            fs::read_to_string(kept.join("panel").join("settings.env")).unwrap(),
            "DNS=9.9.9.9\n"
        );
        assert_eq!(
            fs::read_to_string(kept.join("config-per-user").join("gone")).unwrap(),
            "route = 10.1.0/16"
        );
        assert!(changes(&ours, &have(&after)).unwrap().is_empty());
    }

    #[test]
    fn a_change_naming_a_file_outside_the_shared_ones_is_refused() {
        let dir = TestDir::new();
        let change = Change {
            name: "certs/../ocserv.conf".to_owned(),
            file: Some(Body {
                mode: 0o600,
                bytes: BASE64.encode(b"x"),
            }),
        };
        assert!(apply(&places(dir.path()), &[change], 0, None).is_err());
        assert!(!dir.path().join("ocserv.conf").exists());
    }

    #[test]
    fn the_config_digest_sees_changes_but_not_what_sign_ins_record() {
        let dir = TestDir::new();
        let secret = "3132333435363738393031323334353637383930";
        let line = format!("HOTP/T30 sam - {secret}\n");
        put(dir.path(), "users.oath", &line);
        put(dir.path(), "panel/settings.env", "DNS=1.1.1.1\n");
        put(dir.path(), "panel/audit.log", "{}\n");
        let digest = || config_digest(&places(dir.path()).manifest().unwrap()).unwrap();
        let before = digest();
        put(
            dir.path(),
            "users.oath",
            &format!("HOTP/T30\tsam\t-\t{secret}\t0\t287082\t1970-01-01T00:00:59L\n"),
        );
        put(dir.path(), "panel/audit.log", "{}\n{}\n");
        put(dir.path(), "panel/locations.json", "{}\n");
        assert_eq!(digest(), before);
        put(dir.path(), "panel/settings.env", "DNS=9.9.9.9\n");
        assert_ne!(digest(), before);
    }

    #[test]
    fn a_log_that_starts_the_primarys_takes_the_rest_and_one_that_went_its_own_way_is_replaced() {
        let dir = TestDir::new();
        let log = |name: &str, text: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, text).unwrap();
            path
        };
        let primary = log("primary.log", b"one\ntwo\nthree\n");
        let start = log_position(&log("start.log", b"one\ntwo\n")).unwrap();
        assert_eq!(
            log_change(&primary, &start).unwrap(),
            Some(LogChange::Append {
                bytes: BASE64.encode(b"three\n")
            })
        );
        assert_eq!(
            log_change(&primary, &log_position(&primary).unwrap()).unwrap(),
            None
        );
        let diverged = log_position(&log("mine.log", b"one\nmine\n")).unwrap();
        assert_eq!(
            log_change(&primary, &diverged).unwrap(),
            Some(LogChange::Replace {
                bytes: BASE64.encode(b"one\ntwo\nthree\n")
            })
        );
        let longer = log_position(&log("longer.log", b"one\ntwo\nthree\nfour\n")).unwrap();
        assert!(matches!(
            log_change(&primary, &longer).unwrap(),
            Some(LogChange::Replace { .. })
        ));
        let none = log_position(&dir.path().join("missing.log")).unwrap();
        assert_eq!(none.length, 0);
        assert_eq!(
            log_change(&primary, &none).unwrap(),
            Some(LogChange::Append {
                bytes: BASE64.encode(b"one\ntwo\nthree\n")
            })
        );
        let long: Vec<u8> = (0..10_000)
            .flat_map(|line| format!("{line}\n").into_bytes())
            .collect();
        let big = log("big.log", &long);
        let most = log_position(&log("most.log", &long[..9_000])).unwrap();
        assert_eq!(
            log_change(&big, &most).unwrap(),
            Some(LogChange::Append {
                bytes: BASE64.encode(&long[9_000..])
            })
        );
        assert_eq!(
            own_lines("one\nmine\nalso mine\n", "one\ntwo\nthree\n"),
            vec!["mine", "also mine"]
        );
        assert!(own_lines("one\ntwo\n", "one\ntwo\nthree\n").is_empty());
    }
}
