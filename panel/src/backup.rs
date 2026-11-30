//! Backups of CONFIG_DIR. A backup is a tar archive compressed with gzip
//! and, unless a plain one is asked for, encrypted with an age passphrase,
//! so the age tool opens it without a panel. Its first entry, backup.json,
//! says when and where it was made; every other entry sits under config/ by
//! its path under CONFIG_DIR. Left out are the panel's working directory for
//! backups, the copies a restore kept, files a writer is on its way to
//! replacing, sockets and pipes, and the location databases unless they are
//! asked for.
//!
//! A restore reads a whole backup before anything changes: every entry's
//! path and kind, gzip's trailer and age's check of every chunk. What passes
//! waits in the working directory until the next start, which moves it into
//! place before anything reads CONFIG_DIR, keeping what it replaces when
//! that was chosen.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::iter;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use age::secrecy::SecretString;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::replication::{PASSING, is_plain_relative};
use crate::{clock, files, secret};

/// The archive layout this panel writes and reads, named in backup.json.
pub const FORMAT: u32 = 1;

/// Bytes in a megabyte, as BACKUP_MAX_MB and BACKUP_UNPACKED_MAX_MB count.
pub const MEGABYTE: u64 = 1_000_000;

/// The archive's first entry.
const ABOUT: &str = "backup.json";

/// The directory every file of CONFIG_DIR sits under in the archive.
const ROOT: &str = "config";

/// The panel's working directory for backups, under CONFIG_DIR.
const WORK: &str = "panel/backup";

/// Where a restore keeps what it replaced, under CONFIG_DIR.
const KEPT: &str = "panel/restore-kept";

/// The restore waiting for the next start, in the working directory.
const STAGED: &str = "staged";

/// A staged restore's plan, in its directory.
const PLAN: &str = "plan.json";

/// The start of every age file.
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1\n";

/// The start of every gzip stream.
const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b];

/// Files under CONFIG_DIR that contain secrets, by what they contain.
const SECRET_FILES: &[(&str, &str)] = &[
    ("ocpasswd", "the VPN users' password hashes"),
    ("users.oath", "the VPN users' one-time-password secrets"),
    (
        "certs/ca-key.pem",
        "the private key of the certificate authority",
    ),
    ("certs/server-key.pem", "the VPN server's private key"),
    (
        "certs/client-ca-key.pem",
        "the private key of the client certificate authority",
    ),
    ("panel/tls/key.pem", "the panel's private key"),
    (
        "panel/admins.json",
        "the admins' password hashes and authenticator keys",
    ),
    (
        "panel/alerts.json",
        "the alert channels' tokens and webhook addresses, and the mail server's password",
    ),
    ("geoip/maxmind.conf", "the MaxMind license key"),
    (
        "panel/failover/ca-key.pem",
        "the private key of the failover cluster's authority",
    ),
    (
        "panel/failover/member-key.pem",
        "this server's private key in its failover cluster",
    ),
];

/// Settings the panel saves in panel/settings.env that are secrets.
const SECRET_SETTINGS: &[(&str, &str)] = &[
    ("RADIUS_SECRET", "the RADIUS shared secret"),
    ("OIDC_CLIENT_SECRET", "the single sign-on client secret"),
];

/// Where CONFIG_DIR is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    pub config_dir: PathBuf,
}

impl Places {
    /// The panel's working directory for backups, root's alone.
    pub fn work_dir(&self) -> PathBuf {
        join(&self.config_dir, WORK)
    }

    fn staged_dir(&self) -> PathBuf {
        self.work_dir().join(STAGED)
    }

    fn kept_dir(&self) -> PathBuf {
        join(&self.config_dir, KEPT)
    }
}

/// What the backup settings allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// BACKUP_MAX_MB in bytes: the largest backup made or taken.
    pub max_bytes: u64,
    /// BACKUP_UNPACKED_MAX_MB in bytes: the most a backup's tar may unpack to.
    pub unpacked_bytes: u64,
    /// BACKUP_WORK_FACTOR: scrypt's N is 2 to this power when a backup is
    /// made, and a restore opens none sealed harder.
    pub work_factor: u8,
    /// BACKUP_PASSPHRASE_MIN_LENGTH: the shortest passphrase, in characters.
    pub min_passphrase: usize,
}

/// The backup settings: each one's name, default, lowest and highest value.
pub const SETTINGS: [(&str, u64, u64, u64); 4] = [
    ("BACKUP_MAX_MB", 256, 1, u64::MAX / MEGABYTE),
    ("BACKUP_UNPACKED_MAX_MB", 1024, 1, u64::MAX / MEGABYTE),
    ("BACKUP_WORK_FACTOR", 18, 15, 22),
    ("BACKUP_PASSPHRASE_MIN_LENGTH", 16, 8, 128),
];

impl Limits {
    /// The limits the settings `get` reads give, each setting's default
    /// where it names none.
    pub fn read(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<Limits, String> {
        let [max, unpacked, work, passphrase] = SETTINGS;
        let megabytes = |value: u64| {
            value
                .checked_mul(MEGABYTE)
                .ok_or_else(|| format!("{value} MB is too large"))
        };
        Ok(Limits {
            max_bytes: megabytes(whole(get, max)?)?,
            unpacked_bytes: megabytes(whole(get, unpacked)?)?,
            work_factor: u8::try_from(whole(get, work)?)
                .map_err(|error| format!("BACKUP_WORK_FACTOR does not fit: {error}"))?,
            min_passphrase: usize::try_from(whole(get, passphrase)?)
                .map_err(|error| format!("BACKUP_PASSPHRASE_MIN_LENGTH does not fit: {error}"))?,
        })
    }
}

/// The value of one backup setting, checked against its range.
fn whole(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
    (name, default, low, high): (&str, u64, u64, u64),
) -> Result<u64, String> {
    let text = match get(name)? {
        Some(text) if !text.trim().is_empty() => text,
        Some(_) | None => return Ok(default),
    };
    let value: u64 = text
        .trim()
        .parse()
        .map_err(|error| format!("{name} must be a whole number, not '{text}': {error}"))?;
    if !(low..=high).contains(&value) {
        return Err(format!("{name} must be from {low} to {high}, not {value}"));
    }
    Ok(value)
}

/// How a backup is sealed.
pub enum Seal {
    /// A plain tar.gz.
    Plain,
    /// Encrypted with an age passphrase.
    Passphrase(Zeroizing<String>),
}

/// What backup.json says about a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct About {
    /// The archive layout, [`FORMAT`].
    pub format: u32,
    /// When it was made, in seconds since the Unix epoch.
    pub made: u64,
    /// The version of ocpanel that made it, which is the image's.
    pub image: String,
    /// The host name of the container it was made in.
    pub instance: String,
    /// Whether it contains the location databases.
    pub location_databases: bool,
}

/// What one entry of a backup is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Directory,
    File,
    Link,
}

/// One entry of a backup, by its path under CONFIG_DIR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
}

/// What went into a backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The backup's size in bytes.
    pub size: u64,
    /// The files and links it contains.
    pub files: u64,
    /// Sockets, pipes and devices left out, by their paths under CONFIG_DIR.
    pub left_out: Vec<String>,
}

/// Writes a backup of CONFIG_DIR to `out`, sealed with `seal`, and returns
/// `out` with what went in. A passphrase shorter than the settings allow is
/// refused, and so is a backup that grows past what a restore takes, while
/// it is written.
pub fn make<W: Write>(
    places: &Places,
    about: &About,
    seal: &Seal,
    limits: &Limits,
    out: W,
) -> Result<(W, Made), String> {
    if let Seal::Passphrase(passphrase) = seal {
        check_passphrase(passphrase, limits)?;
    }
    let mut entries = Vec::new();
    let mut left_out = Vec::new();
    walk(
        &places.config_dir,
        "",
        about.location_databases,
        &mut entries,
        &mut left_out,
    )?;
    let counted = Capped::new(
        out,
        limits.max_bytes,
        format!(
            "the backup comes to more than the {} MB BACKUP_MAX_MB lets a restore take",
            limits.max_bytes / MEGABYTE
        ),
    );
    let counted = match seal {
        Seal::Plain => fill(counted, places, about, &entries, limits)?,
        Seal::Passphrase(passphrase) => {
            let mut recipient =
                age::scrypt::Recipient::new(SecretString::from(passphrase.as_str().to_owned()));
            recipient.set_work_factor(limits.work_factor);
            let sealed = age::Encryptor::with_recipients(iter::once(&recipient as _))
                .map_err(|error| format!("the backup could not be encrypted: {error}"))?
                .wrap_output(counted)
                .map_err(|error| format!("the backup could not be written: {error}"))?;
            fill(sealed, places, about, &entries, limits)?
                .finish()
                .map_err(|error| format!("the backup could not be written: {error}"))?
        }
    };
    let size = limits.max_bytes.saturating_sub(counted.left);
    let files = entries
        .iter()
        .filter(|entry| entry.kind != Kind::Directory)
        .count();
    Ok((
        counted.inner,
        Made {
            size,
            files: u64::try_from(files)
                .map_err(|error| format!("the number of files does not fit: {error}"))?,
            left_out,
        },
    ))
}

/// Refuses a passphrase shorter than BACKUP_PASSPHRASE_MIN_LENGTH.
pub fn check_passphrase(passphrase: &str, limits: &Limits) -> Result<(), String> {
    let length = passphrase.chars().count();
    match length < limits.min_passphrase {
        true => Err(format!(
            "the passphrase has {length} characters; a backup's needs at least {}, as \
             BACKUP_PASSPHRASE_MIN_LENGTH sets",
            limits.min_passphrase
        )),
        false => Ok(()),
    }
}

/// Writes the tar of `entries`, compressed with gzip, to `out`, and returns
/// `out` once both are finished.
fn fill<W: Write>(
    out: W,
    places: &Places,
    about: &About,
    entries: &[Entry],
    limits: &Limits,
) -> Result<W, String> {
    let written = |error: io::Error| format!("the backup could not be written: {error}");
    let tarred = Capped::new(
        GzEncoder::new(out, Compression::default()),
        limits.unpacked_bytes,
        format!(
            "the files to back up come to more than the {} MB BACKUP_UNPACKED_MAX_MB lets a \
             restore unpack",
            limits.unpacked_bytes / MEGABYTE
        ),
    );
    let mut builder = tar::Builder::new(tarred);
    let json = serde_json::to_vec_pretty(about)
        .map_err(|error| format!("backup.json could not be written: {error}"))?;
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(
        u64::try_from(json.len())
            .map_err(|error| format!("backup.json's size does not fit: {error}"))?,
    );
    header.set_mode(0o600);
    header.set_mtime(about.made);
    builder
        .append_data(&mut header, ABOUT, json.as_slice())
        .map_err(written)?;
    for entry in entries {
        add(&mut builder, &places.config_dir, entry).map_err(written)?;
    }
    let tarred = builder.into_inner().map_err(written)?;
    tarred.inner.finish().map_err(written)
}

/// Adds the entry for `entry` under CONFIG_DIR to the archive.
fn add<W: Write>(
    builder: &mut tar::Builder<W>,
    config_dir: &Path,
    entry: &Entry,
) -> io::Result<()> {
    let full = join(config_dir, &entry.path);
    let name = format!("{ROOT}/{}", entry.path);
    let metadata = fs::symlink_metadata(&full)?;
    let mut header = tar::Header::new_gnu();
    let (uid, gid) = owner_of(&metadata);
    header.set_uid(uid);
    header.set_gid(gid);
    header.set_mtime(seconds(&metadata, &entry.path)?);
    match entry.kind {
        Kind::Directory => {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(mode_of(&metadata));
            header.set_size(0);
            builder.append_data(&mut header, &name, io::empty())
        }
        Kind::File => {
            let file = File::open(&full)?;
            let size = file.metadata()?.len();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(mode_of(&metadata));
            header.set_size(size);
            builder.append_data(
                &mut header,
                &name,
                Exact {
                    inner: file,
                    left: size,
                    path: entry.path.clone(),
                },
            )
        }
        Kind::Link => {
            let target = fs::read_link(&full)?;
            let target = target.to_str().ok_or_else(|| {
                io::Error::other(format!(
                    "{}: a link whose target is not UTF-8 cannot go into a backup",
                    entry.path
                ))
            })?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_mode(0o777);
            header.set_size(0);
            builder.append_link(&mut header, &name, target)
        }
    }
}

/// Every entry under `dir`, whose path under CONFIG_DIR is `prefix`, that a
/// backup contains, in sorted order with each directory before what it
/// contains.
/// What is neither a directory, a file nor a link goes into `left_out`.
fn walk(
    dir: &Path,
    prefix: &str,
    databases: bool,
    entries: &mut Vec<Entry>,
    left_out: &mut Vec<String>,
) -> Result<(), String> {
    let listing = fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let mut names = Vec::new();
    for listed in listing {
        let listed = listed.map_err(|error| format!("{}: {error}", dir.display()))?;
        let name = listed.file_name().into_string().map_err(|name| {
            format!(
                "{}: a file name that is not UTF-8 cannot go into a backup",
                dir.join(name).display()
            )
        })?;
        names.push(name);
    }
    names.sort();
    for name in names {
        let path = match prefix.is_empty() {
            true => name.clone(),
            false => format!("{prefix}/{name}"),
        };
        if !in_backup(&path, databases) {
            continue;
        }
        let full = dir.join(&name);
        let Some(metadata) = found(&full)? else {
            continue;
        };
        let kind = metadata.file_type();
        let kind = if kind.is_dir() {
            Kind::Directory
        } else if kind.is_file() {
            Kind::File
        } else if kind.is_symlink() {
            Kind::Link
        } else {
            left_out.push(path);
            continue;
        };
        entries.push(Entry {
            path: path.clone(),
            kind,
        });
        if kind == Kind::Directory {
            walk(&full, &path, databases, entries, left_out)?;
        }
    }
    Ok(())
}

/// Whether `path` under CONFIG_DIR belongs in a backup: everything but the
/// working directory for backups, the copies a restore kept, files a writer
/// is on its way to replacing, and the location databases unless
/// `databases`.
fn in_backup(path: &str, databases: bool) -> bool {
    let within = |directory: &str| {
        path == directory
            || path
                .strip_prefix(directory)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    let name = match path.rsplit_once('/') {
        Some((_, name)) => name,
        None => path,
    };
    let database = path.starts_with("geoip/") && name.ends_with(".mmdb");
    !within(WORK)
        && !within(KEPT)
        && !PASSING.iter().any(|ending| name.ends_with(ending))
        && (databases || !database)
}

/// What an owner chose for a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choices {
    /// Removes what is not in the backup, so CONFIG_DIR matches the backup.
    pub remove_missing: bool,
    /// Keeps every file the restore replaces or removes, under restore-kept.
    pub keep_replaced: bool,
}

/// A checked restore waiting for the next start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub about: About,
    pub choices: Choices,
    /// Who staged it.
    pub by: String,
    /// When it was staged, in seconds since the Unix epoch.
    pub staged: u64,
    /// What the backup contains, in its order.
    pub entries: Vec<Entry>,
}

/// Checks the backup `archive` whole, opening it with `passphrase` when it
/// is encrypted, and stages it for the next start. Nothing is staged unless
/// every part of it passes, and only one restore waits at a time.
pub fn stage(
    places: &Places,
    archive: impl Read,
    passphrase: Option<&str>,
    choices: Choices,
    limits: &Limits,
    by: &str,
    now: u64,
) -> Result<Plan, String> {
    if waiting(places)?.is_some() {
        return Err("a restore already waits for the next start; cancel it first".to_owned());
    }
    let staged = places.staged_dir();
    let work = places.work_dir();
    files::create_private_dir(&work)?;
    let incoming = work.join(format!("incoming-{}", random_name()?));
    fs::create_dir(&incoming).map_err(|error| format!("{}: {error}", incoming.display()))?;
    let checked = unpack(&incoming, archive, passphrase, limits).and_then(|(about, entries)| {
        let plan = Plan {
            about,
            choices,
            by: by.to_owned(),
            staged: now,
            entries,
        };
        let json = serde_json::to_vec(&plan)
            .map_err(|error| format!("the restore's plan could not be written: {error}"))?;
        files::write_private(&incoming.join(PLAN), &json)?;
        fs::rename(&incoming, &staged).map_err(|error| {
            format!(
                "the restore could not be staged at {}: {error}",
                staged.display()
            )
        })?;
        Ok(plan)
    });
    match checked {
        Ok(plan) => Ok(plan),
        Err(error) => match fs::remove_dir_all(&incoming) {
            Ok(()) => Err(error),
            Err(undo) => Err(format!(
                "{error}; {} could not be removed: {undo}",
                incoming.display()
            )),
        },
    }
}

/// Opens the backup `archive` and unpacks it under `into`, returning its
/// backup.json and what it contains.
fn unpack(
    into: &Path,
    archive: impl Read,
    passphrase: Option<&str>,
    limits: &Limits,
) -> Result<(About, Vec<Entry>), String> {
    let mut capped = Capped::new(
        archive,
        limits.max_bytes,
        format!(
            "the backup is larger than the {} MB BACKUP_MAX_MB allows",
            limits.max_bytes / MEGABYTE
        ),
    );
    let mut start = [0u8; AGE_MAGIC.len()];
    let mut filled = 0;
    while filled < start.len() {
        let read = capped
            .read(&mut start[filled..])
            .map_err(|error| format!("the backup could not be read: {error}"))?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    let start = &start[..filled];
    let whole = io::Cursor::new(start.to_vec()).chain(capped);
    if start.starts_with(AGE_MAGIC) {
        let passphrase = passphrase
            .filter(|passphrase| !passphrase.is_empty())
            .ok_or("this backup is encrypted; give its passphrase")?;
        let decryptor = age::Decryptor::new_buffered(BufReader::new(whole))
            .map_err(|error| not_opened(&error, limits))?;
        if !decryptor.is_scrypt() {
            return Err(
                "this backup is encrypted to age keys rather than a passphrase; open it with the \
                 age tool and restore the plain backup inside"
                    .to_owned(),
            );
        }
        let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
        identity.set_max_work_factor(limits.work_factor);
        let opened = decryptor
            .decrypt(iter::once(&identity as _))
            .map_err(|error| not_opened(&error, limits))?;
        read_tar(into, GzDecoder::new(opened), limits)
    } else if start.starts_with(GZIP_MAGIC) {
        read_tar(into, GzDecoder::new(whole), limits)
    } else {
        Err("this is not a backup: it is neither an age file nor a gzip archive".to_owned())
    }
}

/// Why age could not open a backup, in words for the owner.
fn not_opened(error: &age::DecryptError, limits: &Limits) -> String {
    match error {
        age::DecryptError::DecryptionFailed
        | age::DecryptError::KeyDecryptionFailed
        | age::DecryptError::NoMatchingKeys => {
            "the passphrase does not open this backup".to_owned()
        }
        age::DecryptError::ExcessiveWork { required, .. } => format!(
            "this backup was sealed with scrypt work factor {required}, and BACKUP_WORK_FACTOR \
             lets a restore open up to {}; raise it to {required} to restore this backup",
            limits.work_factor
        ),
        age::DecryptError::InvalidHeader
        | age::DecryptError::InvalidMac
        | age::DecryptError::UnknownFormat => format!("this age file cannot be opened: {error}"),
        age::DecryptError::Io(inner) => format!("the backup could not be read: {inner}"),
    }
}

/// Unpacks the tar `unpacked` under `into`, checking every entry before it
/// lands, then reads on to the end, so gzip's trailer and age's last chunk
/// are checked too.
fn read_tar(
    into: &Path,
    unpacked: impl Read,
    limits: &Limits,
) -> Result<(About, Vec<Entry>), String> {
    let capped = Capped::new(
        unpacked,
        limits.unpacked_bytes,
        format!(
            "the backup unpacks to more than the {} MB BACKUP_UNPACKED_MAX_MB allows",
            limits.unpacked_bytes / MEGABYTE
        ),
    );
    let unreadable = |error: io::Error| format!("the backup's tar could not be read: {error}");
    let mut archive = tar::Archive::new(capped);
    let mut listed = archive.entries().map_err(unreadable)?;
    let about = match listed.next() {
        Some(first) => read_about(first.map_err(unreadable)?)?,
        None => return Err("this is not a backup: its tar is empty".to_owned()),
    };
    let root = into.join(ROOT);
    fs::create_dir(&root).map_err(|error| format!("{}: {error}", root.display()))?;
    let mut held = Vec::new();
    let mut seen = HashSet::new();
    let mut directories = HashSet::new();
    let mut links = HashSet::new();
    let mut modes = Vec::new();
    for listed_entry in listed {
        let mut entry = listed_entry.map_err(unreadable)?;
        let name = String::from_utf8(entry.path_bytes().into_owned())
            .map_err(|error| format!("an entry's path is not UTF-8: {error}"))?;
        let path = under_root(&name)?;
        if !in_backup(&path, about.location_databases) {
            return Err(format!("{name} is not something a backup contains"));
        }
        if !seen.insert(path.clone()) {
            return Err(format!("{name} appears twice in the backup"));
        }
        if let Some(link) = ancestors(&path).find(|parent| links.contains(*parent)) {
            return Err(format!(
                "{name} lies beneath the link {link}, and a restore writes through no link"
            ));
        }
        if let Some((parent, _)) = path.rsplit_once('/')
            && !directories.contains(parent)
        {
            return Err(format!("{name} comes before its directory {parent}"));
        }
        let destination = join(&root, &path);
        let mode = entry.header().mode().map_err(unreadable)? & 0o777;
        let kind = match entry.header().entry_type() {
            tar::EntryType::Directory => {
                fs::create_dir(&destination)
                    .map_err(|error| format!("{}: {error}", destination.display()))?;
                directories.insert(path.clone());
                modes.push((destination, mode));
                Kind::Directory
            }
            tar::EntryType::Regular => {
                let mtime = entry.header().mtime().map_err(unreadable)?;
                let mut file = files::create_private(&destination)?;
                io::copy(&mut entry, &mut file).map_err(unreadable)?;
                file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime))
                    .and_then(|()| file.sync_all())
                    .map_err(|error| format!("{}: {error}", destination.display()))?;
                set_mode(&destination, mode)?;
                Kind::File
            }
            tar::EntryType::Symlink => {
                let target = entry
                    .link_name_bytes()
                    .ok_or_else(|| format!("{name} is a link without a target"))?;
                let target = String::from_utf8(target.into_owned()).map_err(|error| {
                    format!("{name} links to a path that is not UTF-8: {error}")
                })?;
                make_link(&target, &destination)?;
                links.insert(path.clone());
                Kind::Link
            }
            other => {
                return Err(format!(
                    "{name} is a {other:?} entry, which a backup never contains"
                ));
            }
        };
        held.push(Entry { path, kind });
    }
    let mut rest = archive.into_inner();
    io::copy(&mut rest, &mut io::sink())
        .map_err(|error| format!("the backup's end could not be read: {error}"))?;
    for (directory, mode) in modes.iter().rev() {
        set_mode(directory, *mode)?;
    }
    Ok((about, held))
}

/// Reads backup.json, which must be the archive's first entry.
fn read_about<R: Read>(mut entry: tar::Entry<'_, R>) -> Result<About, String> {
    if entry.path_bytes().as_ref() != ABOUT.as_bytes()
        || entry.header().entry_type() != tar::EntryType::Regular
    {
        return Err(
            "this is not a backup made by the panel: it does not start with backup.json".to_owned(),
        );
    }
    let mut text = Vec::new();
    entry
        .read_to_end(&mut text)
        .map_err(|error| format!("backup.json could not be read: {error}"))?;
    let about: About = serde_json::from_slice(&text)
        .map_err(|error| format!("backup.json is not one this panel reads: {error}"))?;
    match about.format == FORMAT {
        true => Ok(about),
        false => Err(format!(
            "this backup is in format {}, which this image does not read; restore it with the \
             image that made it",
            about.format
        )),
    }
}

/// The path under CONFIG_DIR of the archive's entry `name`, which must sit
/// under config/ as a relative path of plain names.
fn under_root(name: &str) -> Result<String, String> {
    let trimmed = match name.strip_suffix('/') {
        Some(trimmed) => trimmed,
        None => name,
    };
    match trimmed.strip_prefix("config/") {
        Some(path) if is_plain_relative(path) => Ok(path.to_owned()),
        Some(_) | None => Err(format!("{name} is not a path under config/ of plain names")),
    }
}

/// The directories `path` lies in, outermost first.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(at, _)| &path[..at])
}

/// What a start did with the restore waiting for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub plan: Plan,
    /// Where what it replaced and removed went, when that was kept.
    pub kept: Option<PathBuf>,
    /// Files and links of the backup that took the place of others.
    pub replaced: u64,
    /// Files and links the backup lacked, removed.
    pub removed: u64,
}

/// Moves the restore waiting for this start into place: when chosen, what
/// is not in the backup goes first, then each entry of the backup takes its
/// place. Returns none when no restore waits. A start cut short leaves the
/// rest staged, and the next one continues from there.
pub fn apply(places: &Places, now: u64) -> Result<Option<Applied>, String> {
    let staged = places.staged_dir();
    let Some(plan) = waiting(places)? else {
        return Ok(None);
    };
    let mut keeper = Keeper {
        root: places.kept_dir().join(stamp(now)),
        keep: plan.choices.keep_replaced,
        used: false,
    };
    let config_dir = &places.config_dir;
    let wanted: HashSet<&str> = plan
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    let mut removed = 0;
    if plan.choices.remove_missing {
        let mut present = Vec::new();
        let mut others = Vec::new();
        walk(
            config_dir,
            "",
            plan.about.location_databases,
            &mut present,
            &mut others,
        )?;
        for entry in present.iter().rev() {
            if wanted.contains(entry.path.as_str()) {
                continue;
            }
            match entry.kind {
                Kind::Directory => remove_if_empty(&join(config_dir, &entry.path))?,
                Kind::File | Kind::Link => {
                    keeper.set_aside(config_dir, &entry.path)?;
                    removed += 1;
                }
            }
        }
    }
    let mut replaced = 0;
    let source_root = staged.join(ROOT);
    for entry in &plan.entries {
        let source = join(&source_root, &entry.path);
        let target = join(config_dir, &entry.path);
        let current = found(&target)?;
        if entry.kind == Kind::Directory {
            if current.as_ref().is_some_and(|metadata| !metadata.is_dir()) {
                keeper.set_aside(config_dir, &entry.path)?;
                replaced += 1;
            }
            if !current.as_ref().is_some_and(fs::Metadata::is_dir) {
                fs::create_dir(&target)
                    .map_err(|error| format!("{}: {error}", target.display()))?;
            }
            if let Some(staged_dir) = found(&source)? {
                fs::set_permissions(&target, staged_dir.permissions())
                    .map_err(|error| format!("{}: {error}", target.display()))?;
            }
            continue;
        }
        if found(&source)?.is_none() {
            continue;
        }
        if current.is_some() {
            keeper.set_aside(config_dir, &entry.path)?;
            replaced += 1;
        }
        fs::rename(&source, &target).map_err(|error| format!("{}: {error}", target.display()))?;
    }
    match fs::remove_dir_all(&source_root) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", source_root.display())),
    }
    let plan_file = staged.join(PLAN);
    fs::remove_file(&plan_file)
        .and_then(|()| fs::remove_dir(&staged))
        .map_err(|error| format!("{}: {error}", plan_file.display()))?;
    Ok(Some(Applied {
        plan,
        kept: keeper.used.then_some(keeper.root),
        replaced,
        removed,
    }))
}

/// What a start's restore did, in words for the container log and the
/// audit log.
pub fn applied_detail(applied: &Applied) -> String {
    let about = &applied.plan.about;
    let mut detail = format!(
        "restored the backup made at {} in {}, which {} staged: {} of its files and links took \
         the place of others",
        clock::rfc3339(about.made),
        about.instance,
        applied.plan.by,
        applied.replaced
    );
    if applied.plan.choices.remove_missing {
        detail.push_str(&format!(
            ", and {} files and links it lacked were removed",
            applied.removed
        ));
    }
    match &applied.kept {
        Some(kept) => detail.push_str(&format!("; what it replaced is kept in {}", kept.display())),
        None if applied.plan.choices.keep_replaced => {}
        None => detail.push_str("; no copies were kept"),
    }
    detail
}

/// Where restore-staged leaves its record, in the runtime directory.
pub const RESTORED: &str = "restored.json";

/// What a start's restore did, which the helper records in the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restored {
    /// Who staged the restore.
    pub by: String,
    pub detail: String,
}

/// Reads and removes the record restore-staged left at `path`; none when it
/// left none.
pub fn take_restored(path: &Path) -> Result<Option<Restored>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let record =
        serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    fs::remove_file(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(Some(record))
}

/// Leaves `record` in the runtime directory `runtime` for the helper to
/// take. restore-staged runs before the start makes that directory, so this
/// makes it when it is missing.
pub fn leave_restored(runtime: &Path, record: &Restored) -> Result<(), String> {
    fs::create_dir_all(runtime).map_err(|error| format!("{}: {error}", runtime.display()))?;
    let json = serde_json::to_vec(record)
        .map_err(|error| format!("the restore's record could not be written: {error}"))?;
    files::write_private(&runtime.join(RESTORED), &json)
}

/// Where a restore puts what it replaces: under restore-kept when that was
/// chosen, else nowhere.
struct Keeper {
    root: PathBuf,
    keep: bool,
    used: bool,
}

impl Keeper {
    /// Moves `path` under CONFIG_DIR out of the way: among the kept copies,
    /// or away entirely.
    fn set_aside(&mut self, config_dir: &Path, path: &str) -> Result<(), String> {
        let current = join(config_dir, path);
        if self.keep {
            if !self.used {
                files::create_private_dir(&self.root)?;
                self.used = true;
            }
            let kept = join(&self.root, path);
            if let Some(parent) = kept.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("{}: {error}", parent.display()))?;
            }
            return fs::rename(&current, &kept)
                .map_err(|error| format!("{}: {error}", current.display()));
        }
        let metadata = fs::symlink_metadata(&current)
            .map_err(|error| format!("{}: {error}", current.display()))?;
        match metadata.is_dir() {
            true => fs::remove_dir_all(&current),
            false => fs::remove_file(&current),
        }
        .map_err(|error| format!("{}: {error}", current.display()))
    }
}

/// Removes the directory `path` when nothing is left in it.
fn remove_if_empty(path: &Path) -> Result<(), String> {
    let mut listing = fs::read_dir(path).map_err(|error| format!("{}: {error}", path.display()))?;
    match listing.next() {
        Some(Ok(_)) => Ok(()),
        Some(Err(error)) => Err(format!("{}: {error}", path.display())),
        None => fs::remove_dir(path).map_err(|error| format!("{}: {error}", path.display())),
    }
}

/// The restore waiting for the next start, if one does.
pub fn waiting(places: &Places) -> Result<Option<Plan>, String> {
    let path = places.staged_dir().join(PLAN);
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| format!("{}: {error}", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Drops the restore waiting for the next start; false when none waits.
pub fn cancel(places: &Places) -> Result<bool, String> {
    let staged = places.staged_dir();
    match fs::remove_dir_all(&staged) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{}: {error}", staged.display())),
    }
}

/// Removes what an interrupted backup or restore left in the working
/// directory, keeping a staged restore that has its plan, and returns the
/// names removed.
pub fn clear_leftovers(places: &Places) -> Result<Vec<String>, String> {
    let work = places.work_dir();
    let listing = match fs::read_dir(&work) {
        Ok(listing) => listing,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", work.display())),
    };
    let planned = waiting(places)?.is_some();
    let mut removed = Vec::new();
    for listed in listing {
        let listed = listed.map_err(|error| format!("{}: {error}", work.display()))?;
        let name = listed.file_name().to_string_lossy().into_owned();
        if name == STAGED && planned {
            continue;
        }
        let path = listed.path();
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        match metadata.is_dir() {
            true => fs::remove_dir_all(&path),
            false => fs::remove_file(&path),
        }
        .map_err(|error| format!("{}: {error}", path.display()))?;
        removed.push(name);
    }
    Ok(removed)
}

/// A new private file in the working directory, named for `purpose` and a
/// random suffix: a backup made for download, or an upload being received.
pub fn work_file(places: &Places, purpose: &str) -> Result<(PathBuf, File), String> {
    let work = places.work_dir();
    files::create_private_dir(&work)?;
    let path = work.join(format!("{purpose}-{}", random_name()?));
    let file = files::create_private(&path)?;
    Ok((path, file))
}

/// The secrets a backup of CONFIG_DIR would contain, by what they are, for the
/// page that offers a plain one.
pub fn secrets_held(places: &Places) -> Result<Vec<&'static str>, String> {
    let mut held = Vec::new();
    for (path, what) in SECRET_FILES {
        if found(&join(&places.config_dir, path))?.is_some() {
            held.push(*what);
        }
    }
    let saved = join(&places.config_dir, "panel/settings.env");
    match fs::read_to_string(&saved) {
        Ok(text) => {
            for (name, what) in SECRET_SETTINGS {
                let line = format!("{name}=");
                if text.lines().any(|saved| saved.starts_with(&line)) {
                    held.push(*what);
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", saved.display())),
    }
    Ok(held)
}

/// The name a backup made at `made` in the container `instance` downloads
/// as.
pub fn file_name(instance: &str, made: u64, sealed: bool) -> String {
    let instance: String = instance
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .collect();
    let instance = match instance.is_empty() {
        true => "server".to_owned(),
        false => instance,
    };
    let ending = match sealed {
        true => "tar.gz.age",
        false => "tar.gz",
    };
    format!("openconnect-{instance}-{}.{ending}", stamp(made))
}

/// `seconds` as a time in a file name, such as 2026-11-28T10-30-00Z.
fn stamp(seconds: u64) -> String {
    clock::rfc3339(seconds).replace(':', "-")
}

/// A random name of 32 hex digits.
fn random_name() -> Result<String, String> {
    Ok(secret::random_bytes::<16>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// `path`, a relative path with `/` between its parts, under `base`.
fn join(base: &Path, path: &str) -> PathBuf {
    path.split('/')
        .fold(base.to_path_buf(), |joined, part| joined.join(part))
}

/// What is at `path`, a dangling link included; none when nothing is.
fn found(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// When `metadata`'s file last changed, in seconds since the Unix epoch.
fn seconds(metadata: &fs::Metadata, path: &str) -> io::Result<u64> {
    let modified = metadata.modified()?;
    modified
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .map_err(|error| io::Error::other(format!("{path} changed before 1970: {error}")))
}

#[cfg(unix)]
fn mode_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(metadata: &fs::Metadata) -> u32 {
    match metadata.is_dir() {
        true => 0o700,
        false => 0o600,
    }
}

#[cfg(unix)]
fn owner_of(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (u64::from(metadata.uid()), u64::from(metadata.gid()))
}

#[cfg(not(unix))]
fn owner_of(_metadata: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn make_link(target: &str, path: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, path).map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(not(unix))]
fn make_link(_target: &str, path: &Path) -> Result<(), String> {
    Err(format!(
        "{}: links are restored only on Linux",
        path.display()
    ))
}

/// Passes bytes through until more than `left` would have passed, then
/// fails with `over`.
struct Capped<T> {
    inner: T,
    left: u64,
    over: String,
}

impl<T> Capped<T> {
    fn new(inner: T, cap: u64, over: String) -> Capped<T> {
        Capped {
            inner,
            left: cap,
            over,
        }
    }

    fn count(&mut self, bytes: usize) -> io::Result<()> {
        let bytes = u64::try_from(bytes).map_err(io::Error::other)?;
        match bytes > self.left {
            true => Err(io::Error::other(self.over.clone())),
            false => {
                self.left -= bytes;
                Ok(())
            }
        }
    }
}

impl<W: Write> Write for Capped<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.count(bytes.len())?;
        self.inner.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.count(read)?;
        Ok(read)
    }
}

/// Reads exactly `left` bytes of `inner`, failing if it ends sooner: a file
/// must have as many bytes as its header in the archive says.
struct Exact<R> {
    inner: R,
    left: u64,
    path: String,
}

impl<R: Read> Read for Exact<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let length = u64::try_from(buffer.len()).map_err(io::Error::other)?;
        let room = match length > self.left {
            true => usize::try_from(self.left).map_err(io::Error::other)?,
            false => buffer.len(),
        };
        let read = self.inner.read(&mut buffer[..room])?;
        if read == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                format!("{} shrank while it was read", self.path),
            ));
        }
        self.left -= u64::try_from(read).map_err(io::Error::other)?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    const LIMITS: Limits = Limits {
        max_bytes: 256 * MEGABYTE,
        unpacked_bytes: 1024 * MEGABYTE,
        work_factor: 15,
        min_passphrase: 16,
    };

    const PASSPHRASE: &str = "tuba-lantern-orbit-57-quill-mango";

    const WHOLE: Choices = Choices {
        remove_missing: true,
        keep_replaced: true,
    };

    const X: &[u8] = b"x";
    const EMPTY: &[u8] = b"";

    fn about(databases: bool) -> About {
        About {
            format: FORMAT,
            made: 1_795_860_000,
            image: "2.0.0".to_owned(),
            instance: "vpn".to_owned(),
            location_databases: databases,
        }
    }

    fn put(dir: &Path, path: &str, text: &str) {
        let full = join(dir, path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, text).unwrap();
    }

    fn read(dir: &Path, path: &str) -> Option<String> {
        match fs::read_to_string(join(dir, path)) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => panic!("{path}: {error}"),
        }
    }

    fn server() -> TestDir {
        let dir = TestDir::new();
        put(dir.path(), "ocpasswd", "alex:*:$5$hash\n");
        put(dir.path(), "certs/ca.pem", "certificate\n");
        put(dir.path(), "certs/ca-key.pem", "key\n");
        put(dir.path(), "panel/admins.json", "{}\n");
        put(dir.path(), "panel/audit.log", "{\"line\":1}\n");
        put(dir.path(), "users.oath.lock", "held\n");
        put(dir.path(), "panel/admins.json.tmp", "half\n");
        put(dir.path(), "panel/backup/made-old", "an earlier download\n");
        put(dir.path(), "panel/restore-kept/earlier/ocpasswd", "kept\n");
        put(dir.path(), "geoip/maxmind.conf", "AccountID 1\n");
        put(dir.path(), "geoip/dbip-city-lite-2026-11.mmdb", "places\n");
        fs::create_dir_all(dir.path().join("config-per-user")).unwrap();
        dir
    }

    fn places(dir: &TestDir) -> Places {
        Places {
            config_dir: dir.path().to_path_buf(),
        }
    }

    fn backup(dir: &TestDir, seal: &Seal, databases: bool) -> (Vec<u8>, Made) {
        make(&places(dir), &about(databases), seal, &LIMITS, Vec::new()).unwrap()
    }

    fn sealed() -> Seal {
        Seal::Passphrase(Zeroizing::new(PASSPHRASE.to_owned()))
    }

    fn names(bytes: &[u8]) -> Vec<String> {
        let mut archive = tar::Archive::new(GzDecoder::new(bytes));
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let name = String::from_utf8(entry.unwrap().path_bytes().into_owned()).unwrap();
                name.trim_end_matches('/').to_owned()
            })
            .collect()
    }

    #[test]
    fn a_plain_backup_contains_config_dir_less_what_is_passing_through() {
        let dir = server();
        let (bytes, made) = backup(&dir, &Seal::Plain, false);
        assert!(bytes.starts_with(GZIP_MAGIC));
        assert_eq!(made.size, u64::try_from(bytes.len()).unwrap());
        assert!(made.left_out.is_empty());
        assert_eq!(made.files, 6);
        let names = names(&bytes);
        assert_eq!(names[0], "backup.json");
        for held in [
            "config/ocpasswd",
            "config/certs/ca-key.pem",
            "config/panel/audit.log",
            "config/geoip/maxmind.conf",
            "config/config-per-user",
        ] {
            assert!(names.iter().any(|name| name == held), "{held} in {names:?}");
        }
        for left in ["lock", ".tmp", "panel/backup", "restore-kept", ".mmdb"] {
            assert!(
                !names.iter().any(|name| name.contains(left)),
                "{left} in {names:?}"
            );
        }
    }

    #[test]
    fn the_location_databases_go_in_only_when_asked_for() {
        let dir = server();
        let (bytes, _) = backup(&dir, &Seal::Plain, true);
        assert!(
            names(&bytes)
                .iter()
                .any(|name| name == "config/geoip/dbip-city-lite-2026-11.mmdb")
        );
    }

    #[test]
    fn a_restore_makes_config_dir_what_the_backup_held_and_keeps_what_it_replaced() {
        let source = server();
        let (bytes, _) = backup(&source, &sealed(), false);
        assert!(bytes.starts_with(AGE_MAGIC));
        let target = TestDir::new();
        put(target.path(), "ocpasswd", "someone else\n");
        put(target.path(), "certs/later.pem", "made after the backup\n");
        put(
            target.path(),
            "geoip/dbip-city-lite-2026-12.mmdb",
            "newer places\n",
        );
        put(
            target.path(),
            "config-per-user/later",
            "route = 10.0.0.0/8\n",
        );
        let plan = stage(
            &places(&target),
            bytes.as_slice(),
            Some(PASSPHRASE),
            WHOLE,
            &LIMITS,
            "alex",
            1_795_870_000,
        )
        .unwrap();
        assert_eq!(plan.about, about(false));
        assert_eq!(plan.by, "alex");
        assert_eq!(waiting(&places(&target)).unwrap(), Some(plan.clone()));
        assert_eq!(read(target.path(), "ocpasswd").unwrap(), "someone else\n");

        let applied = apply(&places(&target), 1_795_880_000).unwrap().unwrap();
        assert_eq!((applied.replaced, applied.removed), (1, 2));
        assert_eq!(read(target.path(), "ocpasswd").unwrap(), "alex:*:$5$hash\n");
        assert_eq!(
            read(target.path(), "panel/audit.log").unwrap(),
            "{\"line\":1}\n"
        );
        assert_eq!(read(target.path(), "certs/later.pem"), None);
        assert_eq!(read(target.path(), "config-per-user/later"), None);
        assert!(target.path().join("config-per-user").is_dir());
        assert_eq!(
            read(target.path(), "geoip/dbip-city-lite-2026-12.mmdb").unwrap(),
            "newer places\n"
        );
        let kept = applied.kept.unwrap();
        assert_eq!(read(&kept, "ocpasswd").unwrap(), "someone else\n");
        assert_eq!(
            read(&kept, "certs/later.pem").unwrap(),
            "made after the backup\n"
        );
        assert!(kept.starts_with(target.path().join("panel").join("restore-kept")));
        assert_eq!(waiting(&places(&target)).unwrap(), None);
        assert!(!target.path().join("panel/backup/staged").exists());
        assert_eq!(apply(&places(&target), 1_795_890_000).unwrap(), None);
    }

    #[test]
    fn laid_over_a_restore_leaves_files_not_in_the_backup_and_can_keep_nothing() {
        let source = server();
        let (bytes, _) = backup(&source, &Seal::Plain, false);
        let target = TestDir::new();
        put(target.path(), "ocpasswd", "someone else\n");
        put(target.path(), "certs/later.pem", "made after the backup\n");
        let choices = Choices {
            remove_missing: false,
            keep_replaced: false,
        };
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            choices,
            &LIMITS,
            "alex",
            1,
        )
        .unwrap();
        let applied = apply(&places(&target), 2).unwrap().unwrap();
        assert_eq!(
            (applied.replaced, applied.removed, applied.kept),
            (1, 0, None)
        );
        assert_eq!(read(target.path(), "ocpasswd").unwrap(), "alex:*:$5$hash\n");
        assert_eq!(
            read(target.path(), "certs/later.pem").unwrap(),
            "made after the backup\n"
        );
        assert!(!target.path().join("panel/restore-kept").exists());
    }

    #[test]
    fn a_restore_cut_short_continues_at_the_next_start() {
        let source = server();
        let (bytes, _) = backup(&source, &Seal::Plain, false);
        let target = TestDir::new();
        put(target.path(), "ocpasswd", "someone else\n");
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "alex",
            1,
        )
        .unwrap();
        let staged = target.path().join("panel/backup/staged/config");
        fs::rename(staged.join("ocpasswd"), target.path().join("ocpasswd")).unwrap();
        let applied = apply(&places(&target), 2).unwrap().unwrap();
        assert_eq!(applied.removed, 0);
        assert_eq!(read(target.path(), "ocpasswd").unwrap(), "alex:*:$5$hash\n");
        assert_eq!(
            read(target.path(), "certs/ca.pem").unwrap(),
            "certificate\n"
        );
    }

    #[test]
    fn an_encrypted_backup_opens_only_with_its_passphrase() {
        let source = server();
        let (bytes, _) = backup(&source, &sealed(), false);
        let target = TestDir::new();
        for (given, refusal) in [
            (None, "give its passphrase"),
            (Some(""), "give its passphrase"),
            (Some("not-the-passphrase-at-all"), "does not open"),
        ] {
            let error = stage(
                &places(&target),
                bytes.as_slice(),
                given,
                WHOLE,
                &LIMITS,
                "a",
                1,
            )
            .unwrap_err();
            assert!(error.contains(refusal), "{error}");
            assert_eq!(fs::read_dir(places(&target).work_dir()).unwrap().count(), 0);
        }
    }

    #[test]
    fn a_backup_sealed_harder_than_the_setting_allows_is_refused_with_the_setting() {
        let source = server();
        let harder = Limits {
            work_factor: 16,
            ..LIMITS
        };
        let (bytes, _) = make(
            &places(&source),
            &about(false),
            &sealed(),
            &harder,
            Vec::new(),
        )
        .unwrap();
        let target = TestDir::new();
        let error = stage(
            &places(&target),
            bytes.as_slice(),
            Some(PASSPHRASE),
            WHOLE,
            &LIMITS,
            "a",
            1,
        )
        .unwrap_err();
        assert!(error.contains("BACKUP_WORK_FACTOR"), "{error}");
        assert!(error.contains("16"), "{error}");
        stage(
            &places(&target),
            bytes.as_slice(),
            Some(PASSPHRASE),
            WHOLE,
            &harder,
            "a",
            1,
        )
        .unwrap();
    }

    #[test]
    fn a_short_passphrase_is_refused_before_anything_is_written() {
        let dir = server();
        let short = Seal::Passphrase(Zeroizing::new("fifteen chars!!".to_owned()));
        let error = make(&places(&dir), &about(false), &short, &LIMITS, Vec::new()).unwrap_err();
        assert!(error.contains("at least 16"), "{error}");
    }

    #[test]
    fn the_caps_apply_when_a_backup_is_made_and_when_one_is_taken() {
        let dir = server();
        let tiny = Limits {
            max_bytes: 100,
            ..LIMITS
        };
        let error = make(
            &places(&dir),
            &about(false),
            &Seal::Plain,
            &tiny,
            Vec::new(),
        )
        .unwrap_err();
        assert!(error.contains("BACKUP_MAX_MB"), "{error}");
        let narrow = Limits {
            unpacked_bytes: 2048,
            ..LIMITS
        };
        let error = make(
            &places(&dir),
            &about(false),
            &Seal::Plain,
            &narrow,
            Vec::new(),
        )
        .unwrap_err();
        assert!(error.contains("BACKUP_UNPACKED_MAX_MB"), "{error}");

        let (bytes, _) = backup(&dir, &Seal::Plain, false);
        let target = TestDir::new();
        let error = stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &tiny,
            "a",
            1,
        )
        .unwrap_err();
        assert!(error.contains("BACKUP_MAX_MB"), "{error}");
        let error = stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &narrow,
            "a",
            1,
        )
        .unwrap_err();
        assert!(error.contains("BACKUP_UNPACKED_MAX_MB"), "{error}");
        assert_eq!(waiting(&places(&target)).unwrap(), None);
    }

    #[test]
    fn one_restore_waits_at_a_time_until_it_is_cancelled() {
        let source = server();
        let (bytes, _) = backup(&source, &Seal::Plain, false);
        let target = TestDir::new();
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "a",
            1,
        )
        .unwrap();
        let error = stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "b",
            2,
        )
        .unwrap_err();
        assert!(error.contains("already waits"), "{error}");
        assert!(cancel(&places(&target)).unwrap());
        assert!(!cancel(&places(&target)).unwrap());
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "b",
            3,
        )
        .unwrap();
    }

    #[test]
    fn leftovers_are_cleared_but_a_staged_restore_stays() {
        let source = server();
        let (bytes, _) = backup(&source, &Seal::Plain, false);
        let target = TestDir::new();
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "a",
            1,
        )
        .unwrap();
        let (made, _) = work_file(&places(&target), "made").unwrap();
        fs::create_dir(places(&target).work_dir().join("incoming-x")).unwrap();
        let removed = clear_leftovers(&places(&target)).unwrap();
        assert_eq!(removed.len(), 2, "{removed:?}");
        assert!(!made.exists());
        assert!(waiting(&places(&target)).unwrap().is_some());
    }

    /// An entry of a crafted archive: its name, its kind, its bytes and its
    /// link target.
    type Crafted<'a> = (&'a str, tar::EntryType, &'a [u8], &'a str);

    /// A gzip tar of `entries`, written without the checks tar's builder
    /// makes on names.
    fn crafted(entries: &[Crafted<'_>]) -> Vec<u8> {
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (name, kind, bytes, target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(u64::try_from(bytes.len()).unwrap());
            header.set_mode(0o600);
            let old = header.as_old_mut();
            old.name[..name.len()].copy_from_slice(name.as_bytes());
            old.linkname[..target.len()].copy_from_slice(target.as_bytes());
            header.set_cksum();
            builder.append(&header, *bytes).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn an_archive_that_is_no_backup_or_reaches_outside_config_is_refused_whole() {
        use tar::EntryType::{Directory, Fifo, Link, Regular, Symlink};
        let json = serde_json::to_vec(&about(false)).unwrap();
        let first = ("backup.json", Regular, json.as_slice(), "");
        let cases: Vec<(Vec<Crafted<'_>>, &str)> = vec![
            (
                vec![("config/ocpasswd", Regular, X, "")],
                "start with backup.json",
            ),
            (
                vec![first, ("../escape", Regular, X, "")],
                "not a path under config/",
            ),
            (
                vec![first, ("/etc/passwd", Regular, X, "")],
                "not a path under config/",
            ),
            (
                vec![first, ("config/../x", Regular, X, "")],
                "not a path under config/",
            ),
            (
                vec![first, ("config/a/../../x", Regular, X, "")],
                "not a path under config/",
            ),
            (
                vec![
                    first,
                    ("config/panel/backup/staged/plan.json", Regular, X, ""),
                ],
                "not something a backup contains",
            ),
            (
                vec![first, ("config/geoip/x.mmdb", Regular, X, "")],
                "not something a backup contains",
            ),
            (
                vec![
                    first,
                    ("config/ocpasswd", Regular, X, ""),
                    ("config/ocpasswd", Regular, X, ""),
                ],
                "appears twice",
            ),
            (
                vec![first, ("config/certs/ca.pem", Regular, X, "")],
                "before its directory",
            ),
            (
                vec![first, ("config/ocpasswd", Link, EMPTY, "config/x")],
                "never contains",
            ),
            (
                vec![
                    first,
                    ("config/certs", Symlink, EMPTY, "/etc"),
                    ("config/certs/x", Regular, X, ""),
                ],
                "beneath the link",
            ),
            (
                vec![first, ("config/fifo", Fifo, EMPTY, "")],
                "never contains",
            ),
            (
                vec![
                    first,
                    ("config/d", Directory, EMPTY, ""),
                    ("config/d/../../x", Regular, X, ""),
                ],
                "not a path under config/",
            ),
        ];
        for (entries, refusal) in cases {
            let bytes = crafted(&entries);
            let target = TestDir::new();
            put(target.path(), "ocpasswd", "kept as it was\n");
            let error = stage(
                &places(&target),
                bytes.as_slice(),
                None,
                WHOLE,
                &LIMITS,
                "a",
                1,
            )
            .unwrap_err();
            #[cfg(unix)]
            assert!(error.contains(refusal), "{entries:?}: {error}");
            #[cfg(not(unix))]
            assert!(
                error.contains(refusal) || error.contains("only on Linux"),
                "{entries:?}: {error}"
            );
            assert_eq!(waiting(&places(&target)).unwrap(), None);
            assert_eq!(fs::read_dir(places(&target).work_dir()).unwrap().count(), 0);
            assert_eq!(read(target.path(), "ocpasswd").unwrap(), "kept as it was\n");
        }
        for not_backup in [b"plain words".as_slice(), EMPTY] {
            let target = TestDir::new();
            let error =
                stage(&places(&target), not_backup, None, WHOLE, &LIMITS, "a", 1).unwrap_err();
            assert!(error.contains("neither an age file"), "{error}");
        }
    }

    #[test]
    fn a_backup_cut_short_is_refused() {
        let dir = server();
        for seal in [Seal::Plain, sealed()] {
            let (bytes, _) = backup(&dir, &seal, false);
            let cut = &bytes[..bytes.len() - 8];
            let target = TestDir::new();
            let refused = stage(
                &places(&target),
                cut,
                Some(PASSPHRASE),
                WHOLE,
                &LIMITS,
                "a",
                1,
            );
            assert!(refused.is_err(), "{refused:?}");
            assert_eq!(waiting(&places(&target)).unwrap(), None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_are_kept_as_links_and_sockets_are_left_out_by_name() {
        let dir = server();
        std::os::unix::fs::symlink("/etc/ssl/server.pem", dir.path().join("certs/linked.pem"))
            .unwrap();
        let listener =
            std::os::unix::net::UnixListener::bind(dir.path().join("panel/control.sock")).unwrap();
        let (bytes, made) = backup(&dir, &Seal::Plain, false);
        drop(listener);
        assert_eq!(made.left_out, vec!["panel/control.sock".to_owned()]);
        let target = TestDir::new();
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "a",
            1,
        )
        .unwrap();
        apply(&places(&target), 2).unwrap().unwrap();
        assert_eq!(
            fs::read_link(target.path().join("certs/linked.pem")).unwrap(),
            PathBuf::from("/etc/ssl/server.pem")
        );
    }

    #[cfg(unix)]
    #[test]
    fn modes_come_back_as_they_were() {
        use std::os::unix::fs::PermissionsExt;
        let dir = server();
        let set = |path: &str, mode: u32| {
            fs::set_permissions(dir.path().join(path), fs::Permissions::from_mode(mode)).unwrap();
        };
        set("certs/ca-key.pem", 0o600);
        set("certs/ca.pem", 0o644);
        set("certs", 0o700);
        let (bytes, _) = backup(&dir, &Seal::Plain, false);
        let target = TestDir::new();
        stage(
            &places(&target),
            bytes.as_slice(),
            None,
            WHOLE,
            &LIMITS,
            "a",
            1,
        )
        .unwrap();
        apply(&places(&target), 2).unwrap().unwrap();
        let mode = |path: &str| {
            fs::metadata(target.path().join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("certs/ca-key.pem"), 0o600);
        assert_eq!(mode("certs/ca.pem"), 0o644);
        assert_eq!(mode("certs"), 0o700);
    }

    #[test]
    fn the_limits_come_from_the_settings_within_their_ranges() {
        let none = |_name: &str| -> Result<Option<String>, String> { Ok(None) };
        assert_eq!(
            Limits::read(&none).unwrap(),
            Limits {
                max_bytes: 256 * MEGABYTE,
                unpacked_bytes: 1024 * MEGABYTE,
                work_factor: 18,
                min_passphrase: 16,
            }
        );
        let set = |name: &str| -> Result<Option<String>, String> {
            Ok(match name {
                "BACKUP_MAX_MB" => Some("64".to_owned()),
                "BACKUP_WORK_FACTOR" => Some("22".to_owned()),
                other => other.is_empty().then(String::new),
            })
        };
        let limits = Limits::read(&set).unwrap();
        assert_eq!((limits.max_bytes, limits.work_factor), (64 * MEGABYTE, 22));
        for (name, value) in [
            ("BACKUP_WORK_FACTOR", "14"),
            ("BACKUP_WORK_FACTOR", "23"),
            ("BACKUP_MAX_MB", "0"),
            ("BACKUP_PASSPHRASE_MIN_LENGTH", "7"),
            ("BACKUP_UNPACKED_MAX_MB", "many"),
        ] {
            let wrong = |asked: &str| -> Result<Option<String>, String> {
                Ok((asked == name).then(|| value.to_owned()))
            };
            let error = Limits::read(&wrong).unwrap_err();
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn a_download_is_named_for_its_container_and_time() {
        assert_eq!(
            file_name("vpn-1", 1_795_860_000, true),
            "openconnect-vpn-1-2026-11-28T10-00-00Z.tar.gz.age"
        );
        assert_eq!(
            file_name("a/b:c", 1_795_860_000, false),
            "openconnect-abc-2026-11-28T10-00-00Z.tar.gz"
        );
        assert!(file_name("", 0, false).starts_with("openconnect-server-"));
    }

    #[test]
    fn the_secrets_named_are_the_ones_config_dir_holds() {
        let dir = server();
        put(
            dir.path(),
            "panel/settings.env",
            "RADIUS_SECRET=s3cret\nBANNER=hello\n",
        );
        assert_eq!(
            secrets_held(&places(&dir)).unwrap(),
            vec![
                "the VPN users' password hashes",
                "the private key of the certificate authority",
                "the admins' password hashes and authenticator keys",
                "the MaxMind license key",
                "the RADIUS shared secret",
            ]
        );
    }

    #[test]
    fn a_restore_record_is_left_in_a_runtime_directory_the_start_has_not_made() {
        let dir = TestDir::new();
        let runtime = dir.path().join("run").join("ocserv");
        let record = Restored {
            by: "alex".to_owned(),
            detail: "restored the backup".to_owned(),
        };
        leave_restored(&runtime, &record).unwrap();
        let path = runtime.join(RESTORED);
        assert_eq!(take_restored(&path).unwrap(), Some(record));
        assert_eq!(take_restored(&path).unwrap(), None);
    }
}
