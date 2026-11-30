//! The service's part in backups: the Settings page's Backups tab, a backup
//! made for download and read in pieces, and a restore received in pieces,
//! checked whole and staged for the next start. Making a backup and
//! checking a restore are slow, so [`super::slow::answer`] runs them
//! outside the service's lock, between a begin and a finish.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use data_encoding::BASE64;

use super::slow::{Step, Work};
use super::*;
use crate::backup::{self, Choices, Limits, MEGABYTE, Places, Seal};
use crate::clock;
use crate::protocol::{BackupsView, WaitingRestore};
use crate::units;

/// The refusal for an admin who is not an owner on the Backups tab.
const BACKUP_OWNERS: &str = "only owners can make and restore backups";

/// The largest piece of a made backup that one response sends: half of
/// the largest message, so the piece fits in base64 with room to spare.
pub const BACKUP_PIECE: usize = (MAX_MESSAGE >> 1) as usize;

/// What the service keeps for backups between requests.
pub struct Backups {
    places: Places,
    /// The container's host name, which backup.json names.
    instance: String,
    /// Made backups waiting to be read, by their ids.
    made: HashMap<String, MadeBackup>,
    /// Backups being received for a restore, by their ids.
    uploads: HashMap<String, Upload>,
}

impl Backups {
    pub fn new(places: Places, instance: String) -> Backups {
        Backups {
            places,
            instance,
            made: HashMap::new(),
            uploads: HashMap::new(),
        }
    }
}

/// A made backup waiting to be read, by the admin who made it.
struct MadeBackup {
    path: PathBuf,
    size: u64,
    admin: String,
}

/// A backup being received for a restore, by the admin who sends it.
struct Upload {
    path: PathBuf,
    file: File,
    size: u64,
    admin: String,
}

/// The slow part of making a backup or checking a restore.
pub(super) enum Slow {
    Make {
        places: Places,
        about: backup::About,
        seal: Seal,
        limits: Limits,
    },
    Check {
        places: Places,
        upload: PathBuf,
        passphrase: Option<Zeroizing<String>>,
        choices: Choices,
        limits: Limits,
    },
}

/// What the slow part of making a backup or checking a restore came to.
pub(super) enum Finished {
    Made(Result<(PathBuf, backup::Made, backup::About, bool), String>),
    Checked(Result<backup::Plan, String>),
}

impl Slow {
    /// Makes the backup or checks the restore `admin` asked for at `now`; it
    /// needs no lock.
    pub(super) fn run(self, admin: &str, now: u64) -> Finished {
        match self {
            Slow::Make {
                places,
                about,
                seal,
                limits,
            } => {
                let sealed = matches!(seal, Seal::Passphrase(_));
                Finished::Made(
                    make_file(&places, &about, &seal, &limits)
                        .map(|(path, made)| (path, made, about, sealed)),
                )
            }
            Slow::Check {
                places,
                upload,
                passphrase,
                choices,
                limits,
            } => Finished::Checked(check_file(
                &places,
                &upload,
                passphrase.as_deref().map(String::as_str),
                choices,
                &limits,
                admin,
                now,
            )),
        }
    }
}

impl Service {
    /// The Backups tab: the restore waiting for the next start and the
    /// secrets a backup would contain.
    pub(super) fn backups_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        match self.owner_session(token, "backup.view", BACKUP_OWNERS, now)? {
            Ok(_session) => {}
            Err(refusal) => return Ok(refusal),
        }
        let waiting = match backup::waiting(&self.backups.places)? {
            Some(plan) => Some(waiting_view(&plan)?),
            None => None,
        };
        let limits = self.backup_limits()?;
        Ok(Response::Backups {
            view: BackupsView {
                waiting,
                secrets: backup::secrets_held(&self.backups.places)?
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                min_passphrase: u64::try_from(limits.min_passphrase)
                    .map_err(|error| format!("the passphrase length does not fit: {error}"))?,
            },
        })
    }

    /// The settings a backup and a restore follow, from what the container
    /// runs with.
    fn backup_limits(&self) -> Result<Limits, String> {
        Limits::read(&|name| self.running(name))
    }

    /// Checks who asks for a backup, and how it is to be sealed, before the
    /// slow part makes it.
    pub(super) fn begin_backup(
        &mut self,
        token: &str,
        csrf: &str,
        passphrase: Option<&str>,
        databases: bool,
        now: u64,
    ) -> Result<Step, String> {
        let action = "backup.make";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(Step::Answered(refused)),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Step::Answered(Response::Denied));
        }
        let from = session.from.to_string();
        let limits = self.backup_limits()?;
        let refusal = if !matches!(self.admin_of(&session)?.role, Role::Owner) {
            Some(BACKUP_OWNERS.to_owned())
        } else {
            match passphrase {
                Some("") => {
                    Some("give the backup a passphrase, or choose a plain backup".to_owned())
                }
                Some(passphrase) => backup::check_passphrase(passphrase, &limits).err(),
                None => None,
            }
        };
        if let Some(message) = refusal {
            self.audit.record(
                now,
                &session.admin,
                &from,
                action,
                Outcome::Denied,
                &message,
            )?;
            return Ok(Step::Answered(Response::Invalid { message }));
        }
        let seal = match passphrase {
            Some(passphrase) => Seal::Passphrase(Zeroizing::new(passphrase.to_owned())),
            None => Seal::Plain,
        };
        let about = backup::About {
            format: backup::FORMAT,
            made: now,
            image: env!("CARGO_PKG_VERSION").to_owned(),
            instance: self.backups.instance.clone(),
            location_databases: databases,
        };
        Ok(Step::Slow(Work {
            slow: slow::Slow::Backup(Slow::Make {
                places: self.backups.places.clone(),
                about,
                seal,
                limits,
            }),
            admin: session.admin,
            from,
            now,
        }))
    }

    /// Checks who asks for a restore check and takes its upload before the
    /// slow part checks it.
    pub(super) fn begin_check(
        &mut self,
        token: &str,
        csrf: &str,
        id: &str,
        passphrase: Option<&str>,
        choices: Choices,
        now: u64,
    ) -> Result<Step, String> {
        let action = "backup.restore";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(Step::Answered(refused)),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Step::Answered(Response::Denied));
        }
        let from = session.from.to_string();
        let refusal = if !matches!(self.admin_of(&session)?.role, Role::Owner) {
            Some(BACKUP_OWNERS.to_owned())
        } else {
            match self.backups.uploads.get(id) {
                Some(upload) if upload.admin == session.admin => None,
                Some(_) | None => {
                    Some("that upload is no longer open; send the backup again".to_owned())
                }
            }
        };
        if let Some(message) = refusal {
            self.audit.record(
                now,
                &session.admin,
                &from,
                action,
                Outcome::Denied,
                &message,
            )?;
            return Ok(Step::Answered(Response::Invalid { message }));
        }
        let upload = self
            .backups
            .uploads
            .remove(id)
            .ok_or("an upload checked a moment ago is gone")?;
        upload
            .file
            .sync_all()
            .map_err(|error| format!("{}: {error}", upload.path.display()))?;
        Ok(Step::Slow(Work {
            slow: slow::Slow::Backup(Slow::Check {
                places: self.backups.places.clone(),
                upload: upload.path,
                passphrase: passphrase.map(|passphrase| Zeroizing::new(passphrase.to_owned())),
                choices,
                limits: self.backup_limits()?,
            }),
            admin: session.admin,
            from,
            now,
        }))
    }

    /// Records what making a backup or checking a restore `admin` asked for
    /// from `from` came to, and replies to it.
    pub(super) fn finished_backup(
        &mut self,
        finished: Finished,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        match finished {
            Finished::Made(Ok((path, made, about, sealed))) => {
                let id = secret::token()?;
                self.backups.made.insert(
                    id.clone(),
                    MadeBackup {
                        path,
                        size: made.size,
                        admin: admin.to_owned(),
                    },
                );
                self.audit.record(
                    now,
                    admin,
                    from,
                    "backup.make",
                    Outcome::Allowed,
                    &made_detail(&made, &about, sealed),
                )?;
                Ok(Response::BackupMade {
                    id,
                    size: made.size,
                    made: about.made,
                    sealed,
                })
            }
            Finished::Made(Err(message)) => {
                self.audit
                    .record(now, admin, from, "backup.make", Outcome::Denied, &message)?;
                Ok(Response::Invalid { message })
            }
            Finished::Checked(Ok(plan)) => {
                self.audit.record(
                    now,
                    admin,
                    from,
                    "backup.restore",
                    Outcome::Allowed,
                    &staged_detail(&plan),
                )?;
                Ok(Response::RestoreStaged {
                    waiting: waiting_view(&plan)?,
                })
            }
            Finished::Checked(Err(message)) => {
                self.audit.record(
                    now,
                    admin,
                    from,
                    "backup.restore",
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }

    /// The piece of the made backup `id` from `offset`; the last piece ends
    /// the download and the helper's copy.
    pub(super) fn read_backup(
        &mut self,
        token: &str,
        id: &str,
        offset: u64,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.owner_session(token, "backup.make", BACKUP_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let (piece, last) = match self.backups.made.get(id) {
            Some(made) if made.admin == session.admin => read_piece(&made.path, offset, made.size)?,
            Some(_) | None => {
                return Ok(Response::Invalid {
                    message: "that backup is no longer waiting to be downloaded; make it again"
                        .to_owned(),
                });
            }
        };
        if last && let Some(made) = self.backups.made.remove(id) {
            fs::remove_file(&made.path)
                .map_err(|error| format!("{}: {error}", made.path.display()))?;
        }
        Ok(Response::BackupPart {
            bytes: BASE64.encode(&piece),
            last,
        })
    }

    /// Drops the made backup `id`, whose download ended early.
    pub(super) fn drop_backup(
        &mut self,
        token: &str,
        id: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.owner_session(token, "backup.make", BACKUP_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let mine = self
            .backups
            .made
            .get(id)
            .is_some_and(|made| made.admin == session.admin);
        if mine && let Some(made) = self.backups.made.remove(id) {
            fs::remove_file(&made.path)
                .map_err(|error| format!("{}: {error}", made.path.display()))?;
        }
        Ok(Response::Done)
    }

    /// Starts receiving a backup to restore.
    pub(super) fn begin_restore(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "backup.restore";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let refusal = if !matches!(self.admin_of(&session)?.role, Role::Owner) {
            Some(BACKUP_OWNERS)
        } else if backup::waiting(&self.backups.places)?.is_some() {
            Some("a restore already waits for the next start; cancel it first")
        } else {
            None
        };
        if let Some(message) = refusal {
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                action,
                Outcome::Denied,
                message,
            )?;
            return Ok(Response::Invalid {
                message: message.to_owned(),
            });
        }
        let (path, file) = backup::work_file(&self.backups.places, "upload")?;
        let id = secret::token()?;
        self.backups.uploads.insert(
            id.clone(),
            Upload {
                path,
                file,
                size: 0,
                admin: session.admin,
            },
        );
        Ok(Response::RestoreBegun { id })
    }

    /// Adds a piece, in base64, to the backup the restore `id` receives.
    pub(super) fn restore_part(
        &mut self,
        token: &str,
        id: &str,
        bytes: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.owner_session(token, "backup.restore", BACKUP_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let limits = self.backup_limits()?;
        let Some(upload) = self
            .backups
            .uploads
            .get_mut(id)
            .filter(|upload| upload.admin == session.admin)
        else {
            return Ok(Response::Invalid {
                message: "that upload is no longer open; send the backup again".to_owned(),
            });
        };
        let piece = Zeroizing::new(
            BASE64
                .decode(bytes.as_bytes())
                .map_err(|error| format!("a piece of the backup is not base64: {error}"))?,
        );
        let size = upload.size.saturating_add(
            u64::try_from(piece.len())
                .map_err(|error| format!("a piece's size does not fit: {error}"))?,
        );
        if size <= limits.max_bytes {
            upload
                .file
                .write_all(&piece)
                .map_err(|error| format!("{}: {error}", upload.path.display()))?;
            upload.size = size;
            return Ok(Response::Done);
        }
        let message = format!(
            "the backup is larger than the {} MB BACKUP_MAX_MB allows",
            limits.max_bytes / MEGABYTE
        );
        if let Some(dropped) = self.backups.uploads.remove(id) {
            fs::remove_file(&dropped.path)
                .map_err(|error| format!("{}: {error}", dropped.path.display()))?;
        }
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            "backup.restore",
            Outcome::Denied,
            &message,
        )?;
        Ok(Response::Invalid { message })
    }

    /// Drops the restore waiting for the next start.
    pub(super) fn cancel_restore(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "backup.restore.cancel";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let from = session.from.to_string();
        if !matches!(self.admin_of(&session)?.role, Role::Owner) {
            self.audit.record(
                now,
                &session.admin,
                &from,
                action,
                Outcome::Denied,
                BACKUP_OWNERS,
            )?;
            return Ok(Response::Invalid {
                message: BACKUP_OWNERS.to_owned(),
            });
        }
        let Some(plan) = backup::waiting(&self.backups.places)? else {
            return Ok(Response::Invalid {
                message: "no restore waits for the next start".to_owned(),
            });
        };
        backup::cancel(&self.backups.places)?;
        self.audit.record(
            now,
            &session.admin,
            &from,
            action,
            Outcome::Allowed,
            &format!(
                "cancelled the restore of the backup made at {} in {}",
                clock::rfc3339(plan.about.made),
                plan.about.instance
            ),
        )?;
        Ok(Response::Done)
    }
}

/// Makes a backup into a new file in the working directory.
fn make_file(
    places: &Places,
    about: &backup::About,
    seal: &Seal,
    limits: &Limits,
) -> Result<(PathBuf, backup::Made), String> {
    let (path, file) = backup::work_file(places, "made")?;
    let written = backup::make(places, about, seal, limits, BufWriter::new(file)).and_then(
        |(writer, made)| {
            writer
                .into_inner()
                .map_err(|error| format!("the backup could not be written: {error}"))?
                .sync_all()
                .map_err(|error| format!("the backup could not be written: {error}"))?;
            Ok(made)
        },
    );
    match written {
        Ok(made) => Ok((path, made)),
        Err(error) => Err(match fs::remove_file(&path) {
            Ok(()) => error,
            Err(undo) => format!("{error}; {} could not be removed: {undo}", path.display()),
        }),
    }
}

/// Checks and stages the backup received in `upload`, which goes either
/// way; one that cannot go is left for the helper's next start to clear,
/// and said so in the container log.
fn check_file(
    places: &Places,
    upload: &Path,
    passphrase: Option<&str>,
    choices: Choices,
    limits: &Limits,
    by: &str,
    now: u64,
) -> Result<backup::Plan, String> {
    let checked = File::open(upload)
        .map_err(|error| format!("{}: {error}", upload.display()))
        .and_then(|file| {
            backup::stage(
                places,
                BufReader::new(file),
                passphrase,
                choices,
                limits,
                by,
                now,
            )
        });
    if let Err(error) = fs::remove_file(upload) {
        eprintln!(
            "ocpanel helper: the received backup {} could not be removed: {error}",
            upload.display()
        );
    }
    checked
}

/// The piece of the file at `path`, `size` bytes long, that starts at
/// `offset`, and whether it reaches the end.
fn read_piece(path: &Path, offset: u64, size: u64) -> Result<(Vec<u8>, bool), String> {
    let left = size
        .checked_sub(offset)
        .ok_or_else(|| format!("a piece from {offset} lies past the backup's {size} bytes"))?;
    let most = u64::try_from(BACKUP_PIECE)
        .map_err(|error| format!("a piece's size does not fit: {error}"))?;
    let length = left.min(most);
    let mut piece = vec![
        0u8;
        usize::try_from(length)
            .map_err(|error| format!("a piece's size does not fit: {error}"))?
    ];
    let mut file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut piece))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok((piece, length == left))
}

/// A waiting restore as the Backups tab shows it.
fn waiting_view(plan: &backup::Plan) -> Result<WaitingRestore, String> {
    let files = plan
        .entries
        .iter()
        .filter(|entry| entry.kind != backup::Kind::Directory)
        .count();
    Ok(WaitingRestore {
        made: plan.about.made,
        instance: plan.about.instance.clone(),
        image: plan.about.image.clone(),
        location_databases: plan.about.location_databases,
        by: plan.by.clone(),
        staged: plan.staged,
        remove_missing: plan.choices.remove_missing,
        keep_replaced: plan.choices.keep_replaced,
        files: u64::try_from(files)
            .map_err(|error| format!("the number of files does not fit: {error}"))?,
    })
}

/// The audit detail of a backup made.
fn made_detail(made: &backup::Made, about: &backup::About, sealed: bool) -> String {
    let kind = match sealed {
        true => "an encrypted",
        false => "a plain",
    };
    let databases = match about.location_databases {
        true => "with",
        false => "without",
    };
    let mut detail = format!(
        "made {kind} backup of {} with {} files and links, {databases} the location databases",
        units::amount(made.size),
        units::count(made.files)
    );
    if !made.left_out.is_empty() {
        detail.push_str(&format!(
            "; left out {}, which a backup never includes",
            made.left_out.join(", ")
        ));
    }
    detail
}

/// The audit detail of a restore staged for the next start.
fn staged_detail(plan: &backup::Plan) -> String {
    let missing = match plan.choices.remove_missing {
        true => "removing files not in the backup",
        false => "leaving files not in the backup",
    };
    let kept = match plan.choices.keep_replaced {
        true => "keeping what it replaces",
        false => "keeping no copies",
    };
    format!(
        "checked the backup made at {} in {}, which replaces /config at the next start, \
         {missing} and {kept}",
        clock::rfc3339(plan.about.made),
        plan.about.instance
    )
}
