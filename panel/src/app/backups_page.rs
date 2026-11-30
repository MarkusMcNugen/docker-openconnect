//! The Settings page's Backups tab: a backup downloaded in pieces from the
//! helper as the browser reads it, a restore uploaded to the helper in
//! pieces as the browser sends it, and a waiting restore's cancel, each in
//! a modal dialog. Only owners see the cards.

use axum::body::{Body, Bytes};
use axum::extract::Multipart;
use axum::extract::multipart::Field;
use data_encoding::BASE64;
use zeroize::Zeroizing;

use super::*;
use crate::protocol::WaitingRestore;
use crate::service::BACKUP_PIECE;

/// The Backups tab's slug, where its forms come back to.
pub(super) const TAB: &str = "backups";

/// What the Backups tab shows below its settings.
pub(super) struct BackupsCard {
    /// The restore waiting for the next start, if one does.
    pub(super) waiting: Option<Waiting>,
    /// The secrets a backup of this server contains, by what they are.
    pub(super) secrets: Vec<String>,
    /// The shortest passphrase a backup takes, in characters.
    pub(super) min_passphrase: u64,
    /// A passphrase made for the dialog's Make one button.
    pub(super) made_passphrase: String,
}

/// A restore waiting for the next start, as the tab shows it.
pub(super) struct Waiting {
    pub(super) made: Stamp,
    pub(super) instance: String,
    pub(super) image: String,
    pub(super) by: String,
    pub(super) staged: Stamp,
    pub(super) files: String,
    pub(super) remove_missing: bool,
    pub(super) keep_replaced: bool,
    pub(super) location_databases: bool,
}

fn waiting(restore: WaitingRestore) -> Waiting {
    Waiting {
        made: stamp(restore.made),
        instance: restore.instance,
        image: restore.image,
        by: restore.by,
        staged: stamp(restore.staged),
        files: crate::units::count(restore.files),
        remove_missing: restore.remove_missing,
        keep_replaced: restore.keep_replaced,
        location_databases: restore.location_databases,
    }
}

/// The Backups tab's cards, from the helper's reply; else the page to
/// respond with instead.
pub(super) async fn card(app: &App, who: &Who) -> Result<BackupsCard, Box<Response>> {
    let answer = app
        .helper
        .call(Ask::Backups {
            session: who.session.clone(),
        })
        .await;
    let view = match answer {
        Ok(Answer::Backups { view }) => view,
        Ok(Answer::Denied) => return Err(Box::new(see_other("/login", &[]))),
        Ok(Answer::Invalid { message }) => {
            return Err(Box::new(plain(StatusCode::FORBIDDEN, &sentence(&message))));
        }
        Ok(other) => {
            return Err(Box::new(failure(&format!(
                "the helper replied to a request for the Backups tab with {other:?}"
            ))));
        }
        Err(error) => return Err(Box::new(failure(&error))),
    };
    let made_passphrase =
        crate::passphrase::generate().map_err(|error| Box::new(failure(&error)))?;
    Ok(BackupsCard {
        waiting: view.waiting.map(waiting),
        secrets: view.secrets,
        min_passphrase: view.min_passphrase,
        made_passphrase,
    })
}

/// The Backups tab again, with the helper's refusal.
async fn refused(app: &App, who: &Who, message: &str) -> Response {
    let notice = Some(Notice::refused(sentence(message)));
    server_settings_view(app, who, notice, Some(TAB)).await
}

#[derive(Deserialize)]
pub(super) struct DownloadForm {
    csrf: String,
    #[serde(default)]
    passphrase: String,
    plain: Option<String>,
    location_databases: Option<String>,
}

/// Makes a backup and sends it to the browser as the helper sends it.
pub(super) async fn download(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DownloadForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let DownloadForm {
        csrf,
        passphrase,
        plain,
        location_databases,
    } = form;
    let passphrase = Zeroizing::new(passphrase);
    let answer = app
        .bulk
        .call(Ask::MakeBackup {
            session: who.session.clone(),
            csrf,
            passphrase: plain.is_none().then(|| passphrase.to_string()),
            location_databases: location_databases.is_some(),
        })
        .await;
    drop(passphrase);
    match answer {
        Ok(Answer::BackupMade {
            id,
            size,
            made,
            sealed,
        }) => send_backup(app, who.session, id, size, made, sealed),
        Ok(Answer::Denied) => see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => refused(&app, &who, &message).await,
        Ok(other) => failure(&format!(
            "the helper replied to a request for a backup with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The made backup `id` as a download, read from the helper a piece at a
/// time as the browser takes it.
fn send_backup(
    app: App,
    session: String,
    id: String,
    size: u64,
    made: u64,
    sealed: bool,
) -> Response {
    let name = crate::backup::file_name(&app.instance, made, sealed);
    let reading = Reading {
        offset: 0,
        unread: Unread {
            helper: app.bulk.clone(),
            session,
            id,
            done: false,
        },
    };
    let pieces = futures_util::stream::unfold(Some(reading), |state| async move {
        let mut reading = state?;
        let request = Ask::ReadBackup {
            session: reading.unread.session.clone(),
            id: reading.unread.id.clone(),
            offset: reading.offset,
        };
        let piece = match reading.unread.helper.call(request).await {
            Ok(Answer::BackupPart { bytes, last }) => BASE64
                .decode(bytes.as_bytes())
                .map(|piece| (piece, last))
                .map_err(|error| format!("a piece of the backup is not base64: {error}")),
            Ok(other) => Err(format!(
                "the helper replied to a request for a piece of the backup with {other:?}"
            )),
            Err(error) => Err(error),
        };
        match piece {
            Ok((piece, true)) => {
                reading.unread.done = true;
                Some((Ok(Bytes::from(piece)), None))
            }
            Ok((piece, false)) => match u64::try_from(piece.len()) {
                Ok(length) => {
                    reading.offset += length;
                    Some((Ok(Bytes::from(piece)), Some(reading)))
                }
                Err(error) => Some((Err(std::io::Error::other(error)), None)),
            },
            Err(error) => {
                eprintln!("ocpanel web: a backup's download stopped: {error}");
                Some((Err(std::io::Error::other(error)), None))
            }
        }
    });
    let mut response = Response::new(Body::from_stream(pieces));
    let content_type = match sealed {
        true => "application/octet-stream",
        false => "application/gzip",
    };
    let disposition = match HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        Ok(disposition) => disposition,
        Err(error) => return failure(&format!("the backup's name {name} cannot be sent: {error}")),
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Where a download stands: the next piece's offset and the backup it
/// reads.
struct Reading {
    offset: u64,
    unread: Unread,
}

/// A made backup a download reads. Dropped before its last piece, as when
/// the browser goes away, it sends the helper a request to drop its copy.
struct Unread {
    helper: Helper,
    session: String,
    id: String,
    done: bool,
}

impl Drop for Unread {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let helper = self.helper.clone();
        let request = Ask::DropBackup {
            session: self.session.clone(),
            id: self.id.clone(),
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    match helper.call(request).await {
                        Ok(Answer::Done) => {}
                        Ok(other) => eprintln!(
                            "ocpanel web: the helper replied to dropping an unread backup with \
                             {other:?}"
                        ),
                        Err(error) => {
                            eprintln!(
                                "ocpanel web: an unread backup could not be dropped: {error}"
                            );
                        }
                    }
                });
            }
            Err(error) => {
                eprintln!("ocpanel web: an unread backup could not be dropped: {error}");
            }
        }
    }
}

/// Receives the restore form, sending its backup to the helper as it
/// arrives, then has the helper check it whole.
pub(super) async fn restore(
    State(app): State<App>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    match receive(&app, &who, &mut form).await {
        Ok(response) => response,
        Err(error) => failure(&error),
    }
}

async fn receive(app: &App, who: &Who, form: &mut Multipart) -> Result<Response, String> {
    let mut csrf = None;
    let mut passphrase = Zeroizing::new(String::new());
    let mut remove_missing = false;
    let mut keep_replaced = false;
    let mut upload = None;
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|error| format!("the restore form could not be read: {error}"))?
    {
        let name = field.name().map(str::to_owned);
        match name.as_deref() {
            Some("csrf") => csrf = Some(small_text(field).await?),
            Some("passphrase") => passphrase = small_text(field).await?,
            Some("remove_missing") => remove_missing = true,
            Some("keep_replaced") => keep_replaced = true,
            Some("backup") => {
                let Some(csrf) = csrf.as_deref() else {
                    return Ok(bad_request(
                        "the restore form carried no CSRF token before its file",
                    ));
                };
                if field.file_name().is_none_or(str::is_empty) {
                    continue;
                }
                match send_upload(app, who, csrf, field).await? {
                    Ok(id) => upload = Some(id),
                    Err(response) => return Ok(response),
                }
            }
            Some(other) => {
                return Ok(bad_request(&format!(
                    "the restore form has no field {other}"
                )));
            }
            None => return Ok(bad_request("the restore form has a field without a name")),
        }
    }
    let Some(csrf) = csrf else {
        return Ok(bad_request("the restore form carried no CSRF token"));
    };
    let Some(id) = upload else {
        return Ok(refused(app, who, "choose the backup to restore").await);
    };
    let answer = app
        .bulk
        .call(Ask::CheckRestore {
            session: who.session.clone(),
            csrf: csrf.to_string(),
            id,
            passphrase: (!passphrase.is_empty()).then(|| passphrase.to_string()),
            remove_missing,
            keep_replaced,
        })
        .await?;
    Ok(match answer {
        Answer::RestoreStaged { .. } => see_other("/settings/backups?done=restore-staged", &[]),
        Answer::Denied => see_other("/login", &[]),
        Answer::Invalid { message } => refused(app, who, &message).await,
        other => failure(&format!(
            "the helper replied to a restore's check with {other:?}"
        )),
    })
}

/// The text of one of the restore form's small fields, which may contain no
/// more than a whole form elsewhere does.
async fn small_text(mut field: Field<'_>) -> Result<Zeroizing<String>, String> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|error| format!("the restore form could not be read: {error}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_FORM {
            return Err("a field of the restore form is longer than a form may be".to_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|error| format!("a field of the restore form is not UTF-8: {error}"))
}

/// Begins a restore and sends the backup in `field` to the helper in
/// pieces; returns its id, or the page to send the browser when the
/// helper refuses.
async fn send_upload(
    app: &App,
    who: &Who,
    csrf: &str,
    mut field: Field<'_>,
) -> Result<Result<String, Response>, String> {
    let begun = app
        .bulk
        .call(Ask::BeginRestore {
            session: who.session.clone(),
            csrf: csrf.to_owned(),
        })
        .await?;
    let id = match begun {
        Answer::RestoreBegun { id } => id,
        Answer::Denied => return Ok(Err(see_other("/login", &[]))),
        Answer::Invalid { message } => return Ok(Err(refused(app, who, &message).await)),
        other => {
            return Err(format!(
                "the helper replied to a restore's start with {other:?}"
            ));
        }
    };
    let mut piece = Vec::with_capacity(BACKUP_PIECE);
    loop {
        let chunk = field
            .chunk()
            .await
            .map_err(|error| format!("the backup could not be received: {error}"))?;
        let finished = chunk.is_none();
        if let Some(chunk) = chunk {
            piece.extend_from_slice(&chunk);
        }
        while piece.len() >= BACKUP_PIECE || (finished && !piece.is_empty()) {
            let rest = piece.split_off(piece.len().min(BACKUP_PIECE));
            let sent = std::mem::replace(&mut piece, rest);
            let answer = app
                .bulk
                .call(Ask::RestorePart {
                    session: who.session.clone(),
                    id: id.clone(),
                    bytes: BASE64.encode(&sent),
                })
                .await?;
            match answer {
                Answer::Done => {}
                Answer::Denied => return Ok(Err(see_other("/login", &[]))),
                Answer::Invalid { message } => return Ok(Err(refused(app, who, &message).await)),
                other => {
                    return Err(format!(
                        "the helper replied to a piece of a restore with {other:?}"
                    ));
                }
            }
        }
        if finished {
            return Ok(Ok(id));
        }
    }
}

#[derive(Deserialize)]
pub(super) struct CancelForm {
    csrf: String,
}

/// Cancels the restore waiting for the next start.
pub(super) async fn cancel(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CancelForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let answer = app
        .helper
        .call(Ask::CancelRestore {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    match answer {
        Ok(Answer::Done) => see_other("/settings/backups?done=restore-cancelled", &[]),
        Ok(Answer::Denied) => see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => refused(&app, &who, &message).await,
        Ok(other) => failure(&format!(
            "the helper replied to a restore's cancel with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}
