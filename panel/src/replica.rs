//! What a new member and a replica do with a primary, with or without the
//! helper running: joining a cluster with an owner's token, writing a
//! primary's changes into this server's files, and the one pull a replica
//! makes before ocserv starts, so it starts with what its primary has.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;

use data_encoding::{BASE64, BASE64URL_NOPAD};

use crate::audit::Record;
use crate::cluster::{Certificates, Cluster, Joined};
use crate::config::{FailoverSettings, JoinSettings};
use crate::failover::{JoinToken, Kind};
use crate::files;
use crate::outbox::{Event, Outbox};
use crate::peer::{self, Answer, Changes, Pull, Request};
use crate::replication::{self, LogChange, Places};

/// What writing a primary's changes did.
pub struct Written {
    /// The names of the shared files written.
    pub names: Vec<String>,
    /// Whether the primary's whole audit log replaced this server's.
    pub log_replaced: bool,
}

/// Joins the cluster `join` names as a member of kind `kind`, by the name,
/// address and failover port `failover` gives, and records its place in
/// the cluster under `data_dir`.
pub fn join(
    data_dir: &Path,
    kind: Kind,
    failover: &FailoverSettings,
    join: &JoinSettings,
    certificates: &mut dyn Certificates,
) -> Result<Cluster, String> {
    let name = failover.name.as_str();
    let token = JoinToken::parse(&join.token)?;
    let (key, request) = certificates.request(name)?;
    let config = peer::join_config(token.pin)?;
    let asked = Request::Join {
        secret: BASE64URL_NOPAD.encode(&token.secret),
        name: name.to_owned(),
        kind,
        host: failover.host.clone(),
        port: failover.port,
        request,
        primary: join.primary.clone(),
    };
    let beat = failover.timings.beat();
    match peer::exchange(&config, &join.primary, None, &asked, beat)? {
        Answer::Joined {
            certificate,
            ca,
            members,
            term,
        } => Cluster::joined(
            data_dir,
            name,
            kind,
            Joined {
                certificate,
                key,
                ca,
                members,
                term,
            },
        ),
        Answer::Refused { reason } => Err(format!("{} refused the join: {reason}", join.primary)),
        Answer::Status { .. }
        | Answer::Changes(_)
        | Answer::NotPrimary { .. }
        | Answer::Granted { .. }
        | Answer::HandingOver => Err(format!(
            "{} replied to the join as if it were another request",
            join.primary
        )),
    }
}

/// Writes a primary's `changes` into this server's files: the shared
/// files, with this server's copies of those replaced or removed kept in
/// `keep` first when it is given; the end of the primary's audit log, or
/// its whole log in place of one that went its own way, whose own lines go
/// to `outbox` first under `own`'s name; and the outbox entries the
/// primary took dropped.
pub fn take_files(
    places: &Places,
    changes: &Changes,
    outbox: &mut Outbox,
    own: &str,
    keep: Option<&Path>,
    now: u64,
) -> Result<Written, String> {
    let names = replication::apply(places, &changes.changes, now, keep)?;
    let path = places.log_path();
    let log_replaced = match &changes.log {
        None => false,
        Some(LogChange::Append { bytes }) => {
            let bytes = BASE64
                .decode(bytes.as_bytes())
                .map_err(|error| format!("the primary's audit lines are not base64: {error}"))?;
            let mut file = files::open_private_append(&path)?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_data())
                .map_err(|error| format!("{}: {error}", path.display()))?;
            false
        }
        Some(LogChange::Replace { bytes }) => {
            let theirs = BASE64
                .decode(bytes.as_bytes())
                .map_err(|error| format!("the primary's audit log is not base64: {error}"))?;
            let theirs = String::from_utf8(theirs)
                .map_err(|error| format!("the primary's audit log is not UTF-8: {error}"))?;
            let ours = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
                Err(error) => return Err(format!("{}: {error}", path.display())),
            };
            for line in replication::own_lines(&ours, &theirs) {
                let mut record: Record = serde_json::from_str(line).map_err(|error| {
                    format!("an audit line of this server's could not be read: {error}")
                })?;
                if record.server.is_none() {
                    record.server = Some(own.to_owned());
                }
                outbox.add(Event::Audit { record })?;
            }
            files::write_private(&path, theirs.as_bytes())?;
            true
        }
    };
    outbox.taken(changes.taken)?;
    Ok(Written {
        names,
        log_replaced,
    })
}

/// Pulls once from the primary before ocserv starts, waiting as a beat of
/// `beat` seconds allows, so a replica starts with the shared files its
/// primary has; a primary pulls nothing. What happened comes back in
/// words.
pub fn pull_once(data_dir: &Path, places: &Places, now: u64, beat: u64) -> Result<String, String> {
    let Some(mut cluster) = Cluster::open(data_dir)? else {
        return Ok("this server is in no cluster".to_owned());
    };
    if cluster.state.kind != Kind::Server {
        return Err(format!(
            "{} contains a witness's failover state, which a VPN server cannot use",
            cluster.dir().display()
        ));
    }
    let client = peer::member_config(&cluster.identity()?)?;
    let mut outbox = Outbox::open(&cluster.outbox_path(), cluster.state.outbox_taken)?;
    for _ in 0..2 {
        if cluster.is_primary() {
            return Ok(format!(
                "this server is the primary of term {}",
                cluster.state.term.number
            ));
        }
        let Some(primary) = cluster.member(&cluster.state.term.primary).cloned() else {
            return Err(format!(
                "the member list names no {}, the primary of term {}",
                cluster.state.term.primary, cluster.state.term.number
            ));
        };
        let manifest = places.manifest()?;
        let codes = match manifest.get(replication::CODES) {
            Some(held) => Some(
                fs::read_to_string(&held.path)
                    .map_err(|error| format!("{}: {error}", held.path.display()))?,
            ),
            None => None,
        };
        let pull = Request::Pull(Box::new(Pull {
            term: cluster.state.term.clone(),
            have: replication::have(&manifest),
            log: replication::log_position(&places.log_path())?,
            codes,
            outbox: outbox.pending().to_vec(),
            digest: replication::config_digest(&manifest)?,
        }));
        match peer::exchange(
            &client,
            &primary.address,
            Some(&primary.fingerprint),
            &pull,
            beat,
        )? {
            Answer::Changes(changes) => {
                let keep = cluster
                    .state
                    .stepped_down
                    .map(|term| cluster.keep_dir(term, now));
                let own = cluster.state.name.clone();
                let written =
                    take_files(places, &changes, &mut outbox, &own, keep.as_deref(), now)?;
                cluster.state.outbox_taken = changes.taken;
                cluster.state.stepped_down = None;
                if changes.term.is_after(&cluster.state.term) {
                    cluster.state.term = changes.term.clone();
                }
                cluster.save_state()?;
                return Ok(format!(
                    "took {} shared files from {}, the primary",
                    written.names.len(),
                    primary.name
                ));
            }
            Answer::NotPrimary { term } => {
                if !term.is_after(&cluster.state.term) {
                    return Err(format!(
                        "{} is not the primary, and names no later term",
                        primary.name
                    ));
                }
                cluster.state.term = term;
                cluster.save_state()?;
            }
            Answer::Refused { reason } => {
                return Err(format!("{} refused the pull: {reason}", primary.name));
            }
            Answer::Status { .. }
            | Answer::Joined { .. }
            | Answer::Granted { .. }
            | Answer::HandingOver => {
                return Err(format!(
                    "{} replied to the pull as if it were another request",
                    primary.name
                ));
            }
        }
    }
    Err("the primary changed twice while this server pulled".to_owned())
}
