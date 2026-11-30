//! The service's part in a cluster: refusing changes on a server that may
//! not take them, forwarding what happens on a replica to its primary, the
//! beat's exchanges with the other members and what comes back from them,
//! what this server replies to the others, joins, promotion and handing the
//! role over. The decisions come from `crate::failover` and the files from
//! `crate::replication`; this is where they meet the stores the service
//! keeps in memory.

use std::sync::Arc;

use rustls::ClientConfig;

use super::*;
use crate::cluster::{self, Certificates, Cluster};
use crate::failover::{
    self as decide, Ask, Kind, Member as ClusterMember, Promotion, Term, Timings,
};
use crate::outbox::{Event as Forwarded, Outbox, Taken};
use crate::peer::{self, Answer, Changes, Pull, Request as PeerRequest};
use crate::protocol::{ClusterView, FailoverView, MemberView, TokenView};
use crate::replica;
use crate::replication::{self, Manifest, Places};

/// The refusal for an admin who is not an owner on the Failover page.
const FAILOVER_OWNERS: &str = "only owners can change failover";

/// What this server is to a cluster, from the helper's start, while
/// FAILOVER_ENABLED is on.
pub struct Failover {
    /// The name this server founds or joins a cluster with, its failover
    /// port, and the host the other members reach it at when
    /// FAILOVER_ADDRESS names one.
    pub name: String,
    pub port: u16,
    pub host: Option<String>,
    /// The panel's data directory, and where the shared files are.
    pub data_dir: PathBuf,
    pub places: Places,
    pub certificates: Box<dyn Certificates>,
    /// When the helper started.
    pub started: u64,
    /// How long failover's steps take.
    pub timings: Timings,
    /// This server's place in its cluster, once it is in one.
    pub member: Option<Membership>,
}

/// A server's place in a cluster, and what it heard since the helper
/// started.
pub struct Membership {
    pub cluster: Cluster,
    pub taken: Taken,
    /// The settings this server reaches the other members with.
    pub client: Arc<ClientConfig>,
    /// When each member last replied, by name.
    pub heard: BTreeMap<String, u64>,
    /// Why the last exchange with each member failed, by name.
    pub problems: BTreeMap<String, String>,
    /// When this replica's primary last replied to a pull.
    pub primary_heard: Option<u64>,
    /// Since when this replica has held every change its primary made.
    pub in_step_since: Option<u64>,
    /// The digest of the primary's users.oath, from its last reply.
    pub primary_codes: Option<String>,
    /// The server this primary is handing its role to.
    pub handing_over: Option<Handover>,
    /// When an owner asked for this replica to be promoted.
    pub promoting: Option<u64>,
    /// When the witness last replied, and how long it had not heard from
    /// the primary then.
    pub witness_said: Option<(u64, Option<u64>)>,
}

impl Membership {
    pub fn new(cluster: Cluster) -> Result<Membership, String> {
        let taken = Taken::open(&cluster.dir().join("taken.json"))?;
        let client = peer::member_config(&cluster.identity()?)?;
        Ok(Membership {
            cluster,
            taken,
            client,
            heard: BTreeMap::new(),
            problems: BTreeMap::new(),
            primary_heard: None,
            in_step_since: None,
            primary_codes: None,
            handing_over: None,
            promoting: None,
            witness_said: None,
        })
    }
}

/// A primary handing its role to another server.
pub struct Handover {
    pub to: String,
    pub failback: bool,
    pub since: u64,
    /// Whether `to` has every change this server made, so the term can
    /// move.
    pub ready: bool,
}

/// One exchange the beat makes with another member.
pub struct Exchange {
    pub to: ClusterMember,
    pub request: PeerRequest,
}

/// What the beat thread sends this beat, and the settings it connects
/// with.
pub struct Beat {
    pub client: Arc<ClientConfig>,
    pub exchanges: Vec<Exchange>,
}

/// An exchange and how it went.
pub struct Heard {
    pub exchange: Exchange,
    pub answer: Result<Answer, String>,
}

/// Names this server in the audit log as the member it is, and sends a
/// replica's lines to its outbox, before the service starts.
pub fn prepare_audit(audit: &mut Audit, failover: &Failover) -> Result<(), String> {
    let Some(member) = &failover.member else {
        return Ok(());
    };
    let state = &member.cluster.state;
    audit.name_server(&state.name);
    if !member.cluster.is_primary() {
        audit.forward_to(Outbox::open(
            &member.cluster.outbox_path(),
            state.outbox_taken,
        )?);
    }
    Ok(())
}

impl Service {
    pub(super) fn membership(&self) -> Option<&Membership> {
        self.failover.as_ref()?.member.as_ref()
    }

    fn membership_mut(&mut self) -> Option<&mut Membership> {
        self.failover.as_mut()?.member.as_mut()
    }

    /// Why this server takes no changes to what its cluster shares now;
    /// none when it takes them, or is in no cluster.
    pub(super) fn refusing_changes(&self, now: u64) -> Option<String> {
        let failover = self.failover.as_ref()?;
        let member = failover.member.as_ref()?;
        let cluster = &member.cluster;
        if !cluster.is_primary() {
            return Some(format!(
                "this server is a replica of {}; make changes on that server's panel",
                cluster.state.term.primary
            ));
        }
        if let Some(handover) = &member.handing_over {
            return Some(format!(
                "this server is handing its role to {} and takes no changes meanwhile",
                handover.to
            ));
        }
        let timings = &failover.timings;
        match decide::accepts_changes(
            &cluster.members,
            &cluster.state.name,
            &member.heard,
            now,
            timings,
        ) {
            true => None,
            false => Some(format!(
                "this server has not heard from the witness or another server within {} \
                 seconds, so it accepts no changes until one replies",
                timings.stand_down_after()
            )),
        }
    }

    /// Whether this server is a replica, whose bans and expired blocks are
    /// its primary's to count and lift.
    pub(super) fn is_replica(&self) -> bool {
        self.audit.outbox().is_some()
    }

    /// Puts `event` in the outbox when this server is a replica.
    pub(super) fn forward(&mut self, event: Forwarded) -> Result<(), String> {
        match self.audit.outbox_mut() {
            Some(outbox) => outbox.add(event).map(|_number| ()),
            None => Ok(()),
        }
    }

    /// Adds to the usage what this server counted as a replica and its
    /// primary has not taken yet, which the usage file, the primary's copy,
    /// is missing. The helper does this once, as it starts.
    pub(crate) fn add_untaken_usage(&mut self) -> Result<(), String> {
        let untaken: Vec<Forwarded> = match self.audit.outbox() {
            Some(outbox) => outbox
                .pending()
                .iter()
                .filter(|entry| matches!(entry.event, Forwarded::Usage { .. }))
                .map(|entry| entry.event.clone())
                .collect(),
            None => Vec::new(),
        };
        for event in &untaken {
            self.replay(event)?;
        }
        Ok(())
    }

    /// Applies `event`, which the replica `server` forwarded, at `now`.
    /// Usage is written at once, so that the reply to the pull that sent it
    /// includes it.
    fn take_forwarded(&mut self, server: &str, event: &Forwarded, now: u64) -> Result<(), String> {
        match event {
            Forwarded::Audit { record } => {
                let mut record = record.clone();
                if record.server.is_none() {
                    record.server = Some(server.to_owned());
                }
                self.audit.append(&record)
            }
            Forwarded::Ban { address, at } => self.count_ban(address, *at),
            Forwarded::SignedIn { .. }
            | Forwarded::Mistake { .. }
            | Forwarded::Sighting { .. }
            | Forwarded::PortalPasskey { .. } => self.replay(event),
            Forwarded::Usage { .. } => {
                self.replay(event)?;
                self.save_usage(now)
            }
        }
    }

    /// Applies what `event` changes in the shared files: the admins'
    /// sign-in fields, the portal passkeys used, the places recorded, and the
    /// usage. An admin who is not in the store, or a passkey no user has
    /// any more, has nothing to record a sign-in on.
    fn replay(&mut self, event: &Forwarded) -> Result<(), String> {
        match event {
            Forwarded::SignedIn {
                admin,
                at,
                step,
                passkey,
            } => {
                let Some(entry) = self.store.get_mut(admin) else {
                    return Ok(());
                };
                entry.failed_logins = 0;
                entry.locked_until = None;
                entry.last_login = entry.last_login.max(Some(*at));
                if step.is_some() {
                    entry.last_totp_step = entry.last_totp_step.max(*step);
                }
                if let Some(used) = passkey {
                    for stored in &mut entry.passkeys {
                        if stored.name == used.name
                            && stored.last_used.is_none_or(|last| last <= *at)
                        {
                            stored.credential = used.credential.clone();
                            stored.last_used = Some(*at);
                        }
                    }
                }
                self.store.save()
            }
            Forwarded::Mistake { admin, at } => {
                let max_failures = self.policy.max_failures;
                let lockout = self.policy.lockout;
                let Some(entry) = self.store.get_mut(admin) else {
                    return Ok(());
                };
                entry.failed_logins += 1;
                if entry.failed_logins >= max_failures {
                    entry.locked_until = Some(at + lockout);
                    entry.failed_logins = 0;
                }
                self.store.save()
            }
            Forwarded::Sighting {
                kind,
                name,
                sighting,
            } => {
                self.locations
                    .learning
                    .history_mut(*kind, name)
                    .learn(sighting);
                self.locations.learning.save()
            }
            Forwarded::Usage { at, users } => {
                let when = When::at(&self.quotas.place.zone, *at)?;
                for (user, bytes) in users {
                    self.quotas.usage.add(user, *at, when, *bytes);
                }
                Ok(())
            }
            Forwarded::PortalPasskey { user, at, passkey } => self
                .profiles
                .used_passkey(user, &passkey.name, &passkey.credential, *at)
                .map(|_known| ()),
            Forwarded::Audit { .. } | Forwarded::Ban { .. } => Ok(()),
        }
    }

    /// Follows `term` when it is later than the one this server knows.
    fn follow_if_later(&mut self, term: &Term, now: u64) -> Result<(), String> {
        let later = match self.membership() {
            Some(member) => term.is_after(&member.cluster.state.term),
            None => false,
        };
        match later {
            true => self.follow(term.clone(), now),
            false => Ok(()),
        }
    }

    /// Makes this server the primary of `term`, or a replica of it.
    fn follow(&mut self, term: Term, now: u64) -> Result<(), String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(());
        };
        let Some(member) = self.membership_mut() else {
            return Ok(());
        };
        let was_primary = member.cluster.is_primary();
        let before = member.cluster.state.term.number;
        let own = member.cluster.state.name.clone();
        member.cluster.state.term = term.clone();
        member.handing_over = None;
        member.promoting = None;
        member.in_step_since = None;
        if term.primary == own {
            member.cluster.state.stepped_down = None;
            member.cluster.save_state()?;
            self.take_role()?;
            let detail = format!(
                "this server is the primary of term {}: {}",
                term.number,
                promotion_words(&term.promotion, &timings)
            );
            return self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.primary",
                Outcome::Allowed,
                &detail,
            );
        }
        if was_primary {
            member.cluster.state.stepped_down = Some(before);
        }
        member.primary_heard = None;
        member.cluster.save_state()?;
        let outbox_path = member.cluster.outbox_path();
        let taken = member.cluster.state.outbox_taken;
        if self.audit.outbox().is_none() {
            self.audit.forward_to(Outbox::open(&outbox_path, taken)?);
        }
        self.audit.record(
            now,
            &own,
            LOCAL,
            "failover.replica",
            Outcome::Allowed,
            &format!(
                "this server is a replica of {} from term {}",
                term.primary, term.number
            ),
        )
    }

    /// Makes this server, now a primary, record what waits in its outbox:
    /// its own audit lines and the bans to count. Its sign-ins, the places
    /// it recorded and the usage it counted are applied here already;
    /// the usage is written as the primary's.
    fn take_role(&mut self) -> Result<(), String> {
        let Some(mut outbox) = self.audit.stop_forwarding() else {
            return Ok(());
        };
        let pending = outbox.pending().to_vec();
        for entry in &pending {
            match &entry.event {
                Forwarded::Audit { record } => self.audit.append(record)?,
                Forwarded::Ban { address, at } => self.count_ban(address, *at)?,
                Forwarded::Usage { .. } => self.quotas.dirty = true,
                Forwarded::SignedIn { .. }
                | Forwarded::Mistake { .. }
                | Forwarded::Sighting { .. }
                | Forwarded::PortalPasskey { .. } => {}
            }
        }
        if let Some(last) = pending.last() {
            outbox.taken(last.number)?;
            if let Some(member) = self.membership_mut() {
                member.cluster.state.outbox_taken = last.number;
                member.cluster.save_state()?;
            }
        }
        Ok(())
    }

    /// What to send the other members this beat; none outside a cluster.
    pub fn failover_beat(&mut self, now: u64) -> Result<Option<Beat>, String> {
        self.check_handover(now)?;
        self.check_promotion(now)?;
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Ok(None);
        };
        let cluster = &member.cluster;
        let manifest = failover.places.manifest()?;
        let digest = replication::config_digest(&manifest)?;
        let term = cluster.state.term.clone();
        let own = cluster.state.name.clone();
        let primary = cluster.is_primary();
        let mut exchanges = Vec::new();
        for other in cluster
            .members
            .iter()
            .filter(|other| other.name != own && !other.address.is_empty())
        {
            exchanges.push(Exchange {
                to: other.clone(),
                request: PeerRequest::Status {
                    term: term.clone(),
                    digest: digest.clone(),
                    members: match primary {
                        true => cluster.members.clone(),
                        false => Vec::new(),
                    },
                },
            });
        }
        let witness = cluster
            .members
            .iter()
            .find(|other| other.kind == Kind::Witness)
            .cloned();
        let primary_member = cluster.member(&term.primary).cloned();
        if primary {
            if let (Some(handover), Some(witness)) = (&member.handing_over, &witness)
                && handover.ready
            {
                exchanges.push(Exchange {
                    to: witness.clone(),
                    request: PeerRequest::Grant {
                        term: term.number,
                        ask: Ask::Handover {
                            to: handover.to.clone(),
                            failback: handover.failback,
                        },
                    },
                });
            }
        } else if let Some(primary_member) = primary_member {
            exchanges.push(Exchange {
                to: primary_member.clone(),
                request: self.pull_request(&manifest, &digest)?,
            });
            let reachable = member
                .primary_heard
                .is_some_and(|at| now.saturating_sub(at) <= 2 * failover.timings.beat());
            match member.promoting {
                Some(_) if reachable => exchanges.push(Exchange {
                    to: primary_member,
                    request: PeerRequest::HandOver { failback: false },
                }),
                Some(_) => {
                    if let Some(witness) = &witness {
                        exchanges.push(Exchange {
                            to: witness.clone(),
                            request: PeerRequest::Grant {
                                term: term.number,
                                ask: Ask::Owner,
                            },
                        });
                    }
                }
                None => {
                    if let Some(witness) = &witness
                        && decide::asks_to_promote(
                            &cluster.members,
                            member.primary_heard,
                            failover.started,
                            now,
                            &failover.timings,
                        )
                    {
                        exchanges.push(Exchange {
                            to: witness.clone(),
                            request: PeerRequest::Grant {
                                term: term.number,
                                ask: Ask::Automatic {
                                    digest: digest.clone(),
                                },
                            },
                        });
                    } else if decide::asks_for_role_back(
                        &term,
                        &own,
                        member.in_step_since,
                        now,
                        &failover.timings,
                    ) {
                        exchanges.push(Exchange {
                            to: primary_member,
                            request: PeerRequest::HandOver { failback: true },
                        });
                    }
                }
            }
        }
        Ok(Some(Beat {
            client: Arc::clone(&member.client),
            exchanges,
        }))
    }

    /// What a replica pulls with: the digests of what it has, where its
    /// audit log stands, its users.oath when it differs from the primary's,
    /// and what waits in its outbox.
    fn pull_request(&self, manifest: &Manifest, digest: &str) -> Result<PeerRequest, String> {
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Err("this server is in no cluster".to_owned());
        };
        let codes = match manifest.get(replication::CODES) {
            Some(held) if member.primary_codes.as_deref() != Some(held.digest.as_str()) => Some(
                fs::read_to_string(&held.path)
                    .map_err(|error| format!("{}: {error}", held.path.display()))?,
            ),
            Some(_) | None => None,
        };
        let outbox = match self.audit.outbox() {
            Some(outbox) => outbox.pending().to_vec(),
            None => Vec::new(),
        };
        Ok(PeerRequest::Pull(Box::new(Pull {
            term: member.cluster.state.term.clone(),
            have: replication::have(manifest),
            log: replication::log_position(&failover.places.log_path())?,
            codes,
            outbox,
            digest: digest.to_owned(),
        })))
    }

    /// Ends a handover that has not come to a close within the promotion
    /// delay, and in a cluster without a witness moves the term itself once
    /// the other server is in step.
    fn check_handover(&mut self, now: u64) -> Result<(), String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(());
        };
        let Some(member) = self.membership_mut() else {
            return Ok(());
        };
        let Some(handover) = &member.handing_over else {
            return Ok(());
        };
        let own = member.cluster.state.name.clone();
        if now.saturating_sub(handover.since) >= timings.promote_after {
            let detail = format!(
                "{} did not come into step within {} seconds, so this server stays the primary \
                 and accepts changes again",
                handover.to, timings.promote_after
            );
            member.handing_over = None;
            return self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.handover",
                Outcome::Denied,
                &detail,
            );
        }
        if handover.ready && !member.cluster.has_witness() {
            let promotion = match handover.failback {
                true => Promotion::FailedBack,
                false => Promotion::Owner,
            };
            let term = member.cluster.state.term.next(&handover.to, promotion);
            return self.follow(term, now);
        }
        Ok(())
    }

    /// Gives up an owner's promotion that has not come to a close within the
    /// promotion delay, and in a cluster without a witness promotes this
    /// server itself when its primary does not reply.
    fn check_promotion(&mut self, now: u64) -> Result<(), String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(());
        };
        let Some(member) = self.membership_mut() else {
            return Ok(());
        };
        let Some(since) = member.promoting else {
            return Ok(());
        };
        let own = member.cluster.state.name.clone();
        if member.cluster.is_primary() {
            member.promoting = None;
            return Ok(());
        }
        if now.saturating_sub(since) >= timings.promote_after {
            member.promoting = None;
            let problems: Vec<String> = member
                .problems
                .iter()
                .map(|(name, problem)| format!("{name}: {problem}"))
                .collect();
            let late = format!(
                "the promotion did not come to a close within {} seconds",
                timings.promote_after
            );
            let detail = match problems.is_empty() {
                true => late,
                false => format!("{late}: {}", problems.join("; ")),
            };
            return self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.promote",
                Outcome::Denied,
                &detail,
            );
        }
        let reachable = member
            .primary_heard
            .is_some_and(|at| now.saturating_sub(at) <= 2 * timings.beat());
        if !reachable && !member.cluster.has_witness() {
            let term = member.cluster.state.term.next(&own, Promotion::Owner);
            return self.follow(term, now);
        }
        Ok(())
    }

    /// Takes what the beat's exchanges brought back. Every exchange is
    /// taken; the failures come back together.
    pub fn failover_heard(&mut self, heard: Vec<Heard>, now: u64) -> Result<(), String> {
        let mut failures = Vec::new();
        for Heard { exchange, answer } in heard {
            let name = exchange.to.name.clone();
            let outcome = match answer {
                Err(problem) => Err(problem),
                Ok(answer) => {
                    if let Some(member) = self.membership_mut() {
                        member.heard.insert(name.clone(), now);
                    }
                    self.take_answer(&exchange, answer, now)
                }
            };
            if let Some(member) = self.membership_mut() {
                match &outcome {
                    Ok(()) => member.problems.remove(&name),
                    Err(problem) => member.problems.insert(name.clone(), problem.clone()),
                };
            }
            if let Err(problem) = outcome {
                failures.push(format!("{name}: {problem}"));
            }
        }
        match failures.is_empty() {
            true => Ok(()),
            false => Err(failures.join("; ")),
        }
    }

    fn take_answer(&mut self, exchange: &Exchange, answer: Answer, now: u64) -> Result<(), String> {
        match answer {
            Answer::Status {
                term,
                primary_silent,
            } => {
                if exchange.to.kind == Kind::Witness
                    && let Some(member) = self.membership_mut()
                {
                    member.witness_said = Some((now, primary_silent));
                }
                self.follow_if_later(&term, now)
            }
            Answer::Changes(changes) => self.take_changes(*changes, now),
            Answer::NotPrimary { term } | Answer::Granted { term } => {
                self.follow_if_later(&term, now)
            }
            Answer::HandingOver => Ok(()),
            Answer::Refused { reason } => Err(reason),
            Answer::Joined { .. } => Err("a member replied as it replies to a join".to_owned()),
        }
    }

    /// Takes a primary's changes: writes the shared files, takes the end of
    /// its audit log, drops what it took from the outbox, and reads again
    /// and applies the files it wrote.
    fn take_changes(&mut self, changes: Changes, now: u64) -> Result<(), String> {
        self.follow_if_later(&changes.term, now)?;
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Ok(());
        };
        if member.cluster.is_primary() {
            return Ok(());
        }
        let places = failover.places.clone();
        let keep = member
            .cluster
            .state
            .stepped_down
            .map(|term| member.cluster.keep_dir(term, now));
        let own = member.cluster.state.name.clone();
        let blocks_before: BTreeSet<String> = self
            .blocklist
            .blocks()
            .iter()
            .map(|block| block.network.clone())
            .collect();
        let Some(outbox) = self.audit.outbox_mut() else {
            return Err("this replica has no outbox".to_owned());
        };
        let written = replica::take_files(&places, &changes, outbox, &own, keep.as_deref(), now)?;
        if written.log_replaced {
            self.audit.reopen()?;
        }
        if let Some(member) = self.membership_mut() {
            member.cluster.state.outbox_taken = changes.taken;
            member.cluster.state.stepped_down = None;
            member.cluster.save_state()?;
        }
        let written = written.names;
        let reloaded = self.reload_shared(&written, &blocks_before);
        let manifest = places.manifest()?;
        let digest = replication::config_digest(&manifest)?;
        if let Some(member) = self.membership_mut() {
            member.primary_heard = Some(now);
            member.primary_codes = changes.codes.clone();
            member.in_step_since = match digest == changes.digest {
                true => member.in_step_since.or(Some(now)),
                false => None,
            };
        }
        if let Some(keep) = keep
            && !written.is_empty()
        {
            self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.kept",
                Outcome::Allowed,
                &format!(
                    "this server rejoined as a replica; its copies of the {} files its primary \
                     replaced are kept in {}",
                    written.len(),
                    keep.display()
                ),
            )?;
        }
        reloaded
    }

    /// Reads again the stores whose files the primary's changes replaced,
    /// records again the sign-ins and the usage the primary has not taken
    /// yet, and applies what the files contain: the firewall's blocks, site
    /// rules and country rules, the settings, and the certificates. Each part
    /// is tried; the failures come back together.
    fn reload_shared(
        &mut self,
        written: &[String],
        blocks_before: &BTreeSet<String>,
    ) -> Result<(), String> {
        let has = |name: &str| written.iter().any(|written| written == name);
        let any_under = |directory: &str| {
            written.iter().any(|written| {
                written
                    .strip_prefix(directory)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        let data_dir = match self.failover.as_ref() {
            Some(failover) => failover.data_dir.clone(),
            None => return Ok(()),
        };
        let mut failures: Vec<String> = Vec::new();
        if has(replication::ADMINS) {
            match Store::open(&data_dir.join("admins.json")) {
                Ok(store) => self.store = store,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::LEARNED) {
            match location::Learning::open(&data_dir.join("locations.json")) {
                Ok(learning) => self.locations.learning = learning,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::USAGE) {
            match quota::Usage::read(&self.quotas.place.usage) {
                Ok(usage) => self.quotas.usage = usage,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::PROFILES) {
            match Profiles::open(&data_dir.join(crate::profiles::FILE)) {
                Ok(profiles) => self.profiles = profiles,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::SETUP_LINKS) {
            match crate::onboarding::Links::open(&data_dir.join(crate::onboarding::FILE)) {
                Ok(links) => self.onboarding.links = links,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::ADMINS)
            || has(replication::LEARNED)
            || has(replication::USAGE)
            || has(replication::PROFILES)
        {
            let pending = match self.audit.outbox() {
                Some(outbox) => outbox.pending().to_vec(),
                None => Vec::new(),
            };
            for entry in pending {
                let again = match &entry.event {
                    Forwarded::SignedIn { .. } | Forwarded::Mistake { .. } => {
                        has(replication::ADMINS)
                    }
                    Forwarded::Sighting { .. } => has(replication::LEARNED),
                    Forwarded::Usage { .. } => has(replication::USAGE),
                    Forwarded::PortalPasskey { .. } => has(replication::PROFILES),
                    Forwarded::Audit { .. } | Forwarded::Ban { .. } => false,
                };
                if again && let Err(error) = self.replay(&entry.event) {
                    failures.push(error);
                }
            }
        }
        if has("panel/client-certificates.json") {
            match Records::open(&data_dir.join("client-certificates.json")) {
                Ok(records) => self.client_certificates = records,
                Err(error) => failures.push(error),
            }
        }
        if has("panel/site-rules.json") {
            match Sites::open(&data_dir.join("site-rules.json")) {
                Ok(sites) => self.sites = sites,
                Err(error) => failures.push(error),
            }
        }
        if has("panel/metrics-tokens.json") {
            match crate::metrics::Tokens::open(&data_dir.join("metrics-tokens.json")) {
                Ok(tokens) => self.metrics_tokens = tokens,
                Err(error) => failures.push(error),
            }
        }
        if (has("panel/site-rules.json")
            || any_under("config-per-user")
            || any_under("config-per-group"))
            && let Err(error) = self.sync_sites()
        {
            failures.push(format!(
                "the site-to-site rules could not be loaded: {error}"
            ));
        }
        if has("panel/blocklist.json")
            && let Err(error) = self.reload_blocklist(&data_dir, blocks_before)
        {
            failures.push(error);
        }
        if has("geoip/maxmind.conf") {
            self.countries.maxmind.reread = true;
        }
        if (has("panel/country-rules.json") || has("geoip/maxmind.conf"))
            && let Err(error) = self.reload_countries()
        {
            failures.push(format!("the country rules could not be loaded: {error}"));
        }
        if has("panel/alerts.json")
            && let Err(error) = self.alerts.reread()
        {
            failures.push(error);
        }
        if has("panel/settings.env")
            && let Err(error) = self.apply_settings()
        {
            failures.push(format!("the settings could not be applied: {error}"));
        }
        if any_under("certs")
            && let Err(error) = self.control.reload()
        {
            failures.push(format!("ocserv did not reload the certificates: {error}"));
        }
        if has("panel/failover/members.json")
            && let Some(member) = self.membership_mut()
            && let Err(error) = member.cluster.reread_members()
        {
            failures.push(error);
        }
        if has("panel/failover/taken.json")
            && let Some(member) = self.membership_mut()
        {
            match Taken::open(&member.cluster.dir().join("taken.json")) {
                Ok(taken) => member.taken = taken,
                Err(error) => failures.push(error),
            }
        }
        match failures.is_empty() {
            true => Ok(()),
            false => Err(failures.join("; ")),
        }
    }

    /// Reads the blocklist again and brings the firewall to it: each network
    /// it contains that `before`, the networks blocked until now, does not is
    /// blocked, ending the sessions the block covers, and each network in
    /// `before` that it does not contain is lifted.
    fn reload_blocklist(
        &mut self,
        data_dir: &Path,
        before: &BTreeSet<String>,
    ) -> Result<(), String> {
        self.blocklist = Blocklist::open(&data_dir.join("blocklist.json"), self.blocklist.auto())?;
        let after: BTreeSet<String> = self
            .blocklist
            .blocks()
            .iter()
            .map(|block| block.network.clone())
            .collect();
        for network in after.difference(before) {
            let network = Network::parse(network)?;
            self.firewall.block(&network)?;
            self.end_sessions_in(&network)?;
        }
        for network in before.difference(&after) {
            self.firewall.unblock(&Network::parse(network)?)?;
        }
        Ok(())
    }

    /// Loads the country rules in force into the firewall again.
    fn reload_countries(&mut self) -> Result<(), String> {
        let stored = countries::read_stored(&self.countries.stored)?;
        let effective = countries::effective(&self.countries.environment, &stored);
        let input = countries::input_for(&effective, &self.countries.environment)?;
        if input.is_some() && self.firewall.backend() != Backend::Nftables {
            return Err(countries::NEEDS_NFTABLES.to_owned());
        }
        self.firewall.load_countries(input.as_ref())
    }

    /// What this server replies to `request`, from the member whose
    /// certificate has `fingerprint`, or, on a connection without one, from
    /// a server joining from `from`. A failure is sent as a refusal and
    /// written to standard error.
    pub fn failover_answer(
        &mut self,
        fingerprint: Option<&str>,
        from: IpAddr,
        request: PeerRequest,
        now: u64,
    ) -> Answer {
        match self.answer_member(fingerprint, from, request, now) {
            Ok(answer) => answer,
            Err(error) => {
                eprintln!("ocpanel helper: a failover request failed: {error}");
                Answer::Refused { reason: error }
            }
        }
    }

    fn answer_member(
        &mut self,
        fingerprint: Option<&str>,
        from: IpAddr,
        request: PeerRequest,
        now: u64,
    ) -> Result<Answer, String> {
        let Some(member) = self.membership() else {
            return Ok(refused("this server is in no cluster"));
        };
        let Some(fingerprint) = fingerprint else {
            return match request {
                PeerRequest::Join {
                    secret,
                    name,
                    kind,
                    host,
                    port,
                    request,
                    primary,
                } => self.serve_join(
                    from,
                    Join {
                        secret,
                        name,
                        kind,
                        host,
                        port,
                        request,
                        primary,
                    },
                    now,
                ),
                PeerRequest::Status { .. }
                | PeerRequest::Pull(_)
                | PeerRequest::Grant { .. }
                | PeerRequest::HandOver { .. } => {
                    Ok(refused("only a join comes without a member's certificate"))
                }
            };
        };
        let Some(asker) = member.cluster.member_with(fingerprint).cloned() else {
            return Ok(refused("no member of the cluster has this certificate"));
        };
        if let Some(member) = self.membership_mut() {
            member.heard.insert(asker.name.clone(), now);
        }
        match request {
            PeerRequest::Status { term, .. } => {
                self.follow_if_later(&term, now)?;
                let term = match self.membership() {
                    Some(member) => member.cluster.state.term.clone(),
                    None => return Ok(refused("this server is in no cluster")),
                };
                Ok(Answer::Status {
                    term,
                    primary_silent: None,
                })
            }
            PeerRequest::Pull(pull) => self.serve_pull(&asker, *pull, now),
            PeerRequest::HandOver { failback } => self.serve_handover(&asker, failback, now),
            PeerRequest::Grant { .. } => Ok(refused("this server is not the witness")),
            PeerRequest::Join { .. } => Ok(refused("a member joins once")),
        }
    }

    /// A primary's reply to a replica's pull: what it forwarded is taken,
    /// with the codes it used, and the changes it is missing go back.
    fn serve_pull(
        &mut self,
        asker: &ClusterMember,
        pull: Pull,
        now: u64,
    ) -> Result<Answer, String> {
        self.follow_if_later(&pull.term, now)?;
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Ok(refused("this server is in no cluster"));
        };
        if !member.cluster.is_primary() {
            return Ok(Answer::NotPrimary {
                term: member.cluster.state.term.clone(),
            });
        }
        if asker.kind != Kind::Server {
            return Ok(refused("only a server pulls the shared files"));
        }
        let places = failover.places.clone();
        let mut took = false;
        for entry in &pull.outbox {
            let fresh = match self.membership_mut() {
                Some(member) => member.taken.take(&asker.name, entry.number),
                None => false,
            };
            if fresh {
                self.take_forwarded(&asker.name, &entry.event, now)?;
                took = true;
            }
        }
        if took && let Some(member) = self.membership() {
            member.taken.save()?;
        }
        if let Some(codes) = &pull.codes
            && places.otp_file.exists()
        {
            crate::otpfile::take_codes(&places.otp_file, codes, now)?;
        }
        let manifest = places.manifest()?;
        let digest = replication::config_digest(&manifest)?;
        let Some(member) = self.membership_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        let handing_over = match &mut member.handing_over {
            Some(handover) if handover.to == asker.name => {
                if pull.digest == digest {
                    handover.ready = true;
                }
                true
            }
            Some(_) | None => false,
        };
        Ok(Answer::Changes(Box::new(Changes {
            term: member.cluster.state.term.clone(),
            changes: replication::changes(&manifest, &pull.have)?,
            log: replication::log_change(&places.log_path(), &pull.log)?,
            taken: member.taken.of(&asker.name),
            digest,
            codes: manifest
                .get(replication::CODES)
                .map(|held| held.digest.clone()),
            handing_over,
        })))
    }

    /// A primary's reply to a replica that requests its role: an owner's
    /// promotion, or the replaced server's failback, starts a handover.
    fn serve_handover(
        &mut self,
        asker: &ClusterMember,
        failback: bool,
        now: u64,
    ) -> Result<Answer, String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(refused("this server is in no cluster"));
        };
        let Some(member) = self.membership_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        if !member.cluster.is_primary() {
            return Ok(Answer::NotPrimary {
                term: member.cluster.state.term.clone(),
            });
        }
        if asker.kind != Kind::Server {
            return Ok(refused("only a server takes the primary's role"));
        }
        if failback && member.cluster.state.term.preferred() != Some(asker.name.as_str()) {
            return Ok(refused(&format!(
                "no automatic promotion replaced {}",
                asker.name
            )));
        }
        if let Some(handover) = &member.handing_over {
            return Ok(match handover.to == asker.name {
                true => Answer::HandingOver,
                false => refused(&format!(
                    "the role is being handed to {} already",
                    handover.to
                )),
            });
        }
        member.handing_over = Some(Handover {
            to: asker.name.clone(),
            failback,
            since: now,
            ready: false,
        });
        let own = member.cluster.state.name.clone();
        let detail = match failback {
            true => format!(
                "handing the role back to {}, {} since an automatic promotion replaced it",
                asker.name,
                in_step_words(timings.fail_back_after)
            ),
            false => format!(
                "handing the role to {}, which an owner promoted on its panel",
                asker.name
            ),
        };
        self.audit.record(
            now,
            &own,
            LOCAL,
            "failover.handover",
            Outcome::Allowed,
            &detail,
        )?;
        Ok(Answer::HandingOver)
    }

    /// A primary's reply to a join: a token an owner made is spent, the new
    /// member's certificate signed, and the member added.
    fn serve_join(&mut self, from: IpAddr, join: Join, now: u64) -> Result<Answer, String> {
        if let Some(reason) = self.refusing_changes(now) {
            return Ok(refused(&reason));
        }
        let Some(failover) = self.failover.as_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        let Some(member) = failover.member.as_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        if let Some(problem) = cluster::name_problem(&join.name) {
            return Ok(refused(&format!(
                "'{}' is not a member name: {problem}",
                join.name
            )));
        }
        if member.cluster.member(&join.name).is_some() {
            return Ok(refused(&format!(
                "a member of the cluster is named {} already; give the new one another \
                 FAILOVER_NAME",
                join.name
            )));
        }
        if join.kind == Kind::Witness
            && let Some(witness) = member
                .cluster
                .members
                .iter()
                .find(|other| other.kind == Kind::Witness)
        {
            return Ok(refused(&format!(
                "the cluster has a witness, {}; remove it on the Failover page first",
                witness.name
            )));
        }
        let token = match member.cluster.spend_token(&join.secret, join.kind, now)? {
            Ok(token) => token,
            Err(reason) => return Ok(refused(&reason)),
        };
        let (ca, ca_key) = member.cluster.authority()?;
        let signed = failover
            .certificates
            .sign(&ca, &ca_key, &join.name, &join.request)?;
        let certificate = match signed {
            Ok(certificate) => certificate,
            Err(reason) => return Ok(refused(&reason)),
        };
        let host = match join.host {
            Some(host) => host,
            None => from.to_string(),
        };
        let address = peer::address_of(&host, join.port);
        let own = member.cluster.state.name.clone();
        if let Some(entry) = member
            .cluster
            .members
            .iter_mut()
            .find(|entry| entry.name == own && entry.address.is_empty())
        {
            entry.address = join.primary.clone();
        }
        member.cluster.members.push(ClusterMember {
            name: join.name.clone(),
            kind: join.kind,
            address: address.clone(),
            fingerprint: peer::fingerprint_of(&certificate)?,
            joined: now,
        });
        member.cluster.save_members()?;
        let answer = Answer::Joined {
            certificate,
            ca,
            members: member.cluster.members.clone(),
            term: member.cluster.state.term.clone(),
        };
        let what = match join.kind {
            Kind::Server => "the server",
            Kind::Witness => "the witness",
        };
        self.audit.record(
            now,
            &token.by,
            &from.to_string(),
            "failover.join",
            Outcome::Allowed,
            &format!(
                "{what} {} joined from {address} with a join token {} made",
                join.name, token.by
            ),
        )?;
        Ok(answer)
    }

    /// The session of an owner changing failover; otherwise the refusal to
    /// reply with.
    fn failover_owner(
        &mut self,
        token: &str,
        csrf: &str,
        action: &str,
        now: u64,
    ) -> Result<Result<Session, Response>, String> {
        if let Err(refusal) = self.checked_session(token, csrf, action, now)? {
            return Ok(Err(refusal));
        }
        self.owner_session(token, action, FAILOVER_OWNERS, now)
    }

    /// The Failover page's contents, for an owner.
    pub(super) fn failover_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if let Err(refused) = self.owner_session(token, "failover.view", FAILOVER_OWNERS, now)? {
            return Ok(refused);
        }
        let cluster = match &self.failover {
            Some(failover) => match &failover.member {
                Some(member) => Some(self.cluster_view(member, &failover.timings, now)?),
                None => None,
            },
            None => None,
        };
        Ok(Response::Failover {
            view: Box::new(FailoverView {
                enabled: self.failover.is_some(),
                port: self.failover.as_ref().map(|failover| failover.port),
                cluster,
            }),
        })
    }

    fn cluster_view(
        &self,
        member: &Membership,
        timings: &Timings,
        now: u64,
    ) -> Result<ClusterView, String> {
        let cluster = &member.cluster;
        let state = &cluster.state;
        let underway = match (&member.handing_over, member.promoting) {
            (Some(handover), _) => Some(format!("handing the role to {}", handover.to)),
            (None, Some(_)) => Some("promoting this server, as an owner asked".to_owned()),
            (None, None) => None,
        };
        let members = cluster
            .members
            .iter()
            .map(|other| MemberView {
                name: other.name.clone(),
                kind: other.kind,
                address: other.address.clone(),
                joined: other.joined,
                heard: member.heard.get(&other.name).copied(),
                problem: member.problems.get(&other.name).cloned(),
                this: other.name == state.name,
            })
            .collect();
        let tokens = match cluster.is_primary() {
            true => cluster
                .tokens(now)?
                .into_iter()
                .map(|token| TokenView {
                    expires: token.expires,
                    digest: token.digest,
                    kind: token.kind,
                    made: token.made,
                    by: token.by,
                })
                .collect(),
            false => Vec::new(),
        };
        let address = match cluster.member(&state.name) {
            Some(own) => own.address.clone(),
            None => String::new(),
        };
        Ok(ClusterView {
            name: state.name.clone(),
            address,
            term: state.term.number,
            primary: state.term.primary.clone(),
            promotion: promotion_words(&state.term.promotion, timings),
            refusing: self.refusing_changes(now),
            underway,
            in_step_since: member.in_step_since,
            members,
            tokens,
            kept: kept_folders(&cluster.dir().join("kept"))?,
        })
    }

    /// Makes a join token, founding a cluster with this server first when
    /// it is in none.
    pub(super) fn make_join_token(
        &mut self,
        token: &str,
        csrf: &str,
        kind: Kind,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.token";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(failover) = self.failover.as_mut() else {
            return Ok(Response::Invalid {
                message:
                    "failover is off on this server; set FAILOVER_ENABLED=true and start it again"
                        .to_owned(),
            });
        };
        let lifetime = failover.timings.token_lifetime;
        if failover.member.is_none() {
            let address = match &failover.host {
                Some(host) => peer::address_of(host, failover.port),
                None => String::new(),
            };
            let cluster = Cluster::found(
                &failover.data_dir,
                &failover.name,
                &address,
                failover.certificates.as_mut(),
                now,
            )?;
            let name = cluster.state.name.clone();
            failover.member = Some(Membership::new(cluster)?);
            self.audit.name_server(&name);
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                "failover.found",
                Outcome::Allowed,
                &format!("founded a cluster with this server, {name}, as its primary"),
            )?;
        }
        let Some(member) = self.membership() else {
            return Err("the cluster this server founded is not in its state".to_owned());
        };
        let text = member
            .cluster
            .make_token(kind, &session.admin, now, lifetime)?;
        let what = match kind {
            Kind::Server => "a server",
            Kind::Witness => "the witness",
        };
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!(
                "made a join token for {what}, which works once within {} minutes",
                lifetime / 60
            ),
        )?;
        Ok(Response::JoinToken {
            token: text,
            kind,
            expires: now + lifetime,
        })
    }

    /// Cancels the join token whose digest is `digest`.
    pub(super) fn cancel_join_token(
        &mut self,
        token: &str,
        csrf: &str,
        digest: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.token.cancel";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.membership() {
            None => Err("this server is in no cluster".to_owned()),
            Some(member) => match member.cluster.cancel_token(digest, now)? {
                true => Ok("canceled a join token".to_owned()),
                false => Err("no join token that still works has that digest".to_owned()),
            },
        };
        self.audited(&session, action, outcome, now)
    }

    /// Requests that this server, a replica, be promoted: the primary hands
    /// it the role when it replies, or else the witness grants it.
    pub(super) fn promote(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.promote";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.membership_mut() {
            None => Err("this server is in no cluster".to_owned()),
            Some(member) if member.cluster.is_primary() => {
                Err("this server is the primary already".to_owned())
            }
            Some(member) => {
                member.promoting = Some(now);
                Ok("asked for this server to be promoted to primary".to_owned())
            }
        };
        self.audited(&session, action, outcome, now)
    }

    /// Removes the member `name`; its certificate stops reaching the
    /// cluster at once.
    pub(super) fn remove_member(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.member.remove";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.membership_mut() {
            None => Err("this server is in no cluster".to_owned()),
            Some(member) if member.cluster.state.name == name => {
                Err("this server cannot remove itself".to_owned())
            }
            Some(member) => match member
                .cluster
                .members
                .iter()
                .position(|other| other.name == name)
            {
                None => Err(format!("no member is named {name}")),
                Some(index) => {
                    let removed = member.cluster.members.remove(index);
                    member.cluster.save_members()?;
                    member.heard.remove(name);
                    member.problems.remove(name);
                    let what = match removed.kind {
                        Kind::Server => "the server",
                        Kind::Witness => "the witness",
                    };
                    Ok(format!(
                        "removed {what} {name}; its certificate stops reaching the cluster"
                    ))
                }
            },
        };
        self.audited(&session, action, outcome, now)
    }

    /// This server's failover certificate and key and the cluster's CA,
    /// once it is in a cluster.
    pub fn failover_identity(&self) -> Option<Result<peer::Identity, String>> {
        self.membership().map(|member| member.cluster.identity())
    }

    /// This server's role in its cluster's state, as the Failover page
    /// shows it.
    pub fn failover_role(&self) -> &'static str {
        match self.membership() {
            None => "none",
            Some(member) if member.cluster.is_primary() => "primary",
            Some(_) => "replica",
        }
    }

    /// This server's role as the status port and `ocpanel role` report it,
    /// for keepalived: `primary` only while it is the primary and accepts
    /// changes, and `paused` while it is the primary and accepts none.
    pub fn status_role(&self, now: u64) -> &'static str {
        match self.failover_role() {
            "primary" if self.refusing_changes(now).is_some() => "paused",
            role => role,
        }
    }
}

/// A join's parts, as the request contains them.
struct Join {
    secret: String,
    name: String,
    kind: Kind,
    host: Option<String>,
    port: u16,
    request: String,
    primary: String,
}

fn refused(reason: &str) -> Answer {
    Answer::Refused {
        reason: reason.to_owned(),
    }
}

/// How the primary of a term came to be primary, in words, with when it
/// hands the role back after `timings`' failback delay.
fn promotion_words(promotion: &Promotion, timings: &Timings) -> String {
    match promotion {
        Promotion::Founded => "it founded the cluster".to_owned(),
        Promotion::Owner => "an owner promoted it".to_owned(),
        Promotion::Automatic { preferred } => format!(
            "it promoted itself when {preferred} was lost, and hands the role back once \
             {preferred} has been {}",
            in_step_words(timings.fail_back_after)
        ),
        Promotion::FailedBack => "it took its role back after an automatic promotion".to_owned(),
    }
}

/// How long a server is in step before it takes its role back, from the
/// failback delay in seconds, in words.
fn in_step_words(fail_back_after: u64) -> String {
    match fail_back_after / 60 {
        0 => "in step".to_owned(),
        1 => "in step for a minute".to_owned(),
        minutes => format!("in step for {minutes} minutes"),
    }
}

/// The folders of copies kept aside in `dir`, newest first.
fn kept_folders(dir: &Path) -> Result<Vec<String>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", dir.display())),
    };
    let mut folders = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        folders.push(entry.path().display().to_string());
    }
    folders.sort();
    folders.reverse();
    Ok(folders)
}
