//! Failover between servers: which server accepts changes, when a replica
//! promotes itself, when a primary that came back takes its role back, and
//! what the witness grants. This module makes these decisions from what a
//! server has heard and when; the helper's threads act on them.
//!
//! A cluster is two or more VPN servers and, when automatic promotion is
//! wanted, one witness. Each term names one primary, the only server that
//! accepts changes. A later term replaces an earlier one, so a server that
//! hears of a later term follows it. Only the witness grants a term to a
//! server that lost its primary. That keeps a broken link between two
//! servers from making two primaries.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};

/// How long failover's steps take. Every member of a cluster, the witness
/// included, needs the same promotion delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timings {
    /// A replica requests its own promotion once its primary has not replied
    /// for this long, in seconds, and the witness grants it only when it has
    /// not heard from the primary for as long.
    pub promote_after: u64,
    /// The server an automatic promotion replaced takes its role back once
    /// it has been in step this long, in seconds; at 0 it takes the role
    /// back as soon as it is in step.
    pub fail_back_after: u64,
    /// An unused join token stops working this long after it was made, in
    /// seconds.
    pub token_lifetime: u64,
}

impl Timings {
    /// The owner's choices: promotion after 30 seconds, failback after 5
    /// minutes, and join tokens that work for an hour.
    pub const DEFAULT: Timings = Timings {
        promote_after: 30,
        fail_back_after: 300,
        token_lifetime: 3600,
    };

    /// Members exchange status, and a replica pulls from its primary, every
    /// tenth of the promotion delay, and at least a second apart.
    pub const fn beat(&self) -> u64 {
        match self.promote_after / 10 {
            0 => 1,
            beat => beat,
        }
    }

    /// A primary in a cluster with a witness takes no changes after half of
    /// the promotion delay without hearing from the witness or another
    /// server, so it has stopped before any replica can be granted its role.
    pub const fn stand_down_after(&self) -> u64 {
        self.promote_after / 2
    }
}

/// What a member of a cluster is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A VPN server, which keeps every shared file and may be primary.
    Server,
    /// The witness, which keeps no shared file and determines who may promote
    /// itself.
    Witness,
}

/// One member, as the member list every server shares records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub kind: Kind,
    /// Where the other members reach its failover port, as `host:port`.
    pub address: String,
    /// The SHA-256 digest of its certificate in lower-case hex: a
    /// connection is this member's only when its certificate has this
    /// digest.
    pub fingerprint: String,
    /// Unix time it joined.
    pub joined: u64,
}

/// How the primary of a term came to be primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "how", rename_all = "snake_case", deny_unknown_fields)]
pub enum Promotion {
    /// It founded the cluster.
    Founded,
    /// An owner promoted it, or it was handed the role on an owner's word.
    Owner,
    /// It promoted itself when its primary was lost; `preferred` takes the
    /// role back once it has been in step for the failback delay.
    Automatic { preferred: String },
    /// It took its role back after an automatic promotion.
    FailedBack,
}

/// Who is primary, numbered so that a later choice always overrides an
/// earlier one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Term {
    pub number: u64,
    pub primary: String,
    pub promotion: Promotion,
}

impl Term {
    /// The first term of a cluster that `founder` made.
    pub fn founded(founder: &str) -> Term {
        Term {
            number: 1,
            primary: founder.to_owned(),
            promotion: Promotion::Founded,
        }
    }

    /// The term after this one, with `primary` promoted as `promotion` says.
    pub fn next(&self, primary: &str, promotion: Promotion) -> Term {
        Term {
            number: self.number + 1,
            primary: primary.to_owned(),
            promotion,
        }
    }

    /// Whether this term is later than `other`: a higher number, or the same
    /// number with a primary whose name sorts first, the order every member
    /// agrees on when two promotions without a witness picked one number.
    pub fn is_after(&self, other: &Term) -> bool {
        (self.number, Reverse(&self.primary)) > (other.number, Reverse(&other.primary))
    }

    /// The server that takes the role back from this term's primary: the
    /// one it replaced, when it promoted itself.
    pub fn preferred(&self) -> Option<&str> {
        match &self.promotion {
            Promotion::Automatic { preferred } => Some(preferred),
            Promotion::Founded | Promotion::Owner | Promotion::FailedBack => None,
        }
    }

    /// The server an automatic promotion over this term must hand the role
    /// back to: the one this term's own automatic promotion replaced, so a
    /// chain of them still ends with the first, or else this term's primary.
    fn preferred_after(&self) -> String {
        match self.preferred() {
            Some(preferred) => preferred.to_owned(),
            None => self.primary.clone(),
        }
    }
}

/// Whether a primary accepts changes: always in a cluster without a witness,
/// where no server promotes itself; otherwise only while it has heard from
/// the witness or another server within the stand-down time of `timings`.
/// `heard` maps each member's name to the Unix time of its last reply.
pub fn accepts_changes(
    members: &[Member],
    own: &str,
    heard: &BTreeMap<String, u64>,
    now: u64,
    timings: &Timings,
) -> bool {
    if !members.iter().any(|member| member.kind == Kind::Witness) {
        return true;
    }
    members
        .iter()
        .filter(|member| member.name != own)
        .filter_map(|member| heard.get(&member.name))
        .any(|at| now.saturating_sub(*at) < timings.stand_down_after())
}

/// Whether a replica requests promotion from the witness: the cluster has a
/// witness, and the primary has not replied since `primary_heard`, or ever,
/// for the promotion delay of this replica's own run, which began at
/// `started`.
pub fn asks_to_promote(
    members: &[Member],
    primary_heard: Option<u64>,
    started: u64,
    now: u64,
    timings: &Timings,
) -> bool {
    if !members.iter().any(|member| member.kind == Kind::Witness) {
        return false;
    }
    let silent_since = match primary_heard {
        Some(at) => at.max(started),
        None => started,
    };
    now.saturating_sub(silent_since) >= timings.promote_after
}

/// Whether the server named `own` requests its role back: an automatic
/// promotion replaced it, and it has been in step with the new primary
/// without a break since `in_step_since` for the failback delay.
pub fn asks_for_role_back(
    term: &Term,
    own: &str,
    in_step_since: Option<u64>,
    now: u64,
    timings: &Timings,
) -> bool {
    term.preferred() == Some(own)
        && in_step_since.is_some_and(|since| now.saturating_sub(since) >= timings.fail_back_after)
}

/// What a server requests from the witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    /// To promote itself, its primary lost; `digest` sums its shared files.
    Automatic { digest: String },
    /// To be promoted because an owner said so on its panel.
    Owner,
    /// From the primary: to hand its role to `to`, giving the role back
    /// after an automatic promotion when `failback` is set.
    Handover { to: String, failback: bool },
}

/// What the witness last heard from one server: when, and the digest of
/// its shared files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    pub at: u64,
    pub digest: String,
}

/// The witness's record: the current term, which it keeps on disk, and what
/// it has heard from each server since it started at `started`, which it
/// keeps in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub term: Term,
    pub started: u64,
    pub heard: BTreeMap<String, Heard>,
    pub timings: Timings,
}

impl Witness {
    pub fn new(term: Term, started: u64, timings: Timings) -> Witness {
        Witness {
            term,
            started,
            heard: BTreeMap::new(),
            timings,
        }
    }

    /// Records a status from `server`: a term later than the witness's own
    /// is taken, and the server's digest is kept with the time.
    pub fn status(&mut self, server: &str, term: &Term, digest: &str, now: u64) {
        if term.is_after(&self.term) {
            self.term = term.clone();
        }
        self.heard.insert(
            server.to_owned(),
            Heard {
                at: now,
                digest: digest.to_owned(),
            },
        );
    }

    /// Grants `server` the term after `term`, the number it knows as
    /// current, as `ask` says; on a refusal, says why.
    pub fn grant(&mut self, server: &str, term: u64, ask: &Ask, now: u64) -> Result<Term, String> {
        if term != self.term.number {
            return Err(format!(
                "term {term} is not the current term, {}, whose primary is {}",
                self.term.number, self.term.primary
            ));
        }
        let next = match ask {
            Ask::Automatic { digest } => {
                self.refuse_primary(server)?;
                self.check_lost(digest, now)?;
                let preferred = self.term.preferred_after();
                self.term.next(server, Promotion::Automatic { preferred })
            }
            Ask::Owner => {
                self.refuse_primary(server)?;
                self.term.next(server, Promotion::Owner)
            }
            Ask::Handover { to, failback } => {
                if server != self.term.primary {
                    return Err(format!(
                        "only the primary, {}, hands its role over",
                        self.term.primary
                    ));
                }
                if to == server {
                    return Err(format!("{server} is already primary"));
                }
                let promotion = match failback {
                    true => Promotion::FailedBack,
                    false => Promotion::Owner,
                };
                self.term.next(to, promotion)
            }
        };
        self.term = next.clone();
        Ok(next)
    }

    fn refuse_primary(&self, server: &str) -> Result<(), String> {
        match server == self.term.primary {
            true => Err(format!("{server} is already primary")),
            false => Ok(()),
        }
    }

    /// Whether the primary counts as lost: the witness has not heard from it
    /// for the promotion delay, and `digest` is the one it last reported, so
    /// no change it made is lost by the promotion. A witness that has not
    /// heard from it since starting waits that long from its own start, and
    /// then has no digest to check the promotion against.
    fn check_lost(&self, digest: &str, now: u64) -> Result<(), String> {
        let primary = &self.term.primary;
        match self.heard.get(primary) {
            Some(heard) => {
                let silent = now.saturating_sub(heard.at);
                if silent < self.timings.promote_after {
                    return Err(format!(
                        "the witness heard from {primary} {silent} seconds ago"
                    ));
                }
                if heard.digest != digest {
                    return Err(format!(
                        "its shared files differ from the ones {primary} last reported, so \
                         promoting it would lose changes; an owner can promote it anyway"
                    ));
                }
                Ok(())
            }
            None => {
                let up = now.saturating_sub(self.started);
                match up < self.timings.promote_after {
                    true => Err(format!(
                        "the witness started {up} seconds ago and has not yet had time to hear from {primary}"
                    )),
                    false => Ok(()),
                }
            }
        }
    }
}

/// The bytes of a join token's secret and of its pin.
const TOKEN_PART_BYTES: usize = 32;

/// What every join token starts with, naming its format.
const TOKEN_PREFIX: &str = "ocj1.";

/// A join token as the owner copies it: a secret the primary keeps only the
/// digest of, and the pin of the primary's failover certificate, which the
/// joining member checks before it sends the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub secret: [u8; TOKEN_PART_BYTES],
    pub pin: [u8; TOKEN_PART_BYTES],
}

impl JoinToken {
    /// The token as the owner copies it: `ocj1.` then the secret and the
    /// pin, each in unpadded base64url, joined by a dot.
    pub fn text(&self) -> String {
        format!(
            "{TOKEN_PREFIX}{}.{}",
            BASE64URL_NOPAD.encode(&self.secret),
            BASE64URL_NOPAD.encode(&self.pin)
        )
    }

    /// Reads a token as [`JoinToken::text`] writes it.
    pub fn parse(text: &str) -> Result<JoinToken, String> {
        let shape = || {
            "the join token is not one the primary's panel made: it starts with ocj1. and \
             has two parts after it"
                .to_owned()
        };
        let rest = text.trim().strip_prefix(TOKEN_PREFIX).ok_or_else(shape)?;
        let (secret, pin) = rest.split_once('.').ok_or_else(shape)?;
        Ok(JoinToken {
            secret: token_part(secret)
                .map_err(|error| format!("the join token's secret {error}"))?,
            pin: token_part(pin).map_err(|error| format!("the join token's pin {error}"))?,
        })
    }
}

/// One part of a join token: 32 bytes in unpadded base64url.
fn token_part(text: &str) -> Result<[u8; TOKEN_PART_BYTES], String> {
    let bytes = BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|error| format!("is not unpadded base64url: {error}"))?;
    if bytes.len() != TOKEN_PART_BYTES {
        return Err(format!("has {} bytes, not {TOKEN_PART_BYTES}", bytes.len()));
    }
    let mut part = [0u8; TOKEN_PART_BYTES];
    part.copy_from_slice(&bytes);
    Ok(part)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timings = Timings::DEFAULT;

    fn member(name: &str, kind: Kind) -> Member {
        Member {
            name: name.to_owned(),
            kind,
            address: format!("{name}:8445"),
            fingerprint: "00".repeat(32),
            joined: 0,
        }
    }

    fn cluster() -> Vec<Member> {
        vec![
            member("alpha", Kind::Server),
            member("beta", Kind::Server),
            member("witness", Kind::Witness),
        ]
    }

    #[test]
    fn a_higher_term_is_chosen_and_a_tie_goes_to_the_name_that_sorts_first() {
        let one = Term::founded("beta");
        let two = one.next("alpha", Promotion::Owner);
        assert!(two.is_after(&one));
        assert!(!one.is_after(&two));
        let rival = one.next("beta", Promotion::Owner);
        assert!(two.is_after(&rival));
        assert!(!rival.is_after(&two));
        assert!(!two.is_after(&two));
    }

    #[test]
    fn without_a_witness_the_primary_always_accepts_changes_and_no_replica_requests_promotion() {
        let members = vec![member("alpha", Kind::Server), member("beta", Kind::Server)];
        assert!(accepts_changes(
            &members,
            "alpha",
            &BTreeMap::new(),
            1_000,
            &T
        ));
        assert!(!asks_to_promote(&members, None, 0, 1_000, &T));
    }

    #[test]
    fn the_beat_and_the_stand_down_follow_the_promotion_delay() {
        assert_eq!((T.beat(), T.stand_down_after()), (3, 15));
        let quick = Timings {
            promote_after: 10,
            ..T
        };
        assert_eq!((quick.beat(), quick.stand_down_after()), (1, 5));
        let term = Term::founded("alpha").next(
            "beta",
            Promotion::Automatic {
                preferred: "alpha".to_owned(),
            },
        );
        let at_once = Timings {
            fail_back_after: 0,
            ..T
        };
        assert!(asks_for_role_back(&term, "alpha", Some(100), 100, &at_once));
    }

    #[test]
    fn with_a_witness_the_primary_stands_down_once_no_member_replied_for_half_the_delay() {
        let members = cluster();
        let mut heard = BTreeMap::new();
        let takes =
            |heard: &BTreeMap<String, u64>, now| accepts_changes(&members, "alpha", heard, now, &T);
        assert!(!takes(&heard, 100));
        heard.insert("witness".to_owned(), 100);
        assert!(takes(&heard, 100 + T.stand_down_after() - 1));
        assert!(!takes(&heard, 100 + T.stand_down_after()));
        heard.insert("beta".to_owned(), 110);
        assert!(takes(&heard, 100 + T.stand_down_after()));
        heard.insert("alpha".to_owned(), 1_000);
        assert!(!takes(&heard, 200));
    }

    #[test]
    fn a_replica_requests_promotion_once_its_primary_was_silent_for_the_delay_of_its_own_run() {
        let members = cluster();
        let asks = |heard, started, now| asks_to_promote(&members, heard, started, now, &T);
        assert!(!asks(Some(100), 0, 100 + T.promote_after - 1));
        assert!(asks(Some(100), 0, 100 + T.promote_after));
        assert!(!asks(None, 500, 500 + T.promote_after - 1));
        assert!(asks(None, 500, 500 + T.promote_after));
        assert!(!asks(Some(100), 500, 500 + T.promote_after - 1));
    }

    #[test]
    fn the_witness_grants_an_automatic_promotion_once_the_primary_is_lost_and_nothing_missing() {
        let mut witness = Witness::new(Term::founded("alpha"), 0, T);
        witness.status("alpha", &Term::founded("alpha"), "same", 100);
        let ask = Ask::Automatic {
            digest: "same".to_owned(),
        };
        let lost = 100 + T.promote_after;
        let early = witness.grant("beta", 1, &ask, lost - 1).unwrap_err();
        assert!(early.contains("heard from alpha"), "{early}");
        let stale = Ask::Automatic {
            digest: "older".to_owned(),
        };
        let behind = witness.grant("beta", 1, &stale, lost).unwrap_err();
        assert!(behind.contains("an owner can promote it"), "{behind}");
        let term = witness
            .grant("beta", 1, &ask, 100 + T.promote_after)
            .unwrap();
        assert_eq!(term.number, 2);
        assert_eq!(term.primary, "beta");
        assert_eq!(term.preferred(), Some("alpha"));
        assert_eq!(witness.term, term);
        let again = witness.grant("beta", 1, &ask, 200).unwrap_err();
        assert!(again.contains("not the current term"), "{again}");
    }

    #[test]
    fn a_witness_that_never_heard_from_the_primary_waits_the_delay_from_its_own_start() {
        let mut witness = Witness::new(Term::founded("alpha"), 1_000, T);
        let ask = Ask::Automatic {
            digest: "any".to_owned(),
        };
        let ready = 1_000 + T.promote_after;
        let early = witness.grant("beta", 1, &ask, ready - 1).unwrap_err();
        assert!(early.contains("not yet had time"), "{early}");
        assert!(witness.grant("beta", 1, &ask, ready).is_ok());
    }

    #[test]
    fn a_chain_of_automatic_promotions_still_hands_the_role_back_to_the_first_primary() {
        let mut witness = Witness::new(Term::founded("alpha"), 0, T);
        let ask = Ask::Automatic {
            digest: "d".to_owned(),
        };
        let two = witness.grant("beta", 1, &ask, T.promote_after).unwrap();
        assert_eq!(two.preferred(), Some("alpha"));
        let three = witness
            .grant("gamma", 2, &ask, T.promote_after * 2)
            .unwrap();
        assert_eq!(three.preferred(), Some("alpha"));
        let owner = witness
            .grant("beta", 3, &Ask::Owner, T.promote_after * 3)
            .unwrap();
        assert_eq!(owner.preferred(), None);
        let four = witness
            .grant("gamma", 4, &ask, T.promote_after * 4)
            .unwrap();
        assert_eq!(four.preferred(), Some("beta"));
    }

    #[test]
    fn only_the_primary_hands_its_role_over_and_a_failback_is_recorded_as_one() {
        let mut witness = Witness::new(Term::founded("alpha"), 0, T);
        let handover = Ask::Handover {
            to: "beta".to_owned(),
            failback: true,
        };
        let refused = witness.grant("beta", 1, &handover, 10).unwrap_err();
        assert!(refused.contains("only the primary"), "{refused}");
        let term = witness.grant("alpha", 1, &handover, 10).unwrap();
        assert_eq!(term.primary, "beta");
        assert_eq!(term.promotion, Promotion::FailedBack);
        let to_itself = Ask::Handover {
            to: "beta".to_owned(),
            failback: false,
        };
        assert!(witness.grant("beta", 2, &to_itself, 10).is_err());
        assert!(witness.grant("beta", 2, &Ask::Owner, 10).is_err());
    }

    #[test]
    fn the_witness_follows_a_later_term_it_hears_of() {
        let mut witness = Witness::new(Term::founded("alpha"), 0, T);
        let later = Term::founded("alpha").next("beta", Promotion::Owner);
        witness.status("beta", &later, "d", 5);
        assert_eq!(witness.term, later);
        witness.status("alpha", &Term::founded("alpha"), "d", 6);
        assert_eq!(witness.term, later);
    }

    #[test]
    fn the_replaced_server_requests_its_role_back_once_in_step_for_the_failback_delay() {
        let term = Term::founded("alpha").next(
            "beta",
            Promotion::Automatic {
                preferred: "alpha".to_owned(),
            },
        );
        let due = 100 + T.fail_back_after;
        assert!(!asks_for_role_back(&term, "alpha", None, 10_000, &T));
        assert!(!asks_for_role_back(&term, "alpha", Some(100), due - 1, &T));
        assert!(asks_for_role_back(&term, "alpha", Some(100), due, &T));
        assert!(!asks_for_role_back(&term, "gamma", Some(100), due, &T));
        let owner = Term::founded("alpha").next("beta", Promotion::Owner);
        let ever = T.fail_back_after;
        assert!(!asks_for_role_back(&owner, "alpha", Some(0), ever, &T));
    }

    #[test]
    fn a_join_token_reads_back_as_written_and_others_are_refused() {
        let token = JoinToken {
            secret: [7; TOKEN_PART_BYTES],
            pin: [9; TOKEN_PART_BYTES],
        };
        let text = token.text();
        assert!(text.starts_with("ocj1."), "{text}");
        assert_eq!(JoinToken::parse(&format!(" {text}\n")).unwrap(), token);
        for bad in [
            "",
            "ocj1.",
            "ocj2.AAAA.AAAA",
            "ocj1.onlyonepart",
            "ocj1.AAAA.AAAA",
            "ocj1.@@@@.AAAA",
            &text.replace('.', "!"),
        ] {
            let error = JoinToken::parse(bad).unwrap_err();
            assert!(error.contains("join token"), "{bad}: {error}");
        }
        let short = JoinToken::parse("ocj1.AAAA.AAAA").unwrap_err();
        assert!(short.contains("secret has 3 bytes"), "{short}");
    }
}
