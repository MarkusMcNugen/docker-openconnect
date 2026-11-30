//! `ocpanel witness`: a cluster's witness, the whole of a container started
//! with FAILOVER_ROLE=witness. It keeps no shared file. It replies to each
//! server's status every beat, keeping when it last heard from each, and
//! grants a term to a server whose primary is lost, so a broken link
//! between two servers never makes two primaries. It keeps the term it
//! granted on disk and the member list as the primary last sent it.

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rustls::ServerConfig;

use crate::cluster::{self, Cluster};
use crate::config::WitnessSettings;
use crate::failover::{Kind, Witness};
use crate::failover_run::{bind, plain};
use crate::peer::{self, Answer, Incoming, Request};
use crate::{clock, replica};

/// The witness's record and its place in the cluster, shared by its
/// connections.
struct Standing {
    cluster: Cluster,
    witness: Witness,
    /// The last refusal written to standard output for each server, so a
    /// server that sends a request every beat is not logged every beat.
    refused: BTreeMap<String, String>,
}

/// Joins the cluster when the witness is in none, then replies on the
/// failover port until the container stops.
pub fn run() -> Result<(), String> {
    let settings = WitnessSettings::from_env(|name| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let failover = &settings.failover;
    let cluster = match Cluster::open(&settings.data_dir)? {
        Some(cluster) if cluster.state.kind == Kind::Witness => cluster,
        Some(cluster) => {
            return Err(format!(
                "{} contains a server's failover state, which the witness cannot use",
                cluster.dir().display()
            ));
        }
        None => match &failover.join {
            Some(join) => {
                let cluster = replica::join(
                    &settings.data_dir,
                    Kind::Witness,
                    failover,
                    join,
                    &mut cluster::System,
                )?;
                println!(
                    "witness: {} joined the cluster of {}",
                    failover.name, join.primary
                );
                cluster
            }
            None => {
                return Err(
                    "the witness is in no cluster: set FAILOVER_PRIMARY and FAILOVER_JOIN_TOKEN \
                     from a join token made for the witness on the primary's Failover page"
                        .to_owned(),
                );
            }
        },
    };
    let config = peer::listener_config(&cluster.identity()?)?;
    let listener = bind(failover.port)?;
    println!(
        "witness: {} listens on port {}, in term {} with the primary {}",
        cluster.state.name, failover.port, cluster.state.term.number, cluster.state.term.primary
    );
    let witness = Witness::new(cluster.state.term.clone(), clock::now()?, failover.timings);
    let standing = Arc::new(Mutex::new(Standing {
        cluster,
        witness,
        refused: BTreeMap::new(),
    }));
    let beat = failover.timings.beat();
    let open = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("witness: a connection could not be accepted: {error}");
                continue;
            }
        };
        if open.load(Ordering::SeqCst) >= failover.max_connections {
            continue;
        }
        open.fetch_add(1, Ordering::SeqCst);
        let standing = Arc::clone(&standing);
        let config = Arc::clone(&config);
        let counted = Arc::clone(&open);
        let started = thread::Builder::new()
            .name("witness-connection".to_owned())
            .spawn(move || {
                serve(stream, &config, &standing, beat);
                counted.fetch_sub(1, Ordering::SeqCst);
            });
        if let Err(error) = started {
            open.fetch_sub(1, Ordering::SeqCst);
            eprintln!("witness: a connection's thread could not start: {error}");
        }
    }
    Ok(())
}

fn serve(stream: TcpStream, config: &Arc<ServerConfig>, standing: &Mutex<Standing>, beat: u64) {
    let from = match stream.peer_addr() {
        Ok(address) => plain(address.ip()),
        Err(error) => {
            eprintln!("witness: a connection has no address: {error}");
            return;
        }
    };
    let mut incoming = match Incoming::accept(config, stream, beat) {
        Ok(incoming) => incoming,
        Err(error) => {
            eprintln!("witness: a connection from {from}: {error}");
            return;
        }
    };
    let fingerprint = incoming.fingerprint();
    let request = match incoming.request() {
        Ok(request) => request,
        Err(error) => {
            eprintln!("witness: a request from {from}: {error}");
            return;
        }
    };
    let answer = match (clock::now(), standing.lock()) {
        (Ok(now), Ok(mut standing)) => {
            match answer(&mut standing, fingerprint.as_deref(), request, now) {
                Ok(answer) => answer,
                Err(error) => {
                    eprintln!("witness: a request from {from} failed: {error}");
                    Answer::Refused { reason: error }
                }
            }
        }
        (Err(error), _) => Answer::Refused { reason: error },
        (Ok(_), Err(poisoned)) => Answer::Refused {
            reason: format!("the witness's state is unusable after a failure: {poisoned}"),
        },
    };
    if let Err(error) = incoming.answer(&answer) {
        eprintln!("witness: the reply to {from} could not be sent: {error}");
    }
}

fn refused(reason: &str) -> Answer {
    Answer::Refused {
        reason: reason.to_owned(),
    }
}

/// What the witness replies to `request` from the member whose certificate
/// has `fingerprint`: a status, or a grant.
fn answer(
    standing: &mut Standing,
    fingerprint: Option<&str>,
    request: Request,
    now: u64,
) -> Result<Answer, String> {
    let Some(fingerprint) = fingerprint else {
        return Ok(refused(
            "the witness takes no join; a member joins through the primary",
        ));
    };
    let Some(server) = standing.cluster.member_with(fingerprint).cloned() else {
        return Ok(refused("no member of the cluster has this certificate"));
    };
    if server.kind != Kind::Server {
        return Ok(refused("only a server talks to the witness"));
    }
    match request {
        Request::Status {
            term,
            digest,
            members,
        } => {
            let before = standing.witness.term.clone();
            standing.witness.status(&server.name, &term, &digest, now);
            if standing.witness.term != before {
                standing.cluster.state.term = standing.witness.term.clone();
                standing.cluster.save_state()?;
                println!(
                    "witness: term {} from {}; its primary is {}",
                    standing.witness.term.number, server.name, standing.witness.term.primary
                );
            }
            if server.name == standing.witness.term.primary
                && !members.is_empty()
                && members != standing.cluster.members
            {
                standing.cluster.members = members;
                standing.cluster.save_members()?;
            }
            let primary = &standing.witness.term.primary;
            let primary_silent = standing
                .witness
                .heard
                .get(primary)
                .map(|heard| now.saturating_sub(heard.at));
            Ok(Answer::Status {
                term: standing.witness.term.clone(),
                primary_silent,
            })
        }
        Request::Grant { term, ask } => {
            let decided = standing.witness.grant(&server.name, term, &ask, now);
            grant_answer(standing, &server.name, decided)
        }
        Request::Join { .. } | Request::Pull(_) | Request::HandOver { .. } => Ok(refused(
            "the witness handles only status and requests for a term",
        )),
    }
}

/// The reply to `server`'s request for a term, as the witness `decided`
/// it; a grant is kept on disk.
fn grant_answer(
    standing: &mut Standing,
    server: &str,
    decided: Result<crate::failover::Term, String>,
) -> Result<Answer, String> {
    match decided {
        Ok(granted) => {
            standing.cluster.state.term = granted.clone();
            standing.cluster.save_state()?;
            standing.refused.remove(server);
            println!(
                "witness: granted term {} to {}",
                granted.number, granted.primary
            );
            Ok(Answer::Granted { term: granted })
        }
        Err(reason) => {
            if standing.refused.get(server) != Some(&reason) {
                println!("witness: refused {server} the next term: {reason}");
                standing.refused.insert(server.to_owned(), reason.clone());
            }
            Ok(Answer::Refused { reason })
        }
    }
}
