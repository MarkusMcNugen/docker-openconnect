//! The helper's failover threads: the failover port, where the helper
//! replies to the other members' requests; the beat, which makes this
//! server's own exchanges every few seconds; and the status port on
//! 127.0.0.1, which tells a keepalived beside the container this
//! server's role.

use std::any::Any;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::ServerConfig;

use crate::clock;
use crate::config::FailoverSettings;
use crate::peer::{self, Incoming};
use crate::service::{Heard, Service};

/// Starts the failover threads. Each member keeps one or two connections
/// open at a time, so the failover port closes the ones past
/// `settings.max_connections` without a reply, and a flood from elsewhere
/// cannot use up the helper's threads.
pub fn start(service: &Arc<Mutex<Service>>, settings: &FailoverSettings) -> Result<(), String> {
    let status =
        TcpListener::bind((Ipv4Addr::LOCALHOST, settings.status_port)).map_err(|error| {
            format!(
                "the failover status port 127.0.0.1:{} could not be opened: {error}",
                settings.status_port
            )
        })?;
    let listened = Arc::clone(service);
    let port = settings.port;
    let most = settings.max_connections;
    let every = settings.timings.beat();
    thread::Builder::new()
        .name("failover".to_owned())
        .spawn(move || listen(&listened, port, most, every))
        .map_err(|error| format!("the failover port's thread could not start: {error}"))?;
    let beaten = Arc::clone(service);
    thread::Builder::new()
        .name("failover-beat".to_owned())
        .spawn(move || beat(&beaten, every))
        .map_err(|error| format!("the failover beat's thread could not start: {error}"))?;
    let answered = Arc::clone(service);
    thread::Builder::new()
        .name("failover-status".to_owned())
        .spawn(move || answer_status(&status, &answered))
        .map_err(|error| format!("the failover status port's thread could not start: {error}"))?;
    Ok(())
}

fn unusable(poisoned: impl std::fmt::Display) -> String {
    format!("the helper's state is unusable after a failure: {poisoned}")
}

/// Opens the failover port once this server is in a cluster, looking every
/// beat of `every` seconds, and serves each connection on a thread of its
/// own, at most `most` at once.
fn listen(service: &Arc<Mutex<Service>>, port: u16, most: usize, every: u64) {
    let config = loop {
        let identity = match service.lock() {
            Ok(service) => service.failover_identity(),
            Err(poisoned) => Some(Err(unusable(poisoned))),
        };
        match identity {
            None => {}
            Some(Ok(identity)) => match peer::listener_config(&identity) {
                Ok(config) => break config,
                Err(error) => eprintln!("ocpanel helper: the failover port cannot open: {error}"),
            },
            Some(Err(error)) => {
                eprintln!("ocpanel helper: the failover port cannot open: {error}");
            }
        }
        thread::sleep(Duration::from_secs(every));
    };
    let listener = match bind(port) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("ocpanel helper: {error}");
            return;
        }
    };
    println!("panel: failover port {port} open");
    let open = Arc::new(AtomicUsize::new(0));
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("ocpanel helper: a failover connection could not be accepted: {error}");
                continue;
            }
        };
        if open.load(Ordering::SeqCst) >= most {
            continue;
        }
        open.fetch_add(1, Ordering::SeqCst);
        let service = Arc::clone(service);
        let config = Arc::clone(&config);
        let counted = Arc::clone(&open);
        let started = thread::Builder::new()
            .name("failover-connection".to_owned())
            .spawn(move || {
                serve(stream, &config, &service, every);
                counted.fetch_sub(1, Ordering::SeqCst);
            });
        if let Err(error) = started {
            open.fetch_sub(1, Ordering::SeqCst);
            eprintln!("ocpanel helper: a failover connection's thread could not start: {error}");
        }
    }
}

/// The failover port on every address, IPv6 and IPv4 alike, or on every
/// IPv4 address where the container has no IPv6.
pub fn bind(port: u16) -> Result<TcpListener, String> {
    match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)) {
        Ok(listener) => Ok(listener),
        Err(six) => TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).map_err(|four| {
            format!("the failover port {port} could not be opened: {six}; on IPv4 alone: {four}")
        }),
    }
}

/// An address as a member reports it: an IPv4 address that reached an IPv6
/// socket is written as itself.
pub fn plain(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(six) => match six.to_ipv4_mapped() {
            Some(four) => IpAddr::V4(four),
            None => IpAddr::V6(six),
        },
        IpAddr::V4(four) => IpAddr::V4(four),
    }
}

/// Replies to one request on the failover port, waiting on it as a beat of
/// `every` seconds allows.
fn serve(stream: TcpStream, config: &Arc<ServerConfig>, service: &Mutex<Service>, every: u64) {
    let from = match stream.peer_addr() {
        Ok(address) => plain(address.ip()),
        Err(error) => {
            eprintln!("ocpanel helper: a failover connection has no address: {error}");
            return;
        }
    };
    let mut incoming = match Incoming::accept(config, stream, every) {
        Ok(incoming) => incoming,
        Err(error) => {
            eprintln!("ocpanel helper: a failover connection from {from}: {error}");
            return;
        }
    };
    let fingerprint = incoming.fingerprint();
    let request = match incoming.request() {
        Ok(request) => request,
        Err(error) => {
            eprintln!("ocpanel helper: a failover request from {from}: {error}");
            return;
        }
    };
    let answer = match clock::now() {
        Err(error) => peer::Answer::Refused { reason: error },
        Ok(now) => match service.lock() {
            Ok(mut service) => service.failover_answer(fingerprint.as_deref(), from, request, now),
            Err(poisoned) => peer::Answer::Refused {
                reason: unusable(poisoned),
            },
        },
    };
    if let Err(error) = incoming.answer(&answer) {
        eprintln!("ocpanel helper: the reply to {from} could not be sent: {error}");
    }
}

/// Makes this server's exchanges every beat of `every` seconds. A failure
/// is written to standard error when it is new, and again once the
/// exchanges go well.
fn beat(service: &Arc<Mutex<Service>>, every: u64) {
    let mut last: Option<String> = None;
    loop {
        thread::sleep(Duration::from_secs(every));
        match beat_once(service, every) {
            Ok(()) => {
                if last.take().is_some() {
                    eprintln!("ocpanel helper: failover: every member replied this beat");
                }
            }
            Err(problem) => {
                if last.as_deref() != Some(problem.as_str()) {
                    eprintln!("ocpanel helper: failover: {problem}");
                }
                last = Some(problem);
            }
        }
    }
}

/// One beat: what to send is chosen under the service's lock, sent with
/// the lock released, each exchange on its own thread, and what came back
/// taken under the lock again.
fn beat_once(service: &Mutex<Service>, every: u64) -> Result<(), String> {
    let now = clock::now()?;
    let planned = match service.lock() {
        Ok(mut service) => service.failover_beat(now)?,
        Err(poisoned) => return Err(unusable(poisoned)),
    };
    let Some(beat) = planned else {
        return Ok(());
    };
    let client = &beat.client;
    let heard = thread::scope(|scope| {
        let handles: Vec<_> = beat
            .exchanges
            .into_iter()
            .map(|exchange| {
                scope.spawn(move || {
                    let answer = peer::exchange(
                        client,
                        &exchange.to.address,
                        Some(&exchange.to.fingerprint),
                        &exchange.request,
                        every,
                    );
                    Heard { exchange, answer }
                })
            })
            .collect();
        let mut heard = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(one) => heard.push(one),
                Err(panic) => {
                    return Err(format!(
                        "a failover exchange stopped: {}",
                        panic_text(panic.as_ref())
                    ));
                }
            }
        }
        Ok(heard)
    })?;
    let now = clock::now()?;
    match service.lock() {
        Ok(mut service) => service.failover_heard(heard, now),
        Err(poisoned) => Err(unusable(poisoned)),
    }
}

/// What a thread that panicked said.
fn panic_text(payload: &(dyn Any + Send)) -> String {
    match payload.downcast_ref::<&str>() {
        Some(text) => (*text).to_owned(),
        None => match payload.downcast_ref::<String>() {
            Some(text) => text.clone(),
            None => "it said nothing".to_owned(),
        },
    }
}

/// Replies to each connection to the status port with this server's role and
/// a newline: primary, replica or none.
fn answer_status(listener: &TcpListener, service: &Mutex<Service>) {
    for connection in listener.incoming() {
        let mut stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("ocpanel helper: a status connection could not be accepted: {error}");
                continue;
            }
        };
        let role = match (clock::now(), service.lock()) {
            (Ok(now), Ok(service)) => service.status_role(now),
            (Err(error), _) => {
                eprintln!("ocpanel helper: the status port cannot tell the role: {error}");
                "none"
            }
            (_, Err(poisoned)) => {
                eprintln!("ocpanel helper: {}", unusable(poisoned));
                "none"
            }
        };
        if let Err(error) = stream.write_all(format!("{role}\n").as_bytes()) {
            eprintln!("ocpanel helper: the role could not be sent to a status connection: {error}");
        }
    }
}
