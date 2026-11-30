//! How the members of a cluster talk: one request and one reply, each a
//! line of JSON, over TLS 1.3 to a member's failover port. Members prove
//! who they are with certificates from the cluster's own CA, and a
//! connection belongs to the member whose recorded fingerprint its
//! certificate has. A new member, which has no certificate yet, connects
//! without one and sends a join token, after checking the primary's
//! certificate against the pin the token contains.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use data_encoding::HEXLOWER;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::failover::{Ask, Kind, Member, Term};
use crate::outbox::Entry;
use crate::replication::{Change, Have, LogChange, Position};
use crate::secret;

/// The name every member's certificate has, which no real host has.
pub const MEMBER_NAME: &str = "member.failover.invalid";

/// The failover port when FAILOVER_PORT is unset.
pub const DEFAULT_PORT: u16 = 8445;

/// The longest request a connection without a member's certificate may
/// send: a join contains a name, an address, a token and a certificate
/// request, all short.
const STRANGER_LIMIT: u64 = 64 * 1024;

/// How long a connection waits to be made: a beat of `beat` seconds.
fn connect_wait(beat: u64) -> Duration {
    Duration::from_secs(beat)
}

/// How long an open connection waits to hear the far end: two beats, so
/// the far end has one to do its work, and a beat cycle stays well inside
/// the time a primary goes without hearing from the others before it stands
/// down.
fn read_wait(beat: u64) -> Duration {
    Duration::from_secs(beat * 2)
}

/// What one member requests from another.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// A new member presenting a join token, on a connection without a
    /// member's certificate: the token's secret in unpadded base64url, the
    /// name it requests, what it is, the host the others reach it at when
    /// it has one, its failover port, its certificate request, and the
    /// address it reached the primary at.
    Join {
        secret: String,
        name: String,
        kind: Kind,
        host: Option<String>,
        port: u16,
        request: String,
        primary: String,
    },
    /// A member's status, sent every beat to every other member: the term
    /// it knows, the digest of its shared files and its copy of the members.
    Status {
        term: Term,
        digest: String,
        members: Vec<Member>,
    },
    /// A replica requesting changes from its primary.
    Pull(Box<Pull>),
    /// A server requesting the term after `term` from the witness.
    Grant { term: u64, ask: Ask },
    /// A replica requesting that the primary hand it the role: the server an
    /// automatic promotion replaced, requesting its role back, when
    /// `failback` is set, or else one an owner promoted on its panel.
    HandOver { failback: bool },
}

/// What a replica sends its primary each beat.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pull {
    /// The term the replica knows.
    pub term: Term,
    /// The digest of each shared file it has.
    pub have: Have,
    /// Where its audit log stands.
    pub log: Position,
    /// Its users.oath, when sign-ins on it changed the file since it last
    /// took the primary's.
    pub codes: Option<String>,
    /// What happened on it that the primary has not taken yet.
    pub outbox: Vec<Entry>,
    /// The digest that tells whether it has every change.
    pub digest: String,
}

/// What a primary sends a replica that pulled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    pub term: Term,
    pub changes: Vec<Change>,
    pub log: Option<LogChange>,
    /// The highest number in the replica's outbox the primary has taken.
    pub taken: u64,
    /// The primary's digest, which the replica has once it is in step.
    pub digest: String,
    /// The digest of the primary's users.oath: a replica whose own differs
    /// sends its copy with its next pull, so the codes it took reach the
    /// primary.
    pub codes: Option<String>,
    /// Set while the primary takes no changes because it is handing its
    /// role to this replica.
    pub handing_over: bool,
}

/// A member's reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// The join is taken: the new member's certificate, the cluster's CA,
    /// the members and the current term.
    Joined {
        certificate: String,
        ca: String,
        members: Vec<Member>,
        term: Term,
    },
    /// The reply to a status: the term the receiver knows and, from the
    /// witness, how many seconds ago it last heard from that term's
    /// primary; none when it has not heard from it since it started.
    Status {
        term: Term,
        primary_silent: Option<u64>,
    },
    /// A primary's changes for a replica that pulled.
    Changes(Box<Changes>),
    /// The receiver is not the primary of the latest term it knows.
    NotPrimary { term: Term },
    /// The witness granted a term.
    Granted { term: Term },
    /// The primary takes no more changes and hands its role back once the
    /// requesting server is in step.
    HandingOver,
    /// The request was refused, and why.
    Refused { reason: String },
}

/// A member's certificate and key, and the cluster's CA, all as PEM.
pub struct Identity {
    pub ca: String,
    pub certificate: String,
    pub key: Zeroizing<String>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Every certificate in a PEM text, in order; none is an error.
fn certificates(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{what} is not valid PEM: {error}"))?;
    if certificates.is_empty() {
        return Err(format!("{what} contains no certificate"));
    }
    Ok(certificates)
}

fn roots(ca: &str) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(ca, "the cluster's CA")? {
        roots
            .add(certificate)
            .map_err(|error| format!("the cluster's CA is not usable: {error}"))?;
    }
    Ok(Arc::new(roots))
}

fn key(identity: &Identity) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(identity.key.as_bytes())
        .map_err(|error| format!("the failover key is not valid PEM: {error}"))
}

/// `host:port`, with an IPv6 address in brackets.
pub fn address_of(host: &str, port: u16) -> String {
    match host.contains(':') && !host.starts_with('[') {
        true => format!("[{host}]:{port}"),
        false => format!("{host}:{port}"),
    }
}

/// The SHA-256 digest of a certificate in lower-case hex: what tells one
/// member from another.
pub fn fingerprint(certificate: &CertificateDer<'_>) -> String {
    HEXLOWER.encode(&Sha256::digest(certificate.as_ref()))
}

/// The fingerprint of the first certificate in `pem`.
pub fn fingerprint_of(pem: &str) -> Result<String, String> {
    Ok(fingerprint(&certificates(pem, "the certificate")?[0]))
}

/// The pin a join token contains for the certificate `pem`: its digest.
pub fn pin_of(pem: &str) -> Result<[u8; 32], String> {
    let certificate = &certificates(pem, "the certificate")?[0];
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&Sha256::digest(certificate.as_ref()));
    Ok(pin)
}

/// The settings of a member's failover port: TLS 1.3, its certificate, and
/// a member's certificate from the cluster's CA required of every connection,
/// though a connection without one is let through to send a join.
pub fn listener_config(identity: &Identity) -> Result<Arc<ServerConfig>, String> {
    let provider = provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(roots(&identity.ca)?, Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .map_err(|error| format!("member certificates could not be set up: {error}"))?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            certificates(&identity.certificate, "the failover certificate")?,
            key(identity)?,
        )
        .map_err(|error| {
            format!("the failover certificate and key do not form a usable pair: {error}")
        })?;
    Ok(Arc::new(config))
}

/// The settings a member connects to another with: TLS 1.3, the far end's
/// certificate checked against the cluster's CA, and its own presented.
pub fn member_config(identity: &Identity) -> Result<Arc<ClientConfig>, String> {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .with_root_certificates(roots(&identity.ca)?)
        .with_client_auth_cert(
            certificates(&identity.certificate, "the failover certificate")?,
            key(identity)?,
        )
        .map_err(|error| {
            format!("the failover certificate and key do not form a usable pair: {error}")
        })?;
    Ok(Arc::new(config))
}

/// The settings a new member joins with: TLS 1.3, no certificate of its
/// own, and the far end's certificate held to `pin`, from the join token.
pub fn join_config(pin: [u8; 32]) -> Result<Arc<ClientConfig>, String> {
    let provider = provider();
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { pin, provider }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Accepts the one certificate whose digest is `pin`, and checks the
/// handshake's signatures as rustls does.
#[derive(Debug)]
struct Pinned {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match secret::equal(&Sha256::digest(end_entity.as_ref()), &self.pin) {
            true => Ok(ServerCertVerified::assertion()),
            false => Err(rustls::Error::General(
                "the far end's certificate is not the one the join token pins".to_owned(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A connection to this member's failover port, its handshake done.
pub struct Incoming {
    tls: StreamOwned<ServerConnection, TcpStream>,
}

impl Incoming {
    /// Takes `stream` through TLS, waiting on it as a beat of `beat` seconds
    /// allows.
    pub fn accept(
        config: &Arc<ServerConfig>,
        stream: TcpStream,
        beat: u64,
    ) -> Result<Incoming, String> {
        set_waits(&stream, beat)?;
        let connection = ServerConnection::new(Arc::clone(config))
            .map_err(|error| format!("TLS could not start: {error}"))?;
        let mut tls = StreamOwned::new(connection, stream);
        handshake(&mut tls.conn, &mut tls.sock)?;
        Ok(Incoming { tls })
    }

    /// The fingerprint of the certificate the far end presented; none for
    /// a connection without one.
    pub fn fingerprint(&self) -> Option<String> {
        self.tls
            .conn
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .map(fingerprint)
    }

    /// Reads the request. A connection without a member's certificate may
    /// send only a short one.
    pub fn request(&mut self) -> Result<Request, String> {
        let limit = match self.fingerprint() {
            Some(_) => None,
            None => Some(STRANGER_LIMIT),
        };
        let line = read_line(&mut self.tls, limit)?;
        serde_json::from_slice(&line)
            .map_err(|error| format!("the request is not one this panel reads: {error}"))
    }

    /// Writes `answer` and closes the connection.
    pub fn answer(mut self, answer: &Answer) -> Result<(), String> {
        write_line(&mut self.tls, answer)?;
        self.tls.conn.send_close_notify();
        self.tls
            .flush()
            .map_err(|error| format!("the reply could not be sent: {error}"))
    }
}

/// Sends `request` to the member at `address`, `host:port`, and reads its
/// reply, waiting as a beat of `beat` seconds allows. With `expect`, the
/// member there must have that fingerprint.
pub fn exchange(
    config: &Arc<ClientConfig>,
    address: &str,
    expect: Option<&str>,
    request: &Request,
    beat: u64,
) -> Result<Answer, String> {
    let stream = connect(address, beat)?;
    let name = ServerName::try_from(MEMBER_NAME)
        .map_err(|error| format!("{MEMBER_NAME} is not a usable name: {error}"))?;
    let connection = ClientConnection::new(Arc::clone(config), name)
        .map_err(|error| format!("{address}: TLS could not start: {error}"))?;
    let mut tls = StreamOwned::new(connection, stream);
    handshake(&mut tls.conn, &mut tls.sock).map_err(|error| format!("{address}: {error}"))?;
    if let Some(expect) = expect {
        let found = tls
            .conn
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .map(fingerprint);
        if found.as_deref() != Some(expect) {
            return Err(format!(
                "{address} replied with a certificate other than the member's it should have"
            ));
        }
    }
    write_line(&mut tls, request).map_err(|error| format!("{address}: {error}"))?;
    let line = read_line(&mut tls, None).map_err(|error| format!("{address}: {error}"))?;
    serde_json::from_slice(&line)
        .map_err(|error| format!("{address}: the reply is not one this panel reads: {error}"))
}

/// Drives a TLS handshake on a blocking socket to its end.
fn handshake<C, D>(connection: &mut C, socket: &mut TcpStream) -> Result<(), String>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
{
    while connection.is_handshaking() {
        connection
            .complete_io(socket)
            .map_err(|error| format!("the TLS handshake failed: {error}"))?;
    }
    Ok(())
}

/// A connection to `address`, trying each address its name resolves to.
fn connect(address: &str, beat: u64) -> Result<TcpStream, String> {
    let candidates: Vec<SocketAddr> = address
        .to_socket_addrs()
        .map_err(|error| format!("{address}: {error}"))?
        .collect();
    let mut failures = Vec::new();
    for candidate in candidates {
        match TcpStream::connect_timeout(&candidate, connect_wait(beat)) {
            Ok(stream) => {
                set_waits(&stream, beat)?;
                return Ok(stream);
            }
            Err(error) => failures.push(format!("{candidate}: {error}")),
        }
    }
    match failures.is_empty() {
        true => Err(format!("{address} names no address")),
        false => Err(format!("{address}: {}", failures.join("; "))),
    }
}

fn set_waits(stream: &TcpStream, beat: u64) -> Result<(), String> {
    stream
        .set_read_timeout(Some(read_wait(beat)))
        .and_then(|()| stream.set_write_timeout(Some(read_wait(beat))))
        .map_err(|error| format!("the connection's waits could not be set: {error}"))
}

/// One line from `stream`, without its newline; with `limit`, a line longer
/// than that is refused.
fn read_line(stream: &mut impl Read, limit: Option<u64>) -> Result<Vec<u8>, String> {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    let read = match limit {
        Some(limit) => (&mut reader).take(limit).read_until(b'\n', &mut line),
        None => reader.read_until(b'\n', &mut line),
    };
    read.map_err(|error| format!("the connection failed: {error}"))?;
    if line.last() != Some(&b'\n') {
        return Err(match limit {
            Some(limit) if u64::try_from(line.len()).is_ok_and(|length| length >= limit) => {
                format!(
                    "the request is longer than the {limit} bytes a connection without a \
                     member's certificate may send"
                )
            }
            Some(_) | None => "the connection closed before a whole line came".to_owned(),
        });
    }
    line.pop();
    Ok(line)
}

fn write_line(stream: &mut impl Write, value: &impl Serialize) -> Result<(), String> {
    let mut line = serde_json::to_vec(value)
        .map_err(|error| format!("the message could not be written: {error}"))?;
    line.push(b'\n');
    stream
        .write_all(&line)
        .and_then(|()| stream.flush())
        .map_err(|error| format!("the connection failed: {error}"))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use super::*;
    use crate::failover_fixtures as fixtures;

    fn identity(certificate: &str, key: &str) -> Identity {
        Identity {
            ca: fixtures::CA.to_owned(),
            certificate: certificate.to_owned(),
            key: Zeroizing::new(key.to_owned()),
        }
    }

    /// What a test listener found: the far end's fingerprint and request.
    type Seen = mpsc::Receiver<Result<(Option<String>, Request), String>>;

    /// A request to send between members in the tests.
    const HANDOVER: Request = Request::HandOver { failback: true };

    /// The beat the tests wait by.
    const BEAT: u64 = crate::failover::Timings::DEFAULT.beat();

    /// A failover port for `server` on the loopback that takes one
    /// connection and replies to its request; what it found comes back on the
    /// channel.
    fn listen(server: Identity) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = listener_config(&server).unwrap();
        let (found, seen) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let result = Incoming::accept(&config, stream, BEAT).and_then(|mut incoming| {
                let peer = incoming.fingerprint();
                let request = incoming.request()?;
                incoming.answer(&Answer::HandingOver)?;
                Ok((peer, request))
            });
            found.send(result).unwrap();
        });
        (address, seen)
    }

    #[test]
    fn members_know_each_other_by_their_certificates() {
        let (address, seen) = listen(identity(fixtures::ALPHA, fixtures::ALPHA_KEY));
        let config = member_config(&identity(fixtures::BETA, fixtures::BETA_KEY)).unwrap();
        let alpha = fingerprint_of(fixtures::ALPHA).unwrap();
        let answer = exchange(&config, &address, Some(&alpha), &HANDOVER, BEAT).unwrap();
        assert_eq!(answer, Answer::HandingOver);
        let (peer, request) = seen.recv().unwrap().unwrap();
        assert_eq!(peer, Some(fingerprint_of(fixtures::BETA).unwrap()));
        assert_eq!(request, HANDOVER);
    }

    #[test]
    fn a_member_that_replies_with_another_certificate_is_refused() {
        let (address, _seen) = listen(identity(fixtures::ALPHA, fixtures::ALPHA_KEY));
        let config = member_config(&identity(fixtures::BETA, fixtures::BETA_KEY)).unwrap();
        let witness = fingerprint_of(fixtures::WITNESS).unwrap();
        let error = exchange(&config, &address, Some(&witness), &HANDOVER, BEAT).unwrap_err();
        assert!(error.contains("certificate other than"), "{error}");
    }

    #[test]
    fn a_certificate_from_another_ca_does_not_get_through_the_handshake() {
        let (address, seen) = listen(identity(fixtures::ALPHA, fixtures::ALPHA_KEY));
        let outsider = Identity {
            ca: fixtures::CA.to_owned(),
            certificate: fixtures::OUTSIDER.to_owned(),
            key: Zeroizing::new(fixtures::OUTSIDER_KEY.to_owned()),
        };
        let config = member_config(&outsider).unwrap();
        assert!(exchange(&config, &address, None, &HANDOVER, BEAT).is_err());
        let error = seen.recv().unwrap().unwrap_err();
        assert!(error.contains("handshake"), "{error}");
    }

    #[test]
    fn a_new_member_joins_only_the_server_its_token_pins() {
        let (address, seen) = listen(identity(fixtures::ALPHA, fixtures::ALPHA_KEY));
        let pinned = join_config(pin_of(fixtures::ALPHA).unwrap()).unwrap();
        let join = Request::Join {
            secret: "s".to_owned(),
            name: "gamma".to_owned(),
            kind: Kind::Server,
            host: None,
            port: DEFAULT_PORT,
            request: "csr".to_owned(),
            primary: "alpha.example:8445".to_owned(),
        };
        assert_eq!(
            exchange(&pinned, &address, None, &join, BEAT).unwrap(),
            Answer::HandingOver
        );
        let (peer, request) = seen.recv().unwrap().unwrap();
        assert_eq!(peer, None);
        assert_eq!(request, join);
        let (address, _seen) = listen(identity(fixtures::ALPHA, fixtures::ALPHA_KEY));
        let other = join_config(pin_of(fixtures::BETA).unwrap()).unwrap();
        let error = exchange(&other, &address, None, &join, BEAT).unwrap_err();
        assert!(error.contains("handshake"), "{error}");
    }

    #[test]
    fn a_long_request_without_a_members_certificate_is_refused() {
        let (address, seen) = listen(identity(fixtures::ALPHA, fixtures::ALPHA_KEY));
        let pinned = join_config(pin_of(fixtures::ALPHA).unwrap()).unwrap();
        let join = Request::Join {
            secret: "s".repeat(70 * 1024),
            name: "gamma".to_owned(),
            kind: Kind::Server,
            host: None,
            port: DEFAULT_PORT,
            request: "csr".to_owned(),
            primary: "alpha.example:8445".to_owned(),
        };
        assert!(exchange(&pinned, &address, None, &join, BEAT).is_err());
        let error = seen.recv().unwrap().unwrap_err();
        assert!(error.contains("longer than"), "{error}");
    }
}
