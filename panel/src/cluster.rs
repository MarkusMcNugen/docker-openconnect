//! This server's place in a cluster, kept in `failover/` in the panel's
//! data directory: its name and the latest term it knows (`state.json`),
//! its failover certificate and key (`member.pem`, `member-key.pem`), the
//! join tokens it made (`tokens.json`), its outbox, and copies kept aside.
//! The cluster's CA and its key (`ca.pem`, `ca-key.pem`), the member list
//! (`members.json`) and the record of outbox entries taken (`taken.json`)
//! are shared files every server keeps alike; the witness keeps only the
//! CA's certificate, and the member list as the primary last sent it.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::failover::{JoinToken, Kind, Member, Term};
use crate::peer::{self, Identity};
use crate::{files, secret};

const STATE_VERSION: u32 = 1;
const MEMBERS_VERSION: u32 = 1;
const TOKENS_VERSION: u32 = 1;

/// The longest member name, in characters.
pub const MAX_NAME_LEN: usize = 63;

/// The directory of a server's place in a cluster, under the panel's data
/// directory `data_dir`.
pub fn dir_of(data_dir: &Path) -> PathBuf {
    data_dir.join("failover")
}

/// The rule `name` breaks as a member name, or none when it is a valid one:
/// 1 to 63 lower-case letters, digits, dots and hyphens, starting with a
/// letter or digit.
pub fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Some(format!("it must be 1 to {MAX_NAME_LEN} characters long"));
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
    }) {
        return Some("it may contain only lowercase letters, digits, dots and hyphens".to_owned());
    }
    if !name.as_bytes()[0].is_ascii_alphanumeric() {
        return Some("it must start with a letter or a digit".to_owned());
    }
    None
}

/// What this server keeps of its own place in the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    /// This member's name.
    pub name: String,
    pub kind: Kind,
    /// The latest term this member knows.
    pub term: Term,
    /// The highest number in this member's outbox the primary has taken.
    pub outbox_taken: u64,
    /// The number of the term in which this server was last primary, from
    /// when a later one reaches it until its own changes that no replica
    /// took are kept aside.
    pub stepped_down: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersFile {
    version: u32,
    members: Vec<Member>,
}

/// A join token an owner made, kept as the digest of its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    /// The SHA-256 digest of the secret, in lower-case hex.
    pub digest: String,
    /// What the token adds: a server or the witness.
    pub kind: Kind,
    /// Unix time it was made.
    pub made: u64,
    /// Unix time it stops working, set when it was made.
    pub expires: u64,
    /// The owner who made it.
    pub by: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokensFile {
    version: u32,
    tokens: Vec<Token>,
}

/// A founding member's certificates: the cluster's new CA and its key, and
/// the member's own certificate and key, all PEM.
pub struct Founded {
    pub ca: String,
    pub ca_key: Zeroizing<String>,
    pub certificate: String,
    pub key: Zeroizing<String>,
}

/// What makes the cluster's certificates. Every member certificate names
/// [`peer::MEMBER_NAME`], serves both ends of TLS and never expires: a
/// member leaves when its fingerprint leaves the member list.
pub trait Certificates: Send {
    /// A new CA, and a certificate signed by it for the founding member
    /// `name`.
    fn found(&mut self, name: &str) -> Result<Founded, String>;

    /// A key, and a request for a certificate, for the joining member
    /// `name`.
    fn request(&mut self, name: &str) -> Result<(Zeroizing<String>, String), String>;

    /// A certificate for `name`, signed with the CA `ca` and its key, for
    /// the key in `request`. A request that is refused gives the reason in
    /// the inner error.
    fn sign(
        &mut self,
        ca: &str,
        ca_key: &str,
        name: &str,
        request: &str,
    ) -> Result<Result<String, String>, String>;
}

/// The files of this server's place in a cluster.
pub struct Cluster {
    dir: PathBuf,
    pub state: State,
    pub members: Vec<Member>,
}

impl Cluster {
    /// This server's place in a cluster, kept under the panel's data
    /// directory `data_dir`; none when it is in no cluster.
    pub fn open(data_dir: &Path) -> Result<Option<Cluster>, String> {
        let dir = dir_of(data_dir);
        let path = dir.join("state.json");
        let state: State = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        if state.version != STATE_VERSION {
            return Err(format!(
                "{}: format version {} is not the version {STATE_VERSION} this panel reads",
                path.display(),
                state.version
            ));
        }
        let members = read_members(&dir.join("members.json"))?;
        Ok(Some(Cluster {
            dir,
            state,
            members,
        }))
    }

    /// Makes this server, `name`, reached by the other members at
    /// `address`, the first member and primary of a new cluster.
    pub fn found(
        data_dir: &Path,
        name: &str,
        address: &str,
        certificates: &mut dyn Certificates,
        now: u64,
    ) -> Result<Cluster, String> {
        if let Some(problem) = name_problem(name) {
            return Err(format!("'{name}' is not a member name: {problem}"));
        }
        let dir = dir_of(data_dir);
        if dir.join("state.json").exists() {
            return Err("this server is in a cluster already".to_owned());
        }
        let founded = certificates.found(name)?;
        files::create_private_dir(&dir)?;
        files::write_private(&dir.join("ca.pem"), founded.ca.as_bytes())?;
        files::write_private(&dir.join("ca-key.pem"), founded.ca_key.as_bytes())?;
        let member = Member {
            name: name.to_owned(),
            kind: Kind::Server,
            address: address.to_owned(),
            fingerprint: peer::fingerprint_of(&founded.certificate)?,
            joined: now,
        };
        Cluster::settle(
            dir,
            name,
            Kind::Server,
            Term::founded(name),
            vec![member],
            &founded.certificate,
            &founded.key,
        )
    }

    /// Records this server's place in a cluster it joined as `name`, a
    /// member of kind `kind`, with the certificate and key it was given, the
    /// cluster's CA, and the members and term the primary sent.
    pub fn joined(
        data_dir: &Path,
        name: &str,
        kind: Kind,
        joined: Joined,
    ) -> Result<Cluster, String> {
        let dir = dir_of(data_dir);
        if dir.join("state.json").exists() {
            return Err("this server is in a cluster already".to_owned());
        }
        files::create_private_dir(&dir)?;
        files::write_private(&dir.join("ca.pem"), joined.ca.as_bytes())?;
        Cluster::settle(
            dir,
            name,
            kind,
            joined.term,
            joined.members,
            &joined.certificate,
            &joined.key,
        )
    }

    fn settle(
        dir: PathBuf,
        name: &str,
        kind: Kind,
        term: Term,
        members: Vec<Member>,
        certificate: &str,
        key: &str,
    ) -> Result<Cluster, String> {
        files::write_private(&dir.join("member.pem"), certificate.as_bytes())?;
        files::write_private(&dir.join("member-key.pem"), key.as_bytes())?;
        let cluster = Cluster {
            dir,
            state: State {
                version: STATE_VERSION,
                name: name.to_owned(),
                kind,
                term,
                outbox_taken: 0,
                stepped_down: None,
            },
            members,
        };
        cluster.save_members()?;
        cluster.save_state()?;
        Ok(cluster)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// This member's certificate and key, and the cluster's CA.
    pub fn identity(&self) -> Result<Identity, String> {
        Ok(Identity {
            ca: read_text(&self.dir.join("ca.pem"))?,
            certificate: read_text(&self.dir.join("member.pem"))?,
            key: Zeroizing::new(read_text(&self.dir.join("member-key.pem"))?),
        })
    }

    /// The cluster's CA and its key, which only servers keep.
    pub fn authority(&self) -> Result<(String, Zeroizing<String>), String> {
        Ok((
            read_text(&self.dir.join("ca.pem"))?,
            Zeroizing::new(read_text(&self.dir.join("ca-key.pem"))?),
        ))
    }

    /// The member whose certificate has `fingerprint`.
    pub fn member_with(&self, fingerprint: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|member| secret::equal(member.fingerprint.as_bytes(), fingerprint.as_bytes()))
    }

    pub fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.name == name)
    }

    /// Whether this server is the primary of the latest term it knows.
    pub fn is_primary(&self) -> bool {
        self.state.kind == Kind::Server && self.state.term.primary == self.state.name
    }

    pub fn has_witness(&self) -> bool {
        self.members
            .iter()
            .any(|member| member.kind == Kind::Witness)
    }

    pub fn save_state(&self) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(&self.state)
            .map_err(|error| format!("the failover state: {error}"))?;
        files::write_private(&self.dir.join("state.json"), &json)
    }

    pub fn save_members(&self) -> Result<(), String> {
        let file = MembersFile {
            version: MEMBERS_VERSION,
            members: self.members.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("the member list: {error}"))?;
        files::write_private(&self.dir.join("members.json"), &json)
    }

    /// Reads the member list again, after the primary's copy replaced it.
    pub fn reread_members(&mut self) -> Result<(), String> {
        self.members = read_members(&self.dir.join("members.json"))?;
        Ok(())
    }

    /// Where this server's outbox is kept.
    pub fn outbox_path(&self) -> PathBuf {
        self.dir.join("outbox.jsonl")
    }

    /// Where the copies kept aside when this server rejoins after the term
    /// `term` it was primary in go, at Unix time `now`.
    pub fn keep_dir(&self, term: u64, now: u64) -> PathBuf {
        self.dir.join("kept").join(format!("term-{term}-at-{now}"))
    }

    /// The join tokens that still work at `now`, oldest first.
    pub fn tokens(&self, now: u64) -> Result<Vec<Token>, String> {
        Ok(self
            .read_tokens()?
            .into_iter()
            .filter(|token| now < token.expires)
            .collect())
    }

    /// Makes a join token for a member of kind `kind`, at the owner `by`'s
    /// word, which works for `lifetime` seconds: what the owner copies,
    /// shown once.
    pub fn make_token(
        &self,
        kind: Kind,
        by: &str,
        now: u64,
        lifetime: u64,
    ) -> Result<String, String> {
        let token = JoinToken {
            secret: secret::random_bytes::<32>()?,
            pin: peer::pin_of(&read_text(&self.dir.join("member.pem"))?)?,
        };
        let mut tokens = self.tokens(now)?;
        tokens.push(Token {
            digest: HEXLOWER.encode(&Sha256::digest(token.secret)),
            kind,
            made: now,
            expires: now + lifetime,
            by: by.to_owned(),
        });
        self.write_tokens(tokens)?;
        Ok(token.text())
    }

    /// Spends the token whose secret is `secret`, in unpadded base64url, for
    /// a member of kind `kind`. A secret that matches no working token of
    /// that kind is refused, with the reason in the inner error.
    pub fn spend_token(
        &self,
        secret_text: &str,
        kind: Kind,
        now: u64,
    ) -> Result<Result<Token, String>, String> {
        let refused = "the join token is not one this server made, was used already or has \
                       expired; make another on the primary's Failover page";
        let secret = match BASE64URL_NOPAD.decode(secret_text.as_bytes()) {
            Ok(secret) => secret,
            Err(error) => return Ok(Err(format!("{refused} ({error})"))),
        };
        let digest = HEXLOWER.encode(&Sha256::digest(&secret));
        let mut tokens = self.tokens(now)?;
        let Some(index) = tokens
            .iter()
            .position(|token| secret::equal(token.digest.as_bytes(), digest.as_bytes()))
        else {
            return Ok(Err(refused.to_owned()));
        };
        if tokens[index].kind != kind {
            let made_for = match tokens[index].kind {
                Kind::Server => "a server",
                Kind::Witness => "the witness",
            };
            return Ok(Err(format!("the join token was made for {made_for}")));
        }
        let token = tokens.remove(index);
        self.write_tokens(tokens)?;
        Ok(Ok(token))
    }

    /// Cancels the working token whose digest is `digest`; false when there
    /// is none.
    pub fn cancel_token(&self, digest: &str, now: u64) -> Result<bool, String> {
        let mut tokens = self.tokens(now)?;
        let before = tokens.len();
        tokens.retain(|token| token.digest != digest);
        let canceled = tokens.len() < before;
        self.write_tokens(tokens)?;
        Ok(canceled)
    }

    fn read_tokens(&self) -> Result<Vec<Token>, String> {
        let path = self.dir.join("tokens.json");
        let file: TokensFile = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        if file.version != TOKENS_VERSION {
            return Err(format!(
                "{}: format version {} is not the version {TOKENS_VERSION} this panel reads",
                path.display(),
                file.version
            ));
        }
        Ok(file.tokens)
    }

    fn write_tokens(&self, tokens: Vec<Token>) -> Result<(), String> {
        let file = TokensFile {
            version: TOKENS_VERSION,
            tokens,
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("the join tokens: {error}"))?;
        files::write_private(&self.dir.join("tokens.json"), &json)
    }
}

/// What a member that joined was given, with the key it made.
pub struct Joined {
    pub certificate: String,
    pub key: Zeroizing<String>,
    pub ca: String,
    pub members: Vec<Member>,
    pub term: Term,
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_members(path: &Path) -> Result<Vec<Member>, String> {
    let file: MembersFile = match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| format!("{}: {error}", path.display()))?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    if file.version != MEMBERS_VERSION {
        return Err(format!(
            "{}: format version {} is not the version {MEMBERS_VERSION} this panel reads",
            path.display(),
            file.version
        ));
    }
    Ok(file.members)
}

#[cfg(unix)]
pub use system::System;

#[cfg(unix)]
mod system {
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{Certificates, Founded};
    use crate::clientcerts::refusal_of;
    use crate::files::{self, WorkDir};
    use crate::{command, peer};

    const CERTTOOL: &str = "certtool";

    /// The cluster's certificates, made with certtool: ECDSA P-256 keys.
    pub struct System;

    const CA_TEMPLATE: &str = "cn = \"ocserv failover CA\"\nca\ncert_signing_key\ncrl_signing_key\nexpiration_days = -1\n";

    /// The template of member `name`'s certificate, or of its request.
    fn member_template(name: &str) -> String {
        format!(
            "cn = \"{name}\"\ndns_name = \"{}\"\ntls_www_server\ntls_www_client\nsigning_key\nexpiration_days = -1\n",
            peer::MEMBER_NAME
        )
    }

    fn text(path: &Path) -> Result<&str, String> {
        path.to_str()
            .ok_or_else(|| format!("{} is not a UTF-8 path", path.display()))
    }

    /// Runs certtool; its standard output when it succeeds.
    fn certtool(args: &[&str]) -> Result<String, String> {
        let ran = command::run(CERTTOOL, args, &[])?;
        if ran.status.success() {
            return Ok(ran.stdout);
        }
        Err(ran.failed("certtool failed"))
    }

    fn new_key(path: &Path) -> Result<(), String> {
        certtool(&[
            "--generate-privkey",
            "--key-type=ecdsa",
            "--curve=secp256r1",
            "--outfile",
            text(path)?,
        ])
        .map(|_| ())
    }

    impl Certificates for System {
        fn found(&mut self, name: &str) -> Result<Founded, String> {
            let work = WorkDir::new("failover")?;
            let ca_key = work.file("ca-key.pem");
            new_key(&ca_key)?;
            let ca_template = work.file("ca.tmpl");
            files::write_private(&ca_template, CA_TEMPLATE.as_bytes())?;
            let ca = work.file("ca.pem");
            certtool(&[
                "--generate-self-signed",
                "--load-privkey",
                text(&ca_key)?,
                "--template",
                text(&ca_template)?,
                "--outfile",
                text(&ca)?,
            ])?;
            let key = work.file("key.pem");
            new_key(&key)?;
            let template = work.file("member.tmpl");
            files::write_private(&template, member_template(name).as_bytes())?;
            let certificate = work.file("member.pem");
            certtool(&[
                "--generate-certificate",
                "--load-privkey",
                text(&key)?,
                "--load-ca-certificate",
                text(&ca)?,
                "--load-ca-privkey",
                text(&ca_key)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&certificate)?,
            ])?;
            Ok(Founded {
                ca: work.text("ca.pem")?,
                ca_key: Zeroizing::new(work.text("ca-key.pem")?),
                certificate: work.text("member.pem")?,
                key: Zeroizing::new(work.text("key.pem")?),
            })
        }

        fn request(&mut self, name: &str) -> Result<(Zeroizing<String>, String), String> {
            let work = WorkDir::new("failover")?;
            let key = work.file("key.pem");
            new_key(&key)?;
            let template = work.file("member.tmpl");
            files::write_private(&template, member_template(name).as_bytes())?;
            let request = work.file("request.pem");
            certtool(&[
                "--generate-request",
                "--load-privkey",
                text(&key)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&request)?,
            ])?;
            Ok((
                Zeroizing::new(work.text("key.pem")?),
                work.text("request.pem")?,
            ))
        }

        fn sign(
            &mut self,
            ca: &str,
            ca_key: &str,
            name: &str,
            request: &str,
        ) -> Result<Result<String, String>, String> {
            let work = WorkDir::new("failover")?;
            let request_path = work.file("request.pem");
            files::write_private(&request_path, request.as_bytes())?;
            let described = command::run(
                CERTTOOL,
                &["--crq-info", "--infile", text(&request_path)?],
                &[],
            )?;
            if !described.status.success() {
                let reason = described.stderr.lines().next().map_or("", str::trim);
                return Ok(Err(format!(
                    "the joining member sent no certificate signing request: {reason}"
                )));
            }
            if let Some(refusal) = refusal_of(&described.stdout) {
                return Ok(Err(refusal));
            }
            let ca_path = work.file("ca.pem");
            files::write_private(&ca_path, ca.as_bytes())?;
            let ca_key_path = work.file("ca-key.pem");
            files::write_private(&ca_key_path, ca_key.as_bytes())?;
            let template = work.file("member.tmpl");
            files::write_private(&template, member_template(name).as_bytes())?;
            let certificate = work.file("member.pem");
            certtool(&[
                "--generate-certificate",
                "--load-request",
                text(&request_path)?,
                "--load-ca-certificate",
                text(&ca_path)?,
                "--load-ca-privkey",
                text(&ca_key_path)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&certificate)?,
            ])?;
            Ok(Ok(work.text("member.pem")?))
        }
    }
}

/// Certificates for the tests and the development server, from the
/// fixtures: the cluster's CA, and alpha's, beta's and the witness's
/// certificates and keys; any other name gets alpha's.
#[cfg(any(test, debug_assertions))]
pub struct Fake;

#[cfg(any(test, debug_assertions))]
impl Fake {
    fn of(name: &str) -> Result<(&'static str, &'static str), String> {
        use crate::failover_fixtures as fixtures;
        Ok(match name {
            "beta" => (fixtures::BETA, fixtures::BETA_KEY),
            "witness" => (fixtures::WITNESS, fixtures::WITNESS_KEY),
            _alpha => (fixtures::ALPHA, fixtures::ALPHA_KEY),
        })
    }
}

#[cfg(any(test, debug_assertions))]
impl Certificates for Fake {
    fn found(&mut self, name: &str) -> Result<Founded, String> {
        let (certificate, key) = Fake::of(name)?;
        Ok(Founded {
            ca: crate::failover_fixtures::CA.to_owned(),
            ca_key: Zeroizing::new("the fixtures' CA key".to_owned()),
            certificate: certificate.to_owned(),
            key: Zeroizing::new(key.to_owned()),
        })
    }

    fn request(&mut self, name: &str) -> Result<(Zeroizing<String>, String), String> {
        let (_, key) = Fake::of(name)?;
        Ok((
            Zeroizing::new(key.to_owned()),
            format!("a request for {name}"),
        ))
    }

    fn sign(
        &mut self,
        _ca: &str,
        _ca_key: &str,
        name: &str,
        request: &str,
    ) -> Result<Result<String, String>, String> {
        if request != format!("a request for {name}") {
            return Ok(Err("this is not a certificate signing request".to_owned()));
        }
        Ok(Ok(Fake::of(name)?.0.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failover_fixtures as fixtures;
    use crate::testdir::TestDir;

    const LIFETIME: u64 = crate::failover::Timings::DEFAULT.token_lifetime;

    #[test]
    fn member_names_are_short_lower_case_host_names() {
        for good in ["alpha", "vpn-1", "a", "site.b", "9to5"] {
            assert_eq!(name_problem(good), None, "{good}");
        }
        let long = "a".repeat(64);
        for bad in ["", "Alpha", "-a", ".a", "a b", "a_b", "a\"b", &long] {
            assert!(name_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn a_founded_cluster_is_read_back_with_its_founder_as_primary() {
        let dir = TestDir::new();
        assert!(Cluster::open(dir.path()).unwrap().is_none());
        let cluster = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 10).unwrap();
        assert!(cluster.is_primary());
        let read = Cluster::open(dir.path()).unwrap().unwrap();
        assert_eq!(read.state, cluster.state);
        assert_eq!(read.members, cluster.members);
        let alpha = peer::fingerprint_of(fixtures::ALPHA).unwrap();
        assert_eq!(read.members[0].fingerprint, alpha);
        assert_eq!(read.identity().unwrap().certificate, fixtures::ALPHA);
        assert!(!read.has_witness());
        let again = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 10);
        assert!(again.is_err());
    }

    #[test]
    fn a_join_token_is_spent_once_for_its_kind_and_stops_working_after_an_hour() {
        let dir = TestDir::new();
        let cluster = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 0).unwrap();
        let text = cluster
            .make_token(Kind::Server, "ana", 100, LIFETIME)
            .unwrap();
        let token = JoinToken::parse(&text).unwrap();
        assert_eq!(token.pin, peer::pin_of(fixtures::ALPHA).unwrap());
        let secret = BASE64URL_NOPAD.encode(&token.secret);
        let spend = |secret: &str, kind, now| cluster.spend_token(secret, kind, now).unwrap();
        let wrong_kind = spend(&secret, Kind::Witness, 200).unwrap_err();
        assert!(wrong_kind.contains("made for a server"), "{wrong_kind}");
        let spent = spend(&secret, Kind::Server, 200).unwrap();
        assert_eq!(spent.by, "ana");
        assert!(spend(&secret, Kind::Server, 201).is_err());
        let late = cluster
            .make_token(Kind::Witness, "ana", 1_000, LIFETIME)
            .unwrap();
        let late = BASE64URL_NOPAD.encode(&JoinToken::parse(&late).unwrap().secret);
        let ends = 1_000 + LIFETIME;
        assert_eq!(cluster.tokens(ends - 1).unwrap().len(), 1);
        assert!(cluster.tokens(ends).unwrap().is_empty());
        assert!(spend(&late, Kind::Witness, ends).is_err());
        assert!(spend("not base64!", Kind::Server, 0).is_err());
    }

    #[test]
    fn a_canceled_token_no_longer_works() {
        let dir = TestDir::new();
        let cluster = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 0).unwrap();
        let text = cluster
            .make_token(Kind::Server, "ana", 0, LIFETIME)
            .unwrap();
        let digest = cluster.tokens(0).unwrap()[0].digest.clone();
        assert!(cluster.cancel_token(&digest, 0).unwrap());
        assert!(!cluster.cancel_token(&digest, 0).unwrap());
        let secret = BASE64URL_NOPAD.encode(&JoinToken::parse(&text).unwrap().secret);
        let spent = cluster.spend_token(&secret, Kind::Server, 0).unwrap();
        assert!(spent.is_err());
    }

    #[test]
    fn a_member_is_known_by_its_fingerprint_and_a_joined_one_records_what_it_was_given() {
        let primary = TestDir::new();
        let founded =
            Cluster::found(primary.path(), "alpha", "192.0.2.1:8445", &mut Fake, 0).unwrap();
        let alpha = peer::fingerprint_of(fixtures::ALPHA).unwrap();
        assert_eq!(founded.member_with(&alpha).unwrap().name, "alpha");
        let beta = peer::fingerprint_of(fixtures::BETA).unwrap();
        assert!(founded.member_with(&beta).is_none());
        let replica = TestDir::new();
        let joined = Cluster::joined(
            replica.path(),
            "beta",
            Kind::Server,
            Joined {
                certificate: fixtures::BETA.to_owned(),
                key: Zeroizing::new(fixtures::BETA_KEY.to_owned()),
                ca: fixtures::CA.to_owned(),
                members: founded.members.clone(),
                term: founded.state.term.clone(),
            },
        )
        .unwrap();
        assert!(!joined.is_primary());
        let read = Cluster::open(replica.path()).unwrap().unwrap();
        assert_eq!(read.state.name, "beta");
        assert_eq!(read.state.term.primary, "alpha");
        assert_eq!(read.identity().unwrap().ca, fixtures::CA);
    }
}
