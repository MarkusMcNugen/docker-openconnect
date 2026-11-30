//! `ocpanel dev-server <port>`, in debug builds only: the real pages over
//! plain HTTP on localhost, served by the real service in memory, with its
//! data in a new temporary directory and the first admin's one-time password
//! printed at start. Release builds have no such command.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::alerts::{self, Alerts, Counter, Delivery, Target, Topic, Tried};
use crate::app::{self, App};
use crate::assets::Assets;
use crate::audit::Audit;
use crate::blocklist::{AutoBlock, Blocklist};
use crate::client::{Helper, Reply};
use crate::config::{Host, VpnAddress};
use crate::events::{Event, EventLog, What};
use crate::history::{History, Sample};
use crate::net::Network;
use crate::occtl::Fake;
use crate::password::Hasher;
use crate::quota::{Allowance, Bytes, Keeper, Limit, Per, Place, Quotas, Usage, When, server_zone};
use crate::server::{self, Peer};
use crate::service::{self, Bootstrap, Policy, Service, Vpn};
use crate::sessions::Sessions;
use crate::sites::{End, Sites};
use crate::store::Store;
use crate::vpnusers::{FakeUsers, VpnUser};
use crate::{
    alert_send, clientcerts, clock, config, countries, files, firewall, geoip, kit, location,
    passkey, server_settings,
};

/// The entrypoint's record of the server settings at start, at the image's
/// defaults but for one setting the environment gives and one an extra
/// configuration file overrides.
const SAMPLE_SETTINGS_STATE: &str = "DNS_SERVERS\treload\tdefault\t9.9.9.9,1.1.1.1
SPLIT_DNS_DOMAINS\treload\tdefault\t
DEFAULT_DOMAIN\treload\tdefault\t
TUNNEL_ALL_DNS\treload\tdefault\ttrue
PROXY_PAC_URL\treload\tdefault\t
BANNER\treload\tdefault\t
PRE_LOGIN_BANNER\treload\tdefault\t
MAX_CLIENTS\treload\tenvironment\t64
MAX_SAME_CLIENTS\treload\tdefault\t4
IDLE_TIMEOUT\treload\t/config/ocserv-extra.conf\t
MOBILE_IDLE_TIMEOUT\treload\tdefault\t
SESSION_TIMEOUT\treload\tdefault\t
AUTH_TIMEOUT\treload\tdefault\t240
COOKIE_TIMEOUT\treload\tdefault\t300
DYNAMIC_DNS\treload\tdefault\tfalse
KEEPALIVE\treload\tdefault\t32400
DPD\treload\tdefault\t90
MOBILE_DPD\treload\tdefault\t1800
SWITCH_TO_TCP_TIMEOUT\treload\tdefault\t25
MTU\treload\tdefault\t
RX_DATA_PER_SEC\treload\tdefault\t
TX_DATA_PER_SEC\treload\tdefault\t
MAX_BAN_SCORE\treload\tdefault\t80
BAN_TIME\treload\tdefault\t300
BAN_RESET_TIME\treload\tdefault\t1200
BAN_POINTS_WRONG_PASSWORD\treload\tdefault\t10
RATE_LIMIT_MS\treload\tdefault\t100
PROXY_PROTOCOL\treload\tdefault\tfalse
SERVER_DRAIN_MS\treload\tdefault\t
BACKUP_SERVERS\treload\tdefault\t
AUTH_MODE\tstart\tdefault\tpassword
SIGN_IN_GROUPS\treload\tdefault\t
GROUP_BY_URL\treload\tdefault\tfalse
DTLS\tstart\tdefault\ttrue
TUNNEL_MODE\tstart\tdefault\tall
TUNNEL_ROUTES\tstart\tdefault\t
NO_ROUTES\tstart\tdefault\t
RESTRICT_TO_ROUTES\tstart\tdefault\tauto
NAT\tstart\tdefault\ttrue
CLIENT_TO_CLIENT\tstart\tdefault\tfalse
CISCO_COMPAT\tstart\tdefault\ttrue
LOG_LEVEL\tstart\tdefault\t2
RADIUS_SERVER\tstart\tdefault\t
RADIUS_SECRET\tstart\tdefault\t
RADIUS_SIGN_IN\tstart\tdefault\ttrue
RADIUS_ACCOUNTING\tstart\tdefault\ttrue
RADIUS_NAS_IDENTIFIER\tstart\tdefault\t
RADIUS_TIMEOUT\tstart\tdefault\t10
RADIUS_RETRIES\tstart\tdefault\t3
OIDC_ISSUER\tstart\tdefault\t
OIDC_CLIENT_ID\tstart\tdefault\t
OIDC_CLIENT_SECRET\tstart\tdefault\t
OIDC_REDIRECT_URI\tstart\tdefault\t
OIDC_USER_CLAIM\tstart\tdefault\t
OIDC_GROUPS_CLAIM\tstart\tdefault\t
OIDC_CA_FILE\tstart\tdefault\t
OIDC_UNREACHABLE\tstart\tdefault\tpasswords
METRICS_PORT\tstart\tdefault\t
METRICS_NETWORKS\tstart\tdefault\t
METRICS_PER_USER\treload\tdefault\tfalse
BACKUP_MAX_MB\treload\tdefault\t256
BACKUP_UNPACKED_MAX_MB\treload\tdefault\t1024
BACKUP_PASSPHRASE_MIN_LENGTH\treload\tdefault\t16
BACKUP_WORK_FACTOR\treload\tdefault\t18
QUOTA_PERIODS\treload\tdefault\tcalendar
QUOTA_COUNTS\treload\tdefault\tboth
QUOTA_WARN_PERCENT\treload\tdefault\t80
ONBOARDING_LINK_HOURS\treload\tdefault\t72
ONBOARDING_EMAIL_KIT\treload\tdefault\tfalse
";

/// A configuration like the one the entrypoint builds from the defaults;
/// the server adds the settings directories in its own temporary directory.
const SAMPLE_OCSERV_CONFIG: &str =
    "auth = \"plain[passwd=/config/ocpasswd,otp=/config/users.oath]\"
cisco-client-compat = true
tcp-port = 4443
udp-port = 4443
ipv4-network = 192.168.255.0/24
dns = 9.9.9.9
dns = 1.1.1.1
route = default
max-ban-score = 80
ban-time = 300
ban-reset-time = 1200
ban-points-wrong-password = 10
";

/// A day of made-up samples every 10 seconds up to `now`, busier in the
/// working hours, so the dashboard's charts have something to draw.
fn sample_history(now: u64) -> Result<History, String> {
    let mut history = History::new(24, 10)?;
    let start = now - 24 * 3600;
    let samples = (0..8640u64)
        .map(|step| {
            let time = start + step * 10;
            let hour = (time / 3600) % 24;
            let busy = if (8..18).contains(&hour) { 3 } else { 1 };
            let wobble = (step / 30 * 7919) % 13;
            Sample {
                time,
                sessions: busy * 2 + wobble % 3,
                to_clients: Some(busy * 900_000 + wobble * 85_000),
                from_clients: Some(busy * 120_000 + wobble * 9_000),
            }
        })
        .collect();
    history.backfill(samples);
    Ok(history)
}

/// Where alex's session comes from: a cloud desktop, which the Sessions page
/// and the live events place in a country.
const ALEX_FROM: &str = "16.170.10.4";

/// The device alex's sample session runs on.
fn alex_laptop() -> location::Device {
    location::Device {
        name: Some("alex-laptop".to_owned()),
        kind: None,
        platform: Some("linux-64".to_owned()),
        agent: Some("Open AnyConnect VPN Agent v9.12".to_owned()),
    }
}

/// The history file at `path`, with alex's devices: the laptop of the
/// sample session, and a phone last seen two days ago.
fn sample_learning(path: &std::path::Path, now: u64) -> Result<location::Learning, String> {
    let mut learning = location::Learning::open(path)?;
    let phone = location::Device {
        name: Some("alex-phone".to_owned()),
        kind: Some("iPhone14,2".to_owned()),
        platform: Some("apple-ios".to_owned()),
        agent: Some("AnyConnect iPhone 4.10.08029".to_owned()),
    };
    let history = learning.history_mut(location::Kind::Vpn, "alex");
    for (device, first_seen, last_seen) in [
        (alex_laptop(), now - 40 * 86_400, now - 1740),
        (phone, now - 12 * 86_400, now - 2 * 86_400),
    ] {
        if let Some(fingerprint) = device.fingerprint() {
            history.fingerprints.insert(
                fingerprint,
                location::KnownDevice {
                    device,
                    first_seen,
                    last_seen,
                },
            );
        }
    }
    Ok(learning)
}

/// A small server's recent events: scanners' refused sign-ins from five
/// countries over the hours before; then two connects, a disconnect, three
/// refused sign-ins for different reasons, the ban that the guessing at one
/// address earned, and a sign-in the location checks flagged, two they
/// refused and one they could not check.
fn sample_events(now: u64) -> Vec<Event> {
    let at = |ago: u64, what| Event {
        time: now - ago,
        what,
    };
    let failed = |user: &str, from: &str| What::SignInFailed {
        user: user.to_owned(),
        from: Some(from.to_owned()),
    };
    // Scanners on cloud servers in five countries, as the Bans page's
    // Countries card charts them, every ten minutes from an hour ago back.
    let scans = [
        ("47.92.18.36", 14),
        ("51.250.7.91", 6),
        ("18.228.40.12", 3),
        ("13.232.95.4", 2),
        ("116.202.33.8", 1),
    ];
    let mut events: Vec<Event> = scans
        .iter()
        .flat_map(|&(from, count)| (0..count).map(move |attempt| (from, attempt)))
        .map(|(from, attempt)| at(3600 + attempt * 600, failed("admin", from)))
        .collect();
    events.sort_by_key(|event| event.time);
    events.extend([
        at(
            1740,
            What::Connected {
                user: "alex".to_owned(),
                group: None,
                session: Some(245),
                from: Some(ALEX_FROM.to_owned()),
                vpn_ipv4: Some("192.168.255.2".to_owned()),
                vpn_ipv6: None,
                client: Some("Open AnyConnect VPN Agent v9.12".to_owned()),
                method: Some("plain".to_owned()),
                device: Some(alex_laptop()),
            },
        ),
        at(1310, failed("riley", "198.51.100.23")),
        at(1250, failed("admin", "203.0.113.250")),
        at(1248, failed("root", "203.0.113.250")),
        at(
            1247,
            What::Banned {
                address: "203.0.113.250".to_owned(),
                score: 92,
            },
        ),
        at(
            905,
            What::Disconnected {
                user: "sam".to_owned(),
                session: Some(231),
                from: Some("198.51.100.7".to_owned()),
                seconds: Some(7380),
                received: Some(3_120_554),
                sent: Some(18_220_901),
            },
        ),
        at(
            640,
            What::Connected {
                user: "sam".to_owned(),
                group: Some("staff".to_owned()),
                session: Some(246),
                from: Some("198.51.100.7".to_owned()),
                vpn_ipv4: Some("192.168.255.3".to_owned()),
                vpn_ipv6: Some("fd3e:7a0c:5b19::3".to_owned()),
                client: Some("AnyConnect Windows 4.10.07073".to_owned()),
                method: Some("oidc".to_owned()),
                device: Some(location::Device {
                    name: Some("sam-desktop".to_owned()),
                    kind: None,
                    platform: Some("win".to_owned()),
                    agent: Some("AnyConnect Windows 4.10.07073".to_owned()),
                }),
            },
        ),
        at(95, failed("alex", "203.0.113.9")),
        at(
            480,
            What::LocationFlagged {
                user: "sam".to_owned(),
                from: "13.232.95.4".to_owned(),
                score: 50,
                reasons: vec![
                    "a network not used before (AS16509)".to_owned(),
                    "a country not used before (IN)".to_owned(),
                    "a device not used before: sam-laptop, Windows, AnyConnect Windows".to_owned(),
                ],
            },
        ),
        at(
            300,
            What::LocationRefused {
                user: "alex".to_owned(),
                from: "116.202.33.8".to_owned(),
                score: 100,
                reasons: vec![
                    "a session is open 1050 km away".to_owned(),
                    "1050 km from every usual place".to_owned(),
                    "a network not used before (AS24940)".to_owned(),
                    "a country not used before (DE)".to_owned(),
                ],
            },
        ),
        at(
            150,
            What::LocationRefused {
                user: "riley".to_owned(),
                from: "18.228.40.12".to_owned(),
                score: 90,
                reasons: vec![
                    "9400 km from every usual place".to_owned(),
                    "a network not used before (AS16509)".to_owned(),
                    "a country not used before (BR)".to_owned(),
                ],
            },
        ),
        at(
            200,
            What::LocationUnchecked {
                user: "kai".to_owned(),
                from: Some("192.0.2.44".to_owned()),
                problem: "the admin panel's helper did not reply within 5 seconds: a message \
                          could not be read: Resource temporarily unavailable (os error 11)"
                    .to_owned(),
            },
        ),
    ]);
    events.sort_by_key(|event| event.time);
    events
}

/// The dev server's stand-in for sending, which reaches nothing: ntfy, the
/// webhook and email count as sent, email without a mail server fails as
/// the real sender fails, and Telegram is refused, so the Alerts page shows
/// each state.
fn dev_send(delivery: &Delivery) -> Result<(), String> {
    match &delivery.target {
        Target::Email { .. } if delivery.mail.is_none() => {
            alert_send::send(delivery, &Host::Name("localhost".to_owned()))
        }
        Target::Telegram { .. } => Err("Telegram replied with status 401: Unauthorized".to_owned()),
        Target::Ntfy { .. } | Target::Webhook { .. } | Target::Email { .. } => Ok(()),
    }
}

/// The dev server's stand-in for sending a setup link's email, which prints
/// it to the server's output instead, so its link can be followed.
fn dev_mail(
    _server: &crate::alerts::MailServer,
    address: &str,
    subject: &str,
    text: &str,
    _hello: &Host,
) -> Result<(), String> {
    println!("dev-server: email to {address}, \"{subject}\":\n{text}");
    Ok(())
}

/// The dev admin's alerts: a channel of each kind, and a few messages gone
/// through them by the stand-in, so each status the Alerts page shows has a
/// sample.
fn sample_alerts(dir: &Path, now: u64, wake: Sender<()>) -> Result<Alerts, String> {
    let mut alerts = Alerts::open(
        &dir.join("alerts.json"),
        &dir.join("country-drops.json"),
        None,
        "vpn.example.com".to_owned(),
        Some(wake),
        now,
    )?;
    alerts.set_topics("admin", BTreeSet::from([Topic::Blocks, Topic::SignIns]))?;
    let added = now - 2 * 86_400;
    let ntfy = alerts::ntfy("", "openconnect-alerts-7f3k9q2m", "")?;
    alerts.add("admin", ntfy, added)??;
    let bot = alerts::telegram("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", "123456789")?;
    alerts.add("admin", bot, added + 60)??;
    let hook = alerts::webhook("http://192.168.1.20:8123/api/webhook/openconnect-k2v9q")?;
    alerts.add("admin", hook, added + 120)??;
    alerts.add("admin", alerts::email("admin@example.com")?, added + 180)??;
    let first = now - 1800;
    alerts.raise(
        first,
        Topic::Blocks,
        "Blocked 47.92.18.36/32 (China) at the firewall for 1 day: banned 3 times within 1 day",
        &|_admin| true,
        &|_admin| true,
    );
    alerts.raise(
        first + 20,
        Topic::SignIns,
        &format!(
            "admin signed in to the panel from {ALEX_FROM} (Sweden), outside the trusted \
             networks, with a password and an authenticator code"
        ),
        &|_admin| true,
        &|_admin| true,
    );
    for at in [first + 20, first + 80, first + 620] {
        for delivery in alerts.take_due(at) {
            let tried = match dev_send(&delivery) {
                Ok(()) => Tried::Sent,
                Err(error) => Tried::Failed(error),
            };
            alerts.finish(at + 2, delivery.channel, tried);
        }
    }
    Ok(alerts)
}

/// A small CONFIG_DIR of made-up files under `dir`, for the Backups tab to
/// back up and name the secrets of.
/// Sample data allowances: a month's for the group staff and for alex, a
/// day's for the group admins, and a month's with a last day two months on
/// for the group contractors.
fn sample_quotas(now: u64) -> Quotas {
    let limit = |tenths, per, last_day: Option<String>| Limit {
        allowance: Some(Allowance { tenths, per }),
        last_day,
    };
    let mut quotas = Quotas::default();
    quotas
        .groups
        .insert("staff".to_owned(), limit(1000, Per::Month, None));
    quotas
        .groups
        .insert("admins".to_owned(), limit(50, Per::Day, None));
    quotas.groups.insert(
        "contractors".to_owned(),
        limit(
            200,
            Per::Month,
            Some(clock::rfc3339(now + 60 * 86_400)[..10].to_owned()),
        ),
    );
    quotas
        .users
        .insert("alex".to_owned(), limit(500, Per::Month, None));
    quotas.users.insert(
        "branch-office".to_owned(),
        Limit {
            allowance: None,
            last_day: Some(clock::rfc3339(now - 86_400)[..10].to_owned()),
        },
    );
    quotas
}

/// Sample usage, counted at `when`: most of the group admins' day for sam,
/// and more than the group contractors' month for riley.
fn sample_usage(when: When) -> Usage {
    let mut usage = Usage::default();
    for (user, down, up) in [
        ("sam", 3_900_000_000, 400_000_000),
        ("riley", 19_000_000_000, 1_500_000_000),
    ] {
        usage
            .users
            .entry(user.to_owned())
            .or_default()
            .add(when, Bytes { down, up });
    }
    usage
}

fn sample_config(dir: &Path) -> Result<std::path::PathBuf, String> {
    let config = dir.join("config");
    for (path, text) in [
        ("ocpasswd", "alex:*:$5$sample$hash\n"),
        ("certs/ca.pem", "a sample certificate\n"),
        ("certs/ca-key.pem", "a sample key\n"),
        ("panel/admins.json", "{}\n"),
        ("panel/audit.log", "{}\n"),
        ("geoip/maxmind.conf", "AccountID 1\nLicenseKey sample\n"),
    ] {
        let file = path
            .split('/')
            .fold(config.clone(), |joined, part| joined.join(part));
        let parent = file.parent().ok_or("a sample file has no directory")?;
        files::create_private_dir(parent)?;
        files::write_private(&file, text.as_bytes())?;
    }
    Ok(config)
}

/// The cluster OCPANEL_DEV_FAILOVER chooses: `primary` makes this server
/// vpn1, the primary of a cluster with vpn2 and a join token waiting;
/// `replica` makes it vpn2, a replica of vpn1 in a cluster with a witness.
/// Unset, failover is off.
fn sample_failover(dir: &Path, now: u64) -> Result<Option<service::Failover>, String> {
    use crate::cluster::{self, Cluster, Joined};
    use crate::failover::{Kind, Member, Term};
    use crate::failover_fixtures as fixtures;
    let chosen = match std::env::var("OCPANEL_DEV_FAILOVER") {
        Ok(chosen) => chosen,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(error) => return Err(format!("OCPANEL_DEV_FAILOVER: {error}")),
    };
    let member = |name: &str, kind: Kind, certificate: &str, joined: u64| {
        Ok::<Member, String>(Member {
            name: name.to_owned(),
            kind,
            address: format!("{name}.example.com:8445"),
            fingerprint: crate::peer::fingerprint_of(certificate)?,
            joined,
        })
    };
    let days = |count: u64| now - count * 86_400;
    let (name, cluster, heard) = match chosen.as_str() {
        "primary" => {
            let mut founded = Cluster::found(
                dir,
                "vpn1",
                "vpn1.example.com:8445",
                &mut cluster::Fake,
                days(3),
            )?;
            founded
                .members
                .push(member("vpn2", Kind::Server, fixtures::BETA, days(2))?);
            founded.save_members()?;
            founded.make_token(
                Kind::Server,
                "alex",
                now - 600,
                crate::failover::Timings::DEFAULT.token_lifetime,
            )?;
            ("vpn1", founded, vec![("vpn2", now - 2)])
        }
        "replica" => {
            let joined = Cluster::joined(
                dir,
                "vpn2",
                Kind::Server,
                Joined {
                    certificate: fixtures::BETA.to_owned(),
                    key: zeroize::Zeroizing::new(fixtures::BETA_KEY.to_owned()),
                    ca: fixtures::CA.to_owned(),
                    members: vec![
                        member("vpn1", Kind::Server, fixtures::ALPHA, days(3))?,
                        member("vpn2", Kind::Server, fixtures::BETA, days(2))?,
                        member("witness", Kind::Witness, fixtures::WITNESS, days(2))?,
                    ],
                    term: Term::founded("vpn1"),
                },
            )?;
            (
                "vpn2",
                joined,
                vec![("vpn1", now - 1), ("witness", now - 2)],
            )
        }
        other => {
            return Err(format!(
                "OCPANEL_DEV_FAILOVER is primary or replica, not '{other}'"
            ));
        }
    };
    let replica = !cluster.is_primary();
    let mut membership = service::Membership::new(cluster)?;
    for (member, at) in heard {
        membership.heard.insert(member.to_owned(), at);
    }
    if replica {
        membership.primary_heard = Some(now - 1);
        membership.in_step_since = Some(now - 1_800);
    }
    Ok(Some(service::Failover {
        name: name.to_owned(),
        port: crate::peer::DEFAULT_PORT,
        host: None,
        data_dir: dir.to_owned(),
        places: crate::replication::Places {
            config_dir: dir.to_owned(),
            data_dir: dir.to_owned(),
            passwd_file: dir.join("ocpasswd"),
            otp_file: dir.join("users.oath"),
        },
        certificates: Box::new(cluster::Fake),
        started: now,
        timings: crate::failover::Timings::DEFAULT,
        member: Some(membership),
    }))
}

pub fn run(port: &str) -> ExitCode {
    match serve(port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel dev-server: {error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(port: &str) -> Result<(), String> {
    let port: u16 = port
        .parse()
        .map_err(|error| format!("'{port}' is not a port: {error}"))?;
    let dir = std::env::temp_dir().join(format!("ocpanel-dev-{}", std::process::id()));
    files::create_private_dir(&dir)?;
    let mut store = Store::open(&dir.join("admins.json"))?;
    let mut audit = Audit::open(&dir.join("audit.log"))?;
    let hasher = Hasher::new(config::MIN_ARGON2_MEMORY_KIB, config::MIN_ARGON2_PASSES)?;
    // `OCPANEL_DEV_LAN_NETWORKS` replaces the trusted loopback network, so a
    // browser on this machine signs in as from outside and reaches the
    // second-factor pages.
    let lan_networks = match std::env::var_os("OCPANEL_DEV_LAN_NETWORKS") {
        Some(value) => crate::net::parse_list(
            value
                .to_str()
                .ok_or("`OCPANEL_DEV_LAN_NETWORKS` is not UTF-8 text")?,
        )?,
        None => vec![Network::parse("127.0.0.0/8")?],
    };
    let policy = Policy {
        lan_networks,
        max_failures: 5,
        lockout: 900,
        min_password_length: 12,
        reauth: 600,
    };
    let failover = sample_failover(&dir, clock::now()?)?;
    let created = service::bootstrap(
        &mut store,
        &mut audit,
        &hasher,
        &policy,
        "admin",
        None,
        clock::now()?,
    )?;
    let replica = failover
        .as_ref()
        .and_then(|failover| failover.member.as_ref())
        .is_some_and(|membership| !membership.cluster.is_primary());
    match created {
        // A replica's admins arrive from its primary, where the first admin
        // has already replaced the one-time password; the replica refuses
        // that change itself.
        Bootstrap::OneTime { name, password } if replica => {
            let admin = store
                .get_mut(&name)
                .ok_or_else(|| format!("the admin '{name}' just made is missing"))?;
            admin.must_change_password = false;
            store.save()?;
            println!("dev-server: admin '{name}', password {password}");
        }
        Bootstrap::OneTime { name, password } => {
            println!("dev-server: admin '{name}', one-time password {password}");
        }
        Bootstrap::FromFile { name } => println!("dev-server: admin '{name}' created from a file"),
        Bootstrap::Existing => println!("dev-server: an admin already exists in {}", dir.display()),
    }
    let ocserv_config = dir.join("ocserv.conf");
    let users_dir = dir.join("config-per-user");
    let groups_dir = dir.join("config-per-group");
    files::create_private_dir(&users_dir)?;
    files::create_private_dir(&groups_dir)?;
    files::write_private(
        &groups_dir.join("contractors"),
        b"route = 10.20.0.0/16\ndns = 10.20.0.53\ntx-data-per-sec = 6250000\n\
          rx-data-per-sec = 1250000\nrestrict-user-to-routes = true\n",
    )?;
    files::write_private(
        &users_dir.join("branch-office"),
        b"iroute = 10.10.0.0/24\niroute = 10.10.1.0/24\n",
    )?;
    files::write_private(&users_dir.join("alex"), b"iroute = 192.168.50.0/24\n")?;
    let server_cert = dir.join("server-cert.pem");
    files::write_private(&server_cert, kit::SAMPLE_CERT.as_bytes())?;
    // `OCPANEL_DEV_RADIUS` has a RADIUS server check the passwords in place
    // of the password file, as RADIUS_SIGN_IN does.
    let sample = match std::env::var_os("OCPANEL_DEV_RADIUS") {
        Some(_) => SAMPLE_OCSERV_CONFIG.replace(
            "auth = \"plain[passwd=/config/ocpasswd,otp=/config/users.oath]\"",
            "auth = \"radius[config=/run/ocserv/radcli/radiusclient.conf]\"",
        ),
        None => SAMPLE_OCSERV_CONFIG.to_owned(),
    };
    let config = format!(
        "{sample}config-per-user = {}\nconfig-per-group = {}\nserver-cert = {}\n",
        users_dir.display(),
        groups_dir.display(),
        server_cert.display()
    );
    std::fs::write(&ocserv_config, config)
        .map_err(|error| format!("{} could not be written: {error}", ocserv_config.display()))?;
    let settings_state = dir.join("panel-settings");
    // `OCPANEL_DEV_NO_OIDC` records the OIDC settings as the default image's
    // entrypoint does, whose ocserv has no OIDC module.
    let state = match std::env::var_os("OCPANEL_DEV_NO_OIDC") {
        Some(_) => SAMPLE_SETTINGS_STATE
            .lines()
            .map(|line| match line.split_once("\tstart\tdefault\t") {
                Some((name, _)) if name.starts_with("OIDC_") => format!("{name}\tstart\timage\t\n"),
                Some(_) | None => format!("{line}\n"),
            })
            .collect::<String>(),
        None => SAMPLE_SETTINGS_STATE.to_owned(),
    };
    std::fs::write(&settings_state, state)
        .map_err(|error| format!("{} could not be written: {error}", settings_state.display()))?;
    // `OCPANEL_DEV_OIDC_UNREACHABLE` leaves the record the entrypoint writes
    // when it starts ocserv without single sign-on because the provider did
    // not respond.
    if std::env::var_os("OCPANEL_DEV_OIDC_UNREACHABLE").is_some() {
        let off = dir.join("oidc-unreachable");
        std::fs::write(
            &off,
            "https://id.example.com/realms/vpn/.well-known/openid-configuration did not \
             reply: Connection refused (os error 111)\n",
        )
        .map_err(|error| format!("{} could not be written: {error}", off.display()))?;
    }
    let renderer = server_settings::Fake {
        start: server_settings::read_state(&settings_state)?
            .ok_or_else(|| format!("{} vanished", settings_state.display()))?,
        config: ocserv_config.clone(),
        stored: dir.join("settings.env"),
    };
    let now = clock::now()?;
    let mut users = FakeUsers::sample();
    for user in &mut users.users {
        if user.name == "sam" {
            user.groups.push("admins".to_owned());
        }
    }
    users.users.push(VpnUser {
        name: "branch-office".to_owned(),
        groups: Vec::new(),
        locked: false,
        otp: false,
    });
    let mut sites = Sites::open(&dir.join("site-rules.json"))?;
    let branch = End::Network(Network::parse("10.10.0.0/24")?);
    let staff = End::Group("staff".to_owned());
    sites.add(staff.clone(), branch.clone(), "admin", now - 2 * 86_400)?;
    sites.add(branch, staff, "admin", now - 2 * 86_400 + 60)?;
    sites.set_egress("branch-office", true)?;
    sample_quotas(now).write(&dir.join(crate::quota::FILE))?;
    sample_usage(When::at(&server_zone(None)?, now)?).write(&dir.join(crate::quota::USAGE_FILE))?;
    let mut control = Fake::sample(now - 3 * 86_400 - 4 * 3600);
    for vpn in &mut control.sessions {
        if vpn.user == "alex" {
            vpn.remote_ip = Some(ALEX_FROM.to_owned());
        }
    }
    let sessions = control.sessions.clone();
    let (alert_wake, alert_woken) = mpsc::channel();
    let alerts = sample_alerts(&dir, now, alert_wake)?;
    let mut service = Service::new(
        policy,
        store,
        audit,
        hasher,
        Sessions::new(1800, 43_200),
        300,
        Vpn {
            control: Box::new(control),
            users: Box::new(users),
            history: sample_history(now)?,
            ocserv_config,
            events: EventLog::new(24),
            address: VpnAddress {
                host: Host::Name("vpn.example.com".to_owned()),
                port: 4443,
            },
            blocklist: Blocklist::open(
                &dir.join("blocklist.json"),
                AutoBlock {
                    bans: 3,
                    window: 86_400,
                    duration: 86_400,
                },
            )?,
            firewall: Box::new(firewall::Fake::default()),
            docker_hosts: Vec::new(),
            settings: server_settings::Files {
                state: settings_state,
                stored: dir.join("settings.env"),
            },
            renderer: Box::new(renderer),
            certificate_files: vec![
                ("Certificate authority".to_owned(), server_cert.clone()),
                ("Admin panel".to_owned(), server_cert.clone()),
            ],
            client_certificates: clientcerts::Records::open(&dir.join("client-certificates.json"))?,
            authority: Box::new(clientcerts::Fake::new(now)),
            client_cert_days: 365,
            local_networks: Vec::new(),
            sites,
            source_check: true,
            countries: countries::Setup {
                environment: countries::Environment {
                    ports: vec![4443, 8443],
                    ..countries::Environment::default()
                },
                stored: dir.join("country-rules.json"),
                database: match std::env::var_os("OCPANEL_DEV_COUNTRY_DB") {
                    Some(path) => countries::Named::open(std::path::Path::new(&path)),
                    None => Err("OCPANEL_DEV_COUNTRY_DB names no country database".to_owned()),
                },
                maxmind: geoip::Maxmind {
                    environment: None,
                    key_file: geoip::key_file(&dir),
                    database_file: geoip::database_file(&dir),
                    candidate: None,
                    reread: false,
                    busy: false,
                    last: None,
                    wake: None,
                },
            },
            alerts,
            // `OCPANEL_DEV_NO_PASSKEYS` leaves the panel without passkeys, as
            // at an IP address, so its second-factor pages offer the
            // authenticator app alone.
            passkeys: match std::env::var_os("OCPANEL_DEV_NO_PASSKEYS") {
                Some(_) => Err(passkey::Unavailable::IpAddress),
                None => passkey::local_relying_party(
                    passkey::PANEL_NAME,
                    port,
                    Duration::from_secs(300),
                ),
            },
            // The portal's passkeys follow the same switch, and the portal,
            // one port above the panel, goes with OCPANEL_DEV_PORTAL_OFF.
            portal_passkeys: match (
                std::env::var_os("OCPANEL_DEV_NO_PASSKEYS"),
                std::env::var_os("OCPANEL_DEV_PORTAL_OFF"),
                port.checked_add(1),
            ) {
                (Some(_), _, _) => Err(passkey::Unavailable::IpAddress),
                (None, Some(_), _) | (None, None, None) => Err(passkey::Unavailable::PortalOff),
                (None, None, Some(portal)) => passkey::local_relying_party(
                    passkey::PORTAL_NAME,
                    portal,
                    Duration::from_secs(300),
                ),
            },
            locations: service::Locations {
                environment: location::Environment::from_env(&|name: &str| std::env::var_os(name))?,
                stored: dir.join("location-checks.json"),
                // `OCPANEL_DEV_LOCATION_DIR` names a folder laid out as
                // CONFIG_DIR, whose geoip folder contains the city and network
                // copies the location checks read.
                atlas: match std::env::var_os("OCPANEL_DEV_LOCATION_DIR") {
                    Some(path) => location::load_atlas(std::path::Path::new(&path), false)?,
                    None => None,
                },
                learning: sample_learning(&dir.join("locations.json"), now)?,
                wake: None,
                last: Some((
                    now - 7200,
                    Ok(vec![
                        "DB-IP dbip-city-lite-2026-11".to_owned(),
                        "DB-IP dbip-asn-lite-2026-11".to_owned(),
                    ]),
                )),
                users_page: format!("http://localhost:{port}/users"),
            },
            failover,
            metrics_tokens: crate::metrics::Tokens::open(&dir.join("metrics-tokens.json"))?,
            read_drops: || Counter::Read {
                packets: 37,
                bytes: 2_220,
            },
            other_ports: vec![(port, "the panel's"), (4443, "the VPN's")],
            backups: crate::service::Backups::new(
                crate::backup::Places {
                    config_dir: sample_config(&dir)?,
                },
                "vpn1".to_owned(),
            ),
            quotas: Keeper::open(Place {
                limits: dir.join(crate::quota::FILE),
                usage: dir.join(crate::quota::USAGE_FILE),
                counted: dir.join(crate::quota::COUNTED_FILE),
                refused: dir.join(crate::quota::REFUSED_FILE),
                zone: server_zone(None)?,
            })?,
            profiles: crate::profiles::Profiles::open(&dir.join(crate::profiles::FILE))?,
            onboarding: service::Onboarding {
                links: crate::onboarding::Links::open(&dir.join(crate::onboarding::FILE))?,
                // `OCPANEL_DEV_PORTAL_OFF` onboards as with the user portal
                // off: no setup links, and the kit by email once the
                // Onboarding tab allows it.
                portal: match std::env::var_os("OCPANEL_DEV_PORTAL_OFF") {
                    Some(_) => None,
                    None => port
                        .checked_add(1)
                        .map(|portal| format!("http://localhost:{portal}")),
                },
                hello: Host::Name("localhost".to_owned()),
                send: dev_mail,
            },
        },
    );
    service.record_events(now, sample_events(now))?;
    service.keep_quotas(now, &sessions)?;
    let service = Arc::new(Mutex::new(service));
    let sender = Arc::clone(&service);
    std::thread::Builder::new()
        .name("alerts".to_owned())
        .spawn(move || {
            alert_send::keep_sending(&sender, &alert_woken, &|| Counter::Absent, &dev_send);
        })
        .map_err(|error| format!("the alert thread could not start: {error}"))?;
    let helper = Helper::new(move |request| -> Reply {
        let service = Arc::clone(&service);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::service::answer(&service, request))
                .await
                .map_err(|error| format!("the development helper stopped: {error}"))
        })
    });
    let portal_port = port
        .checked_add(1)
        .ok_or("the user portal needs the port after the panel's, and there is none")?;
    let assets = Arc::new(Assets::new());
    let app = |site: &'static str, portal_passkeys: bool| App {
        helper: helper.clone(),
        bulk: helper.clone(),
        host: "localhost".to_owned(),
        other_hosts: Vec::new(),
        site,
        scheme: "http",
        assets: Arc::clone(&assets),
        ocserv_version: "1.6.0".to_owned(),
        instance: "vpn1".to_owned(),
        min_password_length: 12,
        portal_passkeys,
    };
    let portal_passkeys = std::env::var_os("OCPANEL_DEV_NO_PASSKEYS").is_none()
        && std::env::var_os("OCPANEL_DEV_PORTAL_OFF").is_none();
    let panel = app::router(app("panel", false));
    let portal = app::portal_router(app("portal", portal_passkeys));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the runtime could not start: {error}"))?;
    runtime.block_on(async move {
        let panel_listener = bind_local(port).await?;
        let portal_listener = bind_local(portal_port).await?;
        println!("dev-server: http://localhost:{port}/");
        println!("dev-server: user portal at http://localhost:{portal_port}/");
        let mut servers = JoinSet::new();
        servers.spawn(serve_plain(panel_listener, panel));
        servers.spawn(serve_plain(portal_listener, portal));
        match servers.join_next().await {
            Some(Ok(())) | None => Ok(()),
            Some(Err(error)) => Err(format!("a server stopped: {error}")),
        }
    })
}

async fn bind_local(port: u16) -> Result<TcpListener, String> {
    TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .map_err(|error| format!("port {port} could not be bound: {error}"))
}

/// Serves plain HTTP connections to `router` for as long as the process runs.
async fn serve_plain(listener: TcpListener, router: Router) {
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("ocpanel dev-server: a connection could not be accepted: {error}");
                continue;
            }
        };
        let peer = Peer(server::canonical(address.ip()));
        let service = TowerToHyperService::new(router.clone().layer(Extension(peer)));
        tokio::spawn(async move {
            if let Err(error) = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                eprintln!("ocpanel dev-server: a connection failed: {error}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Settings page needs a line for each of its settings, as the
    /// entrypoint writes one for each.
    #[test]
    fn the_sample_record_has_a_line_for_every_setting() {
        for spec in crate::server_settings::SPECS {
            assert!(
                SAMPLE_SETTINGS_STATE
                    .lines()
                    .any(|line| line.split('\t').next() == Some(spec.name)),
                "{}",
                spec.name
            );
        }
    }
}
