//! ocpanel, the web administration panel of docker-openconnect.
//!
//! `check-config` validates the panel's settings and reports what they
//! enable; the entrypoint runs it before it starts the panel. `helper` is the
//! root side of the panel, and it starts `web`, the unprivileged side.
//!
//! The helper and the web process run only on Linux. Elsewhere only the tests
//! and the development server run, so the code that only those two processes
//! call is unused there.
#![cfg_attr(not(unix), allow(dead_code))]

mod alert_send;
mod alerts;
mod anyconnect;
mod app;
mod assets;
mod audit;
mod backup;
mod backup_command;
mod blocklist;
mod client;
mod clientcerts;
mod clock;
mod cluster;
mod command;
mod config;
mod countries;
#[cfg(debug_assertions)]
mod dev;
mod events;
mod exposure;
mod extras;
mod failover;
#[cfg(any(test, debug_assertions))]
mod failover_fixtures;
#[cfg(unix)]
mod failover_run;
mod files;
mod firewall;
mod geoip;
#[cfg(unix)]
mod helper;
mod history;
mod icons;
mod kit;
#[cfg(unix)]
mod launch;
mod location;
mod metrics;
mod net;
mod occtl;
mod oidc;
mod onboarding;
mod otpfile;
mod outbox;
mod overrides;
mod passkey;
mod passphrase;
mod password;
mod peer;
mod portal;
mod profiles;
mod protocol;
mod qr;
mod quota;
mod replica;
mod replication;
mod secret;
mod server;
mod server_settings;
mod serverconf;
mod service;
mod sessions;
mod site_routes;
mod sites;
mod store;
#[cfg(test)]
mod testdir;
mod tls;
mod totp;
mod units;
mod vpnusers;
#[cfg(unix)]
mod web;
#[cfg(unix)]
mod witness;

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: ocpanel <command>

Commands:
  check-config      Check the PANEL_* settings and report what they enable
  allowed-networks  Print the networks that may reach the panel, one per line
  port              Print the port the panel listens on
  blocked-networks  Print the networks on the firewall blocklist, one per line
  check-address <address>
                    Exit with 1, naming the block, when the address is on the
                    firewall blocklist; ocserv's session script refuses it
  check-user <name> Exit with 1, saying why, when a data allowance or last day
                    refuses the user, or certificates sign users in and the
                    user is locked or not in the password file
  check-location    Exit with 1, saying why, when the location checks refuse
                    the VPN sign-in ocserv's session script reports; a check
                    that cannot run allows the sign-in
  site-sync [connect | disconnect]
                    Bring the firewall's site-to-site part up to date: at
                    start, with the site rules' routes in the users' and
                    groups' files, or for the session ocserv's session script
                    reports
  site-routes       Print the routes the site rules give every VPN client,
                    one a line, for the server's routes in split-tunnel mode
  quota-report-time Print the seconds between ocserv's reports of each
                    session's traffic that data allowances need, when any
                    allowance is set
  anyconnect-profile <path>
                    Write to the path the AnyConnect profile that lists the
                    servers in BACKUP_SERVERS, each a backup of the others
  oidc-config <path>
                    Write to the path, for root only, the configuration of the
                    OIDC browser login OIDC_ISSUER and OIDC_CLIENT_ID turn on
  oidc-check        Exit with 1, saying why, unless the provider OIDC_ISSUER
                    names returns its metadata and keys, checked against the CA
                    bundle ocserv's libcurl reads
  country-sync      Load the country rules, the environment's or the panel's,
                    into the firewall, or remove them while the rule is off
  geoip-update      With a MaxMind key, download GeoLite2 Country when there is
                    no copy or the copy is three days old
  failover-start    With FAILOVER_ENABLED, join the cluster FAILOVER_PRIMARY
                    names with FAILOVER_JOIN_TOKEN when in none, and on a
                    replica take the primary's shared files before ocserv starts
  role              Print this server's role in its cluster: primary, replica,
                    witness or none; exit with 0 only on the primary, for a
                    keepalived check script
  backup [--plain] [--with-location-databases] [--passphrase-file <path>]
                    Write a backup of CONFIG_DIR to standard output, encrypted
                    with the passphrase in OCPANEL_PASSPHRASE or the file, or
                    plain with --plain
  restore [--lay-over] [--discard-replaced] [--passphrase-file <path>]
                    Check the backup on standard input and stage it for the
                    next start, which replaces CONFIG_DIR with it, keeping what
                    it replaces unless --discard-replaced; --lay-over keeps
                    files that are not in the backup
  restore-staged    Move a staged restore into place; the entrypoint runs it at
                    every start
  witness           Run a cluster's witness, as FAILOVER_ROLE=witness does
  helper           Run the root side of the panel, which starts the web side
  web <socket>      Run the unprivileged side of the panel (started by the helper)
  log-relay         Copy ocserv's log from standard input to standard error, and
                    record its failed sign-ins and bans in $PANEL_EVENTS_DIR
  record-event      Record the connect or disconnect that ocserv's session
                    script reports in $PANEL_EVENTS_DIR
  --version         Print the version
  --help            Print this help
";

/// Exit status for a usage error or an invalid setting.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command] if command == "--version" || command == "-V" => {
            println!("ocpanel {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [command] if command == "--help" || command == "-h" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        [command] if command == "check-config" => check_config(),
        [command] if command == "allowed-networks" => allowed_networks(),
        [command] if command == "port" => port(),
        [command] if command == "portal-port" => portal_port(),
        [command] if command == "metrics-port" => metrics_port(),
        [command] if command == "metrics-networks" => metrics_networks(),
        [command] if command == "blocked-networks" => blocked_networks(),
        [command, address] if command == "check-address" => {
            check_address(&address.to_string_lossy())
        }
        [command, name] if command == "check-user" => check_user(&name.to_string_lossy()),
        [command, path] if command == "anyconnect-profile" => {
            match anyconnect::write(&|name: &str| std::env::var_os(name), Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ocpanel anyconnect-profile: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        [command, path] if command == "oidc-config" => {
            match oidc::write(&|name: &str| std::env::var_os(name), Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ocpanel oidc-config: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        [command] if command == "oidc-check" => {
            match oidc::check(
                &|name: &str| std::env::var_os(name),
                Path::new(oidc::CA_BUNDLE),
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(unix)]
        [command] if command == "check-location" => check_location(),
        [command] if command == "portal-networks" => portal_networks(),
        [command] if command == "log-relay" => log_relay(),
        [command] if command == "record-event" => record_event(),
        #[cfg(unix)]
        [command] if command == "site-sync" => site_sync(None),
        #[cfg(unix)]
        [command, reason] if command == "site-sync" => site_sync(Some(&reason.to_string_lossy())),
        #[cfg(unix)]
        [command] if command == "site-routes" => print_site_routes(),
        #[cfg(unix)]
        [command] if command == "quota-report-time" => print_quota_report_time(),
        #[cfg(unix)]
        [command] if command == "country-sync" => {
            match countries::sync(&|name: &str| std::env::var_os(name)) {
                Ok(None) => ExitCode::SUCCESS,
                Ok(Some(warning)) => {
                    eprintln!("{warning}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("ocpanel country-sync: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(unix)]
        [command] if command == "geoip-update" => geoip_update(),
        #[cfg(unix)]
        [command] if command == "failover-start" => failover_start(),
        [command] if command == "role" => role(),
        [command, rest @ ..] if command == "backup" => backup_command::backup(rest),
        [command, rest @ ..] if command == "restore" => backup_command::restore(rest),
        [command] if command == "restore-staged" => backup_command::restore_staged(),
        #[cfg(unix)]
        [command] if command == "witness" => match witness::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("ocpanel witness: {error}");
                ExitCode::FAILURE
            }
        },
        #[cfg(debug_assertions)]
        [command, port] if command == "dev-server" => dev::run(&port.to_string_lossy()),
        #[cfg(unix)]
        [command] if command == "helper" => helper::run(),
        #[cfg(unix)]
        [command, socket] if command == "web" => web::run(std::path::Path::new(socket)),
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Joins the cluster FAILOVER_PRIMARY names, once, when FAILOVER_ENABLED is
/// on and this server is in none, then pulls once on a replica. A failed
/// join stops the container's start; a failed pull leaves the server with
/// the shared files it has.
#[cfg(unix)]
fn failover_start() -> ExitCode {
    let settings = match config::StartSettings::from_env(|name| std::env::var_os(name)) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("ocpanel failover-start: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let Some(failover) = &settings.failover else {
        return ExitCode::SUCCESS;
    };
    let data_dir = settings.config_dir.join("panel");
    let in_cluster = match cluster::Cluster::open(&data_dir) {
        Ok(found) => found.is_some(),
        Err(error) => {
            eprintln!("ocpanel failover-start: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !in_cluster {
        let Some(join) = &failover.join else {
            println!(
                "failover: {} is in no cluster; an owner founds one by making a join token on \
                 its Failover page",
                failover.name
            );
            return ExitCode::SUCCESS;
        };
        match replica::join(
            &data_dir,
            failover::Kind::Server,
            failover,
            join,
            &mut cluster::System,
        ) {
            Ok(_joined) => println!(
                "failover: {} joined the cluster of {}",
                failover.name, join.primary
            ),
            Err(error) => {
                eprintln!("ocpanel failover-start: the join failed: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    let places = replication::Places {
        config_dir: settings.config_dir.clone(),
        data_dir: data_dir.clone(),
        passwd_file: settings.passwd_file.clone(),
        otp_file: settings.otp_file.clone(),
    };
    let beat = failover.timings.beat();
    let pulled = clock::now().and_then(|now| replica::pull_once(&data_dir, &places, now, beat));
    match pulled {
        Ok(words) => println!("failover: {words}"),
        Err(error) => eprintln!(
            "ocpanel failover-start: the pull before start failed, so this server starts with \
             the shared files it already has: {error}"
        ),
    }
    ExitCode::SUCCESS
}

/// Prints this server's role in its cluster and exits with 0 only on a
/// primary that accepts changes, so a keepalived check script can run it. In
/// a cluster it reads the helper's status port, which alone reports whether
/// the primary accepts changes now.
fn role() -> ExitCode {
    let config_dir = match config::config_dir(&|name: &str| std::env::var_os(name)) {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("ocpanel role: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match cluster::Cluster::open(&config_dir.join("panel")) {
        Ok(None) => {
            println!("none");
            ExitCode::FAILURE
        }
        Ok(Some(found)) if found.state.kind == failover::Kind::Witness => {
            println!("witness");
            ExitCode::FAILURE
        }
        Ok(Some(_server)) => {
            let settings = match config::StartSettings::from_env(|name| std::env::var_os(name)) {
                Ok(settings) => settings,
                Err(error) => {
                    eprintln!("ocpanel role: {error}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let Some(failover) = settings.failover else {
                println!("none");
                return ExitCode::FAILURE;
            };
            match status_answer(failover.status_port) {
                Ok(answer) => {
                    println!("{answer}");
                    match answer.as_str() {
                        "primary" => ExitCode::SUCCESS,
                        _ => ExitCode::FAILURE,
                    }
                }
                Err(error) => {
                    eprintln!(
                        "ocpanel role: the helper does not respond on 127.0.0.1:{}: {error}",
                        failover.status_port
                    );
                    ExitCode::FAILURE
                }
            }
        }
        Err(error) => {
            eprintln!("ocpanel role: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The line the helper's status port on 127.0.0.1:`port` replies with.
fn status_answer(port: u16) -> Result<String, String> {
    use std::io::Read;
    let wait = std::time::Duration::from_secs(2);
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream =
        std::net::TcpStream::connect_timeout(&address, wait).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(wait))
        .map_err(|error| error.to_string())?;
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .map_err(|error| error.to_string())?;
    Ok(answer.trim().to_owned())
}

/// Copies ocserv's log from standard input to standard error, line by line,
/// and records the failed sign-ins and bans it reports. Ends with ocserv's
/// log; the entrypoint stops the container if it ends sooner.
fn log_relay() -> ExitCode {
    let spool = match events::spool_dir(|name: &str| std::env::var_os(name)) {
        Ok(dir) => events::Spool::new(dir),
        Err(error) => {
            eprintln!("ocpanel log-relay: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stderr().lock();
    match events::relay(&mut input, &mut output, &spool, clock::now) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel log-relay: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Records the connect or disconnect that ocserv's session script reports,
/// from the variables ocserv sets for it.
fn record_event() -> ExitCode {
    let variable =
        |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
    let recorded = events::spool_dir(|name: &str| std::env::var_os(name)).and_then(|dir| {
        match events::What::from_script(variable)? {
            Some(what) => events::Spool::new(dir).write(
                &events::Event {
                    time: clock::now()?,
                    what,
                },
                0,
            ),
            None => Ok(()),
        }
    });
    match recorded {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel record-event: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Prints the networks that may reach the panel, one per line: the list the
/// web process admits, for the container firewall's rules on the panel port.
fn allowed_networks() -> ExitCode {
    let listed = config::Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|settings| exposure::on_this_host(&settings));
    match listed {
        Ok(networks) => {
            for network in networks {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the port the panel listens on, in decimal, for the container
/// firewall's rules on it.
fn port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            println!("{}", settings.port);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the networks the firewall blocklist has in force now, one per
/// line, for the container firewall to load at start.
fn blocked_networks() -> ExitCode {
    let listed = config::Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|settings| {
            let list = blocklist::Blocklist::open(
                &settings.data_dir.join("blocklist.json"),
                settings.blocking,
            )?;
            let now = clock::now()?;
            Ok(list
                .active(now)
                .map(|block| block.network.clone())
                .collect::<Vec<String>>())
        });
    match listed {
        Ok(networks) => {
            for network in networks {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Exits with 0 when no block of the firewall blocklist in force covers
/// `address`, and with 1, printing the block, when one does. ocserv's session
/// script calls it with IP_REAL, the address a connecting client comes from,
/// which behind a load balancer only ocserv knows: the firewall sees the
/// balancer's address.
fn check_address(address: &str) -> ExitCode {
    let host = address
        .split_once('%')
        .map_or(address, |(host, _scope)| host);
    let verdict = host
        .parse::<std::net::IpAddr>()
        .map_err(|error| format!("'{address}' is not an IP address: {error}"))
        .and_then(|address| {
            let settings = config::Settings::from_env(|name: &str| std::env::var_os(name))
                .map_err(|error| error.to_string())?;
            let list = blocklist::Blocklist::open(
                &settings.data_dir.join("blocklist.json"),
                settings.blocking,
            )?;
            let now = clock::now()?;
            Ok(list
                .blocking(address, now)?
                .map(|block| format!("{} is on the admin panel's blocklist", block.network)))
        });
    match verdict {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(block)) => {
            println!("{block}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Exits with 1, printing why, when the helper's list says a data allowance
/// or last day refuses `name`, or when certificates sign users in and `name`
/// is locked or not a VPN user; with 0 otherwise. ocserv's session script
/// calls it with USERNAME: a certificate signs a user in without ocserv
/// reading the password file, where a user is locked or removed. A list or
/// file that cannot be read refuses.
fn check_user(name: &str) -> ExitCode {
    let verdict = config::Settings::from_env(|variable: &str| std::env::var_os(variable))
        .map_err(|error| error.to_string())
        .and_then(|settings| {
            let refused = quota::read_refused(&settings.runtime_dir.join(quota::REFUSED_FILE))?;
            if let Some(reason) = refused.get(name) {
                return Ok(Some(reason.clone()));
            }
            if !serverconf::ServerConfig::read(&settings.ocserv_config)?.certificate_sign_in() {
                return Ok(None);
            }
            let path = &settings.passwd_file;
            let text = std::fs::read_to_string(path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let users = vpnusers::parse_passwd(&text, &[])?;
            Ok(match users.iter().find(|user| user.name == name) {
                None => Some(format!("{name} is not a VPN user")),
                Some(user) if user.locked => Some(format!("{name} is locked")),
                Some(_) => None,
            })
        });
    match verdict {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(reason)) => {
            println!("{reason}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Has the helper check whether the VPN sign-in ocserv's session script
/// reports fits where the user signs in from. Exits with 1, printing why,
/// when the location checks refuse it, and with 0 otherwise, printing a line
/// for the container log when the sign-in is unusual or was let in
/// unchecked. A check that gets no reply from the helper leaves an event for
/// the panel that says it could not run.
#[cfg(unix)]
fn check_location() -> ExitCode {
    use protocol::LocationVerdict;

    let variable =
        |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
    let asked =
        protocol::VpnSignIn::from_script(variable).and_then(|sign_in| ask_location(&sign_in));
    match asked {
        Ok(None | Some(LocationVerdict::Allow)) => ExitCode::SUCCESS,
        Ok(Some(LocationVerdict::Flag { score, reasons })) => {
            println!(
                "unusual for the location checks, scored {score} of 100: {}",
                reasons.join("; ")
            );
            ExitCode::SUCCESS
        }
        Ok(Some(LocationVerdict::Refuse { score, reasons })) => {
            println!(
                "the location checks scored the sign-in {score} of 100: {}",
                reasons.join("; ")
            );
            ExitCode::FAILURE
        }
        Ok(Some(LocationVerdict::Unchecked { problem })) => {
            println!("let in without a location check, which could not run: {problem}");
            ExitCode::SUCCESS
        }
        Err(problem) => {
            println!("let in without a location check, which could not run: {problem}");
            let recorded = match variable("USERNAME") {
                Some(user) => record_unchecked(user, variable("IP_REAL"), problem),
                None => Err("ocserv named no user".to_owned()),
            };
            if let Err(error) = recorded {
                println!("the admin panel could not record that: {error}");
            }
            ExitCode::SUCCESS
        }
    }
}

/// Leaves an event in $PANEL_EVENTS_DIR saying that `user`'s VPN sign-in
/// was let in without a location check, which could not run.
#[cfg(unix)]
fn record_unchecked(user: String, from: Option<String>, problem: String) -> Result<(), String> {
    let dir = events::spool_dir(|name: &str| std::env::var_os(name))?;
    events::Spool::new(dir).write(
        &events::Event {
            time: clock::now()?,
            what: events::What::LocationUnchecked {
                user,
                from,
                problem,
            },
        },
        0,
    )
}

/// The helper's verdict on `sign_in`, requested on the location socket with
/// VPN_CHECK_WAIT_SECONDS to reply; none while the location checks are off,
/// when no request is sent.
#[cfg(unix)]
fn ask_location(
    sign_in: &protocol::VpnSignIn,
) -> Result<Option<protocol::LocationVerdict>, String> {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let get = |name: &str| std::env::var_os(name);
    let settings = config::Settings::from_env(get).map_err(|error| error.to_string())?;
    let environment = location::Environment::from_env(&get)?;
    if !location::Stored::open(&settings.data_dir.join(location::STORED_FILE))?
        .in_force(&environment)
        .on
    {
        return Ok(None);
    }
    let path = settings.runtime_dir.join(helper::LOCATION_SOCKET_NAME);
    let wait = Duration::from_secs(location::VPN_CHECK_WAIT_SECONDS);
    let started = Instant::now();
    let mut stream = UnixStream::connect(&path)
        .map_err(|error| format!("the admin panel's helper is not reachable: {error}"))?;
    stream
        .set_read_timeout(Some(wait))
        .and_then(|()| stream.set_write_timeout(Some(wait)))
        .map_err(|error| format!("the connection to the helper could not be set up: {error}"))?;
    protocol::encode(sign_in).and_then(|bytes| protocol::write_message(&mut stream, &bytes))?;
    let answer = match protocol::read_message(&mut stream) {
        Ok(Some(answer)) => answer,
        Ok(None) => {
            return Err(
                "the admin panel's helper closed the connection without replying".to_owned(),
            );
        }
        Err(error) if started.elapsed() >= wait => {
            return Err(format!(
                "the admin panel's helper did not reply within {} seconds: {error}",
                location::VPN_CHECK_WAIT_SECONDS
            ));
        }
        Err(error) => return Err(format!("the admin panel's helper did not reply: {error}")),
    };
    protocol::decode(&answer).map(Some)
}

/// Fetches MaxMind GeoLite2 at start when a key is set and the copy is
/// missing or due. What it did goes to standard output; a warning about a
/// copy nothing keeps current, or a download that failed, goes to standard
/// error with a failure status, and the firewall script reports it.
#[cfg(unix)]
fn geoip_update() -> ExitCode {
    let get = |name: &str| std::env::var_os(name);
    let updated = config::config_dir(&get)
        .map_err(|error| error.to_string())
        .and_then(|config_dir| geoip::update(&config_dir, geoip::environment_key(&get)?));
    match updated {
        Ok(geoip::Said::Nothing) => ExitCode::SUCCESS,
        Ok(geoip::Said::Done(done)) => {
            println!("{done}");
            ExitCode::SUCCESS
        }
        Ok(geoip::Said::Warning(warning)) => {
            eprintln!("{warning}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!(
                "MaxMind GeoLite2 was not downloaded, so the countries come from the copy in \
                 place or DB-IP Lite: {error}"
            );
            ExitCode::FAILURE
        }
    }
}

/// Brings the firewall's site-to-site part up to date: at start with no
/// `reason`, before ocserv runs, and from ocserv's session script with
/// `connect` or `disconnect`, for the session its variables describe.
#[cfg(unix)]
fn site_sync(reason: Option<&str>) -> ExitCode {
    match sync_sites(reason) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel site-sync: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn sync_sites(reason: Option<&str>) -> Result<(), String> {
    use firewall::Firewall;
    use occtl::Control;

    let settings = config::SiteSync::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let event = match reason {
        Some(reason) => Some(sites::Event::from_script(reason, |name: &str| {
            std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
        })?),
        None => None,
    };
    let rules = sites::Sites::open(&settings.sites_file)?;
    if event.is_some() && rules.groups().is_empty() {
        return Ok(());
    }
    let config = serverconf::ServerConfig::read(&settings.ocserv_config)?;
    let directories = overrides::Directories::of(&config);
    let clients = sites::clients(&config, &directories)?;
    let published = directories.publishers()?;
    let mut system = firewall::System {
        backend: settings.firewall,
        site_lock: settings.site_lock,
        config_dir: config::config_dir(&|name: &str| std::env::var_os(name))
            .map_err(|error| error.to_string())?,
    };
    system.sync_sites(&mut || {
        let sessions = if event.is_some() {
            sites::Member::of_sessions(&occtl::Occtl.sessions()?)?
        } else {
            Vec::new()
        };
        Ok(sites::Plan::new(
            &rules,
            clients.clone(),
            &published,
            &sessions,
            event.as_ref(),
            settings.source_check,
        ))
    })?;
    if event.is_none() {
        sync_site_route_files(&rules, &config, &directories)?;
    }
    Ok(())
}

/// Rewrites the site rules' routes in the users' and groups' files at
/// start, with the users from the password file and the server's routes as
/// the entrypoint built them.
#[cfg(unix)]
fn sync_site_route_files(
    rules: &sites::Sites,
    config: &serverconf::ServerConfig,
    directories: &overrides::Directories,
) -> Result<(), String> {
    use vpnusers::UserFile;

    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let passwd_file = match std::env::var_os("PASSWD_FILE") {
        Some(path) => std::path::PathBuf::from(path),
        None => config_dir.join("ocpasswd"),
    };
    let mut file = vpnusers::Ocpasswd {
        passwd_file,
        otp_file: config_dir.join("users.oath"),
    };
    let users: Vec<(String, Vec<String>)> = file
        .list()?
        .into_iter()
        .map(|user| (user.name, user.groups))
        .collect();
    let pairs: Vec<(sites::End, sites::End)> = rules
        .rules()
        .iter()
        .map(|rule| (rule.from.clone(), rule.to.clone()))
        .collect();
    let server_routes: Vec<String> = config
        .values("route")
        .into_iter()
        .map(str::to_owned)
        .collect();
    site_routes::sync_files(&pairs, directories, &users, &server_routes)?;
    Ok(())
}

/// Prints the routes the site rules give every VPN client, one a line, for
/// the entrypoint to add to the server's routes in split-tunnel mode.
#[cfg(unix)]
fn print_site_routes() -> ExitCode {
    match server_site_routes() {
        Ok(routes) => {
            for route in routes {
                println!("{route}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel site-routes: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Prints the seconds between ocserv's reports of each session's traffic
/// that the data allowances need when any is set, and nothing otherwise,
/// for the entrypoint's stats-report-time.
#[cfg(unix)]
fn print_quota_report_time() -> ExitCode {
    let any = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|config_dir| quota::Quotas::read(&config_dir.join("panel").join(quota::FILE)))
        .map(|quotas| quotas.any_allowance());
    match any {
        Ok(true) => {
            println!("{}", quota::REPORT_SECONDS);
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel quota-report-time: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The routes rules from every VPN client give, from the rules file and the
/// groups' files beneath $CONFIG_DIR. The entrypoint runs this while it builds
/// the configuration, so they cannot come from that.
#[cfg(unix)]
fn server_site_routes() -> Result<Vec<net::Network>, String> {
    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let rules = sites::Sites::open(&config_dir.join("panel").join("site-rules.json"))?;
    let existing = |name: &str| {
        let dir = config_dir.join(name);
        dir.is_dir().then_some(dir)
    };
    let directories = overrides::Directories {
        users: existing("config-per-user"),
        groups: existing("config-per-group"),
    };
    let pairs: Vec<(sites::End, sites::End)> = rules
        .rules()
        .iter()
        .map(|rule| (rule.from.clone(), rule.to.clone()))
        .collect();
    Ok(site_routes::server_routes(
        &pairs,
        &directories.group_pools(None)?,
    ))
}

/// Prints the user portal's port, in decimal, when the portal is on, for the
/// container firewall's rules on it; nothing when it is off.
fn portal_port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            if let Some(portal) = settings.portal {
                println!("{}", portal.port);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the networks PANEL_PORTAL_NETWORKS narrows the user portal to, one
/// per line; nothing when the portal is off or open to every address.
fn portal_networks() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            for network in settings
                .portal
                .into_iter()
                .flat_map(|portal| portal.networks)
            {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the plain metrics port, in decimal, for the container firewall's
/// rules on it; nothing while METRICS_PORT is unset.
fn metrics_port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            if let Some(metrics) = settings.metrics {
                println!("{}", metrics.port);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the networks METRICS_NETWORKS admits to the plain metrics port,
/// one per line; nothing while METRICS_PORT is unset.
fn metrics_networks() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            for network in settings
                .metrics
                .into_iter()
                .flat_map(|metrics| metrics.networks)
            {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the panel's address and what its settings enable.
fn check_config() -> ExitCode {
    let settings = match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("ocpanel: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    println!(
        "panel: https://{}:{}",
        settings.host.authority(),
        settings.port
    );
    match passkey::relying_party(
        passkey::PANEL_NAME,
        &settings.host,
        settings.port,
        std::time::Duration::from_secs(settings.second_factor_minutes * 60),
    )
    .and_then(|party| party.self_test().map(|()| party))
    {
        Ok(party) => println!("passkeys: available, bound to {}", party.id),
        Err(reason) => {
            println!("passkeys: unavailable, {reason}; the authenticator app is the second factor")
        }
    }
    if settings.lan_networks.is_empty() {
        println!("lan networks: none; a second factor is required from every address");
    } else {
        let networks: Vec<String> = settings
            .lan_networks
            .iter()
            .map(ToString::to_string)
            .collect();
        println!(
            "lan networks: {}; a password alone signs in from them",
            networks.join(", ")
        );
    }
    println!(
        "sessions: end after {} idle minutes or {} hours",
        settings.session_idle_minutes, settings.session_max_hours
    );
    println!(
        "sign-in: {} wrong passwords lock an account for {} minutes",
        settings.max_failures, settings.lockout_minutes
    );
    match &settings.portal {
        None => println!("user portal: off"),
        Some(portal) => {
            let reach = if portal.networks.is_empty() {
                "every address".to_owned()
            } else {
                let networks: Vec<String> =
                    portal.networks.iter().map(ToString::to_string).collect();
                networks.join(", ")
            };
            println!(
                "user portal: https://{}:{}, reachable from {reach}",
                settings.vpn_address.host.authority(),
                portal.port
            );
            match passkey::relying_party(
                passkey::PORTAL_NAME,
                &settings.vpn_address.host,
                portal.port,
                std::time::Duration::from_secs(settings.second_factor_minutes * 60),
            )
            .and_then(|party| party.self_test().map(|()| party))
            {
                Ok(party) => println!("portal passkeys: available, bound to {}", party.id),
                Err(reason) => println!(
                    "portal passkeys: unavailable, {}; VPN users sign in with their password",
                    reason.portal_reason()
                ),
            }
        }
    }
    ExitCode::SUCCESS
}
