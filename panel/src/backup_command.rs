//! `ocpanel backup`, `ocpanel restore` and `ocpanel restore-staged`, run as
//! root in the container: the first two through docker exec, the last by
//! the entrypoint at every start, before anything reads CONFIG_DIR. The
//! passphrase comes from OCPANEL_PASSPHRASE or from the file
//! --passphrase-file names, never from the command line, and the backup
//! settings are the ones the container runs with.

use std::ffi::OsString;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zeroize::Zeroizing;

use crate::backup::{self, Choices, Limits, Places, Seal};
use crate::{clock, cluster, config, failover, server_settings, units};

/// The variable the passphrase comes from.
const PASSPHRASE_VARIABLE: &str = "OCPANEL_PASSPHRASE";

/// Who a restore from the command line was staged by.
const COMMAND_LINE: &str = "root";

pub fn backup(args: &[OsString]) -> ExitCode {
    report("backup", make(args))
}

pub fn restore(args: &[OsString]) -> ExitCode {
    report("restore", stage(args))
}

pub fn restore_staged() -> ExitCode {
    report("restore-staged", apply())
}

fn report(command: &str, result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel {command}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The switches a command was given.
#[derive(Debug, Default)]
struct Switches {
    plain: bool,
    databases: bool,
    lay_over: bool,
    discard_replaced: bool,
    passphrase_file: Option<PathBuf>,
}

/// Reads `args`, which may contain only the switches `allowed` names.
fn switches(args: &[OsString], allowed: &[&str]) -> Result<Switches, String> {
    let mut found = Switches::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let arg = arg
            .to_str()
            .ok_or_else(|| format!("{} is not a switch", arg.to_string_lossy()))?;
        if !allowed.contains(&arg) {
            return Err(format!(
                "{arg} is not a switch this command takes; it takes {}",
                allowed.join(", ")
            ));
        }
        match arg {
            "--plain" => found.plain = true,
            "--with-location-databases" => found.databases = true,
            "--lay-over" => found.lay_over = true,
            "--discard-replaced" => found.discard_replaced = true,
            "--passphrase-file" => {
                let path = rest
                    .next()
                    .ok_or("--passphrase-file needs the path of a file")?;
                found.passphrase_file = Some(PathBuf::from(path));
            }
            other => return Err(format!("{other} is not a switch")),
        }
    }
    Ok(found)
}

/// The passphrase in the file `file`, its line ending left off, or else in
/// OCPANEL_PASSPHRASE; none when neither gives one.
fn passphrase(file: Option<&Path>) -> Result<Option<Zeroizing<String>>, String> {
    if let Some(file) = file {
        let text = Zeroizing::new(
            std::fs::read_to_string(file)
                .map_err(|error| format!("{}: {error}", file.display()))?,
        );
        return Ok(Some(Zeroizing::new(
            text.trim_end_matches(['\r', '\n']).to_owned(),
        )));
    }
    match std::env::var(PASSPHRASE_VARIABLE) {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(format!("{PASSPHRASE_VARIABLE}: {error}")),
    }
}

fn places() -> Result<Places, String> {
    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    Ok(Places { config_dir })
}

/// The runtime directory, where the entrypoint records the settings the
/// container runs with.
fn runtime_dir() -> PathBuf {
    match std::env::var_os("RUNTIME_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        Some(_) | None => PathBuf::from("/run/ocserv"),
    }
}

/// The backup settings the container runs with: as the entrypoint recorded
/// them at start, which takes in what the panel saved, or else as this
/// command's environment sets them.
fn limits() -> Result<Limits, String> {
    let state = server_settings::read_state(&runtime_dir().join("panel-settings"))?;
    Limits::read(&|name| match &state {
        Some(state) => Ok(state
            .iter()
            .find(|line| line.0 == name)
            .map(|line| line.3.clone())
            .filter(|value| !value.is_empty())),
        None => match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(error) => Err(format!("{name}: {error}")),
        },
    })
}

/// The container's host name, which backup.json names.
fn instance() -> Result<String, String> {
    let path = Path::new("/proc/sys/kernel/hostname");
    std::fs::read_to_string(path)
        .map(|name| name.trim().to_owned())
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Writes a backup to standard output.
fn make(args: &[OsString]) -> Result<(), String> {
    let switches = switches(
        args,
        &["--plain", "--with-location-databases", "--passphrase-file"],
    )?;
    let given = passphrase(switches.passphrase_file.as_deref())?;
    let seal = match (switches.plain, given) {
        (true, None) => Seal::Plain,
        (true, Some(_)) => {
            return Err(format!(
                "--plain makes a backup without a passphrase, but one was given; leave out \
                 {PASSPHRASE_VARIABLE} and --passphrase-file, or --plain"
            ));
        }
        (false, Some(passphrase)) if !passphrase.is_empty() => Seal::Passphrase(passphrase),
        (false, Some(_) | None) => {
            return Err(format!(
                "give the passphrase in {PASSPHRASE_VARIABLE} or in a file --passphrase-file \
                 names, or ask for a plain backup with --plain"
            ));
        }
    };
    let out = io::stdout();
    if out.is_terminal() {
        return Err(
            "the backup goes to standard output; send it to a file, as in: docker exec \
             openconnect ocpanel backup > backup.tar.gz.age"
                .to_owned(),
        );
    }
    let places = places()?;
    let about = backup::About {
        format: backup::FORMAT,
        made: clock::now()?,
        image: env!("CARGO_PKG_VERSION").to_owned(),
        instance: instance()?,
        location_databases: switches.databases,
    };
    let (writer, made) = backup::make(
        &places,
        &about,
        &seal,
        &limits()?,
        BufWriter::new(out.lock()),
    )?;
    writer
        .into_inner()
        .map_err(|error| format!("the backup could not be written: {error}"))?
        .flush()
        .map_err(|error| format!("the backup could not be written: {error}"))?;
    let kind = match seal {
        Seal::Plain => "a plain",
        Seal::Passphrase(_) => "an encrypted",
    };
    eprintln!(
        "ocpanel backup: made {kind} backup of {} with {} files and links",
        units::amount(made.size),
        units::count(made.files)
    );
    for left in &made.left_out {
        eprintln!("ocpanel backup: left out {left}, which a backup never includes");
    }
    Ok(())
}

/// Checks the backup on standard input and stages it for the next start.
fn stage(args: &[OsString]) -> Result<(), String> {
    let switches = switches(
        args,
        &["--lay-over", "--discard-replaced", "--passphrase-file"],
    )?;
    let input = io::stdin();
    if input.is_terminal() {
        return Err(
            "the backup comes on standard input; give it with docker exec -i, as in: docker \
             exec -i openconnect ocpanel restore < backup.tar.gz.age"
                .to_owned(),
        );
    }
    let places = places()?;
    only_on_a_primary(&places)?;
    let given = passphrase(switches.passphrase_file.as_deref())?;
    let choices = Choices {
        remove_missing: !switches.lay_over,
        keep_replaced: !switches.discard_replaced,
    };
    let plan = backup::stage(
        &places,
        input.lock(),
        given.as_deref().map(String::as_str),
        choices,
        &limits()?,
        COMMAND_LINE,
        clock::now()?,
    )?;
    eprintln!(
        "ocpanel restore: the backup made at {} in {} is checked and replaces {} at the next \
         start; restart the container to finish",
        clock::rfc3339(plan.about.made),
        plan.about.instance,
        places.config_dir.display()
    );
    Ok(())
}

/// Refuses a restore on a server of a failover cluster that is not its
/// primary, whose shared files the others take.
fn only_on_a_primary(places: &Places) -> Result<(), String> {
    let data_dir = places.config_dir.join("panel");
    let Some(found) = cluster::Cluster::open(&data_dir)? else {
        return Ok(());
    };
    if found.state.kind == failover::Kind::Witness {
        return Err(
            "this container is a failover cluster's witness, and a witness has no /config to restore"
                .to_owned(),
        );
    }
    let settings = config::StartSettings::from_env(|name| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let Some(chosen) = settings.failover else {
        return Ok(());
    };
    match crate::status_answer(chosen.status_port)?.as_str() {
        "primary" => Ok(()),
        role => Err(format!(
            "this server is the cluster's {role}; restore on its primary, whose shared files the \
             others take"
        )),
    }
}

/// Moves the restore waiting for this start into place, says what it did
/// in the container log, and leaves the helper a record of it for the
/// audit log, in the panel's runtime directory, where the helper looks.
fn apply() -> Result<(), String> {
    let places = places()?;
    let record_dir = config::panel_runtime_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let Some(applied) = backup::apply(&places, clock::now()?)? else {
        return Ok(());
    };
    let detail = backup::applied_detail(&applied);
    println!("panel: {detail}");
    let record = backup::Restored {
        by: applied.plan.by.clone(),
        detail,
    };
    backup::leave_restored(&record_dir, &record)
}
