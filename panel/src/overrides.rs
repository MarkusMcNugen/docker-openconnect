//! Per-user and per-group settings: the files ocserv reads from the
//! directories its `config-per-user` and `config-per-group` options name,
//! when a user connects. The panel manages a fixed IPv4 address (users
//! only), routes, DNS servers, download and upload limits, and whether a
//! user is held to their routes; every other line of a file is kept as it
//! stands. ocserv reads a user's group file and then the user's own:
//! routes, DNS servers and the other lists (NetBIOS name servers, domains
//! resolved through the VPN, networks kept out of the tunnel and published
//! networks) add up across the two, and every other value the user's file
//! sets overrides the group's. The server's configuration gives what
//! neither file sets: its routes, DNS servers and other lists only when
//! neither file sets any.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::extras;
use crate::files;
use crate::net::Network;
use crate::serverconf::ServerConfig;
use crate::vpnusers;

/// Bytes per second in a megabit per second.
const BYTES_PER_MEGABIT: f64 = 125_000.0;

/// The lowest limit accepted, in bytes per second. ocserv counts limits in
/// whole kilobytes, so anything below 1000 would mean no limit at all.
const MIN_LIMIT: u64 = 1_250;

/// The comment that opens, at the end of a user's or group's file, the
/// routes the panel derives from the site rules. The lines after it are the
/// panel's to rewrite and are not the file's own settings.
const SITE_ROUTES_MARK: &str =
    "# Routes the admin panel derives from the site rules; it rewrites the lines below.";

/// The same comment in a file the panel made for those routes, which goes
/// again with them.
const SITE_ROUTES_MADE_MARK: &str = "# Routes the admin panel derives from the site rules, in a file it made \
     for them; it rewrites the lines below.";

/// The options the panel manages; other lines of a file are kept.
const MANAGED: [&str; 6] = [
    "explicit-ipv4",
    "route",
    "dns",
    "tx-data-per-sec",
    "rx-data-per-sec",
    "restrict-user-to-routes",
];

/// The further options that ocserv adds up across a user's group file and
/// their own, as it does routes and DNS servers: every list option of a
/// settings file. The server's value applies only when neither file sets
/// the option.
pub const ADDED_UP: &[&str] = &["split-dns", "no-route", "nbns", "iroute"];

/// Whose settings a file contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Owner {
    User,
    Group,
}

impl Owner {
    pub fn noun(self) -> &'static str {
        match self {
            Owner::User => "user",
            Owner::Group => "group",
        }
    }
}

/// The sections a settings page shows the options in, each a tab of its own
/// with its own form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// Fixed addresses, routes, networks kept out of the tunnel, the
    /// restriction to the routes, ports, a group's address pool and a user's
    /// site-to-site networks.
    Addresses,
    /// DNS servers, domains resolved through the VPN, sending every query
    /// through the tunnel, and a NetBIOS name server.
    Dns,
    /// Download and upload limits, packet priority, MTU and TCP only.
    Speed,
    /// How many sessions, how long they last idle and in all, keepalive, dead
    /// peer detection, traffic reports and keeping a session on one address.
    Sessions,
}

impl Section {
    /// Every section, in the order the tabs show them.
    pub const ALL: [Section; 4] = [
        Section::Addresses,
        Section::Dns,
        Section::Speed,
        Section::Sessions,
    ];

    /// The section's name in its tab's address.
    pub fn slug(self) -> &'static str {
        match self {
            Section::Addresses => "addresses",
            Section::Dns => "dns",
            Section::Speed => "speed",
            Section::Sessions => "sessions",
        }
    }

    /// The section a tab's address names, if it names one.
    pub fn from_slug(slug: &str) -> Option<Section> {
        Section::ALL
            .into_iter()
            .find(|section| section.slug() == slug)
    }

    /// The section's title, as its tab names it.
    pub fn title(self) -> &'static str {
        match self {
            Section::Addresses => "Addresses and routes",
            Section::Dns => "DNS",
            Section::Speed => "Speed and traffic",
            Section::Sessions => "Sessions",
        }
    }
}

/// The settings the panel manages for a user or a group; none means the
/// value comes from the group or the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overrides {
    /// The VPN address the user always gets; users only.
    pub fixed_ipv4: Option<String>,
    /// Networks sent through the tunnel, or `default` for every network.
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    /// The most the server sends to the client, in bytes per second.
    pub download: Option<u64>,
    /// The most the server takes from the client, in bytes per second.
    pub upload: Option<u64>,
    /// Whether traffic outside the routes is dropped.
    pub restrict: Option<bool>,
    /// The options beyond these six, by ocserv option; see extras.rs.
    #[serde(default)]
    pub extra: BTreeMap<String, Vec<String>>,
}

impl Overrides {
    /// The settings as a settings form shows them: an unset value is an
    /// empty field, a switch on or off, and a list one value per line.
    pub fn form(&self) -> Form {
        let limit = |limit: Option<u64>| match limit {
            Some(bytes) => megabits(bytes),
            None => String::new(),
        };
        Form {
            fixed_ipv4: match &self.fixed_ipv4 {
                Some(address) => address.clone(),
                None => String::new(),
            },
            routes: self.routes.join("\n"),
            dns: self.dns.join("\n"),
            download: limit(self.download),
            upload: limit(self.upload),
            restrict: match self.restrict {
                Some(true) => "yes".to_owned(),
                Some(false) => "no".to_owned(),
                None => "inherit".to_owned(),
            },
            extra: self
                .extra
                .iter()
                .map(|(option, values)| {
                    let switch = extras::extra_of(option)
                        .is_some_and(|extra| extra.kind == extras::Kind::Switch);
                    let text = match (switch, values.as_slice()) {
                        (true, [value]) if value == "true" => "on".to_owned(),
                        (true, [value]) if value == "false" => "off".to_owned(),
                        (true | false, values) => values.join("\n"),
                    };
                    (option.clone(), text)
                })
                .collect(),
        }
    }

    /// The managed settings in an ocserv configuration's lines.
    pub fn from_config(config: &ServerConfig) -> Result<Overrides, String> {
        let limit = |name: &str| -> Result<Option<u64>, String> {
            match config.last(&[name]) {
                None => Ok(None),
                Some(value) => value
                    .parse()
                    .map(Some)
                    .map_err(|error| format!("{name} is not a whole number: '{value}': {error}")),
            }
        };
        let restrict = match config.last(&["restrict-user-to-routes"]) {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(format!(
                    "restrict-user-to-routes is neither true nor false: '{other}'"
                ));
            }
        };
        Ok(Overrides {
            fixed_ipv4: config.last(&["explicit-ipv4"]).map(str::to_owned),
            routes: config
                .values("route")
                .into_iter()
                .map(str::to_owned)
                .collect(),
            dns: config
                .values("dns")
                .into_iter()
                .map(str::to_owned)
                .collect(),
            download: limit("tx-data-per-sec")?,
            upload: limit("rx-data-per-sec")?,
            restrict,
            extra: extras::from_config(config)?,
        })
    }

    /// The settings in effect when one settings file, `self`, is laid over
    /// the server's settings, `below`: each value or list the file sets
    /// is used, and the rest come from the server. It does not lay a user's
    /// file over their group's, whose lists add up instead.
    pub fn over(&self, below: &Overrides) -> Overrides {
        Overrides {
            fixed_ipv4: self.fixed_ipv4.clone().or_else(|| below.fixed_ipv4.clone()),
            routes: if self.routes.is_empty() {
                below.routes.clone()
            } else {
                self.routes.clone()
            },
            dns: if self.dns.is_empty() {
                below.dns.clone()
            } else {
                self.dns.clone()
            },
            download: self.download.or(below.download),
            upload: self.upload.or(below.upload),
            restrict: self.restrict.or(below.restrict),
            extra: {
                let mut extra = below.extra.clone();
                extra.extend(self.extra.clone());
                extra
            },
        }
    }

    /// The lines that set these values in a per-user or per-group file.
    fn lines(&self) -> Result<Vec<String>, String> {
        let mut lines = Vec::new();
        if let Some(address) = &self.fixed_ipv4 {
            lines.push(format!("explicit-ipv4 = {address}"));
        }
        lines.extend(self.routes.iter().map(|route| format!("route = {route}")));
        lines.extend(self.dns.iter().map(|server| format!("dns = {server}")));
        if let Some(limit) = self.download {
            lines.push(format!("tx-data-per-sec = {limit}"));
        }
        if let Some(limit) = self.upload {
            lines.push(format!("rx-data-per-sec = {limit}"));
        }
        if let Some(restrict) = self.restrict {
            lines.push(format!("restrict-user-to-routes = {restrict}"));
        }
        lines.extend(extras::lines(&self.extra)?);
        Ok(lines)
    }
}

/// The settings as a form sends them: one route or DNS server per line,
/// limits in megabits per second, and the restriction as `inherit`, `yes`
/// or `no`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub fixed_ipv4: String,
    pub routes: String,
    pub dns: String,
    pub download: String,
    pub upload: String,
    pub restrict: String,
    /// The fields of the options beyond these six, by ocserv option.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl Form {
    /// What saving `section`'s tab makes of the saved settings, `self` as a
    /// form: that tab's fields taken from `posted`, every other field kept.
    /// A further option posted that the tab does not show is refused.
    pub fn with_section(mut self, section: Section, posted: &Form) -> Result<Form, String> {
        if let Some(option) = posted
            .extra
            .keys()
            .find(|option| extras::extra_of(option).is_none_or(|extra| extra.section != section))
        {
            return Err(format!(
                "'{option}' is not one of the {} settings",
                section.title()
            ));
        }
        match section {
            Section::Addresses => {
                self.fixed_ipv4 = posted.fixed_ipv4.clone();
                self.routes = posted.routes.clone();
                self.restrict = posted.restrict.clone();
            }
            Section::Dns => self.dns = posted.dns.clone(),
            Section::Speed => {
                self.download = posted.download.clone();
                self.upload = posted.upload.clone();
            }
            Section::Sessions => {}
        }
        for extra in extras::EXTRAS
            .iter()
            .filter(|extra| extra.section == section)
        {
            match posted.extra.get(extra.option) {
                Some(value) => {
                    self.extra.insert(extra.option.to_owned(), value.clone());
                }
                None => {
                    self.extra.remove(extra.option);
                }
            }
        }
        Ok(self)
    }
}

/// Checks a form for `owner`. `context` has the server's pools, inside
/// whose IPv4 pool a fixed address must lie, and the other groups' pools;
/// `taken` the fixed addresses other users already have.
pub fn check(
    form: &Form,
    owner: Owner,
    context: &extras::Context<'_>,
    taken: &[(String, Ipv4Addr)],
) -> Result<Overrides, String> {
    let pool = context.pool;
    let fixed_ipv4 = match form.fixed_ipv4.trim() {
        "" => None,
        text => {
            if owner == Owner::Group {
                return Err("a fixed VPN address belongs to a user, not a group".to_owned());
            }
            let address: Ipv4Addr = text
                .parse()
                .map_err(|error| format!("'{text}' is not an IPv4 address: {error}"))?;
            if let Some(pool) = pool {
                if !pool.contains(IpAddr::V4(address)) {
                    return Err(format!(
                        "{address} is outside the VPN's address pool, {pool}"
                    ));
                }
                let (first, last) = pool.edges();
                if first == IpAddr::V4(address) || last == IpAddr::V4(address) {
                    return Err(format!(
                        "{address} is the pool's network or broadcast address"
                    ));
                }
            }
            if let Some((user, _)) = taken.iter().find(|(_, other)| *other == address) {
                return Err(format!("{address} is already the fixed address of {user}"));
            }
            Some(address.to_string())
        }
    };
    let mut routes = Vec::new();
    for line in form
        .routes
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let route = if line.eq_ignore_ascii_case("default") {
            "default".to_owned()
        } else {
            Network::parse(line)
                .map_err(|error| format!("in the routes, {error}"))?
                .to_string()
        };
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    if routes.len() > 1 && routes.iter().any(|route| route == "default") {
        return Err(
            "\"default\" sends all traffic through the tunnel, so it cannot be combined with \
             other routes"
                .to_owned(),
        );
    }
    let mut dns = Vec::new();
    for line in form
        .dns
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let server: IpAddr = line
            .parse()
            .map_err(|error| format!("DNS server '{line}' is not an IP address: {error}"))?;
        let server = server.to_string();
        if !dns.contains(&server) {
            dns.push(server);
        }
    }
    let restrict = match form.restrict.as_str() {
        "" | "inherit" => None,
        "yes" => Some(true),
        "no" => Some(false),
        other => {
            return Err(format!(
                "'{other}' is not a choice for the route restriction"
            ));
        }
    };
    Ok(Overrides {
        fixed_ipv4,
        routes,
        dns,
        download: limit(&form.download, "download limit")?,
        upload: limit(&form.upload, "upload limit")?,
        restrict,
        extra: extras::check(&form.extra, owner, context)?,
    })
}

/// A limit typed in Mbps, as bytes per second; none when empty.
pub fn limit(text: &str, what: &str) -> Result<Option<u64>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let megabits: f64 = text
        .parse()
        .map_err(|error| format!("the {what} '{text}' is not a number: {error}"))?;
    if !megabits.is_finite() || megabits <= 0.0 || megabits > 100_000.0 {
        return Err(format!(
            "the {what} must be more than 0 Mbps and at most 100000 Mbps"
        ));
    }
    let bytes = (megabits * BYTES_PER_MEGABIT).round();
    if bytes < MIN_LIMIT as f64 {
        return Err(format!(
            "the {what} must be at least 0.01 Mbps, the least the VPN server can enforce"
        ));
    }
    // The bounds above keep the value positive and well inside u64.
    Ok(Some(bytes as u64))
}

/// The settings in words, for the audit log: "routes 10.20.0.0/16, DNS
/// 10.20.0.53, download limit 50 Mbps", or "nothing" when none is set.
pub fn describe(settings: &Overrides) -> String {
    let mut parts = Vec::new();
    if let Some(address) = &settings.fixed_ipv4 {
        parts.push(format!("fixed address {address}"));
    }
    if !settings.routes.is_empty() {
        parts.push(format!("routes {}", settings.routes.join(" and ")));
    }
    if !settings.dns.is_empty() {
        parts.push(format!("DNS {}", settings.dns.join(" and ")));
    }
    if let Some(limit) = settings.download {
        parts.push(format!("download limit {}", rate(limit)));
    }
    if let Some(limit) = settings.upload {
        parts.push(format!("upload limit {}", rate(limit)));
    }
    match settings.restrict {
        Some(true) => parts.push("restricted to its routes".to_owned()),
        Some(false) => parts.push("not restricted to its routes".to_owned()),
        None => {}
    }
    parts.extend(extras::describe(&settings.extra));
    if parts.is_empty() {
        "nothing".to_owned()
    } else {
        parts.join(", ")
    }
}

/// A limit with its unit: "50 Mbps", "0.5 Mbps".
pub fn rate(bytes: u64) -> String {
    format!("{} Mbps", megabits(bytes))
}

/// A limit in bytes per second as Mbps, for a form: up to three decimals,
/// without trailing zeros.
pub fn megabits(bytes: u64) -> String {
    let text = format!("{:.3}", bytes as f64 / BYTES_PER_MEGABIT);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// The server's IPv4 pool, from `ipv4-network`, with `ipv4-netmask` when
/// the network has no prefix; none when the configuration sets no pool.
pub fn pool(config: &ServerConfig) -> Result<Option<Network>, String> {
    let Some(network) = config.last(&["ipv4-network"]) else {
        return Ok(None);
    };
    let text = match (network.contains('/'), config.last(&["ipv4-netmask"])) {
        (false, Some(mask)) => {
            let mask: Ipv4Addr = mask
                .parse()
                .map_err(|error| format!("the VPN's ipv4-netmask '{mask}': {error}"))?;
            let bits = u32::from(mask);
            if bits.leading_ones() + bits.trailing_zeros() != 32 {
                return Err(format!("the VPN's ipv4-netmask {mask} is not contiguous"));
            }
            format!("{network}/{}", bits.leading_ones())
        }
        (true, _) | (false, None) => network.to_owned(),
    };
    Network::parse(&text).map(Some)
}

/// A network as ocserv's iroute option takes it: in CIDR form, or for IPv4
/// with a dotted netmask, as 10.10.0.0/255.255.255.0.
pub fn route_network(value: &str) -> Result<Network, String> {
    if let Some((address, mask)) = value.split_once('/')
        && mask.contains('.')
    {
        let parsed: Ipv4Addr = mask
            .parse()
            .map_err(|error| format!("'{value}' has no valid netmask: {error}"))?;
        let bits = u32::from(parsed);
        if bits.leading_ones() + bits.trailing_zeros() != 32 {
            return Err(format!("the netmask of '{value}' is not contiguous"));
        }
        return Network::parse(&format!("{address}/{}", bits.leading_ones()));
    }
    Network::parse(value)
}

/// A user or group name that is a file name in its directory: a name the
/// password file can store, other than `.` and `..`.
pub fn check_owner_name(name: &str, owner: Owner) -> Result<(), String> {
    vpnusers::check_name(name, &format!("{} name", owner.noun()))?;
    if name == "." || name == ".." {
        return Err(format!("'{name}' cannot be a {} name", owner.noun()));
    }
    Ok(())
}

/// The per-user and per-group directories ocserv reads, as its running
/// configuration names them; none when it reads no such files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directories {
    pub users: Option<PathBuf>,
    pub groups: Option<PathBuf>,
}

impl Directories {
    pub fn of(config: &ServerConfig) -> Directories {
        let dir = |name: &str| config.last(&[name]).map(PathBuf::from);
        Directories {
            users: dir("config-per-user"),
            groups: dir("config-per-group"),
        }
    }

    pub fn of_owner(&self, owner: Owner) -> Option<&Path> {
        match owner {
            Owner::User => self.users.as_deref(),
            Owner::Group => self.groups.as_deref(),
        }
    }

    /// The settings in `name`'s file; none when it has no file.
    pub fn read(&self, owner: Owner, name: &str) -> Result<Option<Overrides>, String> {
        let Some(dir) = self.of_owner(owner) else {
            return Ok(None);
        };
        check_owner_name(name, owner)?;
        let path = dir.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let (own, made) = split_site_routes(&text);
                if made == Some(true) && own.trim().is_empty() {
                    return Ok(None);
                }
                Overrides::from_config(&ServerConfig::parse(own))
                    .map(Some)
                    .map_err(|error| format!("{}: {error}", path.display()))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// The routes the panel wrote into `name`'s file from the site rules.
    pub fn site_routes(&self, owner: Owner, name: &str) -> Result<Vec<String>, String> {
        let Some(dir) = self.of_owner(owner) else {
            return Ok(Vec::new());
        };
        check_owner_name(name, owner)?;
        let path = dir.join(name);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let (own, _made) = split_site_routes(&text);
        Ok(ServerConfig::parse(&text[own.len()..])
            .values("route")
            .into_iter()
            .map(str::to_owned)
            .collect())
    }

    /// Writes `routes` as the site rules' routes at the end of `name`'s
    /// file, keeping its own lines, or takes them out when `routes` is
    /// empty, and a file made for them with them. Whether the file changed.
    pub fn write_site_routes(
        &self,
        owner: Owner,
        name: &str,
        routes: &[String],
    ) -> Result<bool, String> {
        let dir = self.of_owner(owner).ok_or_else(|| unread(owner))?;
        check_owner_name(name, owner)?;
        let path = dir.join(name);
        let existing = match fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let (own, made) = match &existing {
            Some(text) => split_site_routes(text),
            None => ("", Some(true)),
        };
        let made = made == Some(true) && own.trim().is_empty();
        let next = if routes.is_empty() {
            (!made).then(|| own.to_owned())
        } else {
            let mut text = own.to_owned();
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(if made {
                SITE_ROUTES_MADE_MARK
            } else {
                SITE_ROUTES_MARK
            });
            text.push('\n');
            for route in routes {
                text.push_str(&format!("route = {route}\n"));
            }
            Some(text)
        };
        match (next, existing) {
            (None, None) => Ok(false),
            (None, Some(_)) => fs::remove_file(&path)
                .map(|()| true)
                .map_err(|error| format!("{}: {error}", path.display())),
            (Some(text), Some(existing)) if text == existing => Ok(false),
            (Some(text), _) => files::write_private(&path, text.as_bytes()).map(|()| true),
        }
    }

    /// Replaces the managed settings in `name`'s file, keeping its other
    /// lines, and creates the file when it has none.
    pub fn write(&self, owner: Owner, name: &str, overrides: &Overrides) -> Result<(), String> {
        let dir = self.of_owner(owner).ok_or_else(|| unread(owner))?;
        check_owner_name(name, owner)?;
        let path = dir.join(name);
        let existing = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let (own, made) = split_site_routes(&existing);
        let block = &existing[own.len()..];
        let mut lines: Vec<String> = own
            .lines()
            .filter(|line| !is_managed(line))
            .map(str::to_owned)
            .collect();
        lines.extend(overrides.lines()?);
        let mut text = lines.join("\n");
        text.push('\n');
        match made {
            Some(true) => {
                text.push_str(&block.replacen(SITE_ROUTES_MADE_MARK, SITE_ROUTES_MARK, 1))
            }
            Some(false) => text.push_str(block),
            None => {}
        }
        files::write_private(&path, text.as_bytes())
    }

    /// Removes `name`'s file; false when it had none.
    pub fn remove(&self, owner: Owner, name: &str) -> Result<bool, String> {
        let dir = self.of_owner(owner).ok_or_else(|| unread(owner))?;
        check_owner_name(name, owner)?;
        let path = dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// The names that have a file in the owner's directory, sorted.
    pub fn names(&self, owner: Owner) -> Result<Vec<String>, String> {
        let Some(dir) = self.of_owner(owner) else {
            return Ok(Vec::new());
        };
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("{}: {error}", dir.display())),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if check_owner_name(&name, owner).is_ok() && !name.ends_with(".tmp") {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// The address pools the groups' files give, but `except`'s.
    pub fn group_pools(&self, except: Option<&str>) -> Result<Vec<(String, Network)>, String> {
        let mut pools = Vec::new();
        for name in self.names(Owner::Group)? {
            if except == Some(name.as_str()) {
                continue;
            }
            let Some(settings) = self.read(Owner::Group, &name)? else {
                continue;
            };
            if let Some(pool) = settings
                .extra
                .get("ipv4-network")
                .and_then(|values| values.first())
            {
                let network = Network::parse(pool)
                    .map_err(|error| format!("the pool of group {name}: {error}"))?;
                pools.push((name, network));
            }
        }
        Ok(pools)
    }

    /// The networks the users' and groups' files publish with iroute, each
    /// with the user or group that publishes it.
    pub fn publishers(&self) -> Result<Vec<(Owner, String, Network)>, String> {
        let mut published = Vec::new();
        for owner in [Owner::User, Owner::Group] {
            for name in self.names(owner)? {
                let Some(settings) = self.read(owner, &name)? else {
                    continue;
                };
                for value in settings.extra.get("iroute").into_iter().flatten() {
                    let network = route_network(value).map_err(|error| {
                        format!("a network {} {name} publishes: {error}", owner.noun())
                    })?;
                    published.push((owner, name.clone(), network));
                }
            }
        }
        Ok(published)
    }

    /// The networks the users' and groups' files publish, but `except`'s,
    /// each with who publishes it, as "user alex" or "group lab".
    pub fn published(&self, except: (Owner, &str)) -> Result<Vec<(String, Network)>, String> {
        Ok(self
            .publishers()?
            .into_iter()
            .filter(|(owner, name, _network)| (*owner, name.as_str()) != except)
            .map(|(owner, name, network)| (format!("{} {name}", owner.noun()), network))
            .collect())
    }

    /// The fixed addresses the users' files give, but `except`'s.
    pub fn fixed_addresses(&self, except: &str) -> Result<Vec<(String, Ipv4Addr)>, String> {
        let mut taken = Vec::new();
        for name in self.names(Owner::User)? {
            if name == except {
                continue;
            }
            if let Some(address) = self
                .read(Owner::User, &name)?
                .and_then(|overrides| overrides.fixed_ipv4)
            {
                let parsed = address.parse().map_err(|error| {
                    format!("the fixed address of {name}, '{address}', is not IPv4: {error}")
                })?;
                taken.push((name, parsed));
            }
        }
        Ok(taken)
    }
}

/// Why settings cannot be written when ocserv reads no such files.
fn unread(owner: Owner) -> String {
    format!(
        "the VPN server reads no per-{} settings: its configuration sets no config-per-{}",
        owner.noun(),
        owner.noun()
    )
}

/// A file's text split where the site rules' routes start: the file's own
/// lines, and, when it has those routes, whether the panel made the file
/// for them.
fn split_site_routes(text: &str) -> (&str, Option<bool>) {
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\n', '\r']);
        if bare == SITE_ROUTES_MARK {
            return (&text[..start], Some(false));
        }
        if bare == SITE_ROUTES_MADE_MARK {
            return (&text[..start], Some(true));
        }
        start += line.len();
    }
    (text, None)
}

/// Whether a line of a per-user or per-group file sets an option the panel
/// manages.
fn is_managed(line: &str) -> bool {
    line.split_once('=')
        .is_some_and(|(name, _)| MANAGED.contains(&name.trim()) || extras::manages(name.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn form(pairs: &[(&str, &str)]) -> Form {
        let mut form = Form::default();
        for (name, value) in pairs {
            let value = (*value).to_owned();
            match *name {
                "fixed_ipv4" => form.fixed_ipv4 = value,
                "routes" => form.routes = value,
                "dns" => form.dns = value,
                "download" => form.download = value,
                "upload" => form.upload = value,
                "restrict" => form.restrict = value,
                other => panic!("no field {other}"),
            }
        }
        form
    }

    fn pool() -> Network {
        Network::parse("192.168.255.0/24").unwrap()
    }

    fn context(pool: Option<&Network>) -> extras::Context<'_> {
        extras::Context {
            pool,
            pool6: None,
            group_pools: &[],
            published: &[],
            local: &[],
        }
    }

    #[test]
    fn a_form_becomes_settings() {
        let pool = pool();
        let checked = check(
            &form(&[
                ("fixed_ipv4", " 192.168.255.50 "),
                ("routes", "10.20.0.0/16\n\n10.20.0.0/16\nfd00::/8\n"),
                ("dns", "10.20.0.53\n2001:db8::53"),
                ("download", "50"),
                ("upload", "0.5"),
                ("restrict", "yes"),
            ]),
            Owner::User,
            &context(Some(&pool)),
            &[],
        )
        .unwrap();
        assert_eq!(
            checked,
            Overrides {
                fixed_ipv4: Some("192.168.255.50".to_owned()),
                routes: vec!["10.20.0.0/16".to_owned(), "fd00::/8".to_owned()],
                dns: vec!["10.20.0.53".to_owned(), "2001:db8::53".to_owned()],
                download: Some(6_250_000),
                upload: Some(62_500),
                restrict: Some(true),
                extra: BTreeMap::new(),
            }
        );
        assert_eq!(megabits(6_250_000), "50");
        assert_eq!(megabits(62_500), "0.5");
        assert_eq!(
            check(&Form::default(), Owner::Group, &context(None), &[]).unwrap(),
            Overrides::default()
        );
    }

    #[test]
    fn bad_forms_are_refused() {
        let taken = [("jo".to_owned(), Ipv4Addr::new(192, 168, 255, 9))];
        for (pairs, owner) in [
            (vec![("fixed_ipv4", "192.168.255.50")], Owner::Group),
            (vec![("fixed_ipv4", "10.0.0.1")], Owner::User),
            (vec![("fixed_ipv4", "192.168.255.255")], Owner::User),
            (vec![("fixed_ipv4", "192.168.255.9")], Owner::User),
            (vec![("fixed_ipv4", "fd00::1")], Owner::User),
            (vec![("routes", "default\n10.0.0.0/8")], Owner::User),
            (vec![("routes", "10.0.0.0/33")], Owner::User),
            (vec![("dns", "resolver.example")], Owner::User),
            (vec![("download", "-1")], Owner::User),
            (vec![("download", "0.001")], Owner::User),
            (vec![("upload", "lots")], Owner::User),
            (vec![("restrict", "maybe")], Owner::User),
        ] {
            let pool = pool();
            assert!(
                check(&form(&pairs), owner, &context(Some(&pool)), &taken).is_err(),
                "{pairs:?}"
            );
        }
    }

    #[test]
    fn the_pool_comes_from_the_network_and_its_netmask() {
        let pool_text = |text: &str| {
            super::pool(&ServerConfig::parse(text))
                .map(|found| found.map(|network| network.to_string()))
        };
        assert_eq!(
            pool_text("ipv4-network = 192.168.255.0/24\n")
                .unwrap()
                .as_deref(),
            Some("192.168.255.0/24")
        );
        assert_eq!(
            pool_text("ipv4-network = 10.10.0.0\nipv4-netmask = 255.255.0.0\n")
                .unwrap()
                .as_deref(),
            Some("10.10.0.0/16")
        );
        assert!(pool_text("ipv4-network = 10.10.0.0\nipv4-netmask = 255.0.255.0\n").is_err());
        assert_eq!(pool_text("dns = 9.9.9.9\n").unwrap(), None);
    }

    #[test]
    fn a_files_settings_override_the_servers_and_the_rest_come_from_it() {
        let server = Overrides {
            dns: vec!["9.9.9.9".to_owned()],
            routes: vec!["default".to_owned()],
            extra: BTreeMap::from([("split-dns".to_owned(), vec!["server.example".to_owned()])]),
            ..Overrides::default()
        };
        let group = Overrides {
            routes: vec!["10.20.0.0/16".to_owned()],
            download: Some(1_000_000),
            extra: BTreeMap::from([("no-route".to_owned(), vec!["10.20.9.0/24".to_owned()])]),
            ..Overrides::default()
        };
        let effective = group.over(&server);
        assert_eq!(effective.routes, ["10.20.0.0/16"]);
        assert_eq!(effective.dns, ["9.9.9.9"]);
        assert_eq!(effective.download, Some(1_000_000));
        assert_eq!(effective.restrict, None);
        assert_eq!(effective.extra["no-route"], ["10.20.9.0/24"]);
        assert_eq!(effective.extra["split-dns"], ["server.example"]);
    }

    #[test]
    fn every_list_the_settings_pages_take_adds_up_across_group_and_user() {
        for extra in extras::EXTRAS {
            let list = matches!(
                extra.kind,
                extras::Kind::Domains | extras::Kind::Networks | extras::Kind::Published
            );
            assert!(
                !list || ADDED_UP.contains(&extra.option),
                "{} is a list",
                extra.option
            );
        }
        for option in ADDED_UP {
            assert!(extras::extra_of(option).is_some(), "{option}");
        }
    }

    #[test]
    fn site_routes_sit_after_a_files_own_lines_and_a_file_made_for_them_goes_with_them() {
        let dir = TestDir::new();
        let groups = dir.path().join("config-per-group");
        let users = dir.path().join("config-per-user");
        fs::create_dir_all(&groups).unwrap();
        fs::create_dir_all(&users).unwrap();
        let directories = Directories {
            users: Some(users.clone()),
            groups: Some(groups.clone()),
        };
        let write = |owner: Owner, name: &str, routes: &[&str]| {
            let routes: Vec<String> = routes.iter().map(|route| (*route).to_owned()).collect();
            directories.write_site_routes(owner, name, &routes).unwrap()
        };
        let held = |owner: Owner, name: &str| directories.site_routes(owner, name).unwrap();
        let both = ["10.99.0.0/16", "10.88.0.0/24"];
        assert!(write(Owner::Group, "staff", &both));
        assert_eq!(directories.read(Owner::Group, "staff").unwrap(), None);
        assert_eq!(held(Owner::Group, "staff"), both);
        assert!(!write(Owner::Group, "staff", &both));
        assert!(write(Owner::Group, "staff", &[]));
        assert!(!groups.join("staff").exists());

        fs::write(users.join("alex"), "route = 10.1.0.0/16\n").unwrap();
        assert!(write(Owner::User, "alex", &["10.88.0.0/24"]));
        let mut own = directories.read(Owner::User, "alex").unwrap().unwrap();
        assert_eq!(own.routes, ["10.1.0.0/16"]);
        own.dns = vec!["10.1.0.53".to_owned()];
        directories.write(Owner::User, "alex", &own).unwrap();
        assert_eq!(held(Owner::User, "alex"), ["10.88.0.0/24"]);
        assert_eq!(directories.read(Owner::User, "alex").unwrap(), Some(own));
        assert!(write(Owner::User, "alex", &[]));
        let alex = fs::read_to_string(users.join("alex")).unwrap();
        assert_eq!(alex, "route = 10.1.0.0/16\ndns = 10.1.0.53\n");

        assert!(write(Owner::Group, "lab", &["10.88.0.0/24"]));
        let lab = Overrides {
            dns: vec!["10.2.0.53".to_owned()],
            ..Overrides::default()
        };
        directories.write(Owner::Group, "lab", &lab).unwrap();
        assert!(write(Owner::Group, "lab", &[]));
        let lab = fs::read_to_string(groups.join("lab")).unwrap();
        assert_eq!(lab, "dns = 10.2.0.53\n");
    }

    #[test]
    fn files_keep_their_other_lines_and_names_stay_inside_their_directory() {
        let dir = TestDir::new();
        let groups = dir.path().join("config-per-group");
        let users = dir.path().join("config-per-user");
        fs::create_dir_all(&groups).unwrap();
        fs::create_dir_all(&users).unwrap();
        fs::write(
            groups.join("staff"),
            "# kept\nroute = 10.0.0.0/8\nipv6-subnet-prefix = 64\nkeepalive = 60\ndns = 1.1.1.1\n",
        )
        .unwrap();
        let directories = Directories {
            users: Some(users.clone()),
            groups: Some(groups.clone()),
        };
        let staff = Overrides {
            routes: vec!["10.20.0.0/16".to_owned()],
            upload: Some(125_000),
            extra: [("idle-timeout".to_owned(), vec!["900".to_owned()])].into(),
            ..Overrides::default()
        };
        directories.write(Owner::Group, "staff", &staff).unwrap();
        assert_eq!(
            fs::read_to_string(groups.join("staff")).unwrap(),
            "# kept\nipv6-subnet-prefix = 64\nroute = 10.20.0.0/16\nrx-data-per-sec = 125000\n\
             idle-timeout = 900\n"
        );
        assert_eq!(
            directories.read(Owner::Group, "staff").unwrap(),
            Some(staff)
        );
        assert_eq!(directories.read(Owner::Group, "contractors").unwrap(), None);
        assert_eq!(directories.names(Owner::Group).unwrap(), ["staff"]);
        for bad in ["..", ".", "a/b", ""] {
            assert!(
                directories
                    .write(Owner::User, bad, &Overrides::default())
                    .is_err(),
                "{bad}"
            );
        }
        let fixed = Overrides {
            fixed_ipv4: Some("192.168.255.9".to_owned()),
            ..Overrides::default()
        };
        directories.write(Owner::User, "jo", &fixed).unwrap();
        assert_eq!(
            directories.fixed_addresses("sam").unwrap(),
            [("jo".to_owned(), Ipv4Addr::new(192, 168, 255, 9))]
        );
        assert!(directories.fixed_addresses("jo").unwrap().is_empty());
        assert!(directories.remove(Owner::User, "jo").unwrap());
        assert!(!directories.remove(Owner::User, "jo").unwrap());
        let unread = Directories {
            users: None,
            groups: None,
        };
        assert!(
            unread
                .write(Owner::Group, "staff", &Overrides::default())
                .is_err()
        );
        assert_eq!(unread.read(Owner::Group, "staff").unwrap(), None);
    }

    #[test]
    fn published_networks_come_with_who_publishes_them() {
        let dir = TestDir::new();
        let groups = dir.path().join("config-per-group");
        let users = dir.path().join("config-per-user");
        fs::create_dir_all(&groups).unwrap();
        fs::create_dir_all(&users).unwrap();
        fs::write(
            users.join("branch"),
            "iroute = 10.10.0.0/24\niroute = 10.11.0.0/255.255.255.0\n",
        )
        .unwrap();
        fs::write(groups.join("lab"), "iroute = fd00:10::/64\n").unwrap();
        let directories = Directories {
            users: Some(users.clone()),
            groups: Some(groups),
        };
        let net = |text: &str| Network::parse(text).unwrap();
        assert_eq!(
            directories.publishers().unwrap(),
            [
                (Owner::User, "branch".to_owned(), net("10.10.0.0/24")),
                (Owner::User, "branch".to_owned(), net("10.11.0.0/24")),
                (Owner::Group, "lab".to_owned(), net("fd00:10::/64")),
            ]
        );
        assert_eq!(
            directories.published((Owner::User, "branch")).unwrap(),
            [("group lab".to_owned(), net("fd00:10::/64"))]
        );
        assert_eq!(
            route_network("10.12.0.0/255.255.0.0").unwrap(),
            net("10.12.0.0/16")
        );
        for bad in ["10.12.0.0/255.0.255.0", "10.12.0.0/255.255.0", "nonsense"] {
            assert!(route_network(bad).is_err(), "{bad}");
        }
        fs::write(users.join("branch"), "iroute = 10.10.0.0/nonsense\n").unwrap();
        let error = directories.publishers().unwrap_err();
        assert!(error.contains("user branch"), "{error}");
    }

    #[test]
    fn a_tab_saves_its_own_fields_and_keeps_the_others() {
        let saved = Overrides {
            fixed_ipv4: Some("192.168.255.40".to_owned()),
            routes: vec!["10.1.0.0/16".to_owned()],
            dns: vec!["10.1.0.53".to_owned()],
            download: Some(1_250_000),
            upload: None,
            restrict: Some(true),
            extra: BTreeMap::from([
                ("split-dns".to_owned(), vec!["corp.example".to_owned()]),
                ("idle-timeout".to_owned(), vec!["600".to_owned()]),
                ("no-udp".to_owned(), vec!["true".to_owned()]),
            ]),
        };
        let posted = Form {
            dns: "10.2.0.53".to_owned(),
            routes: "ignored, since routes are not on the DNS tab".to_owned(),
            extra: BTreeMap::from([("tunnel-all-dns".to_owned(), "on".to_owned())]),
            ..Form::default()
        };
        let merged = saved.form().with_section(Section::Dns, &posted).unwrap();
        assert_eq!(merged.dns, "10.2.0.53");
        assert_eq!(
            (merged.routes.as_str(), merged.restrict.as_str()),
            ("10.1.0.0/16", "yes")
        );
        assert_eq!(merged.fixed_ipv4, "192.168.255.40");
        assert_eq!(merged.download, "10");
        assert_eq!(
            merged.extra.get("split-dns"),
            None,
            "a cleared field is unset"
        );
        assert_eq!(merged.extra["tunnel-all-dns"], "on");
        assert_eq!(merged.extra["idle-timeout"], "600");
        assert_eq!(merged.extra["no-udp"], "on");
        let elsewhere = Form {
            extra: BTreeMap::from([("idle-timeout".to_owned(), "60".to_owned())]),
            ..Form::default()
        };
        let refused = saved
            .form()
            .with_section(Section::Dns, &elsewhere)
            .unwrap_err();
        assert!(refused.contains("idle-timeout"), "{refused}");
        let unknown = Form {
            extra: BTreeMap::from([("fixed_ipv6".to_owned(), "fd00::1".to_owned())]),
            ..Form::default()
        };
        assert!(
            Overrides::default()
                .form()
                .with_section(Section::Addresses, &unknown)
                .is_err()
        );
        for section in Section::ALL {
            assert_eq!(Section::from_slug(section.slug()), Some(section));
        }
        assert_eq!(Section::from_slug("advanced"), None);
    }
}
