//! The routes the site rules give in split-tunnel mode, where a client sends
//! only the networks it routes into the tunnel. A rule that lets a source
//! reach a destination gives the source routes to the destination's
//! networks: every client through the server's routes, a group through its
//! file, a published network through the file of the user or group that
//! publishes it. ocserv reads a session's group file and then its user file,
//! and their route lines add up; the server's routes apply only when neither
//! file sets any. So routes a rule gives the server also go to every file
//! that sets routes of its own, and routes it gives a group whose file sets
//! none go to its members' files, since a route written into the group's
//! file would stand instead of the server's routes for every member.

use std::collections::{BTreeMap, BTreeSet};

use crate::net::Network;
use crate::overrides::{Directories, Owner};
use crate::sites::End;

/// Who a rule gives routes: the server's routes, or a user or a group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Holder {
    Server,
    File(Owner, String),
}

/// What the routes are derived from.
pub struct Sources<'a> {
    /// Each rule's source and destination.
    pub rules: &'a [(End, End)],
    /// Each published network with the user or group whose file publishes it.
    pub published: &'a [(Owner, String, Network)],
    /// Each group's own address pool.
    pub group_pools: &'a [(String, Network)],
    /// The users and groups whose files set routes of their own.
    pub own_routes: &'a [(Owner, String)],
}

/// The networks each holder needs routes to so that the rules' sources can
/// reach their destinations. A holder never gets a route to a network it
/// publishes itself.
pub fn derive(sources: &Sources) -> BTreeMap<Holder, BTreeSet<Network>> {
    let mut routes: BTreeMap<Holder, BTreeSet<Network>> = BTreeMap::new();
    for (from, to) in sources.rules {
        let destinations = destinations(to, sources.group_pools);
        if destinations.is_empty() {
            continue;
        }
        for holder in holders(from, sources) {
            for network in &destinations {
                if !publishes(&holder, network, sources.published) {
                    routes.entry(holder.clone()).or_default().insert(*network);
                }
            }
        }
    }
    routes
}

/// The routes rules from every VPN client add to the server's routes.
pub fn server_routes(rules: &[(End, End)], group_pools: &[(String, Network)]) -> Vec<Network> {
    let mut derived = derive(&Sources {
        rules,
        published: &[],
        group_pools,
        own_routes: &[],
    });
    match derived.remove(&Holder::Server) {
        Some(networks) => networks.into_iter().collect(),
        None => Vec::new(),
    }
}

/// Rewrites the site rules' routes in every user's and group's file in
/// `directories`, with `users` and their groups from the password file and
/// `server_routes` the server's routes as ocserv runs them. A group's routes
/// go into its file when it sets routes of its own and into its members'
/// files when it sets none. A file gets only the derived routes when it, or
/// for a user their first group's file, sets routes of its own, since ocserv
/// adds those up; any other user's file also gets the server's routes,
/// which a route written into it would stand in for. A holder that sends
/// every network through the tunnel needs none. How many files changed.
pub fn sync_files(
    rules: &[(End, End)],
    directories: &Directories,
    users: &[(String, Vec<String>)],
    server_routes: &[String],
) -> Result<usize, String> {
    let mut own: BTreeMap<(Owner, String), Vec<String>> = BTreeMap::new();
    let mut targets: BTreeSet<(Owner, String)> = BTreeSet::new();
    for owner in [Owner::User, Owner::Group] {
        if directories.of_owner(owner).is_none() {
            continue;
        }
        for name in directories.names(owner)? {
            if let Some(settings) = directories.read(owner, &name)?
                && !settings.routes.is_empty()
            {
                own.insert((owner, name.clone()), settings.routes);
            }
            if !directories.site_routes(owner, &name)?.is_empty() {
                targets.insert((owner, name));
            }
        }
    }
    let own_routes: Vec<(Owner, String)> = own.keys().cloned().collect();
    let published = directories.publishers()?;
    let group_pools = directories.group_pools(None)?;
    let derived = derive(&Sources {
        rules,
        published: &published,
        group_pools: &group_pools,
        own_routes: &own_routes,
    });
    let mut needs: BTreeMap<(Owner, String), BTreeSet<Network>> = BTreeMap::new();
    for (holder, networks) in &derived {
        let Holder::File(owner, name) = holder else {
            continue;
        };
        let files: Vec<(Owner, String)> =
            if *owner == Owner::Group && !own.contains_key(&(Owner::Group, name.clone())) {
                users
                    .iter()
                    .filter(|(_user, groups)| groups.contains(name))
                    .map(|(user, _groups)| (Owner::User, user.clone()))
                    .collect()
            } else {
                vec![(*owner, name.clone())]
            };
        for (file_owner, file_name) in files {
            if directories.of_owner(file_owner).is_none() {
                continue;
            }
            let holder = Holder::File(file_owner, file_name.clone());
            let held = needs.entry((file_owner, file_name)).or_default();
            for network in networks {
                if !publishes(&holder, network, &published) {
                    held.insert(*network);
                }
            }
        }
    }
    targets.extend(needs.keys().cloned());
    let mut changed = 0;
    for (owner, name) in targets {
        let routes = match (
            needs.get(&(owner, name.clone())),
            base(owner, &name, users, &own, server_routes),
        ) {
            (Some(networks), Some(mut routes)) if !networks.is_empty() => {
                for network in networks {
                    let text = network.to_string();
                    if !routes.contains(&text) {
                        routes.push(text);
                    }
                }
                routes
            }
            (Some(_), _) | (None, _) => Vec::new(),
        };
        if directories.write_site_routes(owner, &name, &routes)? {
            changed += 1;
        }
    }
    Ok(changed)
}

/// The routes a file's block starts from, or none when the holder sends
/// every network through the tunnel already. A file that sets routes of its
/// own, or a user whose first group's file does, starts from none, since
/// ocserv adds those routes to the block's; any other file starts from the
/// server's routes, which the block's routes would otherwise stand in for.
fn base(
    owner: Owner,
    name: &str,
    users: &[(String, Vec<String>)],
    own: &BTreeMap<(Owner, String), Vec<String>>,
    server_routes: &[String],
) -> Option<Vec<String>> {
    let default = |routes: &[String]| routes.iter().any(|route| route == "default");
    if let Some(routes) = own.get(&(owner, name.to_owned())) {
        return (!default(routes)).then(Vec::new);
    }
    if owner == Owner::User
        && let Some((_user, groups)) = users.iter().find(|(user, _groups)| user == name)
        && let Some(first) = groups.first()
        && let Some(routes) = own.get(&(Owner::Group, first.clone()))
    {
        return (!default(routes)).then(Vec::new);
    }
    (!default(server_routes)).then(|| server_routes.to_vec())
}

/// The networks a rule's destination is reached at. A group's sessions
/// that take addresses from the server's pool are reached without a route,
/// since every tunnel already reaches that pool; only a group's own pool
/// needs one.
fn destinations(to: &End, group_pools: &[(String, Network)]) -> Vec<Network> {
    match to {
        End::Network(network) => vec![*network],
        End::Group(group) => group_pools
            .iter()
            .filter(|(name, _pool)| name == group)
            .map(|(_name, pool)| *pool)
            .collect(),
        End::Clients => Vec::new(),
    }
}

/// The holders whose routes a rule's source takes.
fn holders(from: &End, sources: &Sources) -> Vec<Holder> {
    let mut holders = Vec::new();
    match from {
        End::Clients => {
            holders.push(Holder::Server);
            holders.extend(
                sources
                    .own_routes
                    .iter()
                    .map(|(owner, name)| Holder::File(*owner, name.clone())),
            );
        }
        End::Group(group) => holders.push(Holder::File(Owner::Group, group.clone())),
        End::Network(network) => holders.extend(
            sources
                .published
                .iter()
                .filter(|(_owner, _name, published)| within(network, published))
                .map(|(owner, name, _published)| Holder::File(*owner, name.clone())),
        ),
    }
    holders.sort();
    holders.dedup();
    holders
}

/// Whether `inner` lies inside `outer`.
fn within(inner: &Network, outer: &Network) -> bool {
    let (first, last) = inner.edges();
    outer.contains(first) && outer.contains(last)
}

/// Whether the holder's own file publishes `network`, or a network that
/// contains it.
fn publishes(holder: &Holder, network: &Network, published: &[(Owner, String, Network)]) -> bool {
    match holder {
        Holder::Server => false,
        Holder::File(owner, name) => published
            .iter()
            .any(|(by, who, held)| by == owner && who == name && within(network, held)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    fn file(owner: Owner, name: &str) -> Holder {
        Holder::File(owner, name.to_owned())
    }

    fn routes(of: &BTreeMap<Holder, BTreeSet<Network>>, holder: &Holder) -> Vec<String> {
        match of.get(holder) {
            Some(networks) => networks.iter().map(ToString::to_string).collect(),
            None => Vec::new(),
        }
    }

    #[test]
    fn every_client_takes_the_route_through_the_server_and_the_files_that_route_themselves() {
        let rules = [(End::Clients, End::Network(net("10.88.0.0/24")))];
        let published = [(Owner::User, "branch".to_owned(), net("10.88.0.0/24"))];
        let own = [
            (Owner::Group, "contractors".to_owned()),
            (Owner::User, "branch".to_owned()),
        ];
        let derived = derive(&Sources {
            rules: &rules,
            published: &published,
            group_pools: &[],
            own_routes: &own,
        });
        assert_eq!(routes(&derived, &Holder::Server), ["10.88.0.0/24"]);
        assert_eq!(
            routes(&derived, &file(Owner::Group, "contractors")),
            ["10.88.0.0/24"]
        );
        assert!(routes(&derived, &file(Owner::User, "branch")).is_empty());
    }

    #[test]
    fn a_site_reaching_another_routes_the_router_and_a_group_pool_needs_its_own_route() {
        let rules = [
            (
                End::Network(net("10.88.1.0/24")),
                End::Network(net("10.77.0.0/16")),
            ),
            (
                End::Network(net("10.88.0.0/16")),
                End::Group("staff".to_owned()),
            ),
            (
                End::Network(net("10.88.0.0/16")),
                End::Group("lab".to_owned()),
            ),
        ];
        let published = [
            (Owner::User, "east".to_owned(), net("10.88.0.0/16")),
            (Owner::User, "west".to_owned(), net("10.77.0.0/16")),
        ];
        let pools = [("lab".to_owned(), net("10.66.0.0/24"))];
        let derived = derive(&Sources {
            rules: &rules,
            published: &published,
            group_pools: &pools,
            own_routes: &[],
        });
        assert_eq!(
            routes(&derived, &file(Owner::User, "east")),
            ["10.66.0.0/24", "10.77.0.0/16"]
        );
        assert!(routes(&derived, &file(Owner::User, "west")).is_empty());
        assert!(routes(&derived, &Holder::Server).is_empty());
    }

    #[test]
    fn a_group_rule_goes_to_members_unless_the_group_routes_itself() {
        let dir = crate::testdir::TestDir::new();
        let groups = dir.path().join("config-per-group");
        let users = dir.path().join("config-per-user");
        std::fs::create_dir_all(&groups).unwrap();
        std::fs::create_dir_all(&users).unwrap();
        std::fs::write(users.join("alex"), "route = 10.1.0.0/16\n").unwrap();
        std::fs::write(users.join("branch"), "iroute = 10.88.0.0/24\n").unwrap();
        std::fs::write(groups.join("lab"), "route = 10.5.0.0/16\n").unwrap();
        let directories = Directories {
            users: Some(users.clone()),
            groups: Some(groups.clone()),
        };
        let site = End::Network(net("10.88.0.0/24"));
        let rules = [
            (End::Group("staff".to_owned()), site.clone()),
            (End::Group("lab".to_owned()), site),
        ];
        let people = [
            ("alex".to_owned(), vec!["staff".to_owned()]),
            ("sam".to_owned(), vec!["staff".to_owned()]),
            ("branch".to_owned(), vec!["staff".to_owned()]),
            ("riley".to_owned(), vec!["lab".to_owned()]),
        ];
        let server = ["10.99.0.0/16".to_owned()];
        let held = |owner: Owner, name: &str| directories.site_routes(owner, name).unwrap();
        assert_eq!(
            sync_files(&rules, &directories, &people, &server).unwrap(),
            3
        );
        assert!(!groups.join("staff").exists());
        assert_eq!(held(Owner::User, "sam"), ["10.99.0.0/16", "10.88.0.0/24"]);
        assert_eq!(held(Owner::User, "alex"), ["10.88.0.0/24"]);
        assert!(held(Owner::User, "branch").is_empty());
        assert_eq!(held(Owner::Group, "lab"), ["10.88.0.0/24"]);
        assert!(held(Owner::User, "riley").is_empty());
        assert_eq!(
            sync_files(&rules, &directories, &people, &server).unwrap(),
            0
        );
        let full = ["default".to_owned()];
        assert_eq!(sync_files(&rules, &directories, &people, &full).unwrap(), 1);
        assert!(!users.join("sam").exists());
        assert_eq!(sync_files(&[], &directories, &people, &server).unwrap(), 2);
        assert!(held(Owner::User, "alex").is_empty());
        assert!(held(Owner::Group, "lab").is_empty());
    }
}
