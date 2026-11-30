//! What the panel keeps about each VPN user beside the password file: the
//! addresses their onboarding email goes to, their email and the other
//! emails admins sent it to, and the passkeys they sign in to the user
//! portal with.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::files;
use crate::store::StoredPasskey;

/// The file in the panel's data directory that stores the profiles.
pub const FILE: &str = "vpn-users.json";

/// What the panel keeps about one VPN user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Where their onboarding email goes, when an admin gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Other addresses an admin sent their onboarding to while they had an
    /// email, kept as their other emails.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub others: Vec<String>,
    /// The passkeys the user added on the user portal, each of which signs
    /// them in to the portal alone, never to the VPN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<StoredPasskey>,
    /// The random user handle, a UUID, that the user's portal passkeys
    /// include, made with their first passkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_user: Option<String>,
}

/// How an address an admin sent a user's onboarding to stands with the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linked {
    /// It was the user's email or one of their other emails already.
    Already,
    /// It became the user's email, since they had none.
    Email,
    /// It was kept as another of the user's emails, beside their email.
    Other,
}

/// Every VPN user's profile, kept in a file readable by root alone.
#[derive(Debug)]
pub struct Profiles {
    path: PathBuf,
    users: BTreeMap<String, Profile>,
}

impl Profiles {
    /// Reads the file at `path`; a missing file means no profile.
    pub fn open(path: &Path) -> Result<Profiles, String> {
        let users = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Profiles {
            path: path.to_owned(),
            users,
        })
    }

    /// `name`'s email, when an admin gave one.
    pub fn email(&self, name: &str) -> Option<&str> {
        self.users
            .get(name)
            .and_then(|profile| profile.email.as_deref())
    }

    /// `name`'s other emails, in the order admins first sent to them.
    pub fn others(&self, name: &str) -> &[String] {
        match self.users.get(name) {
            Some(profile) => &profile.others,
            None => &[],
        }
    }

    /// Every address of `name`'s: their email first, then their other
    /// emails.
    pub fn emails(&self, name: &str) -> Vec<String> {
        self.email(name)
            .into_iter()
            .chain(self.others(name).iter().map(String::as_str))
            .map(str::to_owned)
            .collect()
    }

    /// Gives `name` the email `address`, or none when it is empty, after
    /// checking it as the mail server will send to it; whether it changed.
    /// An address among their other emails stops being one.
    pub fn set_email(&mut self, name: &str, address: &str) -> Result<bool, String> {
        let address = address.trim();
        let email = match address.is_empty() {
            true => None,
            false => {
                crate::alerts::check_address(address)?;
                Some(address.to_owned())
            }
        };
        if self.email(name) == email.as_deref() {
            return Ok(false);
        }
        let profile = self.users.entry(name.to_owned()).or_default();
        profile.others.retain(|other| Some(other) != email.as_ref());
        profile.email = email;
        self.keep(name)?;
        Ok(true)
    }

    /// Links `address`, which an admin sends `name`'s onboarding to, with the
    /// user after checking it as the mail server will send to it: as their
    /// email when they have none, and otherwise as another of their emails.
    pub fn link_email(&mut self, name: &str, address: &str) -> Result<Linked, String> {
        let address = address.trim();
        crate::alerts::check_address(address)?;
        if self.emails(name).iter().any(|known| known == address) {
            return Ok(Linked::Already);
        }
        let profile = self.users.entry(name.to_owned()).or_default();
        let linked = match profile.email {
            None => {
                profile.email = Some(address.to_owned());
                Linked::Email
            }
            Some(_) => {
                profile.others.push(address.to_owned());
                Linked::Other
            }
        };
        self.save()?;
        Ok(linked)
    }

    /// Takes `address` off `name`'s other emails; whether it was one.
    pub fn remove_other(&mut self, name: &str, address: &str) -> Result<bool, String> {
        let address = address.trim();
        let Some(profile) = self.users.get_mut(name) else {
            return Ok(false);
        };
        let before = profile.others.len();
        profile.others.retain(|other| other != address);
        if profile.others.len() == before {
            return Ok(false);
        }
        self.keep(name)?;
        Ok(true)
    }

    /// `name`'s portal passkeys, in the order they were added.
    pub fn passkeys(&self, name: &str) -> &[StoredPasskey] {
        match self.users.get(name) {
            Some(profile) => &profile.passkeys,
            None => &[],
        }
    }

    /// The user handle `name`'s portal passkeys include, once they have had
    /// one.
    pub fn passkey_user(&self, name: &str) -> Option<&str> {
        self.users
            .get(name)
            .and_then(|profile| profile.passkey_user.as_deref())
    }

    /// Every user's portal passkeys, with the user's name.
    pub fn every_passkey(&self) -> impl Iterator<Item = (&str, &StoredPasskey)> {
        self.users.iter().flat_map(|(name, profile)| {
            profile
                .passkeys
                .iter()
                .map(move |passkey| (name.as_str(), passkey))
        })
    }

    /// Adds `passkey` to `name`'s portal passkeys, giving them the user
    /// handle `handle` when they have none.
    pub fn add_passkey(
        &mut self,
        name: &str,
        handle: &str,
        passkey: StoredPasskey,
    ) -> Result<(), String> {
        let profile = self.users.entry(name.to_owned()).or_default();
        if profile.passkey_user.is_none() {
            profile.passkey_user = Some(handle.to_owned());
        }
        profile.passkeys.push(passkey);
        self.save()
    }

    /// Takes the portal passkey named `passkey` off `name`'s; whether they
    /// had it. Their user handle stays for the passkeys they add later.
    pub fn remove_passkey(&mut self, name: &str, passkey: &str) -> Result<bool, String> {
        let Some(profile) = self.users.get_mut(name) else {
            return Ok(false);
        };
        let before = profile.passkeys.len();
        profile.passkeys.retain(|stored| stored.name != passkey);
        if profile.passkeys.len() == before {
            return Ok(false);
        }
        self.keep(name)?;
        Ok(true)
    }

    /// Records that `name` signed in with their portal passkey named
    /// `passkey` at `at`, keeping `credential`, the credential as the
    /// sign-in left it, unless a later sign-in is recorded already; whether
    /// they have that passkey.
    pub fn used_passkey(
        &mut self,
        name: &str,
        passkey: &str,
        credential: &str,
        at: u64,
    ) -> Result<bool, String> {
        let Some(stored) = self.users.get_mut(name).and_then(|profile| {
            profile
                .passkeys
                .iter_mut()
                .find(|stored| stored.name == passkey)
        }) else {
            return Ok(false);
        };
        if stored.last_used.is_none_or(|last| last <= at) {
            stored.credential = credential.to_owned();
            stored.last_used = Some(at);
            self.save()?;
        }
        Ok(true)
    }

    /// Forgets `name`'s profile, as removing the user does; whether they had
    /// one.
    pub fn remove(&mut self, name: &str) -> Result<bool, String> {
        if self.users.remove(name).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Saves the profiles after a change to `name`'s, dropping it when it
    /// is empty.
    fn keep(&mut self, name: &str) -> Result<(), String> {
        if self.users.get(name) == Some(&Profile::default()) {
            self.users.remove(name);
        }
        self.save()
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.users)
            .map_err(|error| format!("the VPN users' profiles cannot be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn an_email_is_checked_kept_and_forgotten_with_its_user() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut profiles = Profiles::open(&path).unwrap();
        assert_eq!(profiles.email("alex"), None);
        assert!(profiles.set_email("alex", " alex@example.com ").unwrap());
        assert!(!profiles.set_email("alex", "alex@example.com").unwrap());
        assert!(profiles.set_email("alex", "not an address").is_err());
        assert_eq!(
            Profiles::open(&path).unwrap().email("alex"),
            Some("alex@example.com")
        );
        assert!(profiles.set_email("alex", "").unwrap());
        assert_eq!(Profiles::open(&path).unwrap().email("alex"), None);
        profiles.set_email("sam", "sam@example.com").unwrap();
        assert!(profiles.remove("sam").unwrap());
        assert!(!profiles.remove("sam").unwrap());
        assert_eq!(Profiles::open(&path).unwrap().email("sam"), None);
    }

    #[test]
    fn an_address_sent_to_becomes_the_email_or_else_another_email() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut profiles = Profiles::open(&path).unwrap();
        assert!(profiles.link_email("kim", "not an address").is_err());
        assert_eq!(
            profiles.link_email("kim", " kim@example.com ").unwrap(),
            Linked::Email
        );
        assert_eq!(
            profiles.link_email("kim", "kim@home.example").unwrap(),
            Linked::Other
        );
        assert_eq!(
            profiles.link_email("kim", "kim@home.example").unwrap(),
            Linked::Already
        );
        assert_eq!(
            profiles.link_email("kim", "kim@example.com").unwrap(),
            Linked::Already
        );
        let read = Profiles::open(&path).unwrap();
        assert_eq!(read.emails("kim"), ["kim@example.com", "kim@home.example"]);
        assert!(profiles.set_email("kim", "kim@home.example").unwrap());
        assert_eq!(profiles.emails("kim"), ["kim@home.example"]);
        profiles.link_email("kim", "kim@work.example").unwrap();
        assert!(profiles.remove_other("kim", "kim@work.example").unwrap());
        assert!(!profiles.remove_other("kim", "kim@work.example").unwrap());
        assert!(profiles.set_email("kim", "").unwrap());
        assert!(Profiles::open(&path).unwrap().emails("kim").is_empty());
    }

    fn stored(name: &str, credential: &str) -> StoredPasskey {
        StoredPasskey {
            name: name.to_owned(),
            created: 10,
            last_used: None,
            credential: credential.to_owned(),
        }
    }

    #[test]
    fn portal_passkeys_are_kept_used_removed_and_forgotten_with_their_user() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut profiles = Profiles::open(&path).unwrap();
        assert!(profiles.passkeys("sam").is_empty());
        assert_eq!(profiles.passkey_user("sam"), None);
        profiles
            .add_passkey("sam", "handle-1", stored("Phone", "first"))
            .unwrap();
        profiles
            .add_passkey("sam", "handle-2", stored("Laptop", "second"))
            .unwrap();
        profiles
            .add_passkey("riley", "handle-3", stored("Key", "third"))
            .unwrap();
        let read = Profiles::open(&path).unwrap();
        assert_eq!(read.passkey_user("sam"), Some("handle-1"));
        let names: Vec<&str> = read
            .passkeys("sam")
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["Phone", "Laptop"]);
        assert_eq!(read.every_passkey().count(), 3);
        assert!(
            profiles
                .used_passkey("sam", "Phone", "counted", 50)
                .unwrap()
        );
        assert!(profiles.used_passkey("sam", "Phone", "older", 40).unwrap());
        assert!(!profiles.used_passkey("sam", "Tablet", "none", 60).unwrap());
        let phone = Profiles::open(&path).unwrap().passkeys("sam")[0].clone();
        assert_eq!(
            (phone.credential.as_str(), phone.last_used),
            ("counted", Some(50))
        );
        assert!(profiles.remove_passkey("sam", "Phone").unwrap());
        assert!(!profiles.remove_passkey("sam", "Phone").unwrap());
        assert!(profiles.remove_passkey("sam", "Laptop").unwrap());
        let read = Profiles::open(&path).unwrap();
        assert!(read.passkeys("sam").is_empty());
        assert_eq!(read.passkey_user("sam"), Some("handle-1"));
        assert!(profiles.remove("riley").unwrap());
        assert_eq!(Profiles::open(&path).unwrap().every_passkey().count(), 0);
    }
}
