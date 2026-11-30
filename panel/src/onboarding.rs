//! Onboarding VPN users by email: how long a setup link works, and the
//! setup links sent and not yet used, kept as the digests of their tokens.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{clock, files, secret};

/// The file in the panel's data directory that keeps the setup links, which
/// a failover cluster shares.
pub const FILE: &str = "setup-links.json";

/// ONBOARDING_LINK_HOURS's default, lowest and highest value.
const LINK_HOURS: (u64, u64, u64) = (72, 1, 168);

/// ONBOARDING_LINK_HOURS as the settings `get` reads it, or its default
/// when it names none: the hours a setup link works after it is sent.
pub fn link_hours(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<u64, String> {
    let (default, low, high) = LINK_HOURS;
    let Some(text) = get("ONBOARDING_LINK_HOURS")?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
    else {
        return Ok(default);
    };
    let hours: u64 = text.parse().map_err(|error| {
        format!("ONBOARDING_LINK_HOURS: '{text}' is not a whole number of hours: {error}")
    })?;
    if !(low..=high).contains(&hours) {
        return Err(format!(
            "ONBOARDING_LINK_HOURS: {hours} is not from {low} to {high} hours"
        ));
    }
    Ok(hours)
}

/// ONBOARDING_EMAIL_KIT as the settings `get` reads it, or false when it
/// names none: whether the onboarding kit may be emailed while the user
/// portal is off.
pub fn email_kit(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<bool, String> {
    match get("ONBOARDING_EMAIL_KIT")?.as_deref().map(str::trim) {
        None | Some("" | "false") => Ok(false),
        Some("true") => Ok(true),
        Some(other) => Err(format!(
            "ONBOARDING_EMAIL_KIT: '{other}' is not true or false"
        )),
    }
}

/// The address of the setup link with `token` at the user portal whose
/// origin is `origin`.
pub fn url(origin: &str, token: &str) -> String {
    format!("{origin}/setup/{token}")
}

/// When a setup link stops working, in words: its minute in UTC, written
/// as YYYY-MM-DD hh:mm UTC.
pub fn until(expires: u64) -> String {
    let stamp = clock::rfc3339(expires);
    match stamp.get(..16) {
        Some(minute) => format!("{} UTC", minute.replace('T', " ")),
        None => stamp,
    }
}

/// A setup link as the file keeps it: the digest of its token, never the
/// token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// The SHA-256 digest of the token, in lower-case hex.
    digest: String,
    /// The admin who sent it, and when, in Unix seconds.
    pub by: String,
    pub sent: u64,
    /// When it stops working, in Unix seconds.
    pub expires: u64,
}

/// The setup links sent and not yet used, at most one per VPN user.
#[derive(Debug)]
pub struct Links {
    path: PathBuf,
    links: BTreeMap<String, Link>,
}

impl Links {
    /// Reads the file at `path`; a missing file means no link.
    pub fn open(path: &Path) -> Result<Links, String> {
        let links = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Links {
            path: path.to_owned(),
            links,
        })
    }

    /// The users with a link that works at `now`, each with when it stops.
    pub fn live(&self, now: u64) -> BTreeMap<String, u64> {
        self.links
            .iter()
            .filter(|(_user, link)| now < link.expires)
            .map(|(user, link)| (user.clone(), link.expires))
            .collect()
    }

    /// Makes a link for `user`, sent by `by` at `now` and working for
    /// `hours`, in place of any the user had, and saves the links; the link
    /// as the file keeps it, and its token, which goes in the email and
    /// nowhere else.
    pub fn make(
        &mut self,
        user: &str,
        by: &str,
        now: u64,
        hours: u64,
    ) -> Result<(Link, Zeroizing<String>), String> {
        let token = Zeroizing::new(secret::token()?);
        let link = Link {
            digest: HEXLOWER.encode(&secret::digest(&token)),
            by: by.to_owned(),
            sent: now,
            expires: now + hours * 3600,
        };
        self.links.retain(|_user, kept| now < kept.expires);
        self.links.insert(user.to_owned(), link.clone());
        self.save()?;
        Ok((link, token))
    }

    /// The user the link `presented` is for, and the link, while it works at
    /// `now`; none when it is no link or has expired. Every digest is
    /// compared in full, in time that does not depend on where the digests
    /// differ.
    pub fn find(&self, presented: &str, now: u64) -> Option<(&str, &Link)> {
        let digest = HEXLOWER.encode(&secret::digest(presented));
        let mut found = None;
        for (user, link) in &self.links {
            if secret::equal(link.digest.as_bytes(), digest.as_bytes()) {
                found = Some((user.as_str(), link));
            }
        }
        found.filter(|(_user, link)| now < link.expires)
    }

    /// Uses the link `presented`: forgets it and saves the links; the user it
    /// was for and the link, or none when [`Links::find`] finds none.
    pub fn take(&mut self, presented: &str, now: u64) -> Result<Option<(String, Link)>, String> {
        let Some((user, _link)) = self.find(presented, now) else {
            return Ok(None);
        };
        let user = user.to_owned();
        let Some(link) = self.links.remove(&user) else {
            return Ok(None);
        };
        self.save()?;
        Ok(Some((user, link)))
    }

    /// Cancels `user`'s link while it is still `link`, as when its email
    /// could not be sent, and saves the links; whether it was.
    pub fn cancel(&mut self, user: &str, link: &Link) -> Result<bool, String> {
        if self.links.get(user) != Some(link) {
            return Ok(false);
        }
        self.links.remove(user);
        self.save()?;
        Ok(true)
    }

    /// Forgets `user`'s link, as when the user is removed, and saves the
    /// links; whether there was one.
    pub fn remove(&mut self, user: &str) -> Result<bool, String> {
        if self.links.remove(user).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.links)
            .map_err(|error| format!("the setup links could not be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn hours(value: Option<&str>) -> Result<u64, String> {
        link_hours(&|name: &str| {
            assert_eq!(name, "ONBOARDING_LINK_HOURS");
            Ok(value.map(str::to_owned))
        })
    }

    #[test]
    fn a_setup_link_lasts_its_setting_from_an_hour_to_a_week() {
        assert_eq!(hours(None).unwrap(), 72);
        assert_eq!(hours(Some(" ")).unwrap(), 72);
        assert_eq!(hours(Some(" 24 ")).unwrap(), 24);
        assert_eq!(hours(Some("1")).unwrap(), 1);
        assert_eq!(hours(Some("168")).unwrap(), 168);
        for refused in ["0", "169", "a day", "-1"] {
            let error = hours(Some(refused)).unwrap_err();
            assert!(error.contains("ONBOARDING_LINK_HOURS"), "{error}");
        }
    }

    #[test]
    fn the_kit_is_emailed_only_once_the_setting_says_true() {
        let kit = |value: Option<&str>| {
            email_kit(&|name: &str| {
                assert_eq!(name, "ONBOARDING_EMAIL_KIT");
                Ok(value.map(str::to_owned))
            })
        };
        assert!(!kit(None).unwrap());
        assert!(!kit(Some(" false ")).unwrap());
        assert!(kit(Some("true")).unwrap());
        assert!(
            kit(Some("maybe"))
                .unwrap_err()
                .contains("ONBOARDING_EMAIL_KIT")
        );
    }

    #[test]
    fn a_link_leads_to_the_portal_and_says_its_minute_in_utc() {
        assert_eq!(
            url("https://vpn.example.com:8444", "abc"),
            "https://vpn.example.com:8444/setup/abc"
        );
        assert_eq!(until(0), "1970-01-01 00:00 UTC");
        assert_eq!(until(1_795_945_589), "2026-11-29 09:46 UTC");
    }

    #[test]
    fn a_link_is_kept_as_its_digest_works_once_and_a_new_one_cancels_the_old() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut links = Links::open(&path).unwrap();
        let (first, token) = links.make("sam", "alex", 100, 1).unwrap();
        assert_eq!(
            (first.by.as_str(), first.sent, first.expires),
            ("alex", 100, 3700)
        );
        assert_eq!(links.find(&token, 200).map(|(user, _)| user), Some("sam"));
        let kept = fs::read_to_string(&path).unwrap();
        assert!(!kept.contains(token.as_str()), "{kept}");
        assert!(
            kept.contains(&HEXLOWER.encode(&secret::digest(&token))),
            "{kept}"
        );
        let (_second, newer) = links.make("sam", "alex", 300, 1).unwrap();
        assert!(links.find(&token, 300).is_none());
        let mut links = Links::open(&path).unwrap();
        assert_eq!(links.live(400).get("sam"), Some(&3900));
        assert!(links.take("not a token", 400).unwrap().is_none());
        let used = links.take(&newer, 400).unwrap();
        assert_eq!(used.map(|(user, _link)| user).as_deref(), Some("sam"));
        assert!(links.take(&newer, 400).unwrap().is_none());
        assert!(Links::open(&path).unwrap().live(400).is_empty());
    }

    #[test]
    fn a_link_stops_at_its_hour_and_is_cancelled_only_while_it_is_the_users() {
        let dir = TestDir::new();
        let mut links = Links::open(&dir.path().join(FILE)).unwrap();
        let (link, token) = links.make("kim", "alex", 1000, 2).unwrap();
        assert!(links.find(&token, 1000 + 7199).is_some());
        assert!(links.find(&token, 1000 + 7200).is_none());
        assert!(links.take(&token, 1000 + 7200).unwrap().is_none());
        let (newer, _token) = links.make("kim", "alex", 2000, 2).unwrap();
        assert!(!links.cancel("kim", &link).unwrap());
        assert!(links.live(2000).contains_key("kim"));
        assert!(links.cancel("kim", &newer).unwrap());
        assert!(!links.remove("kim").unwrap());
        links.make("lee", "alex", 2000, 2).unwrap();
        assert!(links.remove("lee").unwrap());
        assert!(links.live(2000).is_empty());
    }
}
