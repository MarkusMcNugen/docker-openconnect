//! The user portal's passkeys. A VPN user adds and removes them on the
//! portal's Account page and signs in to the portal with one instead of the
//! password and code, which the VPN itself still asks for. The sign-in
//! prompt is the same for every name typed and lists no passkeys, so it
//! never tells whether a user exists or has one; the browser offers the
//! discoverable passkeys it stores, and the response passes only for one of the
//! named user's. Owners and operators remove a user's passkeys from the
//! user's settings page.

use super::*;

/// What the audit log calls a VPN user adding a portal passkey.
const ADD: &str = "portal.passkey.add";

/// What the audit log calls a VPN user removing one of their portal
/// passkeys.
const REMOVE: &str = "portal.passkey.remove";

/// What the audit log calls an admin removing a VPN user's portal passkey.
const ADMIN_REMOVE: &str = "vpn.user.passkey.remove";

/// The most passkey sign-in prompts that wait for their responses at once,
/// across every name; a prompt past it drops the one waiting longest.
const MAX_PROMPTS: usize = 1000;

/// A portal passkey sign-in's prompt, waiting for the browser's response:
/// the name typed, the address the browser connected from, and the state
/// its response is checked with, which contains the named user's passkeys.
pub(super) struct PortalChallenge {
    name: String,
    from: IpAddr,
    state: PasskeyAuthentication,
    /// How many passkeys the state contains: none for a name without any or
    /// no such user, which no response passes.
    held: usize,
    created: u64,
}

impl Service {
    /// Starts a passkey sign-in for the name typed on the portal's sign-in
    /// page: a prompt that lists no passkeys, the same for every name, whose
    /// response is checked against the named user's passkeys alone. It is
    /// limited by the failures counted against the address and the name, as
    /// a password is.
    pub(super) fn portal_passkey_begin(
        &mut self,
        name: &str,
        from: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let address = from
            .parse::<IpAddr>()
            .map_err(|error| format!("'{from}' is not an IP address: {error}"))?
            .to_canonical();
        let blocked = match self.portal_limiter.blocked(address, now) {
            Some(retry_after) => Some(retry_after),
            None => self.portal_lockout.locked(name, now),
        };
        if let Some(retry_after) = blocked {
            self.audit.record(
                now,
                name,
                &address.to_string(),
                "portal.login",
                Outcome::Denied,
                &format!("refused for {retry_after} more seconds after repeated failures"),
            )?;
            return Ok(PortalResponse::Locked { retry_after });
        }
        let party = match &self.portal_passkeys {
            Ok(party) => party,
            Err(unavailable) => {
                return Ok(PortalResponse::Invalid {
                    message: format!(
                        "passkeys cannot be used here: {}",
                        unavailable.portal_reason()
                    ),
                });
            }
        };
        let passkeys = self
            .profiles
            .passkeys(name)
            .iter()
            .map(passkey::credential_of)
            .collect::<Result<Vec<_>, _>>()?;
        let (options, state) = party.begin_unlisted_sign_in(&passkeys)?;
        let token = secret::token()?;
        let window = self.second_factor_window;
        let prompts = &mut self.portal_passkey_challenges;
        prompts.retain(|_digest, challenge| now < challenge.created + window);
        if prompts.len() >= MAX_PROMPTS {
            let oldest = prompts
                .iter()
                .min_by_key(|(_digest, challenge)| challenge.created)
                .map(|(digest, _challenge)| *digest);
            if let Some(oldest) = oldest {
                prompts.remove(&oldest);
            }
        }
        prompts.insert(
            secret::digest(&token),
            PortalChallenge {
                name: name.to_owned(),
                from: address,
                state,
                held: passkeys.len(),
                created: now,
            },
        );
        Ok(PortalResponse::PasskeyOptions {
            options,
            pending: Some(token),
        })
    }

    /// Completes the passkey sign-in `pending` with the browser's response to
    /// its prompt, as JSON. A refused response, a name without passkeys, and
    /// an unknown or locked user count against the address and the name, as
    /// a wrong password does, and are audited with the reason; a passkey of
    /// the named user's opens the full portal.
    pub(super) fn portal_passkey_sign_in(
        &mut self,
        pending: &str,
        credential: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(challenge) = self
            .portal_passkey_challenges
            .remove(&secret::digest(pending))
        else {
            return Ok(PortalResponse::Denied);
        };
        let PortalChallenge {
            name,
            from: address,
            state,
            held,
            created,
        } = challenge;
        let from = address.to_string();
        if let Some(retry_after) = self.portal_lockout.locked(&name, now) {
            return Ok(PortalResponse::Locked { retry_after });
        }
        let user = self
            .users
            .list()?
            .into_iter()
            .find(|user| user.name == name);
        let refusal = match (&user, held) {
            (None, _) => Some("no VPN user of that name".to_owned()),
            (Some(_), 0) => Some("the user has no passkey".to_owned()),
            (Some(user), _) if user.locked => Some("the VPN user is locked".to_owned()),
            (Some(_), _) if now >= created + self.second_factor_window => {
                Some("the reply to the passkey prompt came too late".to_owned())
            }
            (Some(_), _) => None,
        };
        if let Some(reason) = refusal {
            return self.portal_refused(&name, &from, address, &reason, now);
        }
        let checked = match &self.portal_passkeys {
            Ok(party) => party.finish_sign_in(credential, &state),
            Err(unavailable) => Err(passkey::Refused(format!(
                "passkeys cannot be used here: {}",
                unavailable.portal_reason()
            ))),
        };
        let result = match checked {
            Ok(result) => result,
            Err(passkey::Refused(reason)) => {
                return self.portal_refused(
                    &name,
                    &from,
                    address,
                    &format!("passkey refused: {reason}"),
                    now,
                );
            }
        };
        let mut used = None;
        for stored in self.profiles.passkeys(&name) {
            let mut credential = passkey::credential_of(stored)?;
            if credential.update_credential(&result).is_some() {
                used = Some((stored.name.clone(), passkey::stored_form(&credential)?));
                break;
            }
        }
        let Some((used, credential)) = used else {
            return self.portal_refused(
                &name,
                &from,
                address,
                "the passkey was removed while the sign-in waited for it",
                now,
            );
        };
        self.profiles.used_passkey(&name, &used, &credential, now)?;
        self.forward(Forwarded::PortalPasskey {
            user: name.clone(),
            at: now,
            passkey: PasskeyUse {
                name: used.clone(),
                credential,
            },
        })?;
        self.portal_session(
            &name,
            address,
            PortalScope::Full,
            &format!("passkey '{used}'"),
            now,
        )
    }

    /// Starts adding a passkey named `name` for the session's user: the
    /// options for the browser's prompt, which asks for a discoverable
    /// passkey. It needs the full portal and a recent sign-in, as changing
    /// the password does.
    pub(super) fn portal_passkey_add_begin(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(session) = self.portal_checked(token, csrf, now) else {
            return Ok(PortalResponse::Denied);
        };
        if !matches!(session.scope, PortalScope::Full) {
            return Ok(PortalResponse::Denied);
        }
        let name = name.trim();
        if let Some(message) = self.portal_passkey_refusal(&session, name, now) {
            return Ok(PortalResponse::Invalid { message });
        }
        let handle = match self.profiles.passkey_user(&session.user) {
            Some(handle) => Uuid::parse_str(handle).map_err(|error| {
                format!(
                    "the passkey user handle of '{}' is not a UUID: {error}",
                    session.user
                )
            })?,
            None => Uuid::new_v4(),
        };
        let existing = self
            .profiles
            .passkeys(&session.user)
            .iter()
            .map(passkey::credential_of)
            .collect::<Result<Vec<_>, _>>()?;
        let (options, state) = match &self.portal_passkeys {
            Ok(party) => party.begin_discoverable_registration(handle, &session.user, &existing)?,
            Err(unavailable) => {
                return Err(format!(
                    "passkeys became unavailable while one was being added: {unavailable}"
                ));
            }
        };
        let window = self.second_factor_window;
        self.portal_passkey_enrollments
            .retain(|_user, enrollment| now < enrollment.created + window);
        self.portal_passkey_enrollments.insert(
            session.user.clone(),
            PasskeyEnrollment {
                name: name.to_owned(),
                user: handle,
                state,
                created: now,
            },
        );
        Ok(PortalResponse::PasskeyOptions {
            options,
            pending: None,
        })
    }

    /// Why the session's user may not start adding a passkey named `name`,
    /// if they may not: passkeys must work at the portal's address, the
    /// sign-in must be recent, and the name must fit beside their others.
    fn portal_passkey_refusal(
        &self,
        session: &PortalSession,
        name: &str,
        now: u64,
    ) -> Option<String> {
        if let Err(unavailable) = &self.portal_passkeys {
            return Some(format!(
                "passkeys cannot be used here: {}",
                unavailable.portal_reason()
            ));
        }
        if now >= session.authenticated + self.policy.reauth {
            return Some("sign in again before you add a passkey".to_owned());
        }
        passkey_room(self.profiles.passkeys(&session.user), name)
    }

    /// Adds the passkey the browser registered, from its response as JSON, to
    /// the session's user, unless it is registered here already.
    pub(super) fn portal_passkey_add(
        &mut self,
        token: &str,
        csrf: &str,
        credential: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(session) = self.portal_checked(token, csrf, now) else {
            return Ok(PortalResponse::Denied);
        };
        if !matches!(session.scope, PortalScope::Full) {
            return Ok(PortalResponse::Denied);
        }
        let from = session.from.to_string();
        let Some(enrollment) = self.portal_passkey_enrollments.remove(&session.user) else {
            return Ok(PortalResponse::Invalid {
                message: "start adding the passkey first".to_owned(),
            });
        };
        if now >= enrollment.created + self.second_factor_window {
            return Ok(PortalResponse::Invalid {
                message: "adding the passkey took too long; start again".to_owned(),
            });
        }
        let checked = match &self.portal_passkeys {
            Ok(party) => party.finish_registration(credential, &enrollment.state),
            Err(unavailable) => Err(passkey::Refused(format!(
                "passkeys cannot be used here: {}",
                unavailable.portal_reason()
            ))),
        };
        let added = match checked {
            Ok(added) => added,
            Err(passkey::Refused(reason)) => {
                self.audit
                    .record(now, &session.user, &from, ADD, Outcome::Denied, &reason)?;
                return Ok(PortalResponse::Invalid { message: reason });
            }
        };
        let mut taken = false;
        for (_user, stored) in self.profiles.every_passkey() {
            taken |= passkey::credential_of(stored)?.cred_id() == added.cred_id();
        }
        if taken {
            self.audit.record(
                now,
                &session.user,
                &from,
                ADD,
                Outcome::Denied,
                &format!(
                    "the passkey for '{}' is registered here already",
                    enrollment.name
                ),
            )?;
            return Ok(PortalResponse::Invalid {
                message: "that passkey is registered here already; use another one".to_owned(),
            });
        }
        if let Some(message) = passkey_room(self.profiles.passkeys(&session.user), &enrollment.name)
        {
            return Ok(PortalResponse::Invalid { message });
        }
        let stored = StoredPasskey {
            name: enrollment.name.clone(),
            created: now,
            last_used: None,
            credential: passkey::stored_form(&added)?,
        };
        self.profiles
            .add_passkey(&session.user, &enrollment.user.to_string(), stored)?;
        self.audit.record(
            now,
            &session.user,
            &from,
            ADD,
            Outcome::Allowed,
            &format!("added the passkey '{}'", enrollment.name),
        )?;
        Ok(PortalResponse::Done)
    }

    /// Removes the session's user's passkey named `name` and ends their
    /// other portal sessions; it needs the full portal and a recent sign-in.
    pub(super) fn portal_passkey_remove(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(session) = self.portal_checked(token, csrf, now) else {
            return Ok(PortalResponse::Denied);
        };
        if !matches!(session.scope, PortalScope::Full) {
            return Ok(PortalResponse::Denied);
        }
        if now >= session.authenticated + self.policy.reauth {
            return Ok(PortalResponse::Invalid {
                message: "sign in again before you remove a passkey".to_owned(),
            });
        }
        if !self.profiles.remove_passkey(&session.user, name)? {
            return Ok(PortalResponse::Invalid {
                message: format!("you have no passkey named '{name}'"),
            });
        }
        let ended = self.portal_sessions.end_user(&session.user, Some(token));
        self.audit.record(
            now,
            &session.user,
            &session.from.to_string(),
            REMOVE,
            Outcome::Allowed,
            &format!(
                "removed the passkey '{name}'{}",
                ended_words(ended, "other ")
            ),
        )?;
        Ok(PortalResponse::Done)
    }

    /// Removes the VPN user `name`'s portal passkey named `passkey` for an
    /// owner or operator, and ends the user's portal sessions, so that a
    /// lost device is shut out of the portal at once.
    pub(super) fn remove_portal_passkey(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        passkey: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, ADMIN_REMOVE, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.profiles.remove_passkey(name, passkey)? {
            return Ok(Response::Invalid {
                message: format!("{name} has no portal passkey named '{passkey}'"),
            });
        }
        let ended = self.portal_sessions.end_user(name, None);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            ADMIN_REMOVE,
            Outcome::Allowed,
            &format!(
                "removed {name}'s portal passkey '{passkey}'{}",
                ended_words(ended, "")
            ),
        )?;
        Ok(Response::Done)
    }

    /// `name`'s portal passkeys as the portal's Account page and their
    /// settings page list them.
    pub(super) fn portal_passkey_views(&self, name: &str) -> Vec<PasskeyView> {
        self.profiles
            .passkeys(name)
            .iter()
            .map(|stored| PasskeyView {
                name: stored.name.clone(),
                created: stored.created,
                last_used: stored.last_used,
            })
            .collect()
    }

    /// Why the portal offers no passkeys, in its words, when it offers none.
    pub(super) fn portal_passkeys_unavailable(&self) -> Option<String> {
        match &self.portal_passkeys {
            Ok(_party) => None,
            Err(unavailable) => Some(unavailable.portal_reason()),
        }
    }
}

/// The portal sessions a removal ended, as the end of its audit line: none,
/// "and ended their portal session", or "and ended their 3 portal
/// sessions", with `which` before "portal" naming them further.
fn ended_words(ended: usize, which: &str) -> String {
    match ended {
        0 => String::new(),
        1 => format!(" and ended their {which}portal session"),
        ended => format!(" and ended their {ended} {which}portal sessions"),
    }
}
