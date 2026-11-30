//! The service's part in onboarding VPN users by email: emailing a setup
//! link, whose sending runs outside the service's lock, and the user
//! portal's setup visit that uses one.

use super::slow::{Slow, Step, Work};
use super::*;
use crate::alerts::MailServer;
use crate::config::Host;
use crate::kit::Kit;
use crate::onboarding::{self, Link, Links};
use crate::profiles::Linked;

/// What the audit log calls emailing a setup link.
const SETUP_LINK: &str = "vpn.user.setup_link";

/// What the audit log calls emailing a VPN user's onboarding kit.
const KIT_EMAIL: &str = "vpn.user.kit_email";

/// What the audit log calls using a setup link at the user portal.
const PORTAL_SETUP: &str = "portal.setup";

/// The actor the audit log names for a setup link that names no user: no
/// user name can be a lone hyphen.
const NO_USER: &str = "-";

/// Reads a setting by its name: its value, or none when it has none.
type Get<'a> = &'a dyn Fn(&str) -> Result<Option<String>, String>;

/// Sends an email through a mail server, greeting it with the panel's
/// name: to an address, with a subject and a text.
pub type SendMail = fn(&MailServer, &str, &str, &str, &Host) -> Result<(), String>;

/// What the service keeps for onboarding by email.
pub struct Onboarding {
    /// The setup links sent and not yet used.
    pub links: Links,
    /// The user portal's origin, which setup links begin with; none while
    /// the portal is off.
    pub portal: Option<String>,
    /// The name the panel greets a mail server with.
    pub hello: Host,
    /// What sends a setup link's email: `alert_send::send_mail`, or the
    /// development server's stand-in, which prints it.
    pub send: SendMail,
}

/// A setup link's email, to send outside the lock.
pub struct Mail {
    send: SendMail,
    server: MailServer,
    hello: Host,
    user: String,
    address: String,
    subject: &'static str,
    text: Zeroizing<String>,
    what: Sending,
}

/// What an email contains, which its finish records.
pub(super) enum Sending {
    /// A setup link, which is cancelled when the email cannot be sent.
    Link(Link),
    /// The user's onboarding kit, to show again, and what of its password
    /// and key went with it, in words.
    Kit { kit: Box<Kit>, with: &'static str },
}

/// What became of an email.
pub struct Sent {
    user: String,
    address: String,
    what: Sending,
    result: Result<(), String>,
}

impl Mail {
    /// Sends the email; it needs no lock.
    pub(super) fn deliver(self) -> Sent {
        let result = (self.send)(
            &self.server,
            &self.address,
            self.subject,
            &self.text,
            &self.hello,
        );
        Sent {
            user: self.user,
            address: self.address,
            what: self.what,
            result,
        }
    }
}

/// The subject and text of the email that contains a setup link at `url` for
/// `user` of the VPN at `server`: one added now when `new`, or else one
/// whose password stopped. `key` says the visit also sets up an
/// authenticator app.
fn setup_email(
    user: &str,
    server: &str,
    url: &str,
    expires: u64,
    new: bool,
    key: bool,
) -> (&'static str, Zeroizing<String>) {
    let (subject, opening) = if new {
        (
            "Set up your VPN account",
            format!(
                "An administrator of the VPN at {server} made you an account with the user name \
                 {user}. Open this link to choose its password:"
            ),
        )
    } else {
        (
            "Choose a new VPN password",
            format!(
                "An administrator of the VPN at {server} stopped the password of your account, \
                 {user}. Open this link to choose a new one:"
            ),
        )
    };
    let after = if key {
        " After the password, it sets up the authenticator app that gives the code the VPN asks \
         for."
    } else {
        ""
    };
    let text = format!(
        "{opening}\n\n{url}\n\nThe link works once, until {}.{after}\n",
        onboarding::until(expires)
    );
    (subject, Zeroizing::new(text))
}

/// How an address an email went to stands with its user, in words for the
/// audit log.
fn linked_words(linked: Linked) -> &'static str {
    match linked {
        Linked::Already => "",
        Linked::Email => ", now their email",
        Linked::Other => ", now one of their other emails",
    }
}

/// The kit's page again, with why emailing it was refused.
fn kit_refused(kit: Kit, mail_to: Option<Vec<String>>, message: String) -> Step {
    Step::Answered(Response::Kit {
        kit: Box::new(kit),
        mail_to,
        mailed: Some(Err(message)),
    })
}

/// The subject and text of the email that contains `kit` of the VPN at
/// `server`, with its password when `with_password` and its authenticator
/// key when `with_key`.
fn kit_email(
    kit: &Kit,
    server: &str,
    with_password: bool,
    with_key: bool,
) -> (&'static str, Zeroizing<String>) {
    let address = match &kit.camouflage {
        Some(_) => kit.url(),
        None => kit.address.clone(),
    };
    let mut text = format!(
        "An administrator of the VPN at {server} sent you what you need to connect.\n\nUser \
         name: {}\nServer: {address}\nServer key pin: {}\n",
        kit.user, kit.pin
    );
    if let (true, Some(password)) = (with_password, &kit.password) {
        text.push_str(&format!("Password: {password}\n"));
    }
    if let (true, Some(authenticator)) = (with_key, &kit.authenticator) {
        text.push_str(&format!("Authenticator key: {}\n", authenticator.key));
    }
    text.push_str(if kit.cisco {
        "\nConnect with OpenConnect or Cisco Secure Client, and check that the server's key \
         matches the pin.\n"
    } else {
        "\nConnect with OpenConnect, and check that the server's key matches the pin.\n"
    });
    if kit.codes {
        text.push_str("The VPN asks for a code from an authenticator app after the password.\n");
    }
    if kit.password.is_some() && !with_password {
        text.push_str("Your administrator gives you the password another way.\n");
    }
    if kit.authenticator.is_some() && !with_key {
        text.push_str("Your administrator gives you the authenticator key another way.\n");
    }
    ("Your VPN account", Zeroizing::new(text))
}

impl Service {
    /// Checks who asks for a setup link and for whom; sets the user's
    /// password to one no one is told, adding them first when `groups` is
    /// some; links `email` with them and makes their link, all before the
    /// slow part emails it.
    pub(super) fn begin_setup_link(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        groups: Option<&str>,
        email: &str,
        now: u64,
    ) -> Result<Step, String> {
        let session = match self.operating_session(token, csrf, SETUP_LINK, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Answered(refusal)),
        };
        let from = session.from.to_string();
        let (mail, detail) =
            match self.setup_link_mail(&session.admin, name, groups, email.trim(), now)? {
                Ok(made) => made,
                Err(message) => return Ok(Step::Answered(Response::Invalid { message })),
            };
        self.audit.record(
            now,
            &session.admin,
            &from,
            SETUP_LINK,
            Outcome::Allowed,
            &detail,
        )?;
        Ok(Step::Slow(Work {
            slow: Slow::Mail(mail),
            admin: session.admin,
            from,
            now,
        }))
    }

    /// Sets `name`'s password to one no one is told, adding them in `groups`
    /// first when that is some, and ends their portal sessions; links
    /// `email` with them and makes their setup link. The email to send and
    /// what was done, or why nothing was.
    fn setup_link_mail(
        &mut self,
        admin: &str,
        name: &str,
        groups: Option<&str>,
        email: &str,
        now: u64,
    ) -> Result<Result<(Mail, String), String>, String> {
        let Some(origin) = self.onboarding.portal.clone() else {
            return Ok(Err(
                "the user portal is off, so a setup link has nowhere to lead; \
                 PANEL_PORTAL_ENABLED=true turns it on"
                    .to_owned(),
            ));
        };
        let Some(server) = self.alerts.mail().cloned() else {
            return Ok(Err(
                "no mail server is set for the email; an owner sets one on the Alerts page"
                    .to_owned(),
            ));
        };
        if ServerConfig::read(&self.ocserv_config)?.radius_sign_in() {
            return Ok(Err(
                "a RADIUS server checks the VPN passwords, so a password set in the portal would \
                 not be used"
                    .to_owned(),
            ));
        }
        if let Err(message) = vpnusers::check_name(name, "user name") {
            return Ok(Err(message));
        }
        if let Err(message) = crate::alerts::check_address(email) {
            return Ok(Err(message));
        }
        let hours = self.onboarding_setting(onboarding::link_hours)?;
        let existing = self
            .users
            .list()?
            .into_iter()
            .find(|user| user.name == name);
        let unknown = Zeroizing::new(passphrase::generate()?);
        let mut detail = match (groups, existing) {
            (Some(_), Some(_)) => return Ok(Err(format!("a user named {name} already exists"))),
            (None, None) => return Ok(Err(format!("there is no user named {name}"))),
            (Some(groups), None) => {
                let groups = match vpnusers::parse_groups(groups) {
                    Ok(groups) => groups,
                    Err(message) => return Ok(Err(message)),
                };
                self.users.set_password(name, &groups, &unknown)?;
                match groups.as_slice() {
                    [] => format!("added {name}"),
                    groups => format!("added {name} in {}", groups.join(", ")),
                }
            }
            (None, Some(user)) => {
                self.users.set_password(name, &user.groups, &unknown)?;
                let mut stopped = format!("stopped the password of {name}");
                match self.portal_sessions.end_user(name, None) {
                    0 => {}
                    1 => stopped.push_str(" and ended their portal session"),
                    ended => stopped.push_str(&format!(" and ended their {ended} portal sessions")),
                }
                stopped
            }
        };
        let linked = self.profiles.link_email(name, email)?;
        let (link, token) = self.onboarding.links.make(name, admin, now, hours)?;
        detail.push_str(&format!(
            "; emailing a setup link to {email}{}, which works until {}",
            linked_words(linked),
            onboarding::until(link.expires)
        ));
        let (codes, has_key) = self.codes_and_key(name)?;
        let (subject, text) = setup_email(
            name,
            &self.vpn_address.host.authority(),
            &onboarding::url(&origin, &token),
            link.expires,
            groups.is_some(),
            codes && !has_key,
        );
        Ok(Ok((
            Mail {
                send: self.onboarding.send,
                server,
                hello: self.onboarding.hello.clone(),
                user: name.to_owned(),
                address: email.to_owned(),
                subject,
                text,
                what: Sending::Link(link),
            },
            detail,
        )))
    }

    /// Records what became of a setup link's email `admin` asked for from
    /// `from`: sent, or not sent and its link cancelled.
    pub(super) fn finished_mail(
        &mut self,
        sent: Sent,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        let Sent {
            user,
            address,
            what,
            result,
        } = sent;
        match (what, result) {
            (Sending::Link(link), Ok(())) => {
                self.audit.record(
                    now,
                    admin,
                    from,
                    SETUP_LINK,
                    Outcome::Allowed,
                    &format!("emailed the setup link of {user} to {address}"),
                )?;
                Ok(Response::SetupLinkSent {
                    email: address,
                    expires: link.expires,
                })
            }
            (Sending::Link(link), Err(reason)) => {
                self.onboarding.links.cancel(&user, &link)?;
                let message = format!(
                    "the setup link of {user} could not be emailed to {address}, so it was \
                     cancelled: {reason}"
                );
                self.audit
                    .record(now, admin, from, SETUP_LINK, Outcome::Denied, &message)?;
                Ok(Response::Invalid { message })
            }
            (Sending::Kit { kit, with }, result) => {
                let (outcome, detail, mailed) = match result {
                    Ok(()) => (
                        Outcome::Allowed,
                        format!("emailed the onboarding kit of {user} to {address}, {with}"),
                        Ok(address),
                    ),
                    Err(reason) => (
                        Outcome::Denied,
                        format!("the kit of {user} could not be emailed to {address}: {reason}"),
                        Err(format!(
                            "the kit could not be emailed to {address}: {reason}"
                        )),
                    ),
                };
                self.audit
                    .record(now, admin, from, KIT_EMAIL, outcome, &detail)?;
                Ok(Response::Kit {
                    mail_to: self.kit_mail_to(&user)?,
                    kit,
                    mailed: Some(mailed),
                })
            }
        }
    }

    /// The addresses `name`'s kit may be emailed to, their email first,
    /// while the user portal is off, ONBOARDING_EMAIL_KIT is on and a mail
    /// server is set; none otherwise.
    pub(super) fn kit_mail_to(&self, name: &str) -> Result<Option<Vec<String>>, String> {
        if self.onboarding.portal.is_some()
            || self.alerts.mail().is_none()
            || !self.onboarding_setting(onboarding::email_kit)?
        {
            return Ok(None);
        }
        Ok(Some(self.profiles.emails(name)))
    }

    /// Checks the kit the page showed `name`'s, which held `password` and
    /// `key`, and links `email` with them, before the slow part emails it
    /// with the password and the key each when `with` says so.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn begin_kit_email(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        email: &str,
        password: Option<&str>,
        key: Option<&str>,
        (with_password, with_key): (bool, bool),
        now: u64,
    ) -> Result<Step, String> {
        let session = match self.operating_session(token, csrf, KIT_EMAIL, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Answered(refusal)),
        };
        let Some(user) = self
            .users
            .list()?
            .into_iter()
            .find(|user| user.name == name)
        else {
            return Ok(Step::Answered(Response::Invalid {
                message: format!("there is no user named {name}"),
            }));
        };
        let host = self.vpn_address.host.authority();
        let authenticator = match key {
            Some(key) => match Authenticator::of_key(name, &host, key) {
                Ok(authenticator) => Some(authenticator),
                Err(message) => return Ok(Step::Answered(Response::Invalid { message })),
            },
            None => None,
        };
        let password = password.map(str::to_owned);
        let kit = self
            .kit_server()?
            .kit(name, &user.groups, password, authenticator);
        let mail_to = self.kit_mail_to(name)?;
        let email = email.trim();
        let server = match (&mail_to, self.alerts.mail().cloned()) {
            (Some(_), Some(server)) => server,
            (None, _) | (Some(_), None) => {
                let off = "the kit is emailed only while the user portal is off, \
                           ONBOARDING_EMAIL_KIT is on and a mail server is set";
                return Ok(kit_refused(kit, mail_to, off.to_owned()));
            }
        };
        let problem = if with_password && kit.password.is_none() {
            Some("this kit has no password to include".to_owned())
        } else if with_key && kit.authenticator.is_none() {
            Some("this kit has no authenticator key to include".to_owned())
        } else {
            crate::alerts::check_address(email).err()
        };
        if let Some(message) = problem {
            return Ok(kit_refused(kit, mail_to, message));
        }
        let from = session.from.to_string();
        let linked = self.profiles.link_email(name, email)?;
        let with = match (with_password, with_key) {
            (true, true) => "with the password and the authenticator key",
            (true, false) => "with the password",
            (false, true) => "with the authenticator key",
            (false, false) => "without the password or a key",
        };
        self.audit.record(
            now,
            &session.admin,
            &from,
            KIT_EMAIL,
            Outcome::Allowed,
            &format!(
                "emailing the onboarding kit of {name} to {email}{}, {with}",
                linked_words(linked)
            ),
        )?;
        let (subject, text) = kit_email(&kit, &host, with_password, with_key);
        Ok(Step::Slow(Work {
            slow: Slow::Mail(Mail {
                send: self.onboarding.send,
                server,
                hello: self.onboarding.hello.clone(),
                user: name.to_owned(),
                address: email.to_owned(),
                subject,
                text,
                what: Sending::Kit {
                    kit: Box::new(kit),
                    with,
                },
            }),
            admin: session.admin,
            from,
            now,
        }))
    }

    /// What `read` makes of the Onboarding settings in force: each stored
    /// value, else the one the server runs with, else its default.
    fn onboarding_setting<T>(&self, read: fn(Get<'_>) -> Result<T, String>) -> Result<T, String> {
        let state = server_settings::read_state(&self.settings.state)?;
        let stored = server_settings::read_stored(&self.settings.stored)?;
        read(&|name| match &state {
            Some(state) if state.iter().any(|line| line.0 == name) => {
                effective(name, &stored, state).map(Some)
            }
            Some(_) | None => Ok(stored.get(name).cloned()),
        })
    }

    /// The user the setup link `token` is for and when it stops working,
    /// without using it.
    pub(super) fn portal_setup_link(&self, token: &str, now: u64) -> PortalResponse {
        match self.onboarding.links.find(token, now) {
            Some((user, link)) => PortalResponse::SetupLink {
                user: user.to_owned(),
                expires: link.expires,
            },
            None => PortalResponse::Denied,
        }
    }

    /// Uses the setup link `token`, once, for a session that may only set the
    /// user's password. A token that is no working link counts against the
    /// address as a failed sign-in, and every use and refusal is audited.
    pub(super) fn portal_setup_begin(
        &mut self,
        token: &str,
        from: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let address = from
            .parse::<IpAddr>()
            .map_err(|error| format!("'{from}' is not an IP address: {error}"))?
            .to_canonical();
        let from = address.to_string();
        if let Some(retry_after) = self.portal_limiter.blocked(address, now) {
            self.audit.record(
                now,
                NO_USER,
                &from,
                PORTAL_SETUP,
                Outcome::Denied,
                &format!("refused for {retry_after} more seconds after repeated failures"),
            )?;
            return Ok(PortalResponse::Locked { retry_after });
        }
        let Some((user, link)) = self.onboarding.links.take(token, now)? else {
            self.portal_limiter.failure(address, now);
            self.audit.record(
                now,
                NO_USER,
                &from,
                PORTAL_SETUP,
                Outcome::Denied,
                "a setup link that is unknown, used or expired",
            )?;
            return Ok(PortalResponse::Denied);
        };
        if !self.users.list()?.iter().any(|known| known.name == user) {
            self.audit.record(
                now,
                &user,
                &from,
                PORTAL_SETUP,
                Outcome::Denied,
                "a setup link for a user removed since it was sent",
            )?;
            return Ok(PortalResponse::Denied);
        }
        self.portal_limiter.success(address);
        let issued = self
            .portal_sessions
            .create(&user, PortalScope::Setup, address, now)?;
        self.audit.record(
            now,
            &user,
            &from,
            PORTAL_SETUP,
            Outcome::Allowed,
            &format!(
                "opened the setup link {} sent; the session may only set the password",
                link.by
            ),
        )?;
        Ok(PortalResponse::SignedIn {
            session: issued.token,
            csrf: issued.csrf,
            user,
            scope: PortalScope::Setup,
            expires: issued.expires,
        })
    }

    /// Sets the password of a setup session's user to `new`, then gives the
    /// session what follows it: setting up an authenticator key while the
    /// VPN asks for codes and the user has none, or else the full portal.
    pub(super) fn portal_setup_password(
        &mut self,
        token: &str,
        csrf: &str,
        new: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(session) = self.portal_checked(token, csrf, now) else {
            return Ok(PortalResponse::Denied);
        };
        if session.scope != PortalScope::Setup {
            return Ok(PortalResponse::Denied);
        }
        if let Err(message) = vpnusers::check_password(new, self.policy.min_password_length) {
            return Ok(PortalResponse::Invalid { message });
        }
        let groups = self
            .users
            .list()?
            .into_iter()
            .find(|user| user.name == session.user)
            .map(|user| user.groups);
        let Some(groups) = groups else {
            self.portal_sessions.end_user(&session.user, None);
            return Ok(PortalResponse::Denied);
        };
        self.users.set_password(&session.user, &groups, new)?;
        let (scope, detail) = match self.codes_and_key(&session.user)? {
            (true, false) => (
                PortalScope::EnrollKey,
                "password set through the setup link; the session may only set up a key, since \
                 the user has none",
            ),
            (false, _) | (true, true) => (
                PortalScope::Full,
                "password set through the setup link; the session has the full portal",
            ),
        };
        if !self.portal_sessions.rescope(token, scope) {
            return Err("the session ended while its password was being set".to_owned());
        }
        self.audit.record(
            now,
            &session.user,
            &session.from.to_string(),
            "portal.password",
            Outcome::Allowed,
            detail,
        )?;
        Ok(PortalResponse::Done)
    }
}
