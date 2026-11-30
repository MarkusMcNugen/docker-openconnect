//! The protocol between the web process and the helper, over helper.sock:
//! JSON messages, each preceded by its length as a 4-byte big-endian number.

use std::collections::BTreeMap;
use std::fmt;
#[cfg(any(unix, test))]
use std::io::{ErrorKind, Read, Write};

#[cfg(any(unix, test))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use zeroize::Zeroize;

use crate::alerts::{Security, Status as ChannelStatus, Topic};
use crate::audit::Record;
use crate::blocklist::{AutoBlock, Block};
use crate::clientcerts::{Cipher, Method, Revocation};
use crate::events::Logged;
use crate::failover::Kind;
use crate::history::Sample;
use crate::kit::{Authenticator, Facts, Kit};
use crate::location::{Device, Edition, Kind as AccountKind};
use crate::occtl::{Ban, BanPoints, Session as VpnSession, Status};
use crate::overrides::{Form as OverridesForm, Overrides, Owner, Section};
use crate::portal::PortalScope;
use crate::server_settings::Setting;
use crate::serverconf::BanPolicy;
use crate::sessions::Scope;
use crate::sites::{End, Rule};
use crate::store::Role;
use crate::vpnusers::VpnUser;

/// The largest message either side accepts, in bytes. A longer one is
/// refused from its length alone, before any of it is read.
pub const MAX_MESSAGE: u32 = 1 << 20;

/// What the web process requests from the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Its response is `Pong`.
    Ping,
    /// Checks a password; `from` is the address the browser connected from.
    Login {
        name: String,
        password: String,
        from: String,
    },
    /// Ends a session.
    Logout { session: String },
    /// Describes the admin of a session.
    Whoami { session: String },
    /// Replaces the session admin's password and ends their other sessions.
    ChangePassword {
        session: String,
        csrf: String,
        current: String,
        new: String,
    },
    /// Completes a sign-in whose password was accepted, with a TOTP code.
    SecondFactor { pending: String, code: String },
    /// Starts TOTP enrollment for the session's admin: a new secret to
    /// confirm with a code.
    TotpBegin { session: String, csrf: String },
    /// Confirms TOTP enrollment with a code from the new secret.
    TotpConfirm {
        session: String,
        csrf: String,
        code: String,
    },
    /// The TOTP secret issued to the session's admin and not yet confirmed,
    /// while it is still within its time. Changes nothing.
    TotpPending { session: String },
    /// Starts registering a passkey named `name` for the session's admin:
    /// the options for the browser's passkey prompt.
    PasskeyBegin {
        session: String,
        csrf: String,
        name: String,
    },
    /// Finishes the registration with the browser's response, as JSON.
    PasskeyFinish {
        session: String,
        csrf: String,
        credential: String,
    },
    /// Removes the session admin's passkey named `name`. Needs full access
    /// and a recent sign-in.
    RemovePasskey {
        session: String,
        csrf: String,
        name: String,
    },
    /// The second factors a sign-in whose password was accepted can be
    /// completed with. Changes nothing.
    SecondFactorOptions { pending: String },
    /// Turns the location checks on or off and sets how often, in hours,
    /// their databases are checked for a newer copy. Needs an owner; a value
    /// the environment sets cannot be changed.
    SetLocationChecks {
        session: String,
        csrf: String,
        on: bool,
        refresh_hours: String,
    },
    /// Starts completing a sign-in whose password was accepted with a
    /// passkey: the options for the browser's passkey prompt.
    PasskeySignInBegin { pending: String },
    /// Completes the sign-in with the browser's response, as JSON. A refused
    /// response ends the pending sign-in and counts toward the lockout.
    PasskeySignIn { pending: String, credential: String },
    /// The VPN server's state. Needs a session with full access.
    ServerStatus { session: String },
    /// The connected VPN sessions. Needs a session with full access.
    ListSessions { session: String },
    /// Ends a VPN session and invalidates its cookie, so the client must sign
    /// in again. Needs an owner or operator.
    EndSession {
        session: String,
        csrf: String,
        id: u64,
    },
    /// The VPN users in the password file. Needs a session with full access.
    ListVpnUsers { session: String },
    /// Makes the place of `from` usual for VPN user `user`, as where they
    /// are now, after the location checks refused a sign-in from it. Needs
    /// an owner or operator.
    AllowPlace {
        session: String,
        csrf: String,
        user: String,
        from: String,
    },
    /// Clears a refused VPN sign-in from the VPN users page, or every one
    /// when `number` is none; Live events and the audit log keep them.
    /// Needs an owner or operator.
    ClearRefusals {
        session: String,
        csrf: String,
        number: Option<u64>,
    },
    /// The kept events that name the VPN user `name`, newest first: their
    /// sessions, failed sign-ins and location check verdicts. Needs a
    /// session with full access.
    UserEvents { session: String, name: String },
    /// The devices the location checks recorded the VPN user `name` signing
    /// in from, latest first. Needs a session with full access.
    UserDevices { session: String, name: String },
    /// What the panel keeps about the VPN user `name`: their emails and
    /// their portal passkeys.
    UserProfile { session: String, name: String },
    /// Forgets the device `fingerprint` of the VPN user `name`, so their next
    /// sign-in from it counts as a device not used before. Needs an owner or
    /// operator.
    ForgetDevice {
        session: String,
        csrf: String,
        name: String,
        fingerprint: String,
    },
    /// Removes the VPN user `name`'s portal passkey named `passkey`, which
    /// then no longer signs them in to the user portal. Needs an owner or
    /// operator.
    RemovePortalPasskey {
        session: String,
        csrf: String,
        name: String,
        passkey: String,
    },
    /// Puts a VPN user or an admin on vacation through `until`, a date
    /// written YYYY-MM-DD, or ends their vacation with none: while it lasts,
    /// the location checks alert on an implausible sign-in but never refuse
    /// it. An admin sets their own; an owner or operator sets anyone's.
    SetVacation {
        session: String,
        csrf: String,
        kind: AccountKind,
        name: String,
        until: Option<String>,
    },
    /// The dashboard's samples of the VPN server taken after `since` (Unix
    /// seconds), or all of them. Needs a session with full access.
    History { session: String, since: Option<u64> },
    /// Changes a VPN user. Needs an owner or operator.
    ChangeVpnUser {
        session: String,
        csrf: String,
        change: UserChange,
    },
    /// Emails a VPN user a one-time link to the user portal, where they set
    /// their own password: a user added now when `groups` is some, the
    /// comma-separated list typed in the form, or else an existing user,
    /// whose password stops working at once. `email` is the address it goes
    /// to. Needs an owner or operator.
    EmailSetupLink {
        session: String,
        csrf: String,
        name: String,
        groups: Option<String>,
        email: String,
    },
    /// Emails the VPN user `name` their onboarding kit at `email`, while the
    /// user portal is off and ONBOARDING_EMAIL_KIT is on: the kit the page
    /// showed, which held `password` and `key`, with the password when
    /// `with_password` and the key when `with_key`. Needs an owner or
    /// operator.
    EmailKit {
        session: String,
        csrf: String,
        name: String,
        email: String,
        password: Option<String>,
        key: Option<String>,
        with_password: bool,
        with_key: bool,
    },
    /// The banned addresses, the addresses with ban points, and how ocserv
    /// bans. Needs a session with full access.
    ListBans { session: String },
    /// A page of the audit log, newest first, from the lines before line
    /// `before`, or from the newest. Needs an owner with full access.
    ListAudit {
        session: String,
        before: Option<usize>,
    },
    /// The session admin's own account. Needs full access.
    Account { session: String },
    /// Ends every session of the session's admin but this one. Needs full
    /// access.
    EndOtherSessions { session: String, csrf: String },
    /// The certificates the server and the panel use. Needs a session with
    /// full access.
    Certificates { session: String },
    /// The VPN users' client certificates the panel issued, and how long a
    /// new one is valid. Needs a session with full access.
    ClientCertificates { session: String },
    /// Issues a client certificate for a VPN user. Needs an owner or
    /// operator.
    IssueClientCertificate {
        session: String,
        csrf: String,
        user: String,
        how: IssueHow,
    },
    /// Issues a new certificate for the user of the certificate `serial`,
    /// the way that one was issued, naming the user's groups now. Needs an
    /// owner or operator.
    RenewClientCertificate {
        session: String,
        csrf: String,
        serial: String,
    },
    /// Revokes the certificate `serial` and ends its user's VPN sessions.
    /// Needs an owner or operator.
    RevokeClientCertificate {
        session: String,
        csrf: String,
        serial: String,
    },
    /// The server settings the Settings page offers. Needs an owner with
    /// full access.
    ServerSettings { session: String },
    /// Stores the values typed on the Settings page, each a setting and the
    /// text of its field, and applies what a reload can. Needs an owner
    /// with full access.
    SetServerSettings {
        session: String,
        csrf: String,
        values: Vec<(String, String)>,
    },
    /// Offers the group at sign-in, under `label` when it is not empty, or
    /// stops offering it, as a change to SIGN_IN_GROUPS the way the
    /// Settings page makes one. Needs an owner with full access.
    SetSignInGroup {
        session: String,
        csrf: String,
        group: String,
        offered: bool,
        label: String,
    },
    /// The admin accounts. Needs an owner with full access.
    ListAdmins { session: String },
    /// Changes an admin account other than the session's own. Needs an
    /// owner with full access.
    ChangeAdmin {
        session: String,
        csrf: String,
        change: AdminChange,
    },
    /// Lifts the ban on an address and clears its points. Needs an owner or
    /// operator.
    Unban {
        session: String,
        csrf: String,
        address: String,
    },
    /// Blocks an address or network at the firewall on every port, for
    /// `hours` or until lifted. Needs an owner or operator.
    Block {
        session: String,
        csrf: String,
        network: String,
        hours: Option<u64>,
        /// The refused VPN sign-in the block deals with, which it clears
        /// from the VPN users page once the block is in force.
        refusal: Option<u64>,
    },
    /// Lifts the block of a network. Needs an owner or operator.
    Unblock {
        session: String,
        csrf: String,
        network: String,
    },
    /// Makes the block of a network stay until it is lifted. Needs an owner
    /// or operator.
    KeepBlock {
        session: String,
        csrf: String,
        network: String,
    },
    /// Stores the country rules from the Bans page and loads them into the
    /// firewall: `rule` off, block or allow, and the listed countries'
    /// codes, each none where the environment sets it. Needs an owner with
    /// full access.
    SetCountries {
        session: String,
        csrf: String,
        rule: Option<String>,
        countries: Option<Vec<String>>,
    },
    /// Downloads MaxMind GeoLite2 with an account ID and license key, and
    /// keeps the key once MaxMind accepts it. Needs an owner with full
    /// access.
    SetMaxmindKey {
        session: String,
        csrf: String,
        account: String,
        license: String,
    },
    /// Removes the MaxMind key the panel keeps and its GeoLite2 copy, so the
    /// country rules read DB-IP Lite again. Needs an owner with full access.
    RemoveMaxmindKey { session: String, csrf: String },
    /// What the Alerts page shows the session's admin: the topics they
    /// chose, their channels and how each did last, and the mail server.
    /// Needs full access.
    Alerts { session: String },
    /// Replaces the topics that alert the session's admin. Needs full
    /// access.
    SetAlertTopics {
        session: String,
        csrf: String,
        topics: Vec<Topic>,
    },
    /// Adds a channel for the session's admin. Needs full access.
    AddAlertChannel {
        session: String,
        csrf: String,
        channel: ChannelEntry,
    },
    /// Removes the session's admin's channel `id`. Needs full access.
    RemoveAlertChannel {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Sends a test message to the session's admin's channel `id`. Needs
    /// full access.
    TestAlertChannel {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Saves the mail server email alerts go through. Needs an owner with
    /// full access, while the environment sets no mail server.
    SetMailServer {
        session: String,
        csrf: String,
        server: MailEntry,
    },
    /// Removes the mail server the panel saved. Needs an owner with full
    /// access.
    RemoveMailServer { session: String, csrf: String },
    /// The live events numbered after `after`, or all that are kept, oldest
    /// first. Needs a session with full access.
    ListEvents { session: String, after: Option<u64> },
    /// The groups the password file names or that have a settings file,
    /// with their members and settings. Needs a session with full access.
    ListGroups { session: String },
    /// A user's or group's own settings and those it inherits. Needs a
    /// session with full access.
    GetOverrides {
        session: String,
        owner: Owner,
        name: String,
    },
    /// Replaces a user's or group's settings, or removes its settings file
    /// when `form` is none. With `section`, the form is that tab's alone: its
    /// fields replace the saved ones and every other setting is kept. Needs
    /// an owner or operator.
    SetOverrides {
        session: String,
        csrf: String,
        owner: Owner,
        name: String,
        form: Option<OverridesForm>,
        #[serde(default)]
        section: Option<Section>,
    },
    /// A user's or group's data allowance and last day, and for a user the
    /// ones that apply to them and where each comes from. Needs a session
    /// with full access.
    GetLimit {
        session: String,
        owner: Owner,
        name: String,
    },
    /// Sets a user's or group's data allowance and last day; an empty field
    /// clears it. Needs an owner or operator.
    SetLimit {
        session: String,
        csrf: String,
        owner: Owner,
        name: String,
        form: LimitForm,
    },
    /// The site-to-site rules, the users and groups that publish networks,
    /// and what the Sites page notes about them. Needs a session with full
    /// access.
    SiteRules { session: String },
    /// Adds a site-to-site rule that lets `from` open connections to `to`.
    /// Needs an owner or operator.
    AddSiteRule {
        session: String,
        csrf: String,
        from: End,
        to: End,
    },
    /// Removes the site-to-site rule `id`. Needs an owner or operator.
    RemoveSiteRule {
        session: String,
        csrf: String,
        id: u64,
    },
    /// Lets the networks `user` publishes reach beyond the VPN, or keeps
    /// them inside it. Needs an owner or operator.
    SetSiteEgress {
        session: String,
        csrf: String,
        user: String,
        on: bool,
    },
    /// The Failover page's contents. Needs an owner.
    Failover { session: String },
    /// Makes a join token for a new member of kind `kind`, founding a
    /// cluster with this server first when it is in none. Needs an owner.
    MakeJoinToken {
        session: String,
        csrf: String,
        kind: Kind,
    },
    /// Cancels the join token whose digest is `digest`. Needs an owner.
    CancelJoinToken {
        session: String,
        csrf: String,
        digest: String,
    },
    /// Promotes this server, a replica, to primary. Needs an owner.
    Promote { session: String, csrf: String },
    /// Removes the member `name` from the cluster. Needs an owner.
    RemoveMember {
        session: String,
        csrf: String,
        name: String,
    },
    /// The metrics in Prometheus's text format, for a scraper on the panel's
    /// port that presented `token` as its bearer token, empty when it
    /// presented none.
    Metrics { token: String },
    /// The metrics in Prometheus's text format, for a scraper on the plain
    /// metrics port, whose listener admits METRICS_NETWORKS alone.
    MetricsPlain,
    /// The metrics tokens the Settings page's Metrics tab lists. Needs an
    /// owner.
    MetricsTokens { session: String },
    /// Makes a metrics token named `name`. Needs an owner.
    AddMetricsToken {
        session: String,
        csrf: String,
        name: String,
    },
    /// Revokes the metrics token `id`. Needs an owner.
    RemoveMetricsToken {
        session: String,
        csrf: String,
        id: u64,
    },
    /// What the Settings page's Backups tab shows. Needs an owner.
    Backups { session: String },
    /// Makes a backup of CONFIG_DIR to download: encrypted with
    /// `passphrase`, or plain when there is none, and with the location
    /// databases when `location_databases`. Needs an owner.
    MakeBackup {
        session: String,
        csrf: String,
        passphrase: Option<String>,
        location_databases: bool,
    },
    /// The piece of the made backup `id` that starts at `offset`.
    ReadBackup {
        session: String,
        id: String,
        offset: u64,
    },
    /// Drops the made backup `id` before all of it was read.
    DropBackup { session: String, id: String },
    /// Starts receiving a backup to restore. Needs an owner.
    BeginRestore { session: String, csrf: String },
    /// The next piece, in base64, of the backup the restore `id` receives.
    RestorePart {
        session: String,
        id: String,
        bytes: String,
    },
    /// Checks the backup the restore `id` received, whole, opening it with
    /// `passphrase` when it is encrypted, and stages it for the next start.
    /// Needs an owner.
    CheckRestore {
        session: String,
        csrf: String,
        id: String,
        passphrase: Option<String>,
        remove_missing: bool,
        keep_replaced: bool,
    },
    /// Drops the restore waiting for the next start. Needs an owner.
    CancelRestore { session: String, csrf: String },
    /// A request of the VPN user portal, whose response is `Response::Portal`.
    Portal { request: PortalRequest },
}

impl Request {
    /// Whether the request changes what every server of a cluster shares.
    /// Only a primary that accepts changes may do that. Signing in, ending
    /// sessions on this server and reading are not changes, and a replica
    /// handles them, as it does a promotion, the one change a replica accepts.
    pub fn changes(&self) -> bool {
        match self {
            Request::ChangePassword { .. }
            | Request::TotpBegin { .. }
            | Request::TotpConfirm { .. }
            | Request::PasskeyBegin { .. }
            | Request::PasskeyFinish { .. }
            | Request::RemovePasskey { .. }
            | Request::SetLocationChecks { .. }
            | Request::AllowPlace { .. }
            | Request::ClearRefusals { .. }
            | Request::ForgetDevice { .. }
            | Request::RemovePortalPasskey { .. }
            | Request::SetVacation { .. }
            | Request::ChangeVpnUser { .. }
            | Request::EmailSetupLink { .. }
            | Request::EmailKit { .. }
            | Request::IssueClientCertificate { .. }
            | Request::RenewClientCertificate { .. }
            | Request::RevokeClientCertificate { .. }
            | Request::SetServerSettings { .. }
            | Request::SetSignInGroup { .. }
            | Request::ChangeAdmin { .. }
            | Request::Block { .. }
            | Request::Unblock { .. }
            | Request::KeepBlock { .. }
            | Request::SetCountries { .. }
            | Request::SetMaxmindKey { .. }
            | Request::RemoveMaxmindKey { .. }
            | Request::SetAlertTopics { .. }
            | Request::AddAlertChannel { .. }
            | Request::RemoveAlertChannel { .. }
            | Request::SetMailServer { .. }
            | Request::RemoveMailServer { .. }
            | Request::SetOverrides { .. }
            | Request::SetLimit { .. }
            | Request::AddSiteRule { .. }
            | Request::RemoveSiteRule { .. }
            | Request::SetSiteEgress { .. }
            | Request::MakeJoinToken { .. }
            | Request::CancelJoinToken { .. }
            | Request::RemoveMember { .. }
            | Request::AddMetricsToken { .. }
            | Request::RemoveMetricsToken { .. }
            | Request::BeginRestore { .. }
            | Request::RestorePart { .. }
            | Request::CheckRestore { .. }
            | Request::CancelRestore { .. } => true,
            Request::Ping
            | Request::Login { .. }
            | Request::Logout { .. }
            | Request::Whoami { .. }
            | Request::SecondFactor { .. }
            | Request::TotpPending { .. }
            | Request::SecondFactorOptions { .. }
            | Request::PasskeySignInBegin { .. }
            | Request::PasskeySignIn { .. }
            | Request::ServerStatus { .. }
            | Request::ListSessions { .. }
            | Request::EndSession { .. }
            | Request::ListVpnUsers { .. }
            | Request::History { .. }
            | Request::ListBans { .. }
            | Request::ListAudit { .. }
            | Request::Account { .. }
            | Request::EndOtherSessions { .. }
            | Request::Certificates { .. }
            | Request::ClientCertificates { .. }
            | Request::ServerSettings { .. }
            | Request::ListAdmins { .. }
            | Request::Unban { .. }
            | Request::Alerts { .. }
            | Request::TestAlertChannel { .. }
            | Request::ListEvents { .. }
            | Request::UserEvents { .. }
            | Request::UserDevices { .. }
            | Request::UserProfile { .. }
            | Request::ListGroups { .. }
            | Request::GetOverrides { .. }
            | Request::GetLimit { .. }
            | Request::SiteRules { .. }
            | Request::Failover { .. }
            | Request::Promote { .. }
            | Request::Metrics { .. }
            | Request::MetricsPlain
            | Request::MetricsTokens { .. }
            | Request::Backups { .. }
            | Request::MakeBackup { .. }
            | Request::ReadBackup { .. }
            | Request::DropBackup { .. } => false,
            Request::Portal { request } => request.changes(),
        }
    }
}

/// What the web process requests from the helper for the VPN user portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalRequest {
    /// Signs a VPN user in with their VPN password, and their code when the
    /// VPN asks for one; `from` is the address the browser connected from.
    Login {
        name: String,
        password: String,
        code: Option<String>,
        from: String,
    },
    /// Completes a sign-in whose password was right with the code, while
    /// the VPN asks for codes.
    Code { pending: String, code: String },
    /// Describes the VPN user of a portal session.
    Whoami { session: String },
    /// Issues the session's user a new authenticator key to confirm with a
    /// code, while the VPN asks for codes. A user who has a key replaces it
    /// only with `old_code`, a code from it.
    KeyBegin {
        session: String,
        csrf: String,
        old_code: Option<String>,
    },
    /// The session's user's account: their VPN sessions, their key, and
    /// whether they signed in recently enough to change the password.
    Account { session: String },
    /// Replaces the session's user's password, which must be `current`, and
    /// ends their other sessions: every VPN session but the one the
    /// browser signed in through, and every other portal session.
    ChangePassword {
        session: String,
        csrf: String,
        current: String,
        new: String,
    },
    /// Ends one of the session's user's own VPN sessions.
    EndSession {
        session: String,
        csrf: String,
        id: u64,
    },
    /// Saves the issued key when `code` matches it, and gives an
    /// enrollment-only session the full portal.
    KeyConfirm {
        session: String,
        csrf: String,
        code: String,
    },
    /// What the portal's home page shows the session's user: how to reach
    /// the server and set up a client, as the onboarding kit gives it
    /// without a password or a key.
    Home { session: String },
    /// Ends a portal session.
    Logout { session: String },
    /// The user the setup link `token` is for and when it stops working,
    /// without using it, for the page that asks to continue.
    SetupLink { token: String },
    /// Uses the setup link `token`, once: opens a session that may only set
    /// the user's password; `from` is the address the browser connected
    /// from.
    SetupBegin { token: String, from: String },
    /// Sets the password of a setup session's user to `new`, then gives the
    /// session what follows it: setting up an authenticator key while the
    /// VPN asks for codes and the user has none, or else the full portal.
    SetupPassword {
        session: String,
        csrf: String,
        new: String,
    },
    /// Starts signing the VPN user named `name` in with a passkey: the same
    /// prompt for every name, one that lists no passkeys; `from` is the
    /// address the browser connected from.
    PasskeyBegin { name: String, from: String },
    /// Completes the passkey sign-in `pending` with the browser's response to
    /// its prompt, as JSON.
    PasskeySignIn { pending: String, credential: String },
    /// Starts adding a passkey named `name` for the session's user: the
    /// options for the browser's passkey prompt.
    PasskeyAddBegin {
        session: String,
        csrf: String,
        name: String,
    },
    /// Adds the passkey the browser registered for the session's user, from
    /// its response as JSON.
    PasskeyAdd {
        session: String,
        csrf: String,
        credential: String,
    },
    /// Removes the session's user's passkey named `name`.
    PasskeyRemove {
        session: String,
        csrf: String,
        name: String,
    },
}

impl PortalRequest {
    /// Whether the request changes what every server of a cluster shares,
    /// as [`Request::changes`] tells. A passkey sign-in is no change, as an
    /// admin's is not: a replica forwards the passkey's use.
    pub fn changes(&self) -> bool {
        match self {
            PortalRequest::KeyBegin { .. }
            | PortalRequest::ChangePassword { .. }
            | PortalRequest::KeyConfirm { .. }
            | PortalRequest::SetupBegin { .. }
            | PortalRequest::SetupPassword { .. }
            | PortalRequest::PasskeyAddBegin { .. }
            | PortalRequest::PasskeyAdd { .. }
            | PortalRequest::PasskeyRemove { .. } => true,
            PortalRequest::Login { .. }
            | PortalRequest::Code { .. }
            | PortalRequest::Whoami { .. }
            | PortalRequest::Account { .. }
            | PortalRequest::EndSession { .. }
            | PortalRequest::Home { .. }
            | PortalRequest::Logout { .. }
            | PortalRequest::SetupLink { .. }
            | PortalRequest::PasskeyBegin { .. }
            | PortalRequest::PasskeySignIn { .. } => false,
        }
    }
}

/// The helper's response to the portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalResponse {
    SignedIn {
        session: String,
        csrf: String,
        user: String,
        scope: PortalScope,
        expires: u64,
    },
    /// The password was right and the VPN asks for a code, which completes
    /// the sign-in through `PortalRequest::Code` with `pending`.
    CodeRequired {
        pending: String,
    },
    User {
        user: String,
        scope: PortalScope,
        csrf: String,
        expires: u64,
    },
    Home {
        user: String,
        scope: PortalScope,
        csrf: String,
        /// How to connect; none for a session that may only set up a key.
        kit: Option<Box<Kit>>,
        /// Whether the VPN asks for codes and the user has no key, so the
        /// page offers to set one up.
        needs_key: bool,
        /// The user's data allowances and last day; none when neither
        /// applies.
        usage: Option<Box<UsageView>>,
    },
    /// A new authenticator key waiting for its first code; `wrong` when the
    /// code given for it did not match.
    Key {
        authenticator: Authenticator,
        wrong: bool,
    },
    Account {
        user: String,
        csrf: String,
        /// Whether the VPN asks for codes, and whether the user has a key.
        codes: bool,
        has_key: bool,
        /// Whether the sign-in is recent enough to change the password.
        recent: bool,
        /// The user's VPN sessions.
        sessions: Vec<VpnSession>,
        /// The VPN session the browser signed in through, if it did.
        this_session: Option<u64>,
        /// The user's portal passkeys, in the order they were added.
        passkeys: Vec<PasskeyView>,
        /// Why the portal cannot offer passkeys, in its words, when it
        /// cannot.
        passkeys_unavailable: Option<String>,
    },
    /// The setup link names `user`, and works until `expires`.
    SetupLink {
        user: String,
        expires: u64,
    },
    /// The options for the browser's passkey prompt, as JSON, and for a
    /// sign-in the token its response comes back with.
    PasskeyOptions {
        options: String,
        pending: Option<String>,
    },
    Done,
    /// Refused: a wrong password or code, an unknown or locked user, a
    /// session that ended. The page says no more than that.
    Denied,
    Locked {
        retry_after: u64,
    },
    Invalid {
        message: String,
    },
    Error {
        message: String,
    },
}

/// A VPN sign-in that ocserv's session script sends the helper to check, on
/// the location socket, which root alone reaches and which takes nothing
/// else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnSignIn {
    pub user: String,
    /// The address the client connects from.
    pub from: String,
    /// The session's ID as occtl lists it, which the check leaves out of the
    /// user's open sessions.
    pub session: Option<u64>,
    /// What the client reports about its device, as ocserv passes it.
    pub device: Device,
}

impl VpnSignIn {
    /// The sign-in ocserv's session script reports, from the variables
    /// ocserv sets for it: USERNAME, IP_REAL and ID, and for the device
    /// REMOTE_HOSTNAME, DEVICE_TYPE, DEVICE_PLATFORM and USER_AGENT.
    #[cfg(any(unix, test))]
    pub fn from_script(get: impl Fn(&str) -> Option<String>) -> Result<VpnSignIn, String> {
        let text = |name: &str| get(name).filter(|value| !value.is_empty());
        let user = text("USERNAME").ok_or_else(|| "USERNAME is not set".to_owned())?;
        let from = text("IP_REAL").ok_or_else(|| "IP_REAL is not set".to_owned())?;
        let session = match text("ID") {
            Some(id) => Some(
                id.parse()
                    .map_err(|error| format!("ID is not a whole number: '{id}': {error}"))?,
            ),
            None => None,
        };
        Ok(VpnSignIn {
            user,
            from,
            session,
            device: Device::from_script(text),
        })
    }
}

/// What the location check of a VPN sign-in found. Every verdict but
/// `Allow` is on the Live events page and in the alerts already.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocationVerdict {
    /// Let in: the checks are off or have no databases yet, or the sign-in
    /// fits.
    Allow,
    /// Let in, and unusual.
    Flag { score: u32, reasons: Vec<String> },
    /// Refused.
    Refuse { score: u32, reasons: Vec<String> },
    /// Let in without a check, which could not run.
    Unchecked { problem: String },
}

/// A group as the Groups page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    /// The users whose password file lines name the group.
    pub members: Vec<String>,
    /// The group's own settings; none when it has no settings file.
    pub settings: Option<Overrides>,
}

/// The groups offered at sign-in, as the Groups page shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInOffer {
    /// Each group offered, in order, with the name the sign-in form shows
    /// when one is set.
    pub groups: Vec<(String, Option<String>)>,
    /// Whether `groups` is what the server offers; not when an OCSERV_CONF_*
    /// variable or a file of the operator's sets the offer instead.
    pub known: bool,
    /// What keeps the panel from changing the offer, if anything.
    pub locked: Option<String>,
}

/// A change to a VPN user. A password left out is generated. A change that
/// sets a password or an authenticator key returns the user's onboarding
/// kit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum UserChange {
    /// Adds a user; `groups` is the comma-separated list typed in the form.
    /// When the VPN asks for codes, the user also gets an authenticator key.
    Add {
        name: String,
        groups: String,
        password: Option<String>,
    },
    SetPassword {
        name: String,
        password: Option<String>,
    },
    /// Sets the user's groups to `groups`, the comma-separated list typed in
    /// the form, keeping their password; ocserv uses them from the user's
    /// next connection.
    SetGroups {
        name: String,
        groups: String,
    },
    /// Gives the user a new authenticator key in place of the one they had.
    ResetOtp {
        name: String,
    },
    /// Locks a user and ends their sessions.
    Lock {
        name: String,
    },
    Unlock {
        name: String,
    },
    /// Removes a user and ends their sessions.
    Remove {
        name: String,
    },
    /// Zeroes the data the panel counted for a user, so each of their
    /// allowances starts over and an allowance that refused them no longer
    /// does.
    ResetUsage {
        name: String,
    },
    /// Gives the user the email their onboarding goes to, or none when
    /// `email` is empty.
    SetEmail {
        name: String,
        email: String,
    },
    /// Takes `email` off the user's other emails.
    RemoveOtherEmail {
        name: String,
        email: String,
    },
}

impl UserChange {
    pub fn name(&self) -> &str {
        match self {
            UserChange::Add { name, .. }
            | UserChange::SetPassword { name, .. }
            | UserChange::SetGroups { name, .. }
            | UserChange::ResetOtp { name }
            | UserChange::Lock { name }
            | UserChange::Unlock { name }
            | UserChange::Remove { name }
            | UserChange::ResetUsage { name }
            | UserChange::SetEmail { name, .. }
            | UserChange::RemoveOtherEmail { name, .. } => name,
        }
    }

    /// What the audit log calls the change.
    pub fn action(&self) -> &'static str {
        match self {
            UserChange::Add { .. } => "vpn.user.add",
            UserChange::SetPassword { .. } => "vpn.user.password",
            UserChange::SetGroups { .. } => "vpn.user.groups",
            UserChange::ResetOtp { .. } => "vpn.user.otp",
            UserChange::Lock { .. } => "vpn.user.lock",
            UserChange::Unlock { .. } => "vpn.user.unlock",
            UserChange::Remove { .. } => "vpn.user.remove",
            UserChange::ResetUsage { .. } => "vpn.user.quota.reset",
            UserChange::SetEmail { .. } | UserChange::RemoveOtherEmail { .. } => "vpn.user.email",
        }
    }

    /// Wipes the password the change contains, if any.
    pub fn wipe(&mut self) {
        match self {
            UserChange::Add { password, .. } | UserChange::SetPassword { password, .. } => {
                if let Some(password) = password {
                    password.zeroize();
                }
            }
            UserChange::SetGroups { .. }
            | UserChange::ResetOtp { .. }
            | UserChange::Lock { .. }
            | UserChange::Unlock { .. }
            | UserChange::Remove { .. }
            | UserChange::ResetUsage { .. }
            | UserChange::SetEmail { .. }
            | UserChange::RemoveOtherEmail { .. } => {}
        }
    }
}

/// A change an owner makes to an admin account. A change that gives the
/// admin a one-time password returns it, to be handed over once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminChange {
    /// Adds an admin with a one-time password, open to set up a second
    /// factor from anywhere once.
    Add {
        name: String,
        role: Role,
    },
    SetRole {
        name: String,
        role: Role,
    },
    /// Gives the admin a one-time password and ends their sessions.
    ResetPassword {
        name: String,
    },
    /// Removes the admin's authenticator app, opens its setup from anywhere
    /// once, and ends their sessions.
    ResetSecondFactor {
        name: String,
    },
    /// Lifts a lockout after wrong passwords.
    Unlock {
        name: String,
    },
    /// Removes the admin and ends their sessions.
    Remove {
        name: String,
    },
}

impl AdminChange {
    pub fn name(&self) -> &str {
        match self {
            AdminChange::Add { name, .. }
            | AdminChange::SetRole { name, .. }
            | AdminChange::ResetPassword { name }
            | AdminChange::ResetSecondFactor { name }
            | AdminChange::Unlock { name }
            | AdminChange::Remove { name } => name,
        }
    }

    /// What the audit log calls the change.
    pub fn action(&self) -> &'static str {
        match self {
            AdminChange::Add { .. } => "admin.add",
            AdminChange::SetRole { .. } => "admin.role",
            AdminChange::ResetPassword { .. } => "admin.password.reset",
            AdminChange::ResetSecondFactor { .. } => "admin.totp.reset",
            AdminChange::Unlock { .. } => "admin.unlock",
            AdminChange::Remove { .. } => "admin.remove",
        }
    }
}

/// A certificate the server or the panel uses, as the Certificates page
/// shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateEntry {
    /// What uses it, in words.
    pub role: String,
    pub path: String,
    pub facts: Option<Facts>,
    /// Why its facts could not be read.
    pub problem: Option<String>,
}

/// When the values a save on the Settings page stored take effect, which
/// the page's notice tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsEffect {
    /// ocserv reloaded, so new connections take them.
    Reloaded,
    /// At least one waits for the next container start.
    NextStart,
    /// They are in force already: the panel alone reads them, or ocserv's
    /// configuration came out the same.
    AtOnce,
    /// Every value was already stored, so nothing was saved.
    Unchanged,
}

/// How a client certificate's key comes to be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IssueHow {
    /// The helper makes the key and issues it once in a key file.
    KeyFile { cipher: Cipher },
    /// The user made the key, which the PEM signing request contains.
    Request { pem: String },
}

/// A client certificate as the Certificates page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificate {
    pub serial: String,
    pub user: String,
    pub groups: Vec<String>,
    pub method: Method,
    pub by: String,
    pub issued: u64,
    pub not_after: u64,
    pub revoked: Option<Revocation>,
}

/// A certificate just issued, on its way to the page that offers it
/// once: the certificate, and the key file with its passphrase when the
/// helper made the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedCertificate {
    pub user: String,
    pub serial: String,
    pub not_after: u64,
    /// The URL a client opens and the server key's pin, for the
    /// instructions that come with the certificate.
    pub url: String,
    pub pin: String,
    /// The certificate in PEM.
    pub certificate: String,
    pub key_file: Option<KeyFileDownload>,
}

/// A PKCS#12 key file, in base64, and the passphrase that opens it. Its
/// `Debug` leaves both out, and both are wiped when it is dropped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFileDownload {
    pub cipher: Cipher,
    pub p12_base64: String,
    pub passphrase: String,
}

impl fmt::Debug for KeyFileDownload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "KeyFileDownload({:?}, ..)", self.cipher)
    }
}

impl Drop for KeyFileDownload {
    fn drop(&mut self) {
        self.p12_base64.zeroize();
        self.passphrase.zeroize();
    }
}

/// A one-time password on its way to the page that shows it once. Its
/// `Debug` leaves the password out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OneTimePassword(pub String);

impl fmt::Debug for OneTimePassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OneTimePassword(..)")
    }
}

/// A new metrics token on its way to the tab that shows it once. Its
/// `Debug` leaves the token out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ShownToken(pub String);

impl fmt::Debug for ShownToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShownToken(..)")
    }
}

/// A metrics token as the Metrics tab lists it, without the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsToken {
    pub id: u64,
    pub name: String,
    /// The owner who made it, and when, in Unix seconds.
    pub by: String,
    pub created: u64,
    /// When a scraper last presented it since the helper started.
    pub last_used: Option<u64>,
}

/// What the Backups tab shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupsView {
    /// The restore waiting for the next start, if one does.
    pub waiting: Option<WaitingRestore>,
    /// The secrets a backup of this server contains, by what they are.
    pub secrets: Vec<String>,
    /// The shortest passphrase a backup takes, in characters.
    pub min_passphrase: u64,
}

/// A checked restore waiting for the next start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitingRestore {
    /// When the backup was made, in Unix seconds, in which container and by
    /// which version of the image.
    pub made: u64,
    pub instance: String,
    pub image: String,
    /// Whether it contains the location databases.
    pub location_databases: bool,
    /// Who staged it, and when.
    pub by: String,
    pub staged: u64,
    /// What the owner chose for it.
    pub remove_missing: bool,
    pub keep_replaced: bool,
    /// The files and links it contains.
    pub files: u64,
}

/// A channel as an admin enters it on the Alerts page, before the helper
/// checks it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelEntry {
    /// An ntfy topic; an empty server is ntfy.sh and an empty token none.
    Ntfy {
        server: String,
        topic: String,
        token: String,
    },
    Telegram {
        token: String,
        chat: String,
    },
    Webhook {
        url: String,
    },
    Email {
        address: String,
    },
}

impl ChannelEntry {
    /// Wipes the secrets the entry contains.
    pub fn wipe(&mut self) {
        match self {
            ChannelEntry::Ntfy { topic, token, .. } => {
                topic.zeroize();
                token.zeroize();
            }
            ChannelEntry::Telegram { token, .. } => token.zeroize(),
            ChannelEntry::Webhook { url } => url.zeroize(),
            ChannelEntry::Email { .. } => {}
        }
    }
}

/// The mail server as an owner enters it on the Alerts page: the port as
/// typed, empty for the security's usual one, and the password, empty to
/// keep the one saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailEntry {
    pub host: String,
    pub port: String,
    pub security: String,
    pub user: String,
    pub password: String,
    pub from: String,
}

impl MailEntry {
    pub fn wipe(&mut self) {
        self.password.zeroize();
    }
}

/// An admin account as the Admins page lists it, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSummary {
    pub name: String,
    pub role: Role,
    /// Whether the admin has an authenticator app, a passkey or both.
    pub second_factor: bool,
    pub authenticator_app: bool,
    pub passkeys: usize,
    /// Whether the admin still has a one-time password to replace.
    pub must_change_password: bool,
    /// Unix time until which sign-in is refused, while it lasts.
    pub locked_until: Option<u64>,
    pub created: u64,
    pub last_login: Option<u64>,
    /// Unix time the admin's vacation ends, while it lasts.
    pub vacation_until: Option<u64>,
}

/// A passkey as an Account page or a VPN user's settings page lists it,
/// without its credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyView {
    pub name: String,
    pub created: u64,
    pub last_used: Option<u64>,
}

/// The helper's response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Pong {
        version: String,
    },
    SignedIn {
        session: String,
        csrf: String,
        admin: String,
        role: Role,
        scope: Scope,
        must_change_password: bool,
        expires: u64,
    },
    /// The password was right and a second factor is due.
    SecondFactorRequired {
        pending: String,
    },
    /// The password was right, but outside the LAN a second factor is
    /// required and this account has none.
    SecondFactorNotEnrolled,
    /// The password was right, but the account's only second factor is
    /// passkeys, which cannot be used at the panel's address, for `reason`.
    SecondFactorUnavailable {
        reason: String,
    },
    /// The password was right, but the location checks refused the sign-in:
    /// it does not fit where the account usually signs in from.
    LocationRefused,
    /// The second factors a sign-in whose password was accepted can be
    /// completed with.
    SecondFactorOptions {
        code: bool,
        passkey: bool,
    },
    /// The options for the browser's passkey prompt, as JSON.
    PasskeyOptions {
        options: String,
    },
    /// Refused: a wrong password, an unknown admin, a session that ended.
    Denied,
    /// Refused for `retry_after` seconds.
    Locked {
        retry_after: u64,
    },
    Admin {
        name: String,
        role: Role,
        scope: Scope,
        /// The session's CSRF token, for the forms on the page being built.
        csrf: String,
        must_change_password: bool,
        expires: u64,
        /// Whether passkeys can be registered and used at the panel's
        /// address.
        passkeys: bool,
        /// Why this server takes no changes now, which every page says, as
        /// on a replica; none when it takes them.
        read_only: Option<String>,
    },
    Done,
    /// A new TOTP secret and the URI an authenticator reads from a QR code.
    TotpSecret {
        secret: String,
        uri: String,
    },
    /// No TOTP secret is waiting for confirmation.
    NoTotpPending,
    Server {
        server: Status,
    },
    Sessions {
        sessions: Vec<VpnSession>,
        /// The countries of the addresses the sessions come from, or why
        /// there is no country database to find them in.
        places: Result<Located, String>,
    },
    VpnUsers {
        users: Vec<VpnUser>,
        /// Whether the VPN asks every user for a code after the password,
        /// so that a user without an authenticator key cannot sign in.
        codes: bool,
        /// Whether a RADIUS server checks the VPN users' passwords, so the
        /// passwords and keys the password file stores are not used.
        radius: bool,
        /// The VPN sign-ins the location checks refused in the events kept,
        /// newest first, and the countries of their addresses.
        refused: Vec<RefusedSignIn>,
        places: Result<Located, String>,
        /// Whether the location checks are on, and the users on vacation,
        /// with when each vacation ends.
        locations_on: bool,
        vacations: Vec<(String, u64)>,
        /// What the data allowances and last days make of each user one of
        /// them applies to, by name.
        usage: BTreeMap<String, UsageView>,
        /// Whether a setup link can be emailed: the user portal is on, a
        /// mail server is set, and the password file stores the passwords.
        setup_links: bool,
        /// Each user's addresses, their email first, by name.
        emails: BTreeMap<String, Vec<String>>,
        /// The users whose setup link still works, each with when it stops.
        links: BTreeMap<String, u64>,
    },
    History {
        /// Seconds between samples.
        interval: u64,
        samples: Vec<Sample>,
    },
    Bans {
        banned: Vec<Ban>,
        /// Every address with ban points, including the banned ones.
        points: Vec<BanPoints>,
        policy: BanPolicy,
        /// The firewall's blocklist.
        blocks: Vec<Block>,
        /// When automatic blocks happen; 0 bans for none.
        auto: AutoBlock,
        countries: Box<CountryView>,
        locations: Box<LocationView>,
    },
    Events {
        events: Vec<Logged>,
        /// The helper's retention for events, in hours.
        hours: u64,
        /// The countries of the addresses the events name, or why there is
        /// no country database to find them in.
        places: Result<Located, String>,
    },
    /// A VPN user's devices, latest first.
    Devices {
        devices: Vec<DeviceView>,
    },
    /// What the panel keeps about a VPN user: their email, the other emails
    /// admins sent their onboarding to, and their portal passkeys, with
    /// whether the user portal offers passkeys now.
    Profile {
        email: Option<String>,
        others: Vec<String>,
        passkeys: Vec<PasskeyView>,
        passkeys_offered: bool,
    },
    Audit {
        /// Newest first.
        records: Vec<Record>,
        /// The `before` that requests the next older page, if there is one.
        older: Option<usize>,
    },
    Admins {
        admins: Vec<AdminSummary>,
        /// Whether the location checks are on, so vacations count.
        locations_on: bool,
    },
    Certificates {
        certificates: Vec<CertificateEntry>,
    },
    /// The VPN users' client certificates, newest first, and the days a new
    /// one is valid.
    ClientCertificates {
        certificates: Vec<ClientCertificate>,
        days: u64,
    },
    /// A client certificate was issued.
    ClientCertificateIssued {
        issued: Box<IssuedCertificate>,
    },
    /// The server settings; none when the server runs an operator's own
    /// configuration file, whose settings the panel does not change.
    ServerSettings {
        settings: Option<Vec<Setting>>,
        /// The names of the servers in this server's cluster, which share
        /// the settings; empty outside a cluster.
        servers: Vec<String>,
        /// What the check of the OIDC provider found when it left single
        /// sign-on off at this start; none when it did not.
        sign_on_off: Option<String>,
    },
    /// The settings were stored.
    ServerSettingsSaved {
        /// When the stored values take effect.
        effect: SettingsEffect,
    },
    /// The session admin's own account.
    AdminAccount {
        admin: AdminSummary,
        /// The admin's live sessions besides this one.
        other_sessions: usize,
        /// The admin's passkeys, in the order they were added.
        passkeys: Vec<PasskeyView>,
        /// Why passkeys cannot be registered or used at the panel's address,
        /// when they cannot.
        passkeys_unavailable: Option<String>,
        /// Whether the location checks are on, so a vacation counts.
        locations_on: bool,
    },
    /// The admin change was made.
    AdminChanged {
        /// The one-time password the change set, to hand to the admin.
        one_time_password: Option<OneTimePassword>,
    },
    Groups {
        groups: Vec<Group>,
        /// The server's settings, which a group's empty fields inherit.
        server: Overrides,
        /// Whether ocserv reads per-group settings files at all.
        readable: bool,
        /// The groups offered at sign-in.
        sign_in: SignInOffer,
    },
    Overrides {
        /// The settings in the user's or group's own file; none when it has
        /// none.
        own: Option<Box<Overrides>>,
        /// For a user, the group whose settings they inherit: their first.
        group: Option<String>,
        /// That group's own settings; none when it has no settings file.
        group_settings: Option<Box<Overrides>>,
        /// The server's settings, which the rest inherit.
        server: Box<Overrides>,
        /// Whether ocserv reads such settings files at all.
        readable: bool,
    },
    /// A user's or group's allowance and last day.
    Limit {
        view: Box<LimitView>,
    },
    /// The Sites page's contents.
    SiteRules {
        view: Box<SitesView>,
    },
    /// The Alerts page's contents.
    Alerts {
        view: Box<AlertsView>,
    },
    /// A VPN user's onboarding kit, after a change that set their password
    /// or authenticator key. The helper keeps neither, so this is the only
    /// time either is shown.
    Kit {
        kit: Box<Kit>,
        /// While the kit may be emailed, the user's addresses, their email
        /// first; none while it may not.
        mail_to: Option<Vec<String>>,
        /// What emailing the kit came to, for a kit shown again after it:
        /// the address it went to, or why it did not go.
        mailed: Option<Result<String, String>>,
    },
    /// A setup link went to `email`, and works until `expires`.
    SetupLinkSent {
        email: String,
        expires: u64,
    },
    /// The Failover page's contents.
    Failover {
        view: Box<FailoverView>,
    },
    /// A join token was made for a member of kind `kind`. It is shown only
    /// now: the helper keeps its digest.
    JoinToken {
        token: String,
        kind: Kind,
        expires: u64,
    },
    /// The metrics, in Prometheus's text format.
    Metrics {
        text: String,
    },
    /// No metrics token exists, so the panel's port serves no metrics.
    MetricsOff,
    /// The metrics tokens, each without the token itself.
    MetricsTokens {
        tokens: Vec<MetricsToken>,
    },
    /// A metrics token was made. It is shown only now: the helper keeps its
    /// digest.
    MetricsTokenAdded {
        id: u64,
        name: String,
        token: ShownToken,
    },
    /// What the Settings page's Backups tab shows.
    Backups {
        view: BackupsView,
    },
    /// A backup was made and waits to be read in pieces under `id`.
    BackupMade {
        id: String,
        /// Its size in bytes.
        size: u64,
        /// When it was made, in Unix seconds.
        made: u64,
        /// Whether it is encrypted.
        sealed: bool,
    },
    /// A piece of a made backup, in base64. The `last` piece ends the
    /// backup, which the helper then no longer keeps.
    BackupPart {
        bytes: String,
        last: bool,
    },
    /// A restore began receiving a backup under `id`.
    RestoreBegun {
        id: String,
    },
    /// A restore was checked and waits for the next start.
    RestoreStaged {
        waiting: WaitingRestore,
    },
    /// The request was understood but its input is not acceptable.
    Invalid {
        message: String,
    },
    /// The helper could not complete the request.
    Error {
        message: String,
    },
    /// The response to a portal request.
    Portal {
        response: PortalResponse,
    },
}

/// What the Failover page shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailoverView {
    /// Whether FAILOVER_ENABLED is on, without which this server neither
    /// founds nor joins a cluster.
    pub enabled: bool,
    /// The failover port, while failover is on.
    pub port: Option<u16>,
    /// This server's place in a cluster, once it is in one.
    pub cluster: Option<ClusterView>,
}

/// This server's place in its cluster, as the Failover page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterView {
    /// This server's member name, and the address the other members reach
    /// it at, empty until one is known.
    pub name: String,
    pub address: String,
    pub term: u64,
    pub primary: String,
    /// How the primary came to be primary, in words.
    pub promotion: String,
    /// Why this server accepts no changes now, when it is a primary that
    /// accepts none, or a replica.
    pub refusing: Option<String>,
    /// What is under way about the primary's role, in words.
    pub underway: Option<String>,
    /// Unix time since which this replica has held every change its
    /// primary made.
    pub in_step_since: Option<u64>,
    pub members: Vec<MemberView>,
    /// The join tokens that still work, oldest first.
    pub tokens: Vec<TokenView>,
    /// The folders of copies this server kept aside when it rejoined, newest
    /// first.
    pub kept: Vec<String>,
}

/// One member of the cluster, as the Failover page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberView {
    pub name: String,
    pub kind: Kind,
    pub address: String,
    /// Unix time it joined.
    pub joined: u64,
    /// Unix time this server last heard from it; none since the helper
    /// started.
    pub heard: Option<u64>,
    /// Why the last exchange with it failed, when it did.
    pub problem: Option<String>,
    /// Whether it is this server.
    pub this: bool,
}

/// A join token that still works, by the digest of its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenView {
    pub digest: String,
    pub kind: Kind,
    pub made: u64,
    pub by: String,
    pub expires: u64,
}

/// The countries of the addresses a response names, and the database that
/// placed them, whose makers a page showing them credits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Located {
    /// What the country database calls itself, as DBIP-Country-Lite.
    pub database: String,
    pub places: Vec<Place>,
}

/// The country the country database places an address in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    /// The address as the event or session gives it.
    pub address: String,
    /// The country's ISO 3166 code in capitals, and its name.
    pub code: String,
    pub name: String,
}

/// The country rules as the Bans page shows them, with the countries of
/// the events kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountryView {
    /// off, block or allow: the rule in force.
    pub rule: String,
    /// The listed countries in force, as codes in capitals.
    pub listed: Vec<String>,
    /// Whether the environment sets the rule, and the list, which the panel
    /// then cannot change.
    pub rule_from_env: bool,
    pub list_from_env: bool,
    /// Whether the firewall can apply country rules: false on legacy
    /// iptables.
    pub enforceable: bool,
    /// What the country database calls itself, as DBIP-Country-Lite; or
    /// why it could not be read.
    pub database: Result<String, String>,
    /// Every country the database knows, by code, with its name.
    pub names: Vec<(String, String)>,
    /// Failed sign-ins of the events kept by the country of their address,
    /// most first; an address in no country counts under none.
    pub failed: Vec<(Option<String>, u64)>,
    /// The countries VPN users connected from in the events kept.
    pub connected: Vec<String>,
    /// The hours of events kept.
    pub hours: u64,
    /// When the database in use was built, in Unix seconds; 0 without one.
    pub built: u64,
    /// The account ID of the MaxMind key in force, never its license key,
    /// and whether the environment sets the key.
    pub maxmind_account: Option<String>,
    pub maxmind_from_env: bool,
    /// Whether a GeoLite2 download is under way, and the last one's time
    /// and outcome.
    pub maxmind_busy: bool,
    pub maxmind_last: Option<(u64, Result<String, String>)>,
}

/// A device a VPN user signed in from, as their settings page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceView {
    /// What forgetting it names.
    pub fingerprint: String,
    /// What its client reported at the latest sign-in.
    pub device: Device,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
}

/// A VPN sign-in the location checks refused, as the VPN users page lists
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedSignIn {
    /// The refusal's event number, which clearing it names.
    pub number: u64,
    pub user: String,
    pub from: String,
    /// Unix seconds.
    pub time: u64,
    pub score: u32,
    pub reasons: Vec<String>,
    /// Whether the place is among the user's usual places now, as once an
    /// admin allowed it.
    pub known: bool,
}

/// The location checks as the Bans page shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocationView {
    /// Whether the checks are on, and every how many hours their databases
    /// are checked for newer copies: the setting in force.
    pub on: bool,
    pub refresh_hours: u64,
    /// Whether LOCATION_CHECKS and LOCATION_REFRESH_HOURS set them, which
    /// the panel then cannot change.
    pub on_from_env: bool,
    pub refresh_from_env: bool,
    /// The city database and the network database read now; none while the
    /// checks are off or before the first download.
    pub city: Option<Edition>,
    pub networks: Option<Edition>,
    /// When the databases were last checked for newer copies, and what that
    /// installed, or why it failed.
    pub last: Option<(u64, Result<Vec<String>, String>)>,
}

/// What the Alerts page shows an admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsView {
    /// The topics the admin chose.
    pub topics: Vec<Topic>,
    /// Whether the admin is an owner, whose sign-in alerts cover every
    /// admin's and who sets the mail server.
    pub owner: bool,
    pub channels: Vec<ChannelView>,
    pub max_channels: usize,
    /// Whether a mail server is set, from the environment or the panel.
    pub mail_set: bool,
    pub mail_from_env: bool,
    /// The mail server in force without its password, for an owner.
    pub mail: Option<MailView>,
    /// Whether the country rules drop anything: on, and on nftables.
    pub country_rules_on: bool,
}

/// One of an admin's channels as the Alerts page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelView {
    pub id: u32,
    /// The kind in words, and what may be shown of where it goes.
    pub kind: String,
    pub label: String,
    /// Whether its messages travel without encryption.
    pub unencrypted: bool,
    pub added: u64,
    pub status: ChannelStatus,
}

/// The mail server as an owner sees it: everything but the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailView {
    /// The server in words.
    pub label: String,
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub user: Option<String>,
    pub password_set: bool,
    pub from: String,
}

/// A user's or group's allowance and last day as the settings page sends
/// them: the allowance in GB as typed, its period, "day" or "month", and
/// the last day as YYYY-MM-DD. An empty allowance or day clears it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitForm {
    pub allowance: String,
    pub per: String,
    pub last_day: String,
}

/// A user's or group's allowance and last day as the settings page shows
/// them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitView {
    /// The owner's own allowance and last day, as the form shows them.
    pub own: LimitForm,
    /// For a user, every allowance that applies to them.
    pub applies: Vec<AppliedLimit>,
    /// For a user, the last day that applies.
    pub last_day: Option<AppliedLimit>,
}

/// One allowance or last day that applies to a user, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedLimit {
    /// The allowance in words, such as "50 GB a month", or the last day.
    pub what: String,
    /// "their own settings" or "the group staff".
    pub from: String,
    /// For an allowance, how much of it the user has used.
    pub usage: Option<AllowanceUse>,
}

/// How much of one data allowance a user has used in its period.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceUse {
    /// Used against allowed, such as "12.3 of 50 GB".
    pub used: String,
    /// The period counted: "today", "this month", "the last 24 hours" or
    /// "the last 30 days".
    pub period: String,
    /// Where the allowance comes from: "their own settings" or "the group
    /// staff".
    pub from: String,
    /// The share used, in whole percent; 100 and more once used up.
    pub percent: u64,
    /// "ok" below QUOTA_WARN_PERCENT, "warn" from it, "over" once used up.
    pub level: String,
}

/// What the data allowances and last day make of a user now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageView {
    /// Every allowance that applies, nearest its limit first.
    pub allowances: Vec<AllowanceUse>,
    /// The last day that applies, YYYY-MM-DD.
    pub last_day: Option<String>,
    /// Whether that last day has passed.
    pub expired: bool,
}

/// What the Sites page shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SitesView {
    pub rules: Vec<Rule>,
    /// Each user or group that publishes networks.
    pub sites: Vec<Site>,
    /// The groups a rule can name: those the password file names or that
    /// have a settings file.
    pub groups: Vec<String>,
    /// Whether the firewall checks where tunnel traffic comes from, without
    /// which the rules open nothing.
    pub checked: bool,
    /// Whether the firewall is legacy iptables, which applies only the
    /// rules between networks.
    pub iptables: bool,
    /// Whether CLIENT_TO_CLIENT lets every tunnel reach every other.
    pub client_to_client: bool,
    /// Whether clients send only the networks the server routes to them
    /// through the tunnel.
    pub split: bool,
}

/// A user or group that publishes networks, as the Sites page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub owner: Owner,
    pub name: String,
    pub networks: Vec<String>,
    /// Whether its networks reach beyond the VPN.
    pub egress: bool,
    /// Whether one of its sessions is connected now.
    pub connected: bool,
}

/// Reads one message. `Ok(None)` means the peer closed the connection
/// between messages; a connection closed inside a message is an error.
#[cfg(any(unix, test))]
pub fn read_message(reader: &mut impl Read) -> Result<Option<Vec<u8>>, String> {
    let mut first = [0u8; 1];
    let count = loop {
        match reader.read(&mut first) {
            Ok(count) => break count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("a message could not be read: {error}")),
        }
    };
    if count == 0 {
        return Ok(None);
    }
    let mut rest = [0u8; 3];
    reader
        .read_exact(&mut rest)
        .map_err(|error| format!("a message length could not be read: {error}"))?;
    let length = u32::from_be_bytes([first[0], rest[0], rest[1], rest[2]]);
    if length > MAX_MESSAGE {
        return Err(format!(
            "a message of {length} bytes is longer than the {MAX_MESSAGE} bytes accepted"
        ));
    }
    let size = usize::try_from(length)
        .map_err(|error| format!("a message length does not fit in memory: {error}"))?;
    let mut body = vec![0u8; size];
    reader
        .read_exact(&mut body)
        .map_err(|error| format!("a message body could not be read: {error}"))?;
    Ok(Some(body))
}

/// Writes one message.
#[cfg(any(unix, test))]
pub fn write_message(writer: &mut impl Write, body: &[u8]) -> Result<(), String> {
    let length = u32::try_from(body.len())
        .map_err(|error| format!("a message is too long to send: {error}"))?;
    if length > MAX_MESSAGE {
        return Err(format!(
            "a message of {length} bytes is longer than the {MAX_MESSAGE} bytes accepted"
        ));
    }
    writer
        .write_all(&length.to_be_bytes())
        .and_then(|()| writer.write_all(body))
        .and_then(|()| writer.flush())
        .map_err(|error| format!("a message could not be sent: {error}"))
}

/// Encodes a request or response as JSON.
#[cfg(any(unix, test))]
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|error| format!("a message could not be encoded: {error}"))
}

/// Decodes a request or response from JSON.
#[cfg(any(unix, test))]
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes)
        .map_err(|error| format!("a message could not be decoded: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn messages_round_trip() {
        let mut wire = Vec::new();
        write_message(&mut wire, b"{\"op\":\"ping\"}").unwrap();
        write_message(&mut wire, b"second").unwrap();
        let mut reader = Cursor::new(wire);
        assert_eq!(
            read_message(&mut reader).unwrap().unwrap(),
            b"{\"op\":\"ping\"}"
        );
        assert_eq!(read_message(&mut reader).unwrap().unwrap(), b"second");
        assert_eq!(read_message(&mut reader).unwrap(), None);
    }

    #[test]
    fn a_connection_cut_inside_a_message_is_an_error() {
        let mut wire = Vec::new();
        write_message(&mut wire, b"complete message").unwrap();
        for cut in [1, 3, 6] {
            let mut reader = Cursor::new(wire[..cut].to_vec());
            assert!(read_message(&mut reader).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn a_vpn_sign_in_is_read_from_the_connect_variables() {
        let read = |variables: &[(&str, &str)]| {
            VpnSignIn::from_script(|name: &str| {
                variables
                    .iter()
                    .find(|(key, _value)| *key == name)
                    .map(|(_key, value)| (*value).to_owned())
            })
        };
        let full = [
            ("USERNAME", "alex"),
            ("IP_REAL", "203.0.113.9"),
            ("ID", "4242"),
            ("REMOTE_HOSTNAME", "alex-iphone"),
            ("DEVICE_TYPE", "iPhone14,2"),
            ("DEVICE_PLATFORM", "apple-ios"),
            ("USER_AGENT", "AnyConnect iPhone 4.10"),
        ];
        assert_eq!(
            read(&full).unwrap(),
            VpnSignIn {
                user: "alex".to_owned(),
                from: "203.0.113.9".to_owned(),
                session: Some(4242),
                device: Device {
                    name: Some("alex-iphone".to_owned()),
                    kind: Some("iPhone14,2".to_owned()),
                    platform: Some("apple-ios".to_owned()),
                    agent: Some("AnyConnect iPhone 4.10".to_owned()),
                },
            }
        );
        let bare = [
            ("USERNAME", "sam"),
            ("IP_REAL", "198.51.100.7"),
            ("HOSTNAME", "4f2a9c1d7e3b"),
            ("DEVICE_PLATFORM", "linux-64"),
            ("DEVICE_TYPE", ""),
        ];
        assert_eq!(
            read(&bare).unwrap(),
            VpnSignIn {
                user: "sam".to_owned(),
                from: "198.51.100.7".to_owned(),
                session: None,
                device: Device {
                    platform: Some("linux-64".to_owned()),
                    ..Device::default()
                },
            }
        );
        assert!(read(&[("IP_REAL", "198.51.100.7")]).is_err());
        assert!(read(&[("USERNAME", "sam")]).is_err());
        assert!(
            read(&[
                ("USERNAME", "sam"),
                ("IP_REAL", "198.51.100.7"),
                ("ID", "x")
            ])
            .unwrap_err()
            .contains("ID is not a whole number")
        );
    }

    #[test]
    fn oversized_messages_are_refused_unread() {
        let mut reader = Cursor::new((MAX_MESSAGE + 1).to_be_bytes().to_vec());
        assert!(read_message(&mut reader).is_err());
        let mut wire = Vec::new();
        let too_long = vec![0u8; (MAX_MESSAGE + 1) as usize];
        assert!(write_message(&mut wire, &too_long).is_err());
        assert!(wire.is_empty());
    }

    #[test]
    fn requests_have_a_stable_json_form() {
        let login = Request::Login {
            name: "alex".to_owned(),
            password: "pw".to_owned(),
            from: "192.168.1.20".to_owned(),
        };
        let json = String::from_utf8(encode(&login).unwrap()).unwrap();
        assert_eq!(
            json,
            r#"{"op":"login","name":"alex","password":"pw","from":"192.168.1.20"}"#
        );
        assert_eq!(decode::<Request>(json.as_bytes()).unwrap(), login);
        assert_eq!(
            decode::<Request>(br#"{"op":"ping"}"#).unwrap(),
            Request::Ping
        );
    }

    #[test]
    fn unknown_operations_and_fields_are_refused() {
        assert!(decode::<Request>(br#"{"op":"delete_everything"}"#).is_err());
        assert!(decode::<Request>(br#"{"op":"logout","session":"t","extra":1}"#).is_err());
        assert!(decode::<Request>(br#"{"op":"logout"}"#).is_err());
        assert!(decode::<Request>(b"not json").is_err());
    }

    #[test]
    fn responses_round_trip() {
        let signed_in = Response::SignedIn {
            session: "s".to_owned(),
            csrf: "c".to_owned(),
            admin: "alex".to_owned(),
            role: Role::Owner,
            scope: Scope::Enrollment,
            must_change_password: true,
            expires: 42,
        };
        let json = encode(&signed_in).unwrap();
        assert_eq!(decode::<Response>(&json).unwrap(), signed_in);
        let text = String::from_utf8(json).unwrap();
        assert!(text.contains(r#""status":"signed_in""#), "{text}");
        assert!(text.contains(r#""scope":"enrollment""#), "{text}");
        assert!(text.contains(r#""role":"owner""#), "{text}");
    }
}
