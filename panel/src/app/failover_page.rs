//! The Failover page: this server's place in its cluster, its members and
//! join tokens, and an owner's actions on them, each in a modal dialog.

use super::*;
use crate::failover::Kind;
use crate::protocol::{ClusterView, FailoverView};

#[derive(Template)]
#[template(path = "failover.html")]
struct FailoverPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    csrf: String,
    /// Whether FAILOVER_ENABLED is on.
    enabled: bool,
    /// This server's place in its cluster, once it is in one.
    cluster: Option<ClusterCard>,
    /// A join token made just now, shown only this once.
    token: Option<TokenShown>,
    /// Whether a witness can be added: the cluster has none.
    can_add_witness: bool,
    icon: &'static str,
    copy: &'static str,
}

/// This server's place in its cluster, as the page shows it.
struct ClusterCard {
    name: String,
    role: &'static str,
    role_class: &'static str,
    is_primary: bool,
    primary: String,
    term: u64,
    promotion: String,
    /// Whether this server accepts changes. When it does not, the banner
    /// above every page says why.
    changes: &'static str,
    /// Whether a member can be removed here: this server is the primary,
    /// accepts changes and has another member.
    can_remove: bool,
    /// On a replica, since when it has held every change its primary made;
    /// none inside while it does not.
    in_step: Option<Option<Stamp>>,
    underway: Option<String>,
    members: Vec<MemberRow>,
    tokens: Vec<TokenRow>,
    kept: Vec<String>,
}

struct MemberRow {
    name: String,
    kind: &'static str,
    address: String,
    joined: Stamp,
    heard: Option<Stamp>,
    problem: Option<String>,
    this: bool,
}

struct TokenRow {
    digest: String,
    /// What the token adds, as the table names it and as a sentence does.
    kind: &'static str,
    what: &'static str,
    by: String,
    expires: Stamp,
}

/// A join token made just now, which the page shows once, with the
/// settings to start the new member with.
struct TokenShown {
    kind: &'static str,
    expires: Stamp,
    environment: String,
    naming: &'static str,
}

#[derive(Deserialize)]
pub(super) struct TokenForm {
    csrf: String,
    kind: String,
}

#[derive(Deserialize)]
pub(super) struct CancelForm {
    csrf: String,
    digest: String,
}

#[derive(Deserialize)]
pub(super) struct PromoteForm {
    csrf: String,
}

#[derive(Deserialize)]
pub(super) struct MemberForm {
    csrf: String,
    name: String,
}

/// What a member of `kind` is called where the page names one.
fn member_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Server => "Server",
        Kind::Witness => "Witness",
    }
}

/// What a join token for a member of `kind` is for, in a sentence.
fn token_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Server => "a server",
        Kind::Witness => "the witness",
    }
}

pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = match query.done.as_deref() {
        Some("canceled") => Some(Notice::done("Canceled the join token.")),
        Some("removed") => Some(Notice::done("Removed the member.")),
        Some("promoting") => Some(Notice::done(
            "Promotion requested. It completes within half a minute.",
        )),
        Some(_) | None => None,
    };
    view(&app, &who, notice, None).await
}

/// The Failover page as the helper describes it now, with `notice` and the
/// join token `token` just made, when there is one.
async fn view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    token: Option<(String, Kind, u64)>,
) -> Response {
    let answer = app
        .helper
        .call(Ask::Failover {
            session: who.session.clone(),
        })
        .await;
    let view = match answer {
        Ok(Answer::Failover { view }) => *view,
        Ok(Answer::Denied) => return see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => {
            let refused = FailoverView {
                enabled: false,
                port: None,
                cluster: None,
            };
            return html(&build(
                app,
                who,
                Some(Notice::refused(sentence(&message))),
                &refused,
                None,
            ));
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to the Failover page with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let shown = token.map(|(token, kind, expires)| TokenShown {
        kind: token_kind(kind),
        expires: stamp(expires),
        environment: environment(app, &view, kind, &token),
        naming: match kind {
            Kind::Server => {
                "FAILOVER_NAME is the name the new server goes by in the cluster: change vpn2 to \
                 one no other member has. Its other settings are this server's, as for the VPN \
                 and the panel."
            }
            Kind::Witness => {
                "The witness needs no other setting and no capability, and keeps its own small \
                 /config volume."
            }
        },
    });
    html(&build(app, who, notice, &view, shown))
}

fn build(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    view: &FailoverView,
    token: Option<TokenShown>,
) -> FailoverPage {
    let can_add_witness = match &view.cluster {
        Some(cluster) => !cluster
            .members
            .iter()
            .any(|member| member.kind == Kind::Witness),
        None => true,
    };
    FailoverPage {
        title: "Failover - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/failover"),
        notice,
        csrf: who.csrf.clone(),
        enabled: view.enabled,
        cluster: view.cluster.as_ref().map(card),
        token,
        can_add_witness,
        icon: icons::HARD_DRIVES,
        copy: icons::COPY,
    }
}

fn card(cluster: &ClusterView) -> ClusterCard {
    let is_primary = cluster.primary == cluster.name;
    ClusterCard {
        name: cluster.name.clone(),
        role: match is_primary {
            true => "Primary",
            false => "Replica",
        },
        role_class: match is_primary {
            true => "pill-ok",
            false => "pill-info",
        },
        is_primary,
        primary: cluster.primary.clone(),
        term: cluster.term,
        promotion: sentence(&cluster.promotion),
        changes: match cluster.refusing {
            None => "Yes",
            Some(_) => "No",
        },
        can_remove: is_primary
            && cluster.refusing.is_none()
            && cluster.members.iter().any(|member| !member.this),
        in_step: match is_primary {
            true => None,
            false => Some(cluster.in_step_since.map(stamp)),
        },
        underway: cluster.underway.as_deref().map(sentence),
        members: cluster
            .members
            .iter()
            .map(|member| MemberRow {
                name: member.name.clone(),
                kind: member_kind(member.kind),
                address: member.address.clone(),
                joined: stamp(member.joined),
                heard: member.heard.map(stamp),
                problem: member.problem.as_deref().map(sentence),
                this: member.this,
            })
            .collect(),
        tokens: cluster
            .tokens
            .iter()
            .map(|token| TokenRow {
                digest: token.digest.clone(),
                kind: member_kind(token.kind),
                what: token_kind(token.kind),
                by: token.by.clone(),
                expires: stamp(token.expires),
            })
            .collect(),
        kept: cluster.kept.clone(),
    }
}

/// The settings a new member of `kind` starts with to join with `token`:
/// the primary's failover address, as the cluster records it or as the
/// panel's own host and the failover port.
fn environment(app: &App, view: &FailoverView, kind: Kind, token: &str) -> String {
    let port = match view.port {
        Some(port) => port,
        None => crate::peer::DEFAULT_PORT,
    };
    let primary = match &view.cluster {
        Some(cluster) if !cluster.address.is_empty() => cluster.address.clone(),
        Some(_) | None => format!("{}:{port}", app.host),
    };
    match kind {
        Kind::Server => format!(
            "PANEL_ENABLED=true\nFAILOVER_ENABLED=true\nFAILOVER_NAME=vpn2\nFAILOVER_PRIMARY={primary}\nFAILOVER_JOIN_TOKEN={token}"
        ),
        Kind::Witness => format!(
            "FAILOVER_ROLE=witness\nFAILOVER_NAME=witness\nFAILOVER_PRIMARY={primary}\nFAILOVER_JOIN_TOKEN={token}"
        ),
    }
}

/// Makes a join token, founding a cluster with this server first when it
/// is in none, and shows the token once.
pub(super) async fn make_token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let kind = match form.kind.as_str() {
        "server" => Kind::Server,
        "witness" => Kind::Witness,
        other => return bad_request(&format!("'{other}' is not a kind of member")),
    };
    let answer = app
        .helper
        .call(Ask::MakeJoinToken {
            session: who.session.clone(),
            csrf: form.csrf,
            kind,
        })
        .await;
    match answer {
        Ok(Answer::JoinToken {
            token,
            kind,
            expires,
        }) => view(&app, &who, None, Some((token, kind, expires))).await,
        Ok(Answer::Denied) => see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request for a join token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Responds to one of the Failover page's changes: done goes to `done`, the
/// page with its notice, and a refusal shows its reason on the page.
async fn after(
    app: &App,
    who: &Who,
    answer: Result<Answer, String>,
    done: &'static str,
    what: &str,
) -> Response {
    match answer {
        Ok(Answer::Done) => see_other(done, &[]),
        Ok(Answer::Denied) => see_other("/login", &[]),
        Ok(Answer::Invalid { message }) => {
            view(app, who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!("the helper replied to {what} with {other:?}")),
        Err(error) => failure(&error),
    }
}

pub(super) async fn cancel_token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CancelForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let answer = app
        .helper
        .call(Ask::CancelJoinToken {
            session: who.session.clone(),
            csrf: form.csrf,
            digest: form.digest,
        })
        .await;
    after(
        &app,
        &who,
        answer,
        "/failover?done=canceled",
        "a canceled join token",
    )
    .await
}

pub(super) async fn promote(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PromoteForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let answer = app
        .helper
        .call(Ask::Promote {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    after(
        &app,
        &who,
        answer,
        "/failover?done=promoting",
        "a promotion",
    )
    .await
}

pub(super) async fn remove_member(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MemberForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let answer = app
        .helper
        .call(Ask::RemoveMember {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    after(
        &app,
        &who,
        answer,
        "/failover?done=removed",
        "a removed member",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::MemberView;

    fn member(name: &str, this: bool) -> MemberView {
        MemberView {
            name: name.to_owned(),
            kind: Kind::Server,
            address: format!("{name}.example.com:8445"),
            joined: 1_700_000_000,
            heard: None,
            problem: None,
            this,
        }
    }

    /// The cluster as `name` sees it, with `primary` its primary and
    /// `refusing` why it takes no changes.
    fn cluster(
        name: &str,
        primary: &str,
        refusing: Option<&str>,
        members: Vec<MemberView>,
    ) -> ClusterView {
        ClusterView {
            name: name.to_owned(),
            address: format!("{name}.example.com:8445"),
            term: 1,
            primary: primary.to_owned(),
            promotion: "it founded the cluster".to_owned(),
            refusing: refusing.map(str::to_owned),
            underway: None,
            in_step_since: None,
            members,
            tokens: Vec::new(),
            kept: Vec::new(),
        }
    }

    #[test]
    fn only_a_primary_that_accepts_changes_offers_to_remove_another_member() {
        let both = || vec![member("vpn1", true), member("vpn2", false)];
        let primary = card(&cluster("vpn1", "vpn1", None, both()));
        assert_eq!((primary.changes, primary.can_remove), ("Yes", true));
        let alone = card(&cluster("vpn1", "vpn1", None, vec![member("vpn1", true)]));
        assert_eq!((alone.changes, alone.can_remove), ("Yes", false));
        let cut_off = card(&cluster(
            "vpn1",
            "vpn1",
            Some("this primary has heard from no other member for 15 seconds"),
            both(),
        ));
        assert_eq!((cut_off.changes, cut_off.can_remove), ("No", false));
        let replica = card(&cluster(
            "vpn2",
            "vpn1",
            Some("this server is a replica of vpn1; make changes on that server's panel"),
            vec![member("vpn1", false), member("vpn2", true)],
        ));
        assert_eq!(
            (replica.role, replica.changes, replica.can_remove),
            ("Replica", "No", false)
        );
    }
}
