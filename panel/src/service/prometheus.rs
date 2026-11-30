//! The service's part in the metrics: the scrape on the panel's port, and
//! the tokens an owner makes and revokes on the Settings page's Metrics tab.

use super::*;
use crate::metrics::{self, Figures};
use crate::occtl::Status;
use crate::protocol::{MetricsToken, ShownToken};

/// The refusal for an admin who is not an owner on the Metrics tab.
const METRICS_OWNERS: &str = "only owners can manage the metrics tokens";

impl Service {
    /// The metrics for a scraper on the panel's port that presented `token`:
    /// off while no token exists, and refused for one that is no token.
    pub(super) fn metrics(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if self.metrics_tokens.list().is_empty() {
            return Ok(Response::MetricsOff);
        }
        if self.metrics_tokens.check(token, now).is_none() {
            return Ok(Response::Denied);
        }
        Ok(Response::Metrics {
            text: self.metrics_text(now)?,
        })
    }

    /// The metrics for a scraper on the plain metrics port; refused while the
    /// container started without METRICS_PORT, which opens no such port.
    pub(super) fn plain_metrics(&mut self, now: u64) -> Result<Response, String> {
        if self.running("METRICS_PORT")?.is_none() {
            return Ok(Response::Denied);
        }
        Ok(Response::Metrics {
            text: self.metrics_text(now)?,
        })
    }

    /// The server's figures in Prometheus's text format.
    fn metrics_text(&mut self, now: u64) -> Result<String, String> {
        let status = self.control.status()?;
        let (period, sessions) = match status {
            Status::Online { .. } => (self.control.period()?, self.control.sessions()?),
            Status::Offline => (None, Vec::new()),
        };
        let blocked = u64::try_from(self.blocklist.active(now).count())
            .map_err(|error| format!("the blocklist's size does not fit: {error}"))?;
        let per_user = self.running("METRICS_PER_USER")?.as_deref() == Some("true");
        Ok(metrics::render(&Figures {
            status: &status,
            period: period.as_ref(),
            sessions: &sessions,
            per_user,
            blocked,
            country_drops: self.country_drops()?,
        }))
    }

    /// Packets and bytes the country rules dropped since the helper started:
    /// what the alert sender's readings took, plus what the counter shows
    /// now; none while the rules are off and have dropped nothing.
    fn country_drops(&self) -> Result<Option<(u64, u64)>, String> {
        let (packets, bytes) = self.alerts.drops_since_start();
        match (self.read_drops)() {
            Counter::Read {
                packets: held_packets,
                bytes: held_bytes,
            } => Ok(Some((
                packets.saturating_add(held_packets),
                bytes.saturating_add(held_bytes),
            ))),
            Counter::Absent if packets == 0 && bytes == 0 => Ok(None),
            Counter::Absent => Ok(Some((packets, bytes))),
            Counter::Unreadable(error) => Err(format!(
                "the country rules' drop counter could not be read: {error}"
            )),
        }
    }

    /// The tokens as the Metrics tab lists them.
    fn metrics_token_views(&self) -> Vec<MetricsToken> {
        self.metrics_tokens
            .list()
            .iter()
            .map(|token| MetricsToken {
                id: token.id,
                name: token.name.clone(),
                by: token.by.clone(),
                created: token.created,
                last_used: self.metrics_tokens.last_used(token.id),
            })
            .collect()
    }

    /// The Metrics tab's tokens.
    pub(super) fn metrics_tokens(&mut self, token: &str, now: u64) -> Result<Response, String> {
        match self.owner_session(token, "metrics.token.list", METRICS_OWNERS, now)? {
            Ok(_session) => Ok(Response::MetricsTokens {
                tokens: self.metrics_token_views(),
            }),
            Err(refusal) => Ok(refusal),
        }
    }

    /// Makes a metrics token named `name`, which the reply shows once.
    pub(super) fn add_metrics_token(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "metrics.token.add";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let outcome = if matches!(self.admin_of(&session)?.role, Role::Owner) {
            self.metrics_tokens.add(name, &session.admin, now)
        } else {
            Err(METRICS_OWNERS.to_owned())
        };
        let from = session.from.to_string();
        match outcome {
            Ok((kept, made)) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Allowed,
                    &format!("made the metrics token {}", kept.name),
                )?;
                Ok(Response::MetricsTokenAdded {
                    id: kept.id,
                    name: kept.name,
                    token: ShownToken(made),
                })
            }
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }

    /// Revokes the metrics token `id`; a scraper that presents it is refused
    /// from now on.
    pub(super) fn remove_metrics_token(
        &mut self,
        token: &str,
        csrf: &str,
        id: u64,
        now: u64,
    ) -> Result<Response, String> {
        let action = "metrics.token.remove";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let outcome = if matches!(self.admin_of(&session)?.role, Role::Owner) {
            match self.metrics_tokens.remove(id)? {
                Some(removed) => Ok(removed.name),
                None => Err(format!("there is no metrics token numbered {id}")),
            }
        } else {
            Err(METRICS_OWNERS.to_owned())
        };
        let from = session.from.to_string();
        match outcome {
            Ok(name) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Allowed,
                    &format!("revoked the metrics token {name}"),
                )?;
                Ok(Response::Done)
            }
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }
}
