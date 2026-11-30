//! The requests whose slow part runs outside the service's lock: making a
//! backup and checking a restore, which read and write whole files, and
//! emailing a setup link or a kit, which waits on a mail server. [`answer`]
//! runs the slow part between a begin and a finish, each under the lock, so
//! sign-ins and the VPN's location checks never wait on it.

use std::sync::Mutex;

use super::*;
use crate::backup::Choices;
use crate::clock;

/// The first step of a request: its response, or the slow part to run outside
/// the service's lock and record with [`Service::finish`].
pub enum Step {
    Answered(Response),
    Slow(Work),
}

/// The slow part of a request, with who asked for it, from where and when.
pub struct Work {
    pub(super) slow: Slow,
    pub(super) admin: String,
    pub(super) from: String,
    pub(super) now: u64,
}

/// What a slow part does.
pub(super) enum Slow {
    Backup(backups::Slow),
    Mail(setup::Mail),
}

/// What the slow part of a request came to.
pub struct Done {
    finished: Finished,
    admin: String,
    from: String,
}

enum Finished {
    Backup(backups::Finished),
    Mail(setup::Sent),
}

impl Work {
    /// Runs the slow part; it needs no lock.
    pub fn run(self) -> Done {
        let Work {
            slow,
            admin,
            from,
            now,
        } = self;
        let finished = match slow {
            Slow::Backup(slow) => Finished::Backup(slow.run(&admin, now)),
            Slow::Mail(mail) => Finished::Mail(mail.deliver()),
        };
        Done {
            finished,
            admin,
            from,
        }
    }
}

/// Replies to `request` for the helper's connections: under the service's
/// lock, except the slow part of a slow request, which runs with the lock
/// released, between a begin and a finish that each take it.
pub fn answer(service: &Mutex<Service>, request: Request) -> Response {
    let unusable = |error: &dyn std::fmt::Display| Response::Error {
        message: format!("the helper's state is unusable after a failure: {error}"),
    };
    let step = match clock::now() {
        Ok(now) => match service.lock() {
            Ok(mut service) => service.begin(request, now),
            Err(poisoned) => return unusable(&poisoned),
        },
        Err(message) => return Response::Error { message },
    };
    let work = match step {
        Step::Answered(response) => return response,
        Step::Slow(work) => work,
    };
    let done = work.run();
    match clock::now() {
        Ok(now) => match service.lock() {
            Ok(mut service) => service.finish(done, now),
            Err(poisoned) => unusable(&poisoned),
        },
        Err(message) => Response::Error { message },
    }
}

impl Service {
    /// The first step of `request`: for a slow request the server may take,
    /// its slow part to run outside the lock; for any other request, its
    /// response.
    pub fn begin(&mut self, request: Request, now: u64) -> Step {
        let slow = matches!(
            request,
            Request::MakeBackup { .. }
                | Request::CheckRestore { .. }
                | Request::EmailSetupLink { .. }
                | Request::EmailKit { .. }
        );
        if slow && !(request.changes() && self.refusing_changes(now).is_some()) {
            return self.begin_slow(request, now);
        }
        Step::Answered(self.handle(request, now))
    }

    /// Records what the slow part of a request came to and replies to it.
    pub fn finish(&mut self, done: Done, now: u64) -> Response {
        let Done {
            finished,
            admin,
            from,
        } = done;
        let answered = match finished {
            Finished::Backup(finished) => self.finished_backup(finished, &admin, &from, now),
            Finished::Mail(sent) => self.finished_mail(sent, &admin, &from, now),
        };
        match answered {
            Ok(response) => response,
            Err(message) => Response::Error { message },
        }
    }

    /// Runs a slow request's slow part while the lock is held: the way
    /// [`Service::handle`] replies to one.
    pub(super) fn slow_inline(&mut self, request: Request, now: u64) -> Response {
        match self.begin_slow(request, now) {
            Step::Answered(response) => response,
            Step::Slow(work) => {
                let done = work.run();
                self.finish(done, now)
            }
        }
    }

    fn begin_slow(&mut self, request: Request, now: u64) -> Step {
        let begun = match request {
            Request::MakeBackup {
                session,
                csrf,
                mut passphrase,
                location_databases,
            } => {
                let begun = self.begin_backup(
                    &session,
                    &csrf,
                    passphrase.as_deref(),
                    location_databases,
                    now,
                );
                if let Some(passphrase) = passphrase.as_mut() {
                    passphrase.zeroize();
                }
                begun
            }
            Request::CheckRestore {
                session,
                csrf,
                id,
                mut passphrase,
                remove_missing,
                keep_replaced,
            } => {
                let choices = Choices {
                    remove_missing,
                    keep_replaced,
                };
                let begun =
                    self.begin_check(&session, &csrf, &id, passphrase.as_deref(), choices, now);
                if let Some(passphrase) = passphrase.as_mut() {
                    passphrase.zeroize();
                }
                begun
            }
            Request::EmailSetupLink {
                session,
                csrf,
                name,
                groups,
                email,
            } => self.begin_setup_link(&session, &csrf, &name, groups.as_deref(), &email, now),
            Request::EmailKit {
                session,
                csrf,
                name,
                email,
                mut password,
                mut key,
                with_password,
                with_key,
            } => {
                let begun = self.begin_kit_email(
                    &session,
                    &csrf,
                    &name,
                    &email,
                    password.as_deref(),
                    key.as_deref(),
                    (with_password, with_key),
                    now,
                );
                if let Some(password) = password.as_mut() {
                    password.zeroize();
                }
                if let Some(key) = key.as_mut() {
                    key.zeroize();
                }
                begun
            }
            other => Ok(Step::Answered(self.handle(other, now))),
        };
        match begun {
            Ok(step) => step,
            Err(message) => Step::Answered(Response::Error { message }),
        }
    }
}
