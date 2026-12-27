//! The requests whose slow part runs with the service released: making a
//! backup and checking a restore, which read and write whole files,
//! emailing a setup link or a kit, which waits on a mail server, as does a
//! SCIM push that adds VPN users with email addresses, the steps
//! of a sign-in to the panel or the portal through an identity provider,
//! which wait on the provider, a sign-in or an owner's test through an LDAP
//! directory, which waits on the directory, the check of a Cloudflare Access token
//! when Access's keys must be read first, a log streaming destination's
//! test event, which waits on the destination, the requests to another
//! ocpanel server, which wait on that server, an owner's check of the VPN
//! users' devices, which waits on Microsoft, the join of a Matrix
//! alert channel's room when the channel is added or tested, which waits on
//! the homeserver, and a search of the audit log with a pattern, which reads
//! the whole log. [`respond`] runs the slow part between a begin and a
//! finish, each with the service claimed, so sign-ins and the VPN's location
//! checks never wait on it. It does a request's password work the same way,
//! released, in the helper's check slots, and then runs the request, or its
//! finish, again.

use crate::check_slots::CheckSlots;
use crate::exclusive::Exclusive;

use super::prepared::{Lacking, Prepared, Ran};
use super::*;
use crate::backup::Choices;
use crate::clock;

/// The next step of a request: its response, the slow part to run with the
/// service released and record with [`Service::finish`], or the password
/// work to do with the service released before it runs again.
pub enum Step {
    Ready(Response),
    Slow(Work),
    Prepare(Box<Preparing>),
}

/// Password work a run lacked, and what to run again once it is done.
pub struct Preparing {
    lacking: Box<Lacking>,
    again: Again,
}

/// What runs again once password work is done: the request from its
/// start, or the finish of its slow part.
enum Again {
    Begin(Box<Request>),
    Finish(Box<Done>),
}

/// What [`respond`] does next, with the service claimed and the password work
/// done for the request so far.
pub(super) enum Next {
    Begin(Box<Request>, Prepared),
    Finish(Box<Done>, Prepared),
}

impl Preparing {
    /// Does the password work in `slots`, with the service released.
    pub(super) fn prepare(self, slots: &CheckSlots) -> Next {
        let prepared = self.lacking.prepare(slots);
        self.again.with(prepared)
    }

    /// Does the password work here, with whatever the caller has claimed.
    #[cfg(test)]
    pub(super) fn prepare_here(self) -> Next {
        let prepared = self.lacking.prepare_here();
        self.again.with(prepared)
    }
}

impl Again {
    fn with(self, prepared: Prepared) -> Next {
        match self {
            Again::Begin(request) => Next::Begin(request, prepared),
            Again::Finish(done) => Next::Finish(done, prepared),
        }
    }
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
    /// Links to the portal's new key file, one email for each VPN user, and
    /// the users left out for having no email address.
    KeyFileLinks {
        mails: Vec<setup::Mail>,
        without_address: Vec<String>,
    },
    /// A sign-in step or check that sends requests to an identity provider.
    Provider(Box<identity::ProviderJob>),
    /// A sign-in or an owner's test that uses an LDAP directory.
    Directory(Box<directories::Job>),
    /// A read of Cloudflare Access's keys, or a wait for a running read.
    Access(cloudflare_access::Job),
    /// The setup links of the VPN users a SCIM push added, and the reply
    /// the directory gets once they are sent.
    Scim {
        reply: Response,
        mails: Vec<setup::Mail>,
    },
    /// A test event an owner sends a log streaming destination.
    LogTest(Box<log_streaming::Job>),
    /// Requests to another server.
    Server(Box<other_servers::Job>),
    /// An owner's check of the VPN users' devices.
    Devices(Box<crate::devicecheck::Job>),
    /// The join of a Matrix alert channel's room, before the channel is
    /// added or its test message is queued.
    Matrix(Box<matrix_join::Job>),
    /// A search of the audit log with a pattern.
    AuditSearch(Box<crate::audit::Search>),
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
    KeyFileLinks {
        sent: Vec<setup::Sent>,
        without_address: Vec<String>,
    },
    Provider(Box<identity::ProviderDone>),
    Directory(Box<directories::Done>),
    Access(cloudflare_access::Done),
    Scim {
        reply: Box<Response>,
        sent: Vec<setup::Sent>,
    },
    LogTest(Box<log_streaming::JobDone>),
    Server(Box<other_servers::Done>),
    Devices(Box<crate::devicecheck::Outcome>),
    Matrix(Box<matrix_join::Done>),
    AuditSearch(Result<crate::audit::Found, String>),
}

impl Work {
    /// Runs the slow part, which does not use the service.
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
            Slow::KeyFileLinks {
                mails,
                without_address,
            } => Finished::KeyFileLinks {
                sent: mails.into_iter().map(setup::Mail::deliver).collect(),
                without_address,
            },
            Slow::Provider(job) => Finished::Provider(Box::new(job.run(now))),
            Slow::Directory(job) => Finished::Directory(Box::new(job.run())),
            Slow::Access(job) => Finished::Access(job.run()),
            Slow::Scim { reply, mails } => Finished::Scim {
                reply: Box::new(reply),
                sent: mails.into_iter().map(setup::Mail::deliver).collect(),
            },
            Slow::LogTest(job) => Finished::LogTest(Box::new(log_streaming::Job::run(*job))),
            Slow::Server(job) => Finished::Server(Box::new(job.run(&admin))),
            Slow::Devices(job) => {
                Finished::Devices(Box::new(job.run(&crate::oidcexchange::public_agent(), now)))
            }
            Slow::Matrix(job) => Finished::Matrix(Box::new(job.run(now))),
            Slow::AuditSearch(search) => Finished::AuditSearch(search.run()),
        };
        Done {
            finished,
            admin,
            from,
        }
    }
}

impl Done {
    /// A copy to finish again once password work is done, for the finishes
    /// that may add an account with a password no one is told: a sign-in
    /// through an identity provider or an LDAP directory.
    fn again(&self) -> Option<Done> {
        let finished = match &self.finished {
            Finished::Provider(done) => Finished::Provider(done.clone()),
            Finished::Directory(done) => Finished::Directory(done.clone()),
            _other => return None,
        };
        Some(Done {
            finished,
            admin: self.admin.clone(),
            from: self.from.clone(),
        })
    }
}

/// Replies to `request` for the helper's connections, with the service claimed
/// except for the slow part of a slow request, which runs with the service
/// released between a begin and a finish that each take it, and for the
/// request's password work, which runs released in `slots` before the
/// request, or its finish, runs again.
pub fn respond(service: &Exclusive<Service>, slots: &CheckSlots, request: Request) -> Response {
    let mut next = Next::Begin(Box::new(request), Prepared::default());
    loop {
        let step = match (clock::now(), service.claim()) {
            (Ok(now), Ok(mut service)) => match next {
                Next::Begin(request, prepared) => service.begin(*request, prepared, now),
                Next::Finish(done, prepared) => service.finish(*done, prepared, now),
            },
            (Err(message), _held) => return Response::Error { message },
            (Ok(_now), Err(broken)) => return unusable(&broken),
        };
        next = match step {
            Step::Ready(response) => return response,
            Step::Slow(work) => Next::Finish(Box::new(work.run()), Prepared::default()),
            Step::Prepare(preparing) => preparing.prepare(slots),
        };
    }
}

/// The reply when the service cannot be used after a failure.
fn unusable(broken: &dyn std::fmt::Display) -> Response {
    Response::Error {
        message: format!("the helper's state is unusable after a failure: {broken}"),
    }
}

impl Service {
    /// The first step of `request`, with the password work `prepared` has
    /// done for it: for a slow request the server may take, its slow part to
    /// run with the service released; for any other request, its response;
    /// and for either, when it lacks password work, that work.
    pub fn begin(&mut self, request: Request, prepared: Prepared, now: u64) -> Step {
        let mut again = request.clone();
        let ran = self.with_prepared(prepared, |service| {
            if request.is_slow() && !(request.changes() && service.refusing_changes(now).is_some())
            {
                return service.begin_slow(request, now);
            }
            Step::Ready(service.answer(request, now))
        });
        match ran {
            Ran::Done(step) => {
                again.wipe();
                step
            }
            Ran::Lacking(lacking) => Step::Prepare(Box::new(Preparing {
                lacking,
                again: Again::Begin(Box::new(again)),
            })),
        }
    }

    /// Records what the slow part of a request came to and replies to it,
    /// with the password work `prepared` has done for it; or, when it lacks
    /// password work, that work.
    pub fn finish(&mut self, done: Done, prepared: Prepared, now: u64) -> Step {
        let again = done.again();
        let ran = self.with_prepared(prepared, |service| service.finish_once(done, now));
        match (ran, again) {
            (Ran::Done(response), _again) => Step::Ready(response),
            (Ran::Lacking(lacking), Some(again)) => Step::Prepare(Box::new(Preparing {
                lacking,
                again: Again::Finish(Box::new(again)),
            })),
            (Ran::Lacking(_lacking), None) => Step::Ready(Response::Error {
                message: "a slow request's finish needs password work it cannot wait for"
                    .to_owned(),
            }),
        }
    }

    /// Records what the slow part of work begun outside a request came to,
    /// such as the setup links of the users a pull added, and replies to it:
    /// work whose finish does no password work.
    pub fn finish_alone(&mut self, done: Done, now: u64) -> Response {
        match self.finish(done, Prepared::default(), now) {
            Step::Ready(response) => response,
            Step::Slow(_work) => Response::Error {
                message: "a finish returned more slow work".to_owned(),
            },
            Step::Prepare(_preparing) => Response::Error {
                message: "a finish needs password work it cannot wait for".to_owned(),
            },
        }
    }

    fn finish_once(&mut self, done: Done, now: u64) -> Response {
        let Done {
            finished,
            admin,
            from,
        } = done;
        let outcome = match finished {
            Finished::Backup(finished) => self.finished_backup(finished, &admin, &from, now),
            Finished::Mail(sent) => self.finished_mail(sent, &admin, &from, now),
            Finished::KeyFileLinks {
                sent,
                without_address,
            } => self.finished_key_file_links(sent, without_address, &admin, &from, now),
            Finished::Provider(done) => self.finished_provider(*done, &admin, &from, now),
            Finished::Directory(done) => self.finished_directory(*done, &admin, &from, now),
            Finished::Access(done) => Ok(self.finished_access(done, now)),
            Finished::Scim { reply, sent } => self
                .finished_setup_links(sent, &admin, &from, now)
                .map(|()| *reply),
            Finished::LogTest(done) => self.finished_log_test(*done, &admin, &from, now),
            Finished::Server(done) => self.finished_server(*done, &admin, &from, now),
            Finished::Devices(found) => self.finished_device_test(*found, &admin, &from, now),
            Finished::Matrix(done) => self.finished_matrix_join(*done, &admin, &from, now),
            Finished::AuditSearch(found) => found.and_then(|found| self.found_search(found)),
        };
        match outcome {
            Ok(response) => response,
            Err(message) => Response::Error { message },
        }
    }

    /// Runs a slow request's slow part with the service claimed throughout.
    /// Password work its finish lacks is done here, and the finish made
    /// again.
    pub(super) fn slow_inline(&mut self, request: Request, now: u64) -> Response {
        let work = match self.begin_slow(request, now) {
            Step::Slow(work) => work,
            Step::Ready(response) => return response,
            Step::Prepare(_preparing) => {
                return Response::Error {
                    message: "a slow request's begin returned password work".to_owned(),
                };
            }
        };
        let mut done = work.run();
        loop {
            let again = done.again();
            let response = self.finish_once(done, now);
            let Some(again) = again.filter(|_again| self.prepared.lacks()) else {
                return response;
            };
            let tools = self.tools();
            self.prepared.work_here(&tools);
            done = again;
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
            Request::EmailKeyFileLinks { session, csrf } => {
                self.begin_key_file_links(&session, &csrf, now)
            }
            Request::AccessCheck {
                token,
                place,
                from,
                service_tokens,
            } => Ok(self.begin_access(token, place, &from, service_tokens, now)),
            Request::Scim {
                token,
                method,
                path,
                params,
                body,
            } => self.begin_scim(&token, &method, &path, &params, &body, now),
            Request::SetScimDirectory {
                session,
                csrf,
                id,
                mappings,
                clash,
            } => self.set_scim_directory(&session, &csrf, id, mappings, clash, now),
            Request::DecideScimAdoption {
                session,
                csrf,
                user,
                approve,
            } => self.decide_scim_adoption(&session, &csrf, &user, approve, now),
            Request::TestLogDestination { session, csrf, id } => {
                self.test_log_destination(&session, &csrf, id, now)
            }
            Request::AddServer {
                session,
                csrf,
                form,
            } => self.begin_keeping_server(&session, &csrf, None, &form, now),
            Request::ChangeServer {
                session,
                csrf,
                id,
                form,
            } => self.begin_keeping_server(&session, &csrf, Some(id), &form, now),
            Request::CheckServer { session, csrf, id } => {
                self.begin_server_check(&session, &csrf, id, now)
            }
            Request::ReadServer { session, id, part } => {
                self.begin_server_read(&session, id, part, now)
            }
            Request::ChangeOnServer {
                session,
                csrf,
                id,
                change,
            } => self.begin_change_on_server(&session, &csrf, id, change, now),
            Request::CheckDevices { session, csrf } => self.begin_device_test(&session, &csrf, now),
            Request::AddAlertChannel {
                session,
                csrf,
                mut channel,
                events,
            } => {
                let begun = self.begin_alert_channel(&session, &csrf, &channel, &events, now);
                channel.wipe();
                begun
            }
            Request::TestAlertChannel { session, csrf, id } => {
                self.begin_alert_test(&session, &csrf, id, now)
            }
            Request::ListAudit {
                session,
                before,
                filter,
                survey,
            } if filter.has_pattern() => {
                self.begin_audit_search(&session, before, &filter, survey, now)
            }
            request @ (Request::ProviderSignInBegin { .. }
            | Request::ProviderSignInFinish { .. }
            | Request::TestIdentityProvider { .. }
            | Request::Portal {
                request:
                    PortalRequest::ProviderSignInBegin { .. }
                    | PortalRequest::ProviderSignInFinish { .. },
            }) => self.begin_provider(request, now),
            request @ (Request::DirectorySignIn { .. }
            | Request::TestDirectory { .. }
            | Request::Portal {
                request: PortalRequest::DirectorySignIn { .. },
            }) => self.begin_directory(request, now),
            other => Ok(Step::Ready(self.answer(other, now))),
        };
        match begun {
            Ok(step) => step,
            Err(message) => Step::Ready(Response::Error { message }),
        }
    }
}
