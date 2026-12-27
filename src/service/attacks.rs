//! The attack protection at work. `crate::guard` records and decides. Here the
//! sign-ins are checked with it, the admins are told what followed, the
//! firewall is closed during a lockdown, and the page is filled and does what
//! an admin orders there.

use std::sync::mpsc::Sender;
#[cfg(any(unix, debug_assertions))]
use std::sync::mpsc::{Receiver, RecvTimeoutError};
#[cfg(any(unix, debug_assertions))]
use std::time::Duration;

use super::attack_signals::{Exchanged, PARTNER_FOR};
use super::*;
#[cfg(any(unix, debug_assertions))]
use crate::clock;
use crate::events::Protected;
#[cfg(any(unix, debug_assertions))]
use crate::exclusive::Exclusive;
use crate::guard::{self, By, Guard, Happened, Noted, OnGuess, Origin, Pause, Rules, SignIn};
use crate::lockdown::Wall;
use crate::locks::Lengths;
use crate::metrics;
use crate::protocol::{AccountStanding, AttackView};
use crate::units;

/// How often what the guard recorded is written while nothing begins or ends,
/// in seconds.
const SAVE_EVERY: u64 = 60;

/// The accounts on one page of the list.
const ACCOUNTS_PAGE: usize = 100;

/// The longest lockdown that ends by itself, in minutes.
const LONGEST_LOCKDOWN: u64 = 1440;

/// How long after an alert to a VPN user's refused sign-in the admins are
/// alerted to the next one, in seconds.
const ALERT_AGAIN: u64 = 3600;

/// What occtl calls the state of a session that the session script let in.
const CONNECTED: &str = "connected";

/// The audit actions of what an admin orders on the page.
const LOCK_DOWN: &str = "attack.lockdown";
const END_LOCKDOWN: &str = "attack.lockdown.end";
const LIFT: &str = "attack.account.unlock";
const FORGET: &str = "attack.account.forget";

/// The attack protection as the service keeps it.
pub(super) struct Attacks {
    pub(super) guard: Guard,
    /// The settings in force, which each regular look reads again.
    pub(super) rules: Rules,
    /// The VPN's own networks, which its clients get their addresses from.
    pub(super) pools: Vec<Network>,
    /// How the exchange of signals with each of the other servers goes, by
    /// their numbers.
    pub(super) exchanged: BTreeMap<u32, Exchanged>,
    /// The addresses of the servers that exchange signals with this one, each
    /// with the last exchange.
    pub(super) partners: BTreeMap<IpAddr, u64>,
    /// When the guard's file was last written, and whether something that
    /// must not wait for the next time began or ended since.
    saved: u64,
    pub(super) urgent: bool,
    /// When the admins were last alerted to a refused sign-in of each VPN
    /// user, within the last hour.
    refused: BTreeMap<String, u64>,
    /// Wakes the thread that takes the regular look; none where there is no
    /// such thread.
    wake: Option<Sender<()>>,
    /// What came of the last change to the firewall's rules for a lockdown;
    /// none before the first.
    walled: Option<Result<(), String>>,
}

impl Attacks {
    /// The attack protection with what `guard` recorded, before the settings
    /// are read. `lockout` is PANEL_LOCKOUT_MINUTES in seconds.
    pub(super) fn new(guard: Guard, lockout: u64, wake: Option<Sender<()>>) -> Attacks {
        Attacks {
            guard,
            rules: Rules::unset(lockout),
            pools: Vec::new(),
            exchanged: BTreeMap::new(),
            partners: BTreeMap::new(),
            saved: 0,
            urgent: false,
            refused: BTreeMap::new(),
            wake,
            walled: None,
        }
    }
}

/// Both outcomes as one, with what each one that failed says.
pub(super) fn both(first: Result<(), String>, second: Result<(), String>) -> Result<(), String> {
    match (first, second) {
        (Ok(()), second) => second,
        (first, Ok(())) => first,
        (Err(first), Err(second)) => Err(format!("{first}; {second}")),
    }
}

/// Takes the regular look until nothing can wake it any longer: at start,
/// every `signals::EVERY` seconds, and at once when the service wakes it.
/// `load` makes the firewall's rules match the lockdown, or takes them out
/// while there is none. A failure is written to the console when it is new,
/// and each look tries again.
#[cfg(any(unix, debug_assertions))]
pub fn keep_watching_attacks(
    service: &Exclusive<Service>,
    woken: &Receiver<()>,
    load: &dyn Fn(Option<&Wall>) -> Result<(), String>,
) {
    let mut loaded = None;
    let mut told: Option<String> = None;
    loop {
        while woken.try_recv().is_ok() {}
        let problem = look(service, &mut loaded, load).err();
        if let Some(problem) = &problem
            && told.as_ref() != Some(problem)
        {
            crate::console::log_warn!("helper", "attack protection: {problem}");
        }
        told = problem;
        let rest = Duration::from_secs(guard::signals::EVERY);
        if matches!(
            woken.recv_timeout(rest),
            Err(RecvTimeoutError::Disconnected)
        ) {
            return;
        }
    }
}

/// One regular look. The firewall's rules are changed with the service
/// released, when they are to differ from what this process `loaded`; before
/// the first time, rules that an earlier process left are replaced too.
#[cfg(any(unix, debug_assertions))]
fn look(
    service: &Exclusive<Service>,
    loaded: &mut Option<Option<Wall>>,
    load: &dyn Fn(Option<&Wall>) -> Result<(), String>,
) -> Result<(), String> {
    let unusable = |broken: &dyn std::fmt::Display| {
        format!("the helper's state is unusable after a failure: {broken}")
    };
    let now = clock::now()?;
    let (watched, wanted) = match service.claim() {
        Ok(mut service) => (service.watch_attacks(now), service.wanted_wall(now)),
        Err(broken) => return Err(unusable(&broken)),
    };
    let wanted = match wanted {
        Ok(wanted) => wanted,
        Err(error) => return both(watched, Err(error)),
    };
    if loaded.as_ref() == Some(&wanted) {
        return watched;
    }
    let done = load(wanted.as_ref());
    match service.claim() {
        Ok(mut service) => service.attacks.walled = Some(done.clone()),
        Err(broken) => return Err(unusable(&broken)),
    }
    if done.is_ok() {
        *loaded = Some(wanted);
    }
    both(watched, done)
}

/// Where a sign-in comes from.
#[derive(Debug, Clone, Copy)]
pub struct Spot {
    pub(super) address: IpAddr,
    /// Whether the account signed in from there, or with the same browser,
    /// before. While nothing is recorded, every place counts as known.
    pub(super) known: bool,
}

impl Spot {
    /// Where the password of a sign-in waiting for its second factor came
    /// from.
    pub(super) fn of(pending: &PendingSignIn) -> Spot {
        Spot {
            address: pending.from,
            known: pending.known,
        }
    }

    /// The place of an open session, which counts as known.
    pub(super) fn of_session(address: IpAddr) -> Spot {
        Spot {
            address,
            known: true,
        }
    }
}

/// What the admins are told.
struct Told<'a> {
    did: Protected,
    account: Option<(AccountKind, &'a str)>,
    /// The address it came from, when it came from one.
    from: Option<&'a str>,
    detail: String,
}

impl Told<'_> {
    /// Something about the whole server.
    fn server(did: Protected, detail: String) -> Told<'static> {
        Told {
            did,
            account: None,
            from: None,
            detail,
        }
    }
}

/// The audit action of something the attack protection did by itself; none
/// for the refusal of a VPN sign-in, which Live events lists.
fn action_of(did: Protected) -> Option<&'static str> {
    Some(match did {
        Protected::Attack => "attack.begin",
        Protected::AttackOver => "attack.end",
        Protected::LockedDown => LOCK_DOWN,
        Protected::Extended => "attack.lockdown.extend",
        Protected::LockdownOver => END_LOCKDOWN,
        Protected::Limited => "attack.account.lock",
        Protected::Guessed => "attack.account.guessed",
        Protected::Refused => return None,
    })
}

/// An account as the audit log names it.
fn account_words(kind: AccountKind, name: &str) -> String {
    match kind {
        AccountKind::Vpn => format!("VPN user {name}"),
        AccountKind::Admin => format!("admin {name}"),
    }
}

/// Until when a pause lasts, as the words that follow why there is one.
fn pause_words(pause: Pause, now: u64) -> String {
    let more = |until: u64| format!("for {} more", units::span(until.saturating_sub(now)));
    match pause {
        Pause::Lockdown(Some(until)) => format!("the server is locked down {}", more(until)),
        Pause::Lockdown(None) => "the server is locked down until an admin ends that".to_owned(),
        Pause::Account(Some(until)) => format!(
            "the account is locked after many failed sign-ins, {}",
            more(until)
        ),
        Pause::Account(None) => "the account is locked, since its password was probably guessed, \
                                 until that changes or an admin lifts the lock"
            .to_owned(),
    }
}

impl Service {
    /// Whether sign-ins are recorded and checked. The protection is on, and
    /// the first regular look has begun to record.
    pub(super) fn guarding(&self) -> bool {
        self.attacks.rules.on() && self.attacks.guard.records()
    }

    /// Reads the settings and the VPN's own networks again.
    pub(super) fn read_attack_rules(&mut self) -> Result<(), String> {
        let mut rules = self.setting(|get| Rules::read(get, 0))?;
        rules.lockout = self.policy.lockout;
        let (double, longest) = (rules.doubles(), rules.longest_lock);
        self.limiter.set_growth(double, longest);
        self.portal_limiter.set_growth(double, longest);
        self.portal_lockout.set_growth(double, longest);
        if rules.signals && !self.attacks.rules.signals {
            self.attacks.guard.hear_anew();
        }
        self.attacks.rules = rules;
        self.attacks.pools = self.vpn_networks()?;
        Ok(())
    }

    /// Whether every sign-in from `address` counts as known: it is private,
    /// one of the VPN's own, or in the trusted networks.
    pub(super) fn is_trusted(&self, address: IpAddr) -> bool {
        let private = match alerts::is_private(address) {
            Ok(private) => private,
            Err(error) => {
                crate::console::log_warn!("helper", "attack protection: {error}");
                false
            }
        };
        private
            || net::any_contains(&self.policy.lan_networks, address)
            || net::any_contains(&self.attacks.pools, address)
    }

    /// The sign-in of the account from `address`, as the guard records it. A
    /// provider that cannot be looked up is reported and left out.
    pub(super) fn guarded(&self, kind: AccountKind, name: &str, address: IpAddr) -> SignIn {
        let address = address.to_canonical();
        let trusted = self.is_trusted(address);
        let provider = match &self.locations.atlas {
            Some(atlas) if !trusted => match atlas.provider(address) {
                Ok(provider) => provider,
                Err(error) => {
                    crate::console::log_warn!("helper", "attack protection: {error}");
                    None
                }
            },
            Some(_) | None => None,
        };
        SignIn {
            kind,
            name: name.to_owned(),
            origin: Origin {
                network: guard::network_of(address),
                provider,
                trusted,
            },
        }
    }

    /// Whether the account signed in from there before, or with the browser
    /// whose cookie is `browser`. Every place counts as known while nothing
    /// is recorded.
    pub(super) fn knows_place(&self, sign_in: &SignIn, browser: Option<&str>, now: u64) -> bool {
        !self.guarding()
            || self
                .attacks
                .guard
                .knows(sign_in, browser, &self.attacks.rules, now)
    }

    /// Where a sign-in of the account comes from, with the browser whose
    /// cookie is `browser`.
    pub(super) fn spot(
        &self,
        kind: AccountKind,
        name: &str,
        address: IpAddr,
        browser: Option<&str>,
        now: u64,
    ) -> Spot {
        let sign_in = self.guarded(kind, name, address);
        Spot {
            address,
            known: self.knows_place(&sign_in, browser, now),
        }
    }

    /// Where a sign-in through a directory comes from, before the directory
    /// tells whose it is. The name typed there need not be the account's: for
    /// a name nobody signed in with, a place counts as known when any account
    /// of the kind signed in from that network or with that browser.
    pub(super) fn typed_spot(
        &self,
        kind: AccountKind,
        name: &str,
        address: IpAddr,
        browser: Option<&str>,
        now: u64,
    ) -> Spot {
        let spot = self.spot(kind, name, address, browser, now);
        if spot.known || self.attacks.guard.has_account(kind, name) {
            return spot;
        }
        let rules = Rules {
            known: guard::Known::Networks,
            ..self.attacks.rules
        };
        let origin = self.guarded(kind, name, address).origin;
        let known = self
            .attacks
            .guard
            .anyone_knows(kind, &origin, browser, &rules, now);
        Spot { address, known }
    }

    /// Refuses a password sign-in from an unknown place while those are
    /// paused, before the password is checked, and audits it as `action`;
    /// whether it did.
    pub(super) fn paused(
        &mut self,
        kind: AccountKind,
        name: &str,
        spot: Spot,
        action: &str,
        now: u64,
    ) -> Result<bool, String> {
        let did = "refused without a look at the password";
        Ok(self
            .refuse_paused((kind, name), spot, action, did, now)?
            .is_some())
    }

    /// Does the same once a directory found the password right. While the
    /// account is locked, that password was probably guessed.
    pub(super) fn paused_although_right(
        &mut self,
        kind: AccountKind,
        name: &str,
        spot: Spot,
        action: &str,
        now: u64,
    ) -> Result<bool, String> {
        let did = "password accepted, but the sign-in was refused";
        let pause = self.refuse_paused((kind, name), spot, action, did, now)?;
        if let Some(Pause::Account(_until)) = pause {
            let noted = Noted::Guessed {
                kind,
                name: name.to_owned(),
                from: spot.address.to_string(),
            };
            self.note_guarded(noted, now)?;
        }
        Ok(pause.is_some())
    }

    /// Counts and audits the refusal of the account's sign-in from an unknown
    /// place, with what the audit log says was done; the pause it is refused
    /// for, none when it is not refused.
    fn refuse_paused(
        &mut self,
        (kind, name): (AccountKind, &str),
        spot: Spot,
        action: &str,
        did: &str,
        now: u64,
    ) -> Result<Option<Pause>, String> {
        if spot.known {
            return Ok(None);
        }
        let Some(pause) = self.attacks.guard.paused(kind, name, now) else {
            return Ok(None);
        };
        let sign_in = self.guarded(kind, name, spot.address);
        self.note_guarded(Noted::Refused { sign_in }, now)?;
        self.audit.record(
            now,
            name,
            &spot.address.to_string(),
            action,
            Outcome::Denied,
            &format!(
                "{did}: {}, and neither the network nor the browser is one the account used \
                 before",
                pause_words(pause, now)
            ),
        )?;
        Ok(Some(pause))
    }

    /// Counts a failed sign-in when it comes from an unknown place. `listed`
    /// tells whether the server has the account. Returns whether that is all
    /// it counts for: the ordinary lockout of the account is then left out,
    /// so that nobody elsewhere locks its user out.
    pub(super) fn failed_elsewhere(
        &mut self,
        kind: AccountKind,
        name: &str,
        spot: Spot,
        listed: bool,
        now: u64,
    ) -> Result<bool, String> {
        self.failed_late(kind, name, spot, listed, now, now)
    }

    /// Does the same for a sign-in that failed at `at`, before `now`.
    fn failed_late(
        &mut self,
        kind: AccountKind,
        name: &str,
        spot: Spot,
        listed: bool,
        at: u64,
        now: u64,
    ) -> Result<bool, String> {
        if spot.known {
            return Ok(false);
        }
        let sign_in = self.guarded(kind, name, spot.address);
        let exists = listed || self.attacks.guard.has_account(kind, name);
        self.note_guarded_late(Noted::Failed { sign_in, exists }, at, now)?;
        Ok(self.guarding() && self.attacks.rules.account_failures > 0)
    }

    /// Records where the account signed in from.
    pub(super) fn signed_in_from(
        &mut self,
        kind: AccountKind,
        name: &str,
        address: IpAddr,
        now: u64,
    ) -> Result<(), String> {
        if !self.guarding() {
            return Ok(());
        }
        let sign_in = self.guarded(kind, name, address);
        match sign_in.origin.trusted {
            true => Ok(()),
            false => self.note_guarded(Noted::SignedIn { sign_in }, now),
        }
    }

    /// Lifts the account's lock, as after its password changed.
    pub(super) fn account_cleared(
        &mut self,
        kind: AccountKind,
        name: &str,
        now: u64,
    ) -> Result<(), String> {
        let name = name.to_owned();
        self.note_guarded(Noted::Cleared { kind, name }, now)
    }

    /// For how many seconds the firewall blocks `network` now, by itself and
    /// for `first` seconds the first time.
    pub(super) fn block_seconds(&mut self, network: &str, first: u64, now: u64) -> u64 {
        if !self.guarding() || !self.attacks.rules.double {
            return first;
        }
        let lengths = Lengths {
            first,
            longest: self.attacks.rules.longest_block,
            double: true,
        };
        self.attacks.guard.block_length(network, &lengths, now)
    }

    /// Records that a packet Suricata blocked locked the VPN user, for the
    /// servers that lock the user too.
    pub(super) fn user_locked(&mut self, name: &str, now: u64) -> Result<(), String> {
        let locked = Noted::Locked {
            name: name.to_owned(),
        };
        self.note_guarded(locked, now)
    }

    /// Lifts the VPN user's lock, as an admin or a directory unlocks the
    /// user, whom no other server's lock then locks again.
    pub(super) fn user_unlocked(&mut self, name: &str, now: u64) -> Result<(), String> {
        let unlocked = Noted::Unlocked {
            name: name.to_owned(),
        };
        self.note_guarded(unlocked, now)?;
        self.account_cleared(AccountKind::Vpn, name, now)
    }

    /// Whether failed sign-ins locked the account for the places it never
    /// signed in from.
    pub(super) fn locked_elsewhere(&self, kind: AccountKind, name: &str, now: u64) -> bool {
        self.attacks
            .guard
            .accounts()
            .any(|(of, account, seen)| of == kind && account == name && seen.strikes.locked(now))
    }

    /// Forgets the account, which is removed.
    pub(super) fn account_gone(
        &mut self,
        kind: AccountKind,
        name: &str,
        now: u64,
    ) -> Result<(), String> {
        let name = name.to_owned();
        self.note_guarded(Noted::Removed { kind, name }, now)
    }

    /// The cookie for the browser an admin's session `token` was just signed
    /// in with; none for a session that waits for something.
    pub(super) fn remember_admin(
        &mut self,
        token: &str,
        browser: Option<&str>,
        now: u64,
    ) -> Result<Response, String> {
        let cookie = match self.full_session(token, now) {
            Some(session) => {
                self.browser_cookie(AccountKind::Admin, &session.admin, browser, now)?
            }
            None => None,
        };
        let lifetime = self.attacks.rules.known_for;
        Ok(Response::Browser { cookie, lifetime })
    }

    /// Does the same for a session at the portal.
    pub(super) fn remember_user(
        &mut self,
        token: &str,
        browser: Option<&str>,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = self
            .portal_sessions
            .touch(token, now)
            .filter(|session| session.scope == PortalScope::Full);
        let cookie = match session {
            Some(session) => self.browser_cookie(AccountKind::Vpn, &session.user, browser, now)?,
            None => None,
        };
        let lifetime = self.attacks.rules.known_for;
        Ok(PortalResponse::Browser { cookie, lifetime })
    }

    /// The cookie for the browser the account just signed in with, which has
    /// the cookie `browser` from earlier sign-ins; none while nothing is
    /// recorded.
    fn browser_cookie(
        &mut self,
        kind: AccountKind,
        name: &str,
        browser: Option<&str>,
        now: u64,
    ) -> Result<Option<String>, String> {
        if !self.guarding() {
            return Ok(None);
        }
        let (new, noted) = self.attacks.guard.browser(kind, name, browser)?;
        self.note_guarded(noted, now)?;
        Ok(new.or_else(|| browser.map(str::to_owned)))
    }

    /// Records `noted` and does what follows from it. A replica records it
    /// too, and leaves what follows to its primary.
    pub(super) fn note_guarded(&mut self, noted: Noted, now: u64) -> Result<(), String> {
        self.note_guarded_late(noted, now, now)
    }

    /// Does the same for what happened at `at`, before `now`.
    fn note_guarded_late(&mut self, noted: Noted, at: u64, now: u64) -> Result<(), String> {
        if !self.guarding() {
            return Ok(());
        }
        let rules = self.attacks.rules;
        if self.is_replica() {
            return match self.attacks.guard.note_for_primary(noted, &rules, at) {
                Some(noted) => self.forward(Forwarded::Guard { noted, at }),
                None => Ok(()),
            };
        }
        let happened = self.attacks.guard.note_late(&noted, &rules, at, now);
        self.follow_attacks(happened, now)
    }

    /// Records what a replica noted at `at`.
    pub(super) fn take_guarded(&mut self, noted: &Noted, at: u64, now: u64) -> Result<(), String> {
        if !self.guarding() {
            return Ok(());
        }
        let rules = self.attacks.rules;
        let happened = self.attacks.guard.note_late(noted, &rules, at, now);
        self.follow_attacks(happened, now)
    }

    /// Records again what this replica noted and its primary has not taken
    /// yet, after the primary's copy replaced the file.
    pub(super) fn note_guarded_again(&mut self, noted: &Noted, at: u64) {
        let rules = self.attacks.rules;
        self.attacks
            .guard
            .note_for_primary(noted.clone(), &rules, at);
    }

    /// Does what follows from what the guard saw. Each part is tried; the
    /// failures come back together.
    pub(super) fn follow_attacks(
        &mut self,
        happened: Vec<Happened>,
        now: u64,
    ) -> Result<(), String> {
        let mut failures = Vec::new();
        for one in happened {
            if let Err(error) = self.follow_attack(one, now) {
                failures.push(error);
            }
        }
        match failures.is_empty() {
            true => Ok(()),
            false => Err(failures.join("; ")),
        }
    }

    fn follow_attack(&mut self, happened: Happened, now: u64) -> Result<(), String> {
        let mut alerts = true;
        let told = match &happened {
            Happened::NewNetwork => {
                if self.attacks.guard.state.lockdown.is_some() {
                    self.wake_attacks();
                }
                return Ok(());
            }
            Happened::Attack { tally, locks_from } => {
                let later = match locks_from {
                    Some(from) if *from > self.attacks.guard.state.truce => format!(
                        "; for {} more the server records where its accounts sign in from, and \
                         does not lock itself down",
                        units::span(from.saturating_sub(now))
                    ),
                    Some(from) => format!(
                        "; since an admin ended a lockdown, the server does not lock itself down \
                         for {} more",
                        units::span(from.saturating_sub(now))
                    ),
                    None => String::new(),
                };
                Told::server(Protected::Attack, format!("{}{later}", tally.words()))
            }
            Happened::AttackOver => Told::server(
                Protected::AttackOver,
                format!(
                    "there were few failed sign-ins for {} minutes",
                    guard::WINDOW / 60
                ),
            ),
            Happened::LockedDown => Told::server(Protected::LockedDown, self.lockdown_words(now)),
            Happened::Extended => {
                alerts = false;
                let tally = self.attacks.guard.tally(&self.attacks.rules, now);
                Told::server(
                    Protected::Extended,
                    format!(
                        "the attack goes on, with {}; {}",
                        tally.words(),
                        self.lockdown_end(now)
                    ),
                )
            }
            Happened::LockdownOver(lockdown) => Told::server(
                Protected::LockdownOver,
                format!(
                    "it lasted {}",
                    units::span(now.saturating_sub(lockdown.since))
                ),
            ),
            Happened::Limited { kind, name, until } => {
                alerts = self.attacks.guard.state.lockdown.is_none();
                Told {
                    did: Protected::Limited,
                    account: Some((*kind, name)),
                    from: None,
                    detail: format!(
                        "after many failed sign-ins from elsewhere, only networks and browsers \
                         the account used before can sign in to it, for {}",
                        units::span(until.saturating_sub(now))
                    ),
                }
            }
            Happened::Guessed { kind, name, from } => {
                let address = from.parse::<IpAddr>().is_ok().then_some(from.as_str());
                let place = match address {
                    Some(_address) => String::new(),
                    None => format!(" on {from}"),
                };
                let rest = match self.attacks.rules.guessed {
                    OnGuess::Lock => {
                        "it stays locked for other networks until its password changes or an \
                         admin lifts the lock"
                    }
                    OnGuess::Alert => "its lock ends when it was to end",
                };
                Told {
                    did: Protected::Guessed,
                    account: Some((*kind, name)),
                    from: address,
                    detail: format!(
                        "the right password came from an unknown network{place} while the \
                         account was locked after many failed sign-ins; {rest}"
                    ),
                }
            }
        };
        self.attacks.urgent = true;
        self.wake_attacks();
        let audited = match told.account {
            Some((kind, name)) => format!("{}: {}", account_words(kind, name), told.detail),
            None => told.detail.clone(),
        };
        self.tell(&told, alerts, now);
        match action_of(told.did) {
            Some(action) => self.audit.record(
                now,
                blocklist::AUTOMATIC,
                told.from.unwrap_or(LOCAL),
                action,
                Outcome::Allowed,
                &audited,
            ),
            None => Ok(()),
        }
    }

    /// Has the thread of the regular look look again at once, if one runs.
    pub(super) fn wake_attacks(&self) {
        if let Some(wake) = &self.attacks.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("helper", "attack protection: {error}");
        }
    }

    /// Whom the firewall is to let connect to ocserv; none while everyone
    /// may: without a lockdown, where no password alone opens the VPN, and
    /// behind a proxy, whose address is the only one the firewall sees.
    pub(super) fn wanted_wall(&self, now: u64) -> Result<Option<Wall>, String> {
        let Attacks {
            guard,
            rules,
            pools,
            ..
        } = &self.attacks;
        if !self.guarding() || guard.state.lockdown.is_none() {
            return Ok(None);
        }
        let config = ServerConfig::read(&self.ocserv_config)?;
        if config.behind_proxy() || !config.password_sign_in() {
            return Ok(None);
        }
        let (networks, providers) = guard.known(rules, now);
        Ok(Some(Wall {
            ports: config.ports()?,
            exempt: [
                self.policy.lan_networks.as_slice(),
                self.countries.environment.exempt.as_slice(),
                pools.as_slice(),
            ]
            .concat(),
            networks,
            providers,
        }))
    }

    /// Why everyone can still connect to ocserv during the lockdown in force;
    /// none when the firewall keeps the others out, and without a lockdown.
    fn open_firewall(&self) -> Result<Option<String>, String> {
        if self.attacks.guard.state.lockdown.is_none() {
            return Ok(None);
        }
        let config = ServerConfig::read(&self.ocserv_config)?;
        if !config.password_sign_in() {
            return Ok(Some(
                "no password alone signs users in to the VPN, so it stays open to every network"
                    .to_owned(),
            ));
        }
        if config.behind_proxy() {
            return Ok(Some(
                "clients connect through a proxy (listen-proxy-proto), so the firewall does not \
                 see their addresses"
                    .to_owned(),
            ));
        }
        Ok(match &self.attacks.walled {
            Some(Err(why)) => Some(why.clone()),
            Some(Ok(())) | None => None,
        })
    }

    /// Why the server is locked down, and until when.
    fn lockdown_words(&self, now: u64) -> String {
        let why = match &self.attacks.guard.state.lockdown {
            Some(lockdown) => lockdown.why.as_str(),
            None => "",
        };
        format!(
            "{why}; only networks and browsers an account used before can sign in to it, {}",
            self.lockdown_end(now)
        )
    }

    /// When the lockdown in force ends.
    fn lockdown_end(&self, now: u64) -> String {
        match &self.attacks.guard.state.lockdown {
            Some(lockdown) => match lockdown.until {
                Some(until) => format!("for {}", units::span(until.saturating_sub(now))),
                None => "until an admin ends that".to_owned(),
            },
            None => "not any longer".to_owned(),
        }
    }

    /// Puts what the attack protection did on the Live events page, and alerts
    /// the admins who chose attack alerts to it when `alerts`.
    fn tell(&mut self, told: &Told<'_>, alerts: bool, now: u64) {
        let (user, admin) = match told.account {
            Some((AccountKind::Vpn, name)) => (Some(name.to_owned()), None),
            Some((AccountKind::Admin, name)) => (None, Some(name.to_owned())),
            None => (None, None),
        };
        let details: Vec<String> = told
            .from
            .map(|from| format!("{from}{}", self.address_words(from)))
            .into_iter()
            .chain(admin.as_ref().map(|_admin| "Admin".to_owned()))
            .collect();
        let text = [
            told.did.title(user.as_deref().or(admin.as_deref())),
            details.join(" · "),
            format!("• {}", capitalized(&told.detail)),
            format!("Details: {}/bans/attacks", self.panel_origin),
        ]
        .into_iter()
        .filter(|line| !line.is_empty())
        .collect::<Vec<String>>()
        .join("\n");
        self.show_event(Event {
            time: now,
            what: What::Protection {
                did: told.did,
                user,
                admin,
                from: told.from.map(str::to_owned),
                detail: told.detail.clone(),
            },
        });
        if alerts {
            self.alert_admins(Topic::Attacks, &text, now);
        }
    }

    /// Refuses a VPN sign-in from an unknown network while those are paused,
    /// where ocserv found the password right, and passes that to `deliver`;
    /// what became of it, none when the sign-in is not refused.
    pub(super) fn refuse_vpn_sign_in(
        &mut self,
        sign_in: &VpnSignIn,
        now: u64,
        deliver: &mut dyn FnMut(&LocationVerdict) -> Result<(), String>,
    ) -> Option<VpnCheck> {
        let address = match address_in(&sign_in.from) {
            Ok(address) => address,
            Err(error) => {
                crate::console::log_warn!("helper", "attack protection: {error}");
                return None;
            }
        };
        let pause = self.vpn_pause(sign_in, address, now)?;
        let verdict = LocationVerdict::Locked {
            why: format!(
                "the user did not sign in from this network before, and {}",
                pause_words(pause, now)
            ),
        };
        if let Err(problem) = deliver(&verdict) {
            return Some(VpnCheck::Undelivered { problem });
        }
        let unsaved = self.vpn_paused(&sign_in.user, address, pause, now).err();
        Some(VpnCheck::Delivered { unsaved })
    }

    /// Why the attack protection refuses `sign_in` to the VPN from `address`,
    /// where ocserv found the password right; none when it does not. A client
    /// that connects again with the cookie of an earlier sign-in is let in,
    /// and so is one with a certificate or from an identity provider, since a
    /// guessed password opens neither.
    fn vpn_pause(&mut self, sign_in: &VpnSignIn, address: IpAddr, now: u64) -> Option<Pause> {
        if !self.guarding() {
            return None;
        }
        let account = self.guarded(AccountKind::Vpn, &sign_in.user, address);
        if self.knows_place(&account, None, now) {
            return None;
        }
        let pause = self
            .attacks
            .guard
            .paused(account.kind, &account.name, now)?;
        let proven = sign_in
            .method
            .as_deref()
            .is_some_and(|method| method == "oidc" || method.starts_with("certificate"));
        (!proven && !self.connects_again(sign_in)).then_some(pause)
    }

    /// Whether the client connects with the cookie of a sign-in that had a
    /// session before. A list of sessions that cannot be read is reported,
    /// and the sign-in counts as a new one.
    fn connects_again(&mut self, sign_in: &VpnSignIn) -> bool {
        let sessions = match self.control.sessions() {
            Ok(sessions) => sessions,
            Err(error) => {
                crate::console::log_warn!(
                    "helper",
                    "attack protection: whether {} connects again is unknown: {error}",
                    sign_in.user
                );
                return false;
            }
        };
        sessions
            .into_iter()
            .find(|session| Some(session.id) == sign_in.session)
            .and_then(|session| session.sign_in)
            .is_some_and(|name| self.attacks.guard.had_session(&name))
    }

    /// Records that `user`'s sign-in to the VPN from `address` was refused
    /// although the password was right. While the account is locked, that
    /// password was probably guessed, unless a code was right too.
    fn vpn_paused(
        &mut self,
        user: &str,
        address: IpAddr,
        pause: Pause,
        now: u64,
    ) -> Result<(), String> {
        let from = address.to_string();
        let kind = AccountKind::Vpn;
        let guessed = matches!(pause, Pause::Account(_))
            && !self.attacks.guard.is_guessed(kind, user, now)
            && self.codes_and_key(user)? != (true, true);
        if guessed {
            let noted = Noted::Guessed {
                kind,
                name: user.to_owned(),
                from: from.clone(),
            };
            self.note_guarded(noted, now)?;
        }
        if !guessed || self.is_replica() {
            let told = Told {
                did: Protected::Refused,
                account: Some((kind, user)),
                from: Some(&from),
                detail: format!(
                    "the password was right, but the user did not sign in from this network \
                     before, and {}; if it was not the user, their password was guessed and has \
                     to be changed",
                    pause_words(pause, now)
                ),
            };
            let alerts = !self.attacks.refused.contains_key(user);
            if alerts {
                self.attacks.refused.insert(user.to_owned(), now);
            }
            self.tell(&told, alerts, now);
        }
        Ok(())
    }

    /// Counts the failed sign-ins to the VPN among `events` that come from
    /// unknown networks, each at its own time, since the events of a while
    /// are read at once after the helper was stopped. `users` are those of
    /// the password file, or why it cannot be read.
    pub(super) fn count_vpn_failures(
        &mut self,
        events: &[Event],
        users: &Result<Vec<vpnusers::VpnUser>, String>,
        now: u64,
    ) -> Result<(), String> {
        let listed = |name: &str| {
            users
                .as_ref()
                .is_ok_and(|users| users.iter().any(|user| user.name == name))
        };
        if !self.guarding() {
            return Ok(());
        }
        let mut problems = Vec::new();
        for event in events {
            let What::SignInFailed {
                user,
                from: Some(from),
            } = &event.what
            else {
                continue;
            };
            let at = event.time.min(now);
            let counted = address_in(from).and_then(|address| {
                let spot = self.spot(AccountKind::Vpn, user, address, None, at);
                self.failed_late(AccountKind::Vpn, user, spot, listed(user), at, now)
            });
            if let Err(problem) = counted {
                problems.push(problem);
            }
        }
        match problems.is_empty() {
            true => Ok(()),
            false => Err(problems.join("; ")),
        }
    }

    /// The regular look: reads the settings again, begins or ends the
    /// recording, ends what is over, and writes what changed. A replica tells
    /// its primary how many sign-ins it refused and leaves the rest to it.
    pub fn watch_attacks(&mut self, now: u64) -> Result<(), String> {
        self.read_attack_rules()?;
        self.attacks
            .refused
            .retain(|_user, told| now < *told + ALERT_AGAIN);
        self.attacks
            .partners
            .retain(|_address, last| now < *last + PARTNER_FOR);
        if self.is_replica() {
            return match self.attacks.guard.refusals() {
                Some(noted) => self.forward(Forwarded::Guard { noted, at: now }),
                None => Ok(()),
            };
        }
        if !self.attacks.rules.on() {
            if self.attacks.guard.records() {
                self.attacks.guard.stop();
                self.save_attacks(now)?;
            }
            return self.follow_blocks(now);
        }
        if !self.attacks.guard.records() {
            self.attacks
                .guard
                .begin(self.locations.learning.providers(), now)?;
            self.attacks.urgent = true;
        }
        let rules = self.attacks.rules;
        let happened = self.attacks.guard.tick(&rules, now);
        let followed = both(self.follow_attacks(happened, now), self.follow_blocks(now));
        let saved = match self.attacks.urgent || now >= self.attacks.saved + SAVE_EVERY {
            true => self.save_attacks(now),
            false => Ok(()),
        };
        both(followed, saved)
    }

    /// Writes what the guard recorded, as the helper stops too. A replica's
    /// file is its primary's copy, which it leaves as it is.
    pub fn save_attacks(&mut self, now: u64) -> Result<(), String> {
        if self.is_replica() {
            return Ok(());
        }
        self.attacks.guard.save()?;
        self.attacks.saved = now;
        self.attacks.urgent = false;
        Ok(())
    }

    /// Records which VPN sign-ins have open sessions among `sessions`, and
    /// once a day the networks of those clients. A session counts once the
    /// session script let it in.
    pub(super) fn see_sessions(&mut self, sessions: &[VpnSession], now: u64) -> Result<(), String> {
        if !self.guarding() {
            return Ok(());
        }
        let open: Vec<&VpnSession> = sessions
            .iter()
            .filter(|session| session.state == CONNECTED)
            .collect();
        let names = open.iter().filter_map(|session| session.sign_in.as_deref());
        self.attacks.guard.sessions_open(names, now);
        for session in open {
            let Some(remote) = &session.remote_ip else {
                continue;
            };
            let sign_in = self.guarded(AccountKind::Vpn, &session.user, address_in(remote)?);
            if !sign_in.origin.trusted && !self.attacks.guard.seen_today(&sign_in, now) {
                self.note_guarded(Noted::SignedIn { sign_in }, now)?;
            }
        }
        Ok(())
    }

    /// The page: the state, and the page `page` of the accounts whose names
    /// contain `search`.
    pub(super) fn attack_protection(
        &mut self,
        token: &str,
        search: &str,
        page: u64,
        now: u64,
    ) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        Ok(Response::AttackProtection {
            view: Box::new(self.attack_view(&session, search, page, now)?),
        })
    }

    fn attack_view(
        &self,
        session: &Session,
        search: &str,
        page: u64,
        now: u64,
    ) -> Result<AttackView, String> {
        let Attacks { guard, rules, .. } = &self.attacks;
        let wanted = search.trim().to_lowercase();
        let mut accounts: Vec<(bool, u64, AccountStanding)> = guard
            .accounts()
            .filter(|(_kind, name, seen)| {
                (!seen.networks.is_empty()
                    || !seen.providers.is_empty()
                    || !seen.browsers.is_empty()
                    || seen.strikes.failed > 0
                    || seen.strikes.locked(now))
                    && name.to_lowercase().contains(&wanted)
            })
            .map(|(kind, name, seen)| {
                let last = seen
                    .networks
                    .values()
                    .chain(seen.providers.values())
                    .chain(seen.browsers.values())
                    .max()
                    .copied();
                let standing = AccountStanding {
                    kind,
                    name: name.to_owned(),
                    networks: seen.networks.clone(),
                    providers: seen.providers.clone(),
                    browsers: seen.browsers.len() as u64,
                    last,
                    failed: seen.strikes.failed,
                    until: seen.strikes.until.filter(|until| now < *until),
                    guessed: seen
                        .strikes
                        .guessed
                        .clone()
                        .filter(|_guess| seen.strikes.locked(now)),
                };
                (seen.strikes.locked(now), last.unwrap_or(0), standing)
            })
            .collect();
        accounts.sort_by(
            |(locked, last, standing), (other_locked, other_last, other)| {
                other_locked
                    .cmp(locked)
                    .then_with(|| other_last.cmp(last))
                    .then_with(|| standing.name.cmp(&other.name))
            },
        );
        let pages = accounts.len().div_ceil(ACCOUNTS_PAGE).max(1);
        let page = usize::try_from(page).unwrap_or(usize::MAX).min(pages - 1);
        Ok(AttackView {
            rules: *rules,
            since: self.guarding().then_some(guard.state.since),
            locks_from: guard
                .locks_from(rules, now)
                .filter(|_from| self.guarding() && rules.action == guard::Action::Lockdown),
            attack: guard.state.attack.clone(),
            lockdown: guard.state.lockdown.clone(),
            tally: guard.tally(rules, now),
            enough: guard.enough(rules, now),
            busiest: guard.busiest(),
            open_firewall: self.open_firewall()?,
            providers: self.locations.atlas.is_some(),
            matching: accounts.len() as u64,
            page: page as u64,
            pages: pages as u64,
            accounts: accounts
                .into_iter()
                .skip(page * ACCOUNTS_PAGE)
                .take(ACCOUNTS_PAGE)
                .map(|(_locked, _last, standing)| standing)
                .collect(),
            servers: self.server_signals(session, now)?,
        })
    }

    /// What the metrics tell of attacks at `now`; none while the protection is
    /// off.
    pub(super) fn attack_figures(&self, now: u64) -> Option<metrics::Attacks> {
        if !self.guarding() {
            return None;
        }
        let Attacks { guard, rules, .. } = &self.attacks;
        let locked = guard
            .accounts()
            .filter(|(_kind, _name, seen)| seen.strikes.locked(now))
            .count();
        Some(metrics::Attacks {
            failed_sign_ins: guard.failures(rules, now),
            under_way: guard.state.attack.is_some(),
            locked_down: guard.state.lockdown.is_some(),
            locked_accounts: locked as u64,
        })
    }

    /// What of attacks needs an admin's attention.
    pub(super) fn attack_concerns(&self) -> Vec<Concern> {
        let Attacks { guard, walled, .. } = &self.attacks;
        if !self.guarding() {
            return Vec::new();
        }
        let state = &guard.state;
        let mut concerns = Vec::new();
        match (&state.lockdown, &state.attack) {
            (Some(lockdown), _) => {
                concerns.push(Concern::LockedDown {
                    until: lockdown.until,
                });
                if let Some(Err(why)) = walled {
                    concerns.push(Concern::LockdownNotLoaded { why: why.clone() });
                }
            }
            (None, Some(attack)) => concerns.push(Concern::UnderAttack {
                since: attack.since,
            }),
            (None, None) => {}
        }
        let accounts = guard
            .accounts()
            .filter(|(_kind, _name, seen)| seen.strikes.lasts())
            .count();
        if accounts > 0 {
            concerns.push(Concern::PasswordsGuessed { accounts });
        }
        concerns
    }

    /// Locks the server down for an operator, for `minutes` or, with 0, until
    /// an admin ends it.
    pub(super) fn lock_down(
        &mut self,
        token: &str,
        csrf: &str,
        minutes: u64,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, LOCK_DOWN, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.guarding() {
            return Ok(Response::Invalid {
                message: "the attack protection is off, so the server does not know where its \
                          accounts sign in from"
                    .to_owned(),
            });
        }
        if minutes > LONGEST_LOCKDOWN {
            return Ok(Response::Invalid {
                message: format!(
                    "a lockdown lasts at most {LONGEST_LOCKDOWN} minutes; enter 0 for one that \
                     lasts until an admin ends it"
                ),
            });
        }
        let length = (minutes > 0).then_some(minutes * 60);
        let by = By::Admin {
            name: session.admin.clone(),
        };
        let why = format!("{} locked the server down", session.admin);
        self.attacks.guard.lock_down(by, &why, length, now);
        self.attacks.urgent = true;
        let detail = self.lockdown_words(now);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            LOCK_DOWN,
            Outcome::Allowed,
            &detail,
        )?;
        self.tell(&Told::server(Protected::LockedDown, detail), true, now);
        self.wake_attacks();
        self.save_attacks(now)?;
        Ok(Response::Done)
    }

    /// Ends the lockdown for an operator.
    pub(super) fn end_lockdown(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, END_LOCKDOWN, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(ended) = self.attacks.guard.end_lockdown(true, now) else {
            return Ok(Response::Invalid {
                message: "the server is not locked down".to_owned(),
            });
        };
        self.attacks.urgent = true;
        let detail = format!(
            "{} ended it after {}",
            session.admin,
            units::span(now.saturating_sub(ended.since))
        );
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            END_LOCKDOWN,
            Outcome::Allowed,
            &detail,
        )?;
        self.tell(&Told::server(Protected::LockdownOver, detail), true, now);
        self.wake_attacks();
        self.save_attacks(now)?;
        Ok(Response::Done)
    }

    /// The session of an admin who may change what is recorded of an account
    /// of the kind: an operator, or for an admin's account an owner.
    fn account_session(
        &mut self,
        (token, csrf): (&str, &str),
        action: &str,
        kind: AccountKind,
        now: u64,
    ) -> Result<Result<Session, Response>, String> {
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if kind == AccountKind::Admin && !matches!(self.role_of(&session)?, Role::Owner) {
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                action,
                Outcome::Denied,
                MANAGE_ADMINS,
            )?;
            return Ok(Err(Response::Invalid {
                message: MANAGE_ADMINS.to_owned(),
            }));
        }
        Ok(Ok(session))
    }

    /// Lifts the lock that failed sign-ins put on the account.
    pub(super) fn lift_account_lock(
        &mut self,
        session: (&str, &str),
        kind: AccountKind,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.account_session(session, LIFT, kind, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.locked_elsewhere(kind, name, now) {
            return Ok(Response::Invalid {
                message: format!("{} is not locked", account_words(kind, name)),
            });
        }
        self.account_cleared(kind, name, now)?;
        self.account_changed(&session, LIFT, "lifted the lock of", (kind, name), now)
    }

    /// Forgets the networks and browsers the account signed in from.
    pub(super) fn forget_networks(
        &mut self,
        session: (&str, &str),
        kind: AccountKind,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.account_session(session, FORGET, kind, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.attacks.guard.has_account(kind, name) {
            return Ok(Response::Invalid {
                message: format!("no network is recorded for {}", account_words(kind, name)),
            });
        }
        let noted = Noted::Forgotten {
            kind,
            name: name.to_owned(),
        };
        self.note_guarded(noted, now)?;
        self.wake_attacks();
        let did = "forgot the known networks and browsers of";
        self.account_changed(&session, FORGET, did, (kind, name), now)
    }

    /// Audits what `session`'s admin `did` with an account, and saves it.
    fn account_changed(
        &mut self,
        session: &Session,
        action: &str,
        did: &str,
        (kind, name): (AccountKind, &str),
        now: u64,
    ) -> Result<Response, String> {
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("{did} {}", account_words(kind, name)),
        )?;
        self.save_attacks(now)?;
        Ok(Response::Done)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;

    use super::super::tests::{
        Fixture, LAN, MOMENT, PASSWORD, PORTAL_ORIGIN, SECRET, add_channel, add_portal_passkey,
        api_token, api_with, change_settings, change_user, check_vpn, choose, concerns, hook,
        in_cluster, pending_token, portal_at, portal_passkey_sign_in, pull, record, second, sent,
        signed_in, vpn_sign_in,
    };
    use super::*;
    use crate::location::{Place, Sighting};

    const DAY: u64 = 86_400;

    /// An address in a network of the provider 7922.
    const DENVER: &str = "203.0.113.9";

    /// An address no account signs in from.
    const ELSEWHERE: &str = "45.9.200.1";

    /// A server that has recorded for a year, with the owner alex, whose
    /// account is as `edit` leaves it.
    fn server_with(edit: impl FnOnce(&mut Admin)) -> Fixture {
        let mut fixture = Fixture::new(edit);
        let guard = &mut fixture.service.attacks.guard;
        guard.begin(std::iter::empty(), MOMENT - 365 * DAY).unwrap();
        fixture.service.read_attack_rules().unwrap();
        fixture
    }

    /// The same with alex's account as it is anyway.
    pub(in crate::service) fn server() -> Fixture {
        server_with(|_admin| {})
    }

    /// Has `count` sign-ins to the VPN fail with names nobody has, each from a
    /// network of its own.
    pub(in crate::service) fn spray(fixture: &mut Fixture, count: u8, now: u64) {
        for n in 0..count {
            let name = format!("nobody-{n}");
            fail(fixture, &name, &format!("45.9.{n}.1"), now);
        }
    }

    /// Has a sign-in of `name` to the VPN from `from` fail.
    fn fail(fixture: &mut Fixture, name: &str, from: &str, now: u64) {
        let event = Event {
            time: now,
            what: What::SignInFailed {
                user: name.to_owned(),
                from: Some(from.to_owned()),
            },
        };
        let users = fixture.service.users.list();
        let service = &mut fixture.service;
        service.count_vpn_failures(&[event], &users, now).unwrap();
    }

    /// Has ten sign-ins of the VPN user `name` fail, each from a network of
    /// its own, which locks the account for unknown networks.
    fn lock_account(fixture: &mut Fixture, name: &str, now: u64) {
        for n in 0..10 {
            fail(fixture, name, &format!("45.8.{n}.1"), now);
        }
        assert!(is_locked(fixture, name, now));
    }

    fn is_locked(fixture: &Fixture, name: &str, now: u64) -> bool {
        fixture
            .service
            .locked_elsewhere(AccountKind::Vpn, name, now)
    }

    pub(in crate::service) fn is_locked_down(fixture: &Fixture) -> bool {
        fixture.service.attacks.guard.state.lockdown.is_some()
    }

    /// Records that the VPN user `name` signed in from `from`.
    fn seen(fixture: &mut Fixture, name: &str, from: &str, now: u64) {
        let address = from.parse().unwrap();
        fixture
            .service
            .signed_in_from(AccountKind::Vpn, name, address, now)
            .unwrap();
    }

    /// The reply to `name`'s sign-in to the portal with `password` from
    /// `from`, with the browser whose cookie is `browser`.
    fn portal(
        fixture: &mut Fixture,
        (name, password): (&str, &str),
        from: &str,
        browser: Option<&str>,
        now: u64,
    ) -> PortalResponse {
        let login = PortalRequest::Login {
            name: name.to_owned(),
            password: password.to_owned(),
            code: None,
            from: from.to_owned(),
            browser: browser.map(str::to_owned),
        };
        portal_at(fixture, login, now)
    }

    const SAM: (&str, &str) = ("sam", "sam-password");

    fn is_in(response: &PortalResponse) -> bool {
        matches!(response, PortalResponse::SignedIn { .. })
    }

    /// The session of alex, signed in from the LAN, and its CSRF token.
    fn alex(fixture: &mut Fixture) -> (String, String) {
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        (session, csrf)
    }

    /// Has the alerts to attacks go to alex.
    fn alert_alex(fixture: &mut Fixture) {
        let (session, csrf) = alex(fixture);
        choose(fixture, &session, &csrf, &[Topic::Attacks]);
        let added = add_channel(fixture, &session, &csrf, hook(1));
        assert!(!matches!(added, Response::Invalid { .. }), "{added:?}");
        sent(fixture, MOMENT);
    }

    /// The page as alex sees it with `search` and the page `page` of the
    /// accounts.
    fn view(fixture: &mut Fixture, search: &str, page: u64, now: u64) -> AttackView {
        let (session, _csrf) = alex(fixture);
        let request = Request::AttackProtection {
            session,
            search: search.to_owned(),
            page,
        };
        match fixture.service.handle(request, now) {
            Response::AttackProtection { view } => *view,
            other => panic!("expected the page, got {other:?}"),
        }
    }

    /// Has ocserv run with `lines` as its configuration.
    fn configure(fixture: &mut Fixture, lines: &str) {
        fs::write(&fixture.service.ocserv_config, lines).unwrap();
        fixture.service.read_attack_rules().unwrap();
    }

    const PASSWORDS: &str = "auth = \"plain[passwd=/config/ocpasswd]\"\ntcp-port = 4443\n\
                             udp-port = 4443\nipv4-network = 192.168.255.0/24\n";

    #[test]
    fn a_lockdown_takes_passwords_only_from_places_the_account_used() {
        let mut fixture = server_with(|admin| admin.totp_secret = Some(SECRET.to_owned()));
        let code = |now: u64| format!("{:06}", totp::code(SECRET, now / totp::STEP).unwrap());
        let pending = pending_token(fixture.login("alex", PASSWORD, DENVER, MOMENT));
        assert!(
            !fixture
                .service
                .attacks
                .guard
                .has_account(AccountKind::Admin, "alex")
        );
        signed_in(second(&mut fixture, &pending, &code(MOMENT), MOMENT));
        assert!(is_in(&portal(&mut fixture, SAM, DENVER, None, MOMENT)));
        spray(&mut fixture, 49, MOMENT + 1);
        assert!(!is_locked_down(&fixture));
        spray(&mut fixture, 1, MOMENT + 1);
        assert!(is_locked_down(&fixture));

        let now = MOMENT + 60;
        for (name, password) in [
            ("alex", PASSWORD),
            ("Alex", PASSWORD),
            ("alex", "a wrong password"),
            ("nobody", "a wrong password"),
            ("not/a/name", "a wrong password"),
        ] {
            let reply = fixture.login(name, password, ELSEWHERE, now);
            assert_eq!(reply, Response::Paused, "{name}");
            let reply = portal(&mut fixture, (name, password), ELSEWHERE, None, now);
            assert_eq!(reply, PortalResponse::Paused, "{name}");
        }
        assert_eq!(
            portal(&mut fixture, SAM, ELSEWHERE, None, now),
            PortalResponse::Paused
        );
        let pending = pending_token(fixture.login("alex", PASSWORD, DENVER, now));
        signed_in(second(&mut fixture, &pending, &code(now), now));
        for from in [DENVER, "203.0.113.200", LAN, "192.168.255.40"] {
            assert!(is_in(&portal(&mut fixture, SAM, from, None, now)), "{from}");
        }
        let audit = fixture.audit();
        let refused = "refused without a look at the password: the server is locked down for 14 \
                       min more, and neither the network nor the browser is one the account used \
                       before";
        assert!(audit.contains(refused), "{audit}");
    }

    #[test]
    fn an_account_known_by_its_browser_alone_is_listed() {
        let mut fixture = server();
        let PortalResponse::SignedIn { session, .. } = portal(&mut fixture, SAM, LAN, None, MOMENT)
        else {
            panic!("sam was not signed in");
        };
        let remember = PortalRequest::RememberBrowser {
            session,
            browser: None,
        };
        assert!(matches!(
            portal_at(&mut fixture, remember, MOMENT),
            PortalResponse::Browser {
                cookie: Some(_),
                lifetime: guard::KNOWN_FOR,
            }
        ));
        let accounts = view(&mut fixture, "sam", 0, MOMENT).accounts;
        let [sam] = &accounts[..] else {
            panic!("{accounts:?}");
        };
        assert_eq!((sam.networks.len(), sam.browsers), (0, 1));
        assert_eq!(sam.last, Some(MOMENT));
    }

    #[test]
    fn a_browser_an_account_used_is_known_on_every_network() {
        let mut fixture = server();
        let PortalResponse::SignedIn { session, .. } =
            portal(&mut fixture, SAM, DENVER, None, MOMENT)
        else {
            panic!("sam was not signed in");
        };
        let remember = PortalRequest::RememberBrowser {
            session,
            browser: None,
        };
        let PortalResponse::Browser {
            cookie: Some(cookie),
            ..
        } = portal_at(&mut fixture, remember, MOMENT)
        else {
            panic!("the browser got no cookie");
        };
        spray(&mut fixture, 50, MOMENT + 1);
        let now = MOMENT + 2;
        assert_eq!(
            portal(&mut fixture, SAM, ELSEWHERE, Some("another-token"), now),
            PortalResponse::Paused
        );
        let with_cookie = |fixture: &mut Fixture, account: (&str, &str)| {
            portal(fixture, account, ELSEWHERE, Some(&cookie), now)
        };
        assert_eq!(
            with_cookie(&mut fixture, ("alex", "alex-password")),
            PortalResponse::Paused
        );
        assert!(is_in(&with_cookie(&mut fixture, SAM)));
        assert!(
            is_in(&portal(&mut fixture, SAM, "45.9.200.2", None, now)),
            "the browser's network is known from then on"
        );

        let (session, csrf) = alex(&mut fixture);
        let forget = Request::ForgetNetworks {
            session,
            csrf,
            kind: AccountKind::Vpn,
            name: "sam".to_owned(),
        };
        assert_eq!(fixture.service.handle(forget, now), Response::Done);
        assert_eq!(with_cookie(&mut fixture, SAM), PortalResponse::Paused);
        assert_eq!(
            portal(&mut fixture, SAM, DENVER, None, now),
            PortalResponse::Paused
        );
    }

    #[test]
    fn a_passkey_signs_in_from_anywhere_during_a_lockdown() {
        let mut fixture = server();
        let PortalResponse::SignedIn { session, csrf, .. } =
            portal(&mut fixture, SAM, LAN, None, MOMENT)
        else {
            panic!("sam was not signed in");
        };
        let mut browser = crate::passkey::tests::Browser::at(PORTAL_ORIGIN);
        let own = (session.as_str(), csrf.as_str());
        assert_eq!(
            add_portal_passkey(&mut fixture, own, &mut browser, "Phone", MOMENT),
            PortalResponse::Done
        );
        spray(&mut fixture, 50, MOMENT);
        assert_eq!(
            portal(&mut fixture, SAM, ELSEWHERE, None, MOMENT),
            PortalResponse::Paused
        );
        let signed = portal_passkey_sign_in(&mut fixture, &mut browser, "sam", ELSEWHERE);
        assert!(is_in(&signed), "{signed:?}");
        assert!(is_in(&portal(&mut fixture, SAM, ELSEWHERE, None, MOMENT)));
    }

    #[test]
    fn strangers_lock_an_account_only_for_places_it_never_used() {
        let mut fixture = server();
        assert!(is_in(&portal(&mut fixture, SAM, DENVER, None, MOMENT)));
        let wrong = ("sam", "a wrong password");
        for n in 0..10 {
            let from = format!("45.8.{n}.1");
            assert_eq!(
                portal(&mut fixture, wrong, &from, None, MOMENT + n),
                PortalResponse::Denied
            );
        }
        let now = MOMENT + 10;
        assert!(is_locked(&fixture, "sam", now));
        assert_eq!(
            portal(&mut fixture, SAM, ELSEWHERE, None, now),
            PortalResponse::Paused
        );
        assert!(is_in(&portal(&mut fixture, SAM, DENVER, None, now)));
        for _ in 0..3 {
            portal(&mut fixture, wrong, DENVER, None, now);
        }
        assert!(matches!(
            portal(&mut fixture, SAM, "203.0.113.200", None, now),
            PortalResponse::Locked { .. }
        ));
        assert!(!is_locked_down(&fixture));

        // With the setting at 0 they count toward the ordinary lock, which is
        // for every place.
        let mut fixture = server();
        fixture.service.attacks.rules.account_failures = 0;
        assert!(is_in(&portal(&mut fixture, SAM, DENVER, None, MOMENT)));
        for n in 0..3 {
            portal(&mut fixture, wrong, &format!("45.8.{n}.1"), None, MOMENT);
        }
        assert!(matches!(
            portal(&mut fixture, SAM, DENVER, None, MOMENT),
            PortalResponse::Locked { .. }
        ));
    }

    #[test]
    fn the_right_password_for_a_locked_account_was_probably_guessed() {
        let mut fixture = server();
        alert_alex(&mut fixture);
        lock_account(&mut fixture, "sam", MOMENT);
        let locked = sent(&mut fixture, MOMENT + 60);
        assert_eq!(locked.len(), 1, "{locked:?}");
        assert!(locked[0].contains("Account locked: sam"), "{locked:?}");

        let now = MOMENT + 120;
        let mut sign_in = vpn_sign_in(ELSEWHERE);
        sign_in.user = "sam".to_owned();
        let verdict = check_vpn(&mut fixture, &sign_in, now);
        let LocationVerdict::Locked { why } = verdict else {
            panic!("the sign-in was let in: {verdict:?}");
        };
        assert_eq!(
            why,
            "the user did not sign in from this network before, and the account is locked after \
             many failed sign-ins, for 13 min more"
        );
        let guessed = sent(&mut fixture, now);
        assert_eq!(guessed.len(), 1, "{guessed:?}");
        for part in [
            "Password guessed: sam",
            ELSEWHERE,
            "it stays locked for other networks until its password changes",
            "/bans/attacks",
        ] {
            assert!(guessed[0].contains(part), "{guessed:?}");
        }
        check_vpn(&mut fixture, &sign_in, now + 1);
        assert_eq!(fixture.audit().matches("attack.account.guessed").count(), 1);
        assert!(is_locked(&fixture, "sam", MOMENT + 30 * DAY));
        let standing = &view(&mut fixture, "sam", 0, now + 2).accounts[0];
        let guess = standing.guessed.clone().unwrap();
        assert_eq!((guess.from.as_str(), guess.lasts), (ELSEWHERE, true));

        let (session, csrf) = alex(&mut fixture);
        let change = UserChange::SetPassword {
            name: "sam".to_owned(),
            password: Some("a new password for sam".to_owned()),
        };
        change_user(&mut fixture, &session, &csrf, change);
        assert!(!is_locked(&fixture, "sam", now + 3));
        assert_eq!(
            check_vpn(&mut fixture, &sign_in, now + 3),
            LocationVerdict::Allow
        );
    }

    #[test]
    fn a_guess_can_be_told_without_a_lasting_lock() {
        let mut fixture = server();
        fixture.service.attacks.rules.guessed = OnGuess::Alert;
        lock_account(&mut fixture, "sam", MOMENT);
        let mut sign_in = vpn_sign_in(ELSEWHERE);
        sign_in.user = "sam".to_owned();
        let refused = check_vpn(&mut fixture, &sign_in, MOMENT + 1);
        assert!(matches!(refused, LocationVerdict::Locked { .. }));
        assert!(fixture.audit().contains("its lock ends when it was to end"));
        assert!(is_locked(&fixture, "sam", MOMENT + 899));
        assert!(!is_locked(&fixture, "sam", MOMENT + 900));
    }

    #[test]
    fn a_vpn_sign_in_during_a_lockdown_needs_a_known_network_or_more_than_a_password() {
        let mut fixture = server();
        alert_alex(&mut fixture);
        let sessions = fixture.service.control.sessions().unwrap();
        fixture.service.see_sessions(&sessions, MOMENT).unwrap();
        spray(&mut fixture, 50, MOMENT + 1);
        let now = MOMENT + 60;
        sent(&mut fixture, now);

        let check = |fixture: &mut Fixture, sign_in: &VpnSignIn, now: u64| match check_vpn(
            fixture, sign_in, now,
        ) {
            LocationVerdict::Allow => true,
            LocationVerdict::Locked { .. } => false,
            other => panic!("expected no location verdict, got {other:?}"),
        };
        let elsewhere = vpn_sign_in(ELSEWHERE);
        assert!(!check(&mut fixture, &elsewhere, now));
        assert!(!check(&mut fixture, &elsewhere, now + 1));
        assert!(check(&mut fixture, &vpn_sign_in("203.0.113.77"), now));
        assert!(check(&mut fixture, &vpn_sign_in(LAN), now));
        for method in ["certificate", "certificate+plain", "oidc"] {
            let proven = VpnSignIn {
                method: Some(method.to_owned()),
                ..vpn_sign_in(ELSEWHERE)
            };
            assert!(check(&mut fixture, &proven, now), "{method}");
        }
        let again = VpnSignIn {
            session: Some(245),
            ..vpn_sign_in(ELSEWHERE)
        };
        assert!(check(&mut fixture, &again, now));
        fixture.service.attacks.guard.state.sessions.clear();
        assert!(!check(&mut fixture, &again, now));

        let refused = |fixture: &Fixture| {
            let kept = fixture.service.events.kept();
            kept.filter(|logged| {
                matches!(
                    &logged.event.what,
                    What::Protection { did: Protected::Refused, user: Some(user), .. }
                        if user == "alex"
                )
            })
            .count()
        };
        assert_eq!(refused(&fixture), 3);
        let alerts = sent(&mut fixture, now + 60);
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert!(alerts[0].contains("Refused: alex"), "{alerts:?}");
        assert_eq!(alerts[0].matches("Refused").count(), 1, "{alerts:?}");
        let later = now + ALERT_AGAIN;
        fixture.service.attacks.guard.state.lockdown = None;
        fixture.service.watch_attacks(later).unwrap();
        let by = By::Admin {
            name: "alex".to_owned(),
        };
        let guard = &mut fixture.service.attacks.guard;
        guard.lock_down(by, "alex locked the server down", None, later);
        assert!(!check(&mut fixture, &elsewhere, later));
        assert_eq!(sent(&mut fixture, later).len(), 1);
    }

    #[test]
    fn failed_vpn_sign_ins_count_only_from_unknown_networks() {
        let mut fixture = server();
        seen(&mut fixture, "sam", DENVER, MOMENT);
        for _ in 0..60 {
            fail(&mut fixture, "sam", DENVER, MOMENT);
            fail(&mut fixture, "sam", LAN, MOMENT);
            fail(&mut fixture, "nobody", "10.0.0.7", MOMENT);
        }
        assert!(!is_locked(&fixture, "sam", MOMENT));
        assert!(!is_locked_down(&fixture));
        let count = |fixture: &mut Fixture| view(fixture, "", 0, MOMENT).tally.failures;
        assert_eq!(count(&mut fixture), 0);
        spray(&mut fixture, 7, MOMENT);
        assert_eq!(count(&mut fixture), 7);
        let unreadable = Err("ocserv's list of users cannot be read".to_owned());
        let event = Event {
            time: MOMENT,
            what: What::SignInFailed {
                user: "sam".to_owned(),
                from: Some("no address".to_owned()),
            },
        };
        let service = &mut fixture.service;
        assert!(
            service
                .count_vpn_failures(&[event], &unreadable, MOMENT)
                .is_err()
        );
    }

    #[test]
    fn failed_vpn_sign_ins_read_late_count_when_they_were() {
        let mut fixture = server();
        let events: Vec<Event> = (0..60)
            .map(|n| Event {
                time: MOMENT - 3600 + n * 60,
                what: What::SignInFailed {
                    user: format!("nobody-{n}"),
                    from: Some(format!("45.9.{n}.1")),
                },
            })
            .collect();
        let users = fixture.service.users.list();
        fixture
            .service
            .count_vpn_failures(&events, &users, MOMENT)
            .unwrap();
        assert!(!is_locked_down(&fixture));
        let Attacks { guard, rules, .. } = &fixture.service.attacks;
        assert_eq!(guard.failures(rules, MOMENT), 9);

        spray(&mut fixture, 40, MOMENT);
        for (time, locked) in [(MOMENT - 1200, false), (MOMENT - 120, true)] {
            let late = [Event {
                time,
                what: What::SignInFailed {
                    user: "nobody".to_owned(),
                    from: Some("45.9.70.1".to_owned()),
                },
            }];
            fixture
                .service
                .count_vpn_failures(&late, &users, MOMENT)
                .unwrap();
            assert_eq!(is_locked_down(&fixture), locked, "{time}");
        }
        let lockdown = &fixture.service.attacks.guard.state.lockdown;
        assert_eq!(lockdown.as_ref().map(|now| now.since), Some(MOMENT));
    }

    #[test]
    fn the_admins_are_alerted_to_a_lockdown_and_its_end_but_not_to_an_extension() {
        let mut fixture = server();
        alert_alex(&mut fixture);
        let begun = MOMENT + 60;
        spray(&mut fixture, 50, begun);
        let begin = sent(&mut fixture, begun);
        assert_eq!(begin.len(), 1, "{begin:?}");
        for part in [
            "Locked down",
            "• 50 failed sign-ins with 50 names from 50 networks within 10 minutes; only networks \
             and browsers an account used before can sign in to it, for 15 min",
            "Details: https://vpn.example.com:8443/bans/attacks",
        ] {
            assert!(begin[0].contains(part), "{begin:?}");
        }

        spray(&mut fixture, 10, begun + 850);
        fixture.service.watch_attacks(begun + 900).unwrap();
        assert!(is_locked_down(&fixture));
        assert_eq!(sent(&mut fixture, begun + 900), Vec::<String>::new());
        assert!(fixture.audit().contains("attack.lockdown.extend"));

        fixture.service.watch_attacks(begun + 1800).unwrap();
        assert!(!is_locked_down(&fixture));
        let end = sent(&mut fixture, begun + 1800);
        assert_eq!(end.len(), 1, "{end:?}");
        assert!(end[0].contains("Lockdown over"), "{end:?}");
        assert!(end[0].contains("It lasted 30 min"), "{end:?}");
        assert!(is_in(&portal(
            &mut fixture,
            SAM,
            ELSEWHERE,
            None,
            begun + 1800
        )));
    }

    #[test]
    fn an_operator_locks_the_server_down_and_ends_that() {
        let lock = |fixture: &mut Fixture, minutes: u64, now: u64| {
            let (session, csrf) = alex(fixture);
            let request = Request::LockDown {
                session,
                csrf,
                minutes,
            };
            fixture.service.handle(request, now)
        };
        let end = |fixture: &mut Fixture, now: u64| {
            let (session, csrf) = alex(fixture);
            let request = Request::EndLockdown { session, csrf };
            fixture.service.handle(request, now)
        };
        let refused = |response: Response, why: &str| match response {
            Response::Invalid { message } => assert!(message.contains(why), "{message}"),
            other => panic!("expected a refusal, got {other:?}"),
        };
        let mut viewer = server_with(|admin| admin.role = Role::Viewer);
        assert!(matches!(
            lock(&mut viewer, 10, MOMENT),
            Response::Invalid { .. }
        ));
        assert!(!is_locked_down(&viewer));

        let mut fixture = server_with(|admin| admin.role = Role::Operator);
        refused(end(&mut fixture, MOMENT), "the server is not locked down");
        refused(lock(&mut fixture, 1441, MOMENT), "at most 1440 minutes");
        assert_eq!(lock(&mut fixture, 30, MOMENT), Response::Done);
        assert_eq!(lock(&mut fixture, 0, MOMENT + 100), Response::Done);
        let lockdown = view(&mut fixture, "", 0, MOMENT + 101).lockdown.unwrap();
        assert_eq!((lockdown.since, lockdown.until), (MOMENT, None));
        assert_eq!(lockdown.why, "alex locked the server down");
        assert!(guard_file(&fixture).contains("alex locked the server down"));
        assert_eq!(
            portal(&mut fixture, SAM, ELSEWHERE, None, MOMENT + 101),
            PortalResponse::Paused
        );
        assert_eq!(end(&mut fixture, MOMENT + 200), Response::Done);
        assert!(fixture.audit().contains("alex ended it after 3 min"));

        spray(&mut fixture, 50, MOMENT + 300);
        assert!(!is_locked_down(&fixture));
        let truce = "since an admin ended a lockdown, the server does not lock itself down for 58 \
                     min more";
        assert!(fixture.audit().contains(truce), "{}", fixture.audit());
        fixture.service.watch_attacks(MOMENT + 3800).unwrap();
        spray(&mut fixture, 50, MOMENT + 3801);
        assert!(is_locked_down(&fixture));

        let mut off = Fixture::new(|_admin| {});
        refused(lock(&mut off, 10, MOMENT), "the attack protection is off");
    }

    /// What the server wrote about sign-ins and attacks.
    fn guard_file(fixture: &Fixture) -> String {
        fs::read_to_string(fixture.dir.path().join(guard::FILE)).unwrap()
    }

    #[test]
    fn an_admins_account_is_an_owners_to_unlock_and_to_forget() {
        let change = |fixture: &mut Fixture, lift: bool, kind: AccountKind, name: &str| {
            let (session, csrf) = alex(fixture);
            let name = name.to_owned();
            let request = match lift {
                true => Request::LiftAccountLock {
                    session,
                    csrf,
                    kind,
                    name,
                },
                false => Request::ForgetNetworks {
                    session,
                    csrf,
                    kind,
                    name,
                },
            };
            fixture.service.handle(request, MOMENT + 1)
        };
        for role in [Role::Owner, Role::Operator] {
            let mut fixture = server_with(|admin| admin.role = role);
            lock_account(&mut fixture, "sam", MOMENT);
            let address = DENVER.parse().unwrap();
            fixture
                .service
                .signed_in_from(AccountKind::Admin, "riley", address, MOMENT)
                .unwrap();
            for n in 0..10 {
                let from = IpAddr::from([45, 8, n, 1]);
                let service = &mut fixture.service;
                let spot = service.spot(AccountKind::Admin, "riley", from, None, MOMENT);
                service
                    .failed_elsewhere(AccountKind::Admin, "riley", spot, true, MOMENT)
                    .unwrap();
            }
            assert_eq!(
                change(&mut fixture, true, AccountKind::Vpn, "sam"),
                Response::Done
            );
            assert!(!is_locked(&fixture, "sam", MOMENT + 1));
            assert!(matches!(
                change(&mut fixture, true, AccountKind::Vpn, "sam"),
                Response::Invalid { message } if message == "VPN user sam is not locked"
            ));
            for lift in [true, false] {
                let reply = change(&mut fixture, lift, AccountKind::Admin, "riley");
                assert_eq!(reply == Response::Done, role == Role::Owner, "{reply:?}");
            }
            let guard = &fixture.service.attacks.guard;
            let sign_in = fixture
                .service
                .guarded(AccountKind::Admin, "riley", address);
            let knows = guard.knows(&sign_in, None, &fixture.service.attacks.rules, MOMENT + 1);
            assert_eq!(knows, role == Role::Operator);
        }
        let mut fixture = server();
        assert!(matches!(
            change(&mut fixture, false, AccountKind::Vpn, "sam"),
            Response::Invalid { message } if message == "no network is recorded for VPN user sam"
        ));
    }

    #[test]
    fn a_new_server_only_tells_of_attacks_in_its_first_week() {
        let mut fixture = Fixture::new(|_admin| {});
        fixture
            .service
            .locations
            .learning
            .history_mut(AccountKind::Vpn, "sam")
            .learn(&Sighting {
                time: MOMENT - DAY,
                place: Some(Place {
                    lat: 39.74,
                    lon: -104.99,
                    country: Some("US".to_owned()),
                    asn: Some(7922),
                }),
                devices: Vec::new(),
                device: None,
            });
        assert!(!fixture.service.guarding());
        spray(&mut fixture, 50, MOMENT);
        assert_eq!(view(&mut fixture, "", 0, MOMENT).since, None);

        fixture.service.watch_attacks(MOMENT).unwrap();
        assert!(fixture.service.guarding());
        spray(&mut fixture, 50, MOMENT + 10);
        assert!(!is_locked_down(&fixture));
        let audit = fixture.audit();
        let records = "50 failed sign-ins with 50 names from 50 networks within 10 minutes; for 6 \
                       d 23 h more the server records where its accounts sign in from, and does \
                       not lock itself down";
        assert!(audit.contains(records), "{audit}");
        fixture.service.watch_attacks(MOMENT + 700).unwrap();
        assert!(fixture.audit().contains("attack.end"));

        let now = MOMENT + 7 * DAY;
        fixture.service.watch_attacks(now).unwrap();
        spray(&mut fixture, 50, now);
        assert!(is_locked_down(&fixture));
        assert!(
            is_in(&portal(&mut fixture, SAM, DENVER, None, now)),
            "the location checks knew sam's provider"
        );
    }

    #[test]
    fn turning_the_protection_off_forgets_what_was_recorded() {
        let mut fixture = server();
        seen(&mut fixture, "sam", DENVER, MOMENT);
        spray(&mut fixture, 50, MOMENT);
        fixture.service.watch_attacks(MOMENT + 1).unwrap();
        assert!(guard_file(&fixture).contains("203.0.113.0/24"));
        let (session, csrf) = alex(&mut fixture);
        let turn = |fixture: &mut Fixture, action: &str, now: u64| {
            record(fixture, "ATTACK_ACTION\treload\tdefault\t\n");
            let set = change_settings(fixture, &session, &csrf, &[(guard::ACTION, action)]);
            assert!(
                matches!(set, Response::ServerSettingsSaved { .. }),
                "{set:?}"
            );
            fixture.service.watch_attacks(now).unwrap();
        };
        turn(&mut fixture, "off", MOMENT + 2);
        assert!(!fixture.service.guarding());
        assert!(!is_locked_down(&fixture));
        assert!(!guard_file(&fixture).contains("203.0.113.0/24"));
        assert!(is_in(&portal(
            &mut fixture,
            SAM,
            ELSEWHERE,
            None,
            MOMENT + 3
        )));

        turn(&mut fixture, "lockdown", MOMENT + 4);
        assert_eq!(
            view(&mut fixture, "", 0, MOMENT + 5).since,
            Some(MOMENT + 4)
        );
        assert!(
            !fixture
                .service
                .attacks
                .guard
                .has_account(AccountKind::Vpn, "sam")
        );
    }

    #[test]
    fn the_times_the_settings_give_count_from_the_next_look_on() {
        let mut fixture = server();
        let (session, csrf) = alex(&mut fixture);
        let times = [
            (guard::RECORDING_DAYS, "90"),
            (guard::KNOWN_DAYS, "30"),
            (guard::LOCK_HOURS, "1"),
            (guard::BLOCK_DAYS, "2"),
        ];
        for (name, _value) in times {
            record(&fixture, &format!("{name}\treload\tdefault\t\n"));
        }
        for (name, value, refusal) in [
            (
                guard::RECORDING_DAYS,
                "2",
                "ATTACK_RECORDING_DAYS must be from 3 to 90, not 2",
            ),
            (
                guard::KNOWN_DAYS,
                "731",
                "ATTACK_KNOWN_DAYS must be from 30 to 730, not 731",
            ),
        ] {
            let refused = change_settings(&mut fixture, &session, &csrf, &[(name, value)]);
            assert!(format!("{refused:?}").contains(refusal), "{refused:?}");
        }
        let set = change_settings(&mut fixture, &session, &csrf, &times);
        assert!(
            matches!(set, Response::ServerSettingsSaved { .. }),
            "{set:?}"
        );
        fixture.service.watch_attacks(MOMENT + 1).unwrap();
        let rules = fixture.service.attacks.rules;
        assert_eq!(
            [
                rules.recording,
                rules.known_for,
                rules.longest_lock,
                rules.longest_block
            ],
            [90 * DAY, 30 * DAY, 3600, 2 * DAY]
        );
        let lockout = &mut fixture.service.portal_lockout;
        let mut now = MOMENT;
        let lengths: [u64; 4] = std::array::from_fn(|_lock| {
            let length = (0..100)
                .find_map(|_failure| lockout.failure("sam", now))
                .unwrap();
            now += length;
            length
        });
        assert_eq!(lengths, [900, 1800, 3600, 3600]);
    }

    #[test]
    fn the_firewall_lets_known_networks_connect_where_a_password_alone_opens_the_vpn() {
        let mut fixture = server();
        configure(&mut fixture, PASSWORDS);
        seen(&mut fixture, "sam", DENVER, MOMENT);
        assert_eq!(fixture.service.wanted_wall(MOMENT).unwrap(), None);
        spray(&mut fixture, 50, MOMENT);
        let wall = fixture.service.wanted_wall(MOMENT).unwrap().unwrap();
        assert_eq!(wall.ports, [4443]);
        assert_eq!(wall.networks, BTreeSet::from(["203.0.113.0/24".to_owned()]));
        assert_eq!(wall.providers, BTreeSet::from([7922]));
        for network in ["192.168.1.0/24", "192.168.255.0/24"] {
            let network = Network::parse(network).unwrap();
            assert!(wall.exempt.contains(&network), "{:?}", wall.exempt);
        }
        fixture.service.attacks.rules.known = guard::Known::Networks;
        let wall = fixture.service.wanted_wall(MOMENT).unwrap().unwrap();
        assert_eq!(wall.providers, BTreeSet::new());

        for (lines, why) in [
            (
                "auth = \"certificate\"\ntcp-port = 4443\n".to_owned(),
                "no password alone signs users in",
            ),
            (
                format!("{PASSWORDS}listen-proxy-proto = true\n"),
                "clients connect through a proxy",
            ),
        ] {
            configure(&mut fixture, &lines);
            assert_eq!(fixture.service.wanted_wall(MOMENT).unwrap(), None, "{why}");
            let open = view(&mut fixture, "", 0, MOMENT).open_firewall.unwrap();
            assert!(open.contains(why), "{open}");
        }
    }

    #[test]
    fn the_firewalls_rules_are_loaded_again_only_when_they_are_to_differ() {
        let mut fixture = server();
        configure(&mut fixture, PASSWORDS);
        let now = clock::now().unwrap();
        let guard = &mut fixture.service.attacks.guard;
        guard.lock_down(By::Itself, "50 failed sign-ins", Some(900), now);
        let service = Exclusive::new(fixture.service);
        let loads = RefCell::new(Vec::new());
        let refuses = Cell::new(false);
        let load = |wall: Option<&Wall>| {
            loads.borrow_mut().push(wall.cloned());
            match refuses.get() {
                true => Err("nft refused the rules".to_owned()),
                false => Ok(()),
            }
        };
        let sees = |from: &str| {
            let mut service = service.claim().unwrap();
            service
                .signed_in_from(AccountKind::Vpn, "sam", from.parse().unwrap(), now)
                .unwrap();
        };
        let open = || service.claim().unwrap().open_firewall().unwrap();
        let mut loaded = None;
        for _ in 0..3 {
            look(&service, &mut loaded, &load).unwrap();
        }
        assert_eq!(loads.borrow().len(), 1);
        assert_eq!(open(), None);

        sees(DENVER);
        look(&service, &mut loaded, &load).unwrap();
        look(&service, &mut loaded, &load).unwrap();
        assert_eq!(loads.borrow().len(), 2);
        let last = || loads.borrow().last().cloned().unwrap();
        assert!(last().unwrap().networks.contains("203.0.113.0/24"));

        refuses.set(true);
        sees("198.51.100.9");
        for _ in 0..2 {
            let refused = look(&service, &mut loaded, &load);
            assert_eq!(refused, Err("nft refused the rules".to_owned()));
        }
        assert_eq!(loads.borrow().len(), 4);
        assert_eq!(open().as_deref(), Some("nft refused the rules"));
        refuses.set(false);
        look(&service, &mut loaded, &load).unwrap();
        assert_eq!((loads.borrow().len(), open()), (5, None));

        let ended = service
            .claim()
            .unwrap()
            .attacks
            .guard
            .end_lockdown(false, now);
        assert!(ended.is_some());
        look(&service, &mut loaded, &load).unwrap();
        look(&service, &mut loaded, &load).unwrap();
        assert_eq!((loads.borrow().len(), last()), (6, None));
    }

    #[test]
    fn a_replica_notes_and_its_primary_decides_for_both() {
        let (mut primary, mut replica) = (server(), server());
        primary.service.save_attacks(MOMENT).unwrap();
        in_cluster(&mut primary, "alpha");
        in_cluster(&mut replica, "beta");
        pull(&mut replica, &mut primary, MOMENT);
        seen(&mut replica, "sam", DENVER, MOMENT);
        spray(&mut replica, 50, MOMENT);
        assert!(!is_locked_down(&replica));
        pull(&mut replica, &mut primary, MOMENT + 5);
        assert!(is_locked_down(&primary));
        primary.service.watch_attacks(MOMENT + 6).unwrap();
        pull(&mut replica, &mut primary, MOMENT + 10);
        assert!(is_locked_down(&replica));
        for fixture in [&mut primary, &mut replica] {
            let elsewhere = portal(fixture, SAM, ELSEWHERE, None, MOMENT + 11);
            assert_eq!(elsewhere, PortalResponse::Paused);
            let known = portal(fixture, SAM, DENVER, None, MOMENT + 11);
            assert!(is_in(&known), "{known:?}");
        }
        // The replica's audit log is its primary's, with one entry of it.
        for fixture in [&primary, &replica] {
            let audit = fixture.audit();
            assert_eq!(audit.matches("\"attack.lockdown\"").count(), 1, "{audit}");
        }
    }

    #[test]
    fn the_dashboard_names_what_of_an_attack_needs_attention() {
        let mut fixture = server();
        let listed = |fixture: &mut Fixture, now: u64| -> Vec<Concern> {
            let (session, _csrf) = alex(fixture);
            concerns(fixture, &session, now)
                .into_iter()
                .filter(|concern| concern.key().starts_with("attack:"))
                .collect()
        };
        assert_eq!(listed(&mut fixture, MOMENT), []);
        fixture.service.attacks.rules.action = guard::Action::Alert;
        spray(&mut fixture, 50, MOMENT);
        assert_eq!(
            listed(&mut fixture, MOMENT + 5),
            [Concern::UnderAttack { since: MOMENT }]
        );

        fixture.service.attacks.rules.action = guard::Action::Lockdown;
        spray(&mut fixture, 1, MOMENT + 10);
        let locked = Concern::LockedDown {
            until: Some(MOMENT + 910),
        };
        assert_eq!(
            listed(&mut fixture, MOMENT + 11),
            std::slice::from_ref(&locked)
        );
        let why = "nft refused the rules".to_owned();
        fixture.service.attacks.walled = Some(Err(why.clone()));
        assert_eq!(
            listed(&mut fixture, MOMENT + 12),
            [locked, Concern::LockdownNotLoaded { why }]
        );

        let mut fixture = server();
        lock_account(&mut fixture, "sam", MOMENT);
        assert_eq!(listed(&mut fixture, MOMENT + 1), []);
        let mut sign_in = vpn_sign_in(ELSEWHERE);
        sign_in.user = "sam".to_owned();
        check_vpn(&mut fixture, &sign_in, MOMENT + 2);
        assert_eq!(
            listed(&mut fixture, MOMENT + 3),
            [Concern::PasswordsGuessed { accounts: 1 }]
        );
    }

    /// The status and the body of the reply to a REST API request with
    /// `token`.
    fn api(
        fixture: &mut Fixture,
        token: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, serde_json::Value) {
        let (code, body, _headers) = api_with(fixture, token, method, path, &[], body);
        (code, body.unwrap_or(serde_json::Value::Null))
    }

    /// The tokens of a viewer and of an operator for the REST API.
    fn tokens(fixture: &mut Fixture) -> (String, String) {
        let (session, csrf) = alex(fixture);
        let mut token = |name: &str, role| api_token(fixture, &session, &csrf, name, Some(role));
        (
            token("viewer", Role::Viewer),
            token("operator", Role::Operator),
        )
    }

    #[test]
    fn the_api_tells_of_attacks_and_begins_and_ends_a_lockdown() {
        let mut fixture = server();
        let (viewer, operator) = tokens(&mut fixture);
        let look = |fixture: &mut Fixture| {
            let (code, body) = api(fixture, &viewer, "GET", "/attack-protection", "");
            assert_eq!(code, 200, "{body}");
            body
        };
        lock_account(&mut fixture, "sam", MOMENT);
        assert_eq!(
            look(&mut fixture),
            serde_json::json!({
                "action": "lockdown",
                "recording_since": MOMENT - 365 * DAY,
                "failed_sign_ins": 10,
                "names": 1,
                "networks": 10,
                "counts_as_attack": 50,
                "attack_since": null,
                "lockdown": null,
                "locked_accounts": [
                    { "kind": "vpn", "name": "sam", "until": MOMENT + 900, "guessed": false },
                ],
                "servers": [],
            })
        );
        let path = "/attack-protection/lockdown";
        assert_eq!(api(&mut fixture, &viewer, "POST", path, "").0, 403);
        for (body, code) in [
            (r#"{ "minutes": 1441 }"#, 422),
            (r#"{ "hours": 1 }"#, 400),
            (r#"{ "minutes": -1 }"#, 400),
        ] {
            assert_eq!(
                api(&mut fixture, &operator, "POST", path, body).0,
                code,
                "{body}"
            );
        }
        assert!(!is_locked_down(&fixture));
        for (body, until) in [(r#"{ "minutes": 30 }"#, Some(MOMENT + 1800)), ("", None)] {
            assert_eq!(api(&mut fixture, &operator, "POST", path, body).0, 204);
            let lockdown = &look(&mut fixture)["lockdown"];
            assert_eq!(lockdown["until"].as_u64(), until, "{lockdown}");
        }
        assert_eq!(api(&mut fixture, &viewer, "DELETE", path, "").0, 403);
        assert_eq!(api(&mut fixture, &operator, "DELETE", path, "").0, 204);
        assert!(!is_locked_down(&fixture));
        assert_eq!(api(&mut fixture, &operator, "DELETE", path, "").0, 422);

        fixture.service.attacks.rules.action = guard::Action::Off;
        let off = look(&mut fixture);
        assert_eq!(off["recording_since"], serde_json::Value::Null);
        assert_eq!(api(&mut fixture, &operator, "POST", path, "").0, 422);
    }

    #[test]
    fn the_api_takes_the_signals_of_a_panel_with_an_operators_token() {
        let mut fixture = server();
        let (viewer, operator) = tokens(&mut fixture);
        let path = "/attack-protection/signals";
        assert_eq!(api(&mut fixture, &viewer, "POST", path, "{}").0, 403);
        assert_eq!(api(&mut fixture, &operator, "POST", path, "").0, 400);
        let (code, body) = api(&mut fixture, &operator, "POST", path, "{}");
        assert_eq!(code, 200, "{body}");
        let back: guard::signals::Return = serde_json::from_value(body).unwrap();
        assert_eq!(back.server.id, fixture.service.attacks.guard.state.id);
        assert!(back.acts);

        fixture.service.attacks.rules.action = guard::Action::Off;
        assert_eq!(api(&mut fixture, &operator, "POST", path, "{}").0, 409);
        fixture.service.attacks.rules.action = guard::Action::Lockdown;
        in_cluster(&mut fixture, "beta");
        assert_eq!(api(&mut fixture, &operator, "POST", path, "{}").0, 503);
    }

    #[test]
    fn the_metrics_show_an_attack_a_lockdown_and_locked_accounts() {
        let figures = |failed_sign_ins, begun, locked_accounts| {
            Some(metrics::Attacks {
                failed_sign_ins,
                under_way: begun,
                locked_down: begun,
                locked_accounts,
            })
        };
        let mut fixture = server();
        let read = |fixture: &Fixture| fixture.service.attack_figures(MOMENT + 5);
        assert_eq!(read(&fixture), figures(0, false, 0));
        lock_account(&mut fixture, "sam", MOMENT);
        assert_eq!(read(&fixture), figures(10, false, 1));
        spray(&mut fixture, 40, MOMENT + 1);
        assert_eq!(read(&fixture), figures(50, true, 1));

        record(&fixture, "METRICS_PORT\tstart\tenvironment\t8447\n");
        let scraped = fixture.service.handle(Request::MetricsPlain, MOMENT + 5);
        let Response::Metrics { text } = scraped else {
            panic!("the plain port was refused");
        };
        for line in [
            "ocpanel_attack_failed_sign_ins 50",
            "ocpanel_attack_lockdown 1",
        ] {
            assert!(text.lines().any(|written| written == line), "{text}");
        }

        fixture.service.attacks.rules.action = guard::Action::Off;
        assert_eq!(read(&fixture), None);
    }

    #[test]
    fn an_address_blocked_again_stays_blocked_twice_as_long() {
        let ends = |double: bool, longest: u64| {
            let mut fixture = server();
            fixture.service.attacks.rules.double = double;
            fixture.service.attacks.rules.longest_block = longest * DAY;
            let mut ends = Vec::new();
            let mut now = MOMENT;
            for _ in 0..3 {
                for _ban in 0..3 {
                    fixture.service.count_ban("45.1.2.3", now).unwrap();
                }
                let block = fixture.service.blocklist.blocks()[0].clone();
                let until = block.until.unwrap();
                ends.push(until - now);
                now = until;
                fixture.service.expire_blocks(now).unwrap();
                assert!(fixture.service.blocklist.blocks().is_empty());
            }
            ends
        };
        assert_eq!(ends(true, 30), [DAY, 2 * DAY, 4 * DAY]);
        assert_eq!(ends(true, 3), [DAY, 2 * DAY, 3 * DAY]);
        assert_eq!(ends(false, 30), [DAY, DAY, DAY]);
    }

    #[test]
    fn the_page_lists_locked_accounts_first_and_finds_accounts_by_name() {
        let mut fixture = server();
        for n in 0..120_u8 {
            let name = format!("user-{n:03}");
            seen(
                &mut fixture,
                &name,
                &format!("45.7.{n}.1"),
                MOMENT + u64::from(n),
            );
        }
        lock_account(&mut fixture, "sam", MOMENT);
        let now = MOMENT + 200;
        let first = view(&mut fixture, "", 0, now);
        assert_eq!((first.matching, first.pages, first.page), (121, 2, 0));
        let names: Vec<&str> = first
            .accounts
            .iter()
            .take(3)
            .map(|account| account.name.as_str())
            .collect();
        assert_eq!(names, ["sam", "user-119", "user-118"]);
        assert_eq!(first.accounts.len(), 100);
        assert_eq!(first.accounts[0].until, Some(MOMENT + 900));
        let last = view(&mut fixture, "", 7, now);
        assert_eq!((last.page, last.accounts.len()), (1, 21));
        assert_eq!(view(&mut fixture, " USER-11 ", 0, now).matching, 10);
        assert_eq!(view(&mut fixture, "nobody", 0, now).matching, 0);
        let denied = Request::AttackProtection {
            session: "no-session".to_owned(),
            search: String::new(),
            page: 0,
        };
        assert_eq!(fixture.service.handle(denied, now), Response::Denied);
    }
}
