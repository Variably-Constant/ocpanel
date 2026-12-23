//! Password work done with the service released: checking a typed password
//! against a stored hash, hashing a new password, and making a random
//! password with its hash. A request answered holding the service asks for
//! this work through the methods below. What it lacks is collected, its
//! answer stops with [`PREPARING`] and is set aside, the work runs in the
//! helper's check slots, and the request is answered again from the start,
//! on the state as it is by then, with the work done. A check is kept with
//! the password and the hash it was made against, so a hash changed
//! meanwhile is checked again.
//!
//! A request therefore asks for all of its password work before it changes
//! anything, so that answering it again repeats nothing. One that adds
//! several VPN users with passwords no one is told reserves them first, with
//! [`Service::reserve_new_vpn_passwords`].

use crate::check_slots::CheckSlots;
use crate::password;
use crate::vpnusers::Lookup;

use super::*;

/// The error an answer stops with when it lacks password work. No one is
/// given it: the answer is set aside, and given again once the work is done.
pub(super) const PREPARING: &str = "the request waits for password work done outside the service";

/// One piece of password work.
enum Want {
    /// Checks a typed password against an admin's stored Argon2id hash.
    AdminCheck {
        password: Zeroizing<String>,
        against: String,
    },
    /// Checks a typed password against what a VPN user's lookup found.
    VpnCheck {
        password: Zeroizing<String>,
        lookup: Lookup,
    },
    /// Hashes a new admin password.
    AdminHash { password: Zeroizing<String> },
    /// Hashes a new VPN password.
    VpnHash { password: Zeroizing<String> },
    /// Makes a one-time admin password, shown once, and hashes it.
    OneTimeAdmin,
    /// Makes an admin password no one is told, and hashes it.
    UnknownAdmin,
    /// Makes a VPN passphrase and hashes it.
    NewVpn,
}

/// What a piece of password work came to.
enum Worked {
    AdminCheck {
        password: Zeroizing<String>,
        against: String,
        right: Result<bool, String>,
    },
    VpnCheck {
        password: Zeroizing<String>,
        lookup: Lookup,
        found: PasswordCheck,
    },
    AdminHash {
        password: Zeroizing<String>,
        hash: Result<String, String>,
    },
    VpnHash {
        password: Zeroizing<String>,
        hash: Result<String, String>,
    },
    OneTimeAdmin(Result<(Zeroizing<String>, String), String>),
    UnknownAdmin(Result<String, String>),
    NewVpn(Result<(Zeroizing<String>, String), String>),
}

/// What the work needs from the service, copied out so that it runs with
/// the service released: the admin password hasher and the VPN password
/// hash rounds.
#[derive(Clone)]
pub struct Tools {
    hasher: Hasher,
    vpn_rounds: u32,
}

impl Want {
    /// Does the work: the slow part, run with the service released.
    fn work(self, tools: &Tools) -> Worked {
        match self {
            Want::AdminCheck { password, against } => Worked::AdminCheck {
                right: password::verify(&password, &against),
                password,
                against,
            },
            Want::VpnCheck { password, lookup } => Worked::VpnCheck {
                found: lookup.check(&password),
                password,
                lookup,
            },
            Want::AdminHash { password } => Worked::AdminHash {
                hash: tools.hasher.hash(&password),
                password,
            },
            Want::VpnHash { password } => Worked::VpnHash {
                hash: vpnusers::hash_password(&password, tools.vpn_rounds),
                password,
            },
            Want::OneTimeAdmin => {
                Worked::OneTimeAdmin(secret::one_time_password().and_then(|made| {
                    let made = Zeroizing::new(made);
                    tools.hasher.hash(&made).map(|hash| (made, hash))
                }))
            }
            Want::UnknownAdmin => Worked::UnknownAdmin(
                secret::token().and_then(|made| tools.hasher.hash(&Zeroizing::new(made))),
            ),
            Want::NewVpn => Worked::NewVpn(passphrase::generate().and_then(|made| {
                let made = Zeroizing::new(made);
                vpnusers::hash_password(&made, tools.vpn_rounds).map(|hash| (made, hash))
            })),
        }
    }
}

/// The password work done for one request, and what an answer to it
/// lacked.
#[derive(Default)]
pub struct Prepared {
    worked: Vec<Worked>,
    /// Which of `worked` the answer took: a hash or a new password goes to
    /// one account, while a check serves any number of times.
    taken: Vec<bool>,
    wants: Vec<Want>,
}

impl Prepared {
    /// Readies the work for one answer: none of it taken, nothing lacked.
    fn start(&mut self) {
        self.taken.clear();
        self.taken.resize(self.worked.len(), false);
        self.wants.clear();
    }

    fn add(&mut self, worked: Vec<Worked>) {
        self.worked.extend(worked);
        self.taken.resize(self.worked.len(), false);
    }

    /// Whether the answer lacked any work.
    pub(super) fn lacks(&self) -> bool {
        !self.wants.is_empty()
    }

    /// Does the work the answer lacked here, holding whatever the caller
    /// holds.
    pub(super) fn work_here(&mut self, tools: &Tools) {
        let worked = std::mem::take(&mut self.wants)
            .into_iter()
            .map(|want| want.work(tools))
            .collect();
        self.add(worked);
    }

    fn admin_check(&mut self, password: &str, against: &str) -> Result<bool, String> {
        let found = self.worked.iter().find_map(|worked| match worked {
            Worked::AdminCheck {
                password: checked,
                against: was,
                right,
            } if was == against && same(checked, password) => Some(right.clone()),
            _other => None,
        });
        match found {
            Some(right) => right,
            None => self.lack(Want::AdminCheck {
                password: Zeroizing::new(password.to_owned()),
                against: against.to_owned(),
            }),
        }
    }

    fn vpn_check(&mut self, password: &str, lookup: Lookup) -> Result<PasswordCheck, String> {
        let found = self.worked.iter().find_map(|worked| match worked {
            Worked::VpnCheck {
                password: checked,
                lookup: was,
                found,
            } if *was == lookup && same(checked, password) => Some(found.clone()),
            _other => None,
        });
        match found {
            Some(found) => Ok(found),
            None => self.lack(Want::VpnCheck {
                password: Zeroizing::new(password.to_owned()),
                lookup,
            }),
        }
    }

    fn admin_hash(&mut self, password: &str) -> Result<String, String> {
        let found = self.take(|worked| match worked {
            Worked::AdminHash {
                password: hashed,
                hash,
            } if same(hashed, password) => Some(hash.clone()),
            _other => None,
        });
        match found {
            Some(hash) => hash,
            None => self.lack(Want::AdminHash {
                password: Zeroizing::new(password.to_owned()),
            }),
        }
    }

    fn vpn_hash(&mut self, password: &str) -> Result<String, String> {
        let found = self.take(|worked| match worked {
            Worked::VpnHash {
                password: hashed,
                hash,
            } if same(hashed, password) => Some(hash.clone()),
            _other => None,
        });
        match found {
            Some(hash) => hash,
            None => self.lack(Want::VpnHash {
                password: Zeroizing::new(password.to_owned()),
            }),
        }
    }

    fn one_time_admin(&mut self) -> Result<(Zeroizing<String>, String), String> {
        let found = self.take(|worked| match worked {
            Worked::OneTimeAdmin(made) => Some(made.clone()),
            _other => None,
        });
        match found {
            Some(made) => made,
            None => self.lack(Want::OneTimeAdmin),
        }
    }

    fn unknown_admin(&mut self) -> Result<String, String> {
        let found = self.take(|worked| match worked {
            Worked::UnknownAdmin(hash) => Some(hash.clone()),
            _other => None,
        });
        match found {
            Some(hash) => hash,
            None => self.lack(Want::UnknownAdmin),
        }
    }

    fn new_vpn(&mut self) -> Result<(Zeroizing<String>, String), String> {
        let found = self.take(|worked| match worked {
            Worked::NewVpn(made) => Some(made.clone()),
            _other => None,
        });
        match found {
            Some(made) => made,
            None => self.lack(Want::NewVpn),
        }
    }

    /// Whether `count` new VPN passwords wait untaken; the ones missing are
    /// wanted when they do not.
    fn reserve_new_vpn(&mut self, count: usize) -> Result<(), String> {
        let waiting = self
            .worked
            .iter()
            .zip(&self.taken)
            .filter(|(worked, taken)| !**taken && matches!(worked, Worked::NewVpn(_made)))
            .count();
        if waiting >= count {
            return Ok(());
        }
        self.wants
            .extend((waiting..count).map(|_missing| Want::NewVpn));
        Err(PREPARING.to_owned())
    }

    /// What `pick` makes of the first untaken piece of work it accepts,
    /// which is taken.
    fn take<T>(&mut self, mut pick: impl FnMut(&Worked) -> Option<T>) -> Option<T> {
        for (worked, taken) in self.worked.iter().zip(self.taken.iter_mut()) {
            if *taken {
                continue;
            }
            match pick(worked) {
                Some(found) => {
                    *taken = true;
                    return Some(found);
                }
                None => continue,
            }
        }
        None
    }

    fn lack<T>(&mut self, want: Want) -> Result<T, String> {
        self.wants.push(want);
        Err(PREPARING.to_owned())
    }
}

/// Whether the password kept with a piece of work is `typed`.
fn same(kept: &Zeroizing<String>, typed: &str) -> bool {
    secret::equal(kept.as_bytes(), typed.as_bytes())
}

/// What an answer holding the service came to: what it returned, or the
/// password work it lacked.
pub enum Ran<T> {
    Done(T),
    Lacking(Box<Lacking>),
}

/// The password work an answer lacked, with the work done for the request
/// so far.
pub struct Lacking {
    wants: Vec<Want>,
    tools: Tools,
    prepared: Prepared,
}

impl Lacking {
    /// Does the work in `slots`, with the service released, several pieces
    /// at once on as many slots when there are several: the work done for
    /// the request so far, with this.
    pub fn prepare(self, slots: &CheckSlots) -> Prepared {
        let Lacking {
            wants,
            tools,
            mut prepared,
        } = self;
        let lanes = slots.count().min(wants.len()).max(1);
        let mut shares: Vec<Vec<Want>> = (0..lanes).map(|_lane| Vec::new()).collect();
        for (index, want) in wants.into_iter().enumerate() {
            shares[index % lanes].push(want);
        }
        let tools = &tools;
        let run = |share: Vec<Want>| -> Vec<Worked> {
            share
                .into_iter()
                .map(|want| slots.run(|| want.work(tools)))
                .collect()
        };
        let worked: Vec<Worked> = match shares.len() {
            1 => shares.into_iter().flat_map(run).collect(),
            _several => std::thread::scope(|scope| {
                let lanes: Vec<_> = shares
                    .into_iter()
                    .map(|share| scope.spawn(move || run(share)))
                    .collect();
                lanes
                    .into_iter()
                    .flat_map(|lane| match lane.join() {
                        Ok(worked) => worked,
                        Err(panic) => std::panic::resume_unwind(panic),
                    })
                    .collect()
            }),
        };
        prepared.add(worked);
        prepared
    }

    /// Does the work here, for an answer that holds the service throughout:
    /// the work done for the request so far, with this.
    #[cfg(test)]
    pub fn prepare_here(self) -> Prepared {
        let Lacking {
            wants,
            tools,
            mut prepared,
        } = self;
        prepared.wants = wants;
        prepared.work_here(&tools);
        prepared
    }
}

impl Service {
    /// Runs `answer` holding the service, with the password work `prepared`
    /// has done for the request: what it returned, or the work it lacked.
    pub fn with_prepared<T>(
        &mut self,
        prepared: Prepared,
        answer: impl FnOnce(&mut Service) -> T,
    ) -> Ran<T> {
        self.prepared = prepared;
        self.prepared.start();
        let answered = answer(self);
        let mut prepared = std::mem::take(&mut self.prepared);
        let wants = std::mem::take(&mut prepared.wants);
        match wants.is_empty() {
            true => Ran::Done(answered),
            false => Ran::Lacking(Box::new(Lacking {
                wants,
                tools: self.tools(),
                prepared,
            })),
        }
    }

    /// What password work needs from the service.
    pub(super) fn tools(&self) -> Tools {
        Tools {
            hasher: self.hasher.clone(),
            vpn_rounds: self.users.hash_rounds(),
        }
    }

    /// Whether `password` is right for the stored admin password hash
    /// `against`.
    pub(super) fn admin_password_right(
        &mut self,
        password: &str,
        against: &str,
    ) -> Result<bool, String> {
        self.prepared.admin_check(password, against)
    }

    /// What checking the VPN user `name`'s password finds, as ocserv checks
    /// it at sign-in.
    pub(super) fn vpn_password_check(
        &mut self,
        name: &str,
        password: &str,
    ) -> Result<PasswordCheck, String> {
        let lookup = self.users.look_up_password(name)?;
        self.prepared.vpn_check(password, lookup)
    }

    /// The hash of the new admin password `password`.
    pub(super) fn admin_password_hash(&mut self, password: &str) -> Result<String, String> {
        self.prepared.admin_hash(password)
    }

    /// The hash of the new VPN password `password`.
    pub(super) fn vpn_password_hash(&mut self, password: &str) -> Result<String, String> {
        self.prepared.vpn_hash(password)
    }

    /// A new one-time admin password, to show once, with its hash.
    pub(super) fn one_time_admin_password(
        &mut self,
    ) -> Result<(Zeroizing<String>, String), String> {
        self.prepared.one_time_admin()
    }

    /// The hash of an admin password no one is told.
    pub(super) fn unknown_admin_hash(&mut self) -> Result<String, String> {
        self.prepared.unknown_admin()
    }

    /// A new VPN passphrase with its hash: given to the user, or a password
    /// no one is told.
    pub(super) fn new_vpn_password(&mut self) -> Result<(Zeroizing<String>, String), String> {
        self.prepared.new_vpn()
    }

    /// Makes sure `count` new VPN passwords are ready, before a request that
    /// adds that many users changes anything.
    pub(super) fn reserve_new_vpn_passwords(&mut self, count: usize) -> Result<(), String> {
        self.prepared.reserve_new_vpn(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools() -> Tools {
        Tools {
            hasher: Hasher::new(64, 1).unwrap(),
            vpn_rounds: vpnusers::MIN_HASH_ROUNDS,
        }
    }

    /// `ask` run against `prepared` as one answer: what it returned, after
    /// as many rounds of work as it lacked, and how many rounds that was.
    fn answered<T>(
        prepared: &mut Prepared,
        mut ask: impl FnMut(&mut Prepared) -> Result<T, String>,
    ) -> (T, usize) {
        let tools = tools();
        let mut rounds = 0;
        loop {
            prepared.start();
            let asked = ask(prepared);
            if !prepared.lacks() {
                return (asked.unwrap(), rounds);
            }
            assert_eq!(asked.err().as_deref(), Some(PREPARING));
            prepared.work_here(&tools);
            rounds += 1;
        }
    }

    #[test]
    fn a_check_is_kept_with_the_hash_it_was_made_against() {
        let hasher = tools().hasher;
        let first = hasher.hash("first").unwrap();
        let second = hasher.hash("second").unwrap();
        let mut prepared = Prepared::default();
        let (right, rounds) = answered(&mut prepared, |prepared| {
            prepared.admin_check("first", &first)
        });
        assert_eq!((right, rounds), (true, 1));
        let (right, rounds) = answered(&mut prepared, |prepared| {
            prepared.admin_check("first", &first)
        });
        assert_eq!((right, rounds), (true, 0));
        let (right, rounds) = answered(&mut prepared, |prepared| {
            prepared.admin_check("first", &second)
        });
        assert_eq!((right, rounds), (false, 1));
        let (right, rounds) = answered(&mut prepared, |prepared| {
            prepared.admin_check("second", &second)
        });
        assert_eq!((right, rounds), (true, 1));
    }

    #[test]
    fn a_hash_goes_to_one_account_and_a_second_is_made_for_another() {
        let mut prepared = Prepared::default();
        let ((first, second), rounds) = answered(&mut prepared, |prepared| {
            let first = prepared.vpn_hash("the same password")?;
            let second = prepared.vpn_hash("the same password")?;
            Ok((first, second))
        });
        assert_eq!(rounds, 2);
        assert_ne!(first, second);
        for hash in [&first, &second] {
            assert_eq!(
                vpnusers::check_hash(hash, "the same password"),
                PasswordCheck::Accepted
            );
        }
    }

    #[test]
    fn a_reservation_makes_every_new_password_in_one_round() {
        let mut prepared = Prepared::default();
        let (made, rounds) = answered(&mut prepared, |prepared| {
            prepared.reserve_new_vpn(3)?;
            (0..3)
                .map(|_user| prepared.new_vpn())
                .collect::<Result<Vec<_>, String>>()
        });
        assert_eq!((made.len(), rounds), (3, 1));
        for (password, hash) in &made {
            assert_eq!(
                vpnusers::check_hash(hash, password),
                PasswordCheck::Accepted
            );
        }
    }

    #[test]
    fn work_done_in_the_slots_answers_as_work_done_here() {
        let slots = CheckSlots::with(2);
        let hasher = tools().hasher;
        let stored = hasher.hash("right").unwrap();
        let mut prepared = Prepared::default();
        prepared.start();
        let lacked = (
            prepared.admin_check("right", &stored),
            prepared.reserve_new_vpn(3),
        );
        assert!(matches!(lacked, (Err(_check), Err(_reserve))));
        let lacking = Lacking {
            wants: std::mem::take(&mut prepared.wants),
            tools: tools(),
            prepared,
        };
        let mut prepared = lacking.prepare(&slots);
        prepared.start();
        assert_eq!(prepared.admin_check("right", &stored), Ok(true));
        assert_eq!(prepared.reserve_new_vpn(3), Ok(()));
        assert!(!prepared.lacks());
    }
}
