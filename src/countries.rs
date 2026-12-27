//! Country rules: new connections to the VPN's ports, the panel's and the
//! portal's are dropped when they come from listed countries (block), or
//! from any country but the listed ones (allow). Loopback, private and
//! link-local ranges, the exempt networks and VPN clients, whose packets
//! come from a tunnel, always pass, and connections already open are left
//! alone.
//!
//! The rules live in their own nftables table. Country lists run to tens of
//! thousands of ranges, so they load in batches that a container in a user
//! namespace can send, each batch into a set of its own, and a reload fills
//! the generation of sets the rules do not read before it points the rules
//! at it in one transaction: the rules in force only ever read whole sets.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use maxminddb::{Reader, WithinOptions, geoip2};
use serde::{Deserialize, Serialize};

use crate::files;
use crate::host_firewall::TUNNELS;
use crate::net::Network;

/// A country database in MaxMind's format with the GeoIP2 Country layout:
/// DB-IP Lite, which the image includes, or MaxMind GeoLite2.
pub struct Countries {
    reader: Reader<Vec<u8>>,
}

impl Countries {
    pub fn open(path: &Path) -> Result<Countries, String> {
        let reader = Reader::open_readfile(path).map_err(|error| {
            format!(
                "the country database {} cannot be read: {error}",
                path.display()
            )
        })?;
        Ok(Countries { reader })
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Countries, String> {
        let reader = Reader::from_source(bytes)
            .map_err(|error| format!("the data is not a country database: {error}"))?;
        Ok(Countries { reader })
    }

    /// Every network the database places in one of `codes`, ISO codes in
    /// any case, IPv4 and IPv6 apart.
    pub fn networks(&self, codes: &[String]) -> Result<(Vec<Network>, Vec<Network>), String> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        let walk = self
            .reader
            .networks(WithinOptions::default())
            .map_err(|error| format!("the country database cannot be walked: {error}"))?;
        for item in walk {
            let found =
                item.map_err(|error| format!("the country database cannot be read: {error}"))?;
            let record: Option<geoip2::Country> = found
                .decode()
                .map_err(|error| format!("a country record cannot be read: {error}"))?;
            let Some(code) = record.and_then(|record| record.country.iso_code) else {
                continue;
            };
            if !codes.iter().any(|listed| listed.eq_ignore_ascii_case(code)) {
                continue;
            }
            let text = found
                .network()
                .map_err(|error| {
                    format!("a network of the country database cannot be read: {error}")
                })?
                .to_string();
            let network = Network::parse(&text)?;
            if network.is_ipv4() {
                v4.push(network);
            } else {
                v6.push(network);
            }
        }
        Ok((v4, v6))
    }

    /// The ISO 3166 code, in capitals, of the country the database places
    /// `address` in; none for an address in no country, as a private one.
    pub fn lookup(&self, address: IpAddr) -> Result<Option<String>, String> {
        let address = address.to_canonical();
        let found = self
            .reader
            .lookup(address)
            .map_err(|error| format!("{address} cannot be looked up: {error}"))?;
        let record: Option<geoip2::Country> = found
            .decode()
            .map_err(|error| format!("the country record of {address} cannot be read: {error}"))?;
        Ok(record.and_then(|record| record.country.iso_code.map(str::to_ascii_uppercase)))
    }

    /// Every country the database knows: its ISO code in capitals and its
    /// English name.
    pub fn names(&self) -> Result<BTreeMap<String, String>, String> {
        let mut names = BTreeMap::new();
        let walk = self
            .reader
            .networks(WithinOptions::default())
            .map_err(|error| format!("the country database cannot be walked: {error}"))?;
        for item in walk {
            let found =
                item.map_err(|error| format!("the country database cannot be read: {error}"))?;
            let record: Option<geoip2::Country> = found
                .decode()
                .map_err(|error| format!("a country record cannot be read: {error}"))?;
            let Some(country) = record.map(|record| record.country) else {
                continue;
            };
            if let (Some(code), Some(name)) = (country.iso_code, country.names.english) {
                names
                    .entry(code.to_ascii_uppercase())
                    .or_insert_with(|| name.to_owned());
            }
        }
        Ok(names)
    }

    /// What the database calls itself, as DBIP-Country-Lite or
    /// GeoLite2-Country.
    pub fn kind(&self) -> &str {
        &self.reader.metadata().database_type
    }

    /// When the database was built, in Unix seconds.
    pub fn built(&self) -> u64 {
        self.reader.metadata().build_epoch
    }
}

/// The table that contains the country rules.
pub const TABLE: &str = "inet vpn_countries";

/// DB-IP Lite, the country database the image includes.
pub const DBIP_DB: &str = "/usr/local/share/ocserv-docker/geo/dbip-country-lite.mmdb";

/// The database to read: MaxMind GeoLite2 under the config directory when
/// an admin's key has fetched it, else the newest DB-IP Lite copy the
/// helper downloaded there, as on a plain host, else the image's own.
pub fn database_path(config_dir: &Path) -> Result<PathBuf, String> {
    let maxmind = crate::geoip::database_file(config_dir);
    if maxmind.exists() {
        return Ok(maxmind);
    }
    if let Some((copy, _month)) =
        crate::geoip::installed_lite(config_dir, crate::geoip::Locator::Country)?
    {
        return Ok(copy);
    }
    let bundled = PathBuf::from(DBIP_DB);
    if bundled.exists() {
        return Ok(bundled);
    }
    Err(
        "no country database is here yet: the helper downloads DB-IP Country Lite when it \
         starts without one, and every month"
            .to_owned(),
    )
}

/// Where the panel keeps the country rules it stores.
pub fn stored_path(config_dir: &Path) -> PathBuf {
    config_dir.join("panel").join("country-rules.json")
}

/// The legacy iptables chain the country rules live in, which INPUT jumps
/// to first, and the chain their drops go through, whose one rule counts
/// them across reloads.
pub const IPTABLES_CHAIN: &str = "VPN_COUNTRIES";
pub const IPTABLES_DROP_CHAIN: &str = "VPN_COUNTRY_DROP";

/// Rules that let new connections to some ports in by the networks they come
/// from, and where they are in the firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// Their nftables table with its family, as nft commands name it, and the
    /// priority of its chain among those that see incoming packets.
    pub table: &'static str,
    pub priority: &'static str,
    /// With iptables, the chain INPUT jumps to first, and the chain their
    /// drops go through.
    pub chain: &'static str,
    pub drops: &'static str,
    /// What the names of their ipset sets begin with. A family has one of
    /// the exempt and one of the listed networks. A load fills each one's
    /// twin, named with -next, and swaps the two, so the rules only ever read
    /// whole sets.
    pub sets: &'static str,
    /// What an error calls them.
    pub what: &'static str,
}

/// The country rules' place.
pub const COUNTRIES: Place = Place {
    table: TABLE,
    priority: "filter - 10",
    chain: IPTABLES_CHAIN,
    drops: IPTABLES_DROP_CHAIN,
    sets: "countries",
    what: "the country rules",
};

/// The place of the rules that keep unknown networks out of the VPN while the
/// server is locked down.
pub const LOCKDOWN: Place = Place {
    table: "inet vpn_lockdown",
    priority: "filter - 9",
    chain: "VPN_LOCKDOWN",
    drops: "VPN_LOCKDOWN_DROP",
    sets: "lockdown",
    what: "the lockdown's rules",
};

/// The rules a country rule may be.
const RULES: [&str; 3] = ["off", "block", "allow"];

/// The country rules the admin panel stored, beneath the environment's
/// COUNTRY_RULE and COUNTRIES.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stored {
    /// off, block or allow.
    pub rule: String,
    /// ISO 3166 codes in capitals, each once.
    pub countries: Vec<String>,
}

impl Default for Stored {
    fn default() -> Stored {
        Stored {
            rule: "off".to_owned(),
            countries: Vec::new(),
        }
    }
}

/// Reads the rules the panel stored at `path`; without the file the rule
/// is off and no country is listed.
pub fn read_stored(path: &Path) -> Result<Stored, String> {
    let stored: Stored = match fs::read_to_string(path) {
        Ok(text) => {
            serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?
        }
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Stored::default()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    if !RULES.contains(&stored.rule.as_str()) {
        return Err(format!(
            "{}: the rule {} is not off, block or allow",
            path.display(),
            stored.rule
        ));
    }
    if let Some(code) = stored.countries.iter().find(|code| !valid_code(code)) {
        return Err(format!(
            "{}: {code} is not a two-letter country code",
            path.display()
        ));
    }
    Ok(stored)
}

/// Replaces the stored rules, readable by root only.
pub fn write_stored(path: &Path, stored: &Stored) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(stored)
        .map_err(|error| format!("the country rules cannot be written: {error}"))?;
    files::write_private(path, &text)
}

/// The countries a new server's rules block from its first start: Iran and
/// North Korea, the two on FATF's call for action, OFAC's sanctioned
/// jurisdictions and the main cyber threats of the US Annual Threat
/// Assessment alike.
pub const NEW_SERVER_BLOCKS: [&str; 2] = ["IR", "KP"];

/// Starts a new server's country rules at `path`: the rule blocks
/// NEW_SERVER_BLOCKS, unless `here`, the code of the country this server's
/// address is in, is one of them, when no rule is written and the rules stay
/// off. Rules stored already are left as they are. Returns the rules written.
pub fn start_new_server(path: &Path, here: Option<&str>) -> Result<Option<Stored>, String> {
    match fs::metadata(path) {
        Ok(_metadata) => return Ok(None),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    if here.is_some_and(|code| NEW_SERVER_BLOCKS.contains(&code)) {
        return Ok(None);
    }
    if let Some(parent) = path.parent() {
        files::create_private_dir(parent)?;
    }
    let stored = Stored {
        rule: "block".to_owned(),
        countries: NEW_SERVER_BLOCKS
            .iter()
            .map(|code| (*code).to_owned())
            .collect(),
    };
    write_stored(path, &stored)?;
    Ok(Some(stored))
}

/// Starts a new server's country rules from the environment `get` reads, as
/// the entrypoint does at a first start with an empty CONFIG_DIR: finds the
/// country this server is in and calls [`start_new_server`]. A country that
/// cannot be found counts as none of NEW_SERVER_BLOCKS. Returns a line for
/// the log.
pub fn start_new_server_rules<F>(get: &F) -> Result<String, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let config_dir = crate::config::config_dir(get).map_err(|error| error.to_string())?;
    let (here, how) = match country_here(get, &config_dir) {
        Ok(Some(code)) => (
            Some(code.clone()),
            format!("this server's address is in {code}"),
        ),
        Ok(None) => (
            None,
            "the country database places this server's address in no country".to_owned(),
        ),
        Err(why) => (None, format!("this server's country is unknown: {why}")),
    };
    let written = start_new_server(&stored_path(&config_dir), here.as_deref())?;
    Ok(match (written, here) {
        (Some(stored), _here) => format!(
            "country rules: a new server blocks {}; {how}",
            stored.countries.join(", ")
        ),
        (None, Some(code)) if NEW_SERVER_BLOCKS.contains(&code.as_str()) => {
            format!("country rules: a new server in {code} blocks no country")
        }
        (None, _here) => "country rules: the stored rules stay as they are".to_owned(),
    })
}

/// The code of the country the country database places this server in: the
/// address VPN_ADDRESS, SRV_CN or PANEL_HOSTNAME names, or the first address
/// its host name resolves to that the database places in a country.
fn country_here<F>(get: &F, config_dir: &Path) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let address = crate::config::vpn_address(get).map_err(|error| error.to_string())?;
    let named = Named::open(&database_path(config_dir)?)?;
    let candidates: Vec<IpAddr> = match &address.host {
        crate::config::Host::Address(ip) => vec![*ip],
        crate::config::Host::Name(name) => {
            std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), address.port))
                .map_err(|error| format!("{name} cannot be looked up: {error}"))?
                .map(|socket| socket.ip())
                .collect()
        }
    };
    for candidate in candidates {
        if let Some(code) = named.countries.lookup(candidate)? {
            return Ok(Some(code));
        }
    }
    Ok(None)
}

/// What the container's environment gives the country rules: the rule and
/// the countries where it sets them, which the panel cannot change, and,
/// from firewall.sh, the ports the rules guard and the networks that always
/// pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    /// COUNTRY_RULE in lower case, when set.
    pub rule: Option<String>,
    /// COUNTRIES, when set.
    pub countries: Option<String>,
    /// COUNTRY_PORTS.
    pub ports: Vec<u16>,
    /// COUNTRY_EXEMPT.
    pub exempt: Vec<Network>,
}

impl Environment {
    /// Reads the environment through `get`, which returns a variable's value
    /// or none when it is unset. An empty value counts as unset, and
    /// COUNTRY_PORTS must be set.
    pub fn from_env<F>(get: &F) -> Result<Environment, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let text =
            |name: &'static str| crate::config::text(get, name).map_err(|error| error.to_string());
        let rule = match text("COUNTRY_RULE")? {
            Some(rule) => {
                let rule = rule.trim().to_ascii_lowercase();
                if !RULES.contains(&rule.as_str()) {
                    return Err(format!(
                        "COUNTRY_RULE must be off, block or allow, not {rule}"
                    ));
                }
                Some(rule)
            }
            None => None,
        };
        let Some(port_list) = text("COUNTRY_PORTS")? else {
            return Err("COUNTRY_PORTS is not set; firewall.sh sets it".to_owned());
        };
        let mut ports = Vec::new();
        for word in words(&port_list) {
            let port: u16 = word
                .parse()
                .map_err(|error| format!("COUNTRY_PORTS: {word} is not a port: {error}"))?;
            ports.push(port);
        }
        let exempt = match text("COUNTRY_EXEMPT")? {
            Some(list) => {
                crate::net::parse_list(&list).map_err(|error| format!("COUNTRY_EXEMPT: {error}"))?
            }
            None => Vec::new(),
        };
        Ok(Environment {
            rule,
            countries: text("COUNTRIES")?,
            ports,
            exempt,
        })
    }
}

/// The country rules in force: the environment's rule and countries where
/// it sets them, else the stored ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    /// off, block or allow.
    pub rule: String,
    /// The listed countries, separated by commas or spaces.
    pub countries: String,
}

pub fn effective(environment: &Environment, stored: &Stored) -> Effective {
    Effective {
        rule: match &environment.rule {
            Some(rule) => rule.clone(),
            None => stored.rule.clone(),
        },
        countries: match &environment.countries {
            Some(countries) => countries.clone(),
            None => stored.countries.join(" "),
        },
    }
}

/// The rules `effective` sets, checked, guarding the environment's
/// ports and letting its exempt networks pass; none while the rule is off.
pub fn input_for(
    effective: &Effective,
    environment: &Environment,
) -> Result<Option<RuleInput>, String> {
    if effective.rule == "off" {
        return Ok(None);
    }
    rule_input(
        &effective.rule,
        &effective.countries,
        &environment.ports,
        &environment.exempt,
    )
    .map(Some)
}

/// The valid codes of a list separated by commas or spaces, in capitals,
/// each once, in order.
pub fn codes(text: &str) -> Vec<String> {
    let mut listed: Vec<String> = Vec::new();
    for code in words(text).map(str::to_ascii_uppercase) {
        if valid_code(&code) && !listed.contains(&code) {
            listed.push(code);
        }
    }
    listed
}

/// A country database with the name of every country it knows.
pub struct Named {
    pub countries: Countries,
    pub names: BTreeMap<String, String>,
}

impl Named {
    pub fn open(path: &Path) -> Result<Named, String> {
        let countries = Countries::open(path)?;
        let names = countries.names()?;
        Ok(Named { countries, names })
    }
}

/// The country rules as the panel's helper keeps them: what the
/// environment gives, where the panel's own are stored, and the database
/// the panel places addresses and names countries with, or why it could
/// not be read.
pub struct Setup {
    pub environment: Environment,
    pub stored: PathBuf,
    pub database: Result<Named, String>,
    /// MaxMind GeoLite2's key and its download.
    pub maxmind: crate::geoip::Maxmind,
}

/// Makes the country rules of the firewall `backend` match `input`,
/// reading the listed countries' networks from the database
/// `database_path` finds under `config_dir`, or removes them while `input`
/// is none, which reads no database.
#[cfg(unix)]
pub fn load(
    input: Option<&RuleInput>,
    config_dir: &Path,
    backend: crate::firewall::Backend,
) -> Result<(), String> {
    let Some(input) = input else {
        return COUNTRIES.unload(backend);
    };
    let database = Countries::open(&database_path(config_dir)?)?;
    let (v4, v6) = database.networks(&input.codes)?;
    COUNTRIES.load(input, (&v4, &v6), backend)
}

#[cfg(unix)]
impl Place {
    /// Makes the rules in the firewall `backend` match `input`. `listed` are
    /// the IPv4 and the IPv6 networks it is about.
    pub fn load(
        &self,
        input: &RuleInput,
        listed: (&[Network], &[Network]),
        backend: crate::firewall::Backend,
    ) -> Result<(), String> {
        let (v4, v6) = listed;
        match backend {
            crate::firewall::Backend::Nftables => {
                let loaded = self.table_now()?;
                for script in self.nft_loads(input, &ranges(v4)?, &ranges(v6)?, &loaded)? {
                    self.run_nft(&script)?;
                }
                Ok(())
            }
            crate::firewall::Backend::Iptables => {
                self.load_iptables(input, &blocks(v4)?, &blocks(v6)?)
            }
        }
    }

    /// Takes the rules out of the firewall `backend`.
    pub fn unload(&self, backend: crate::firewall::Backend) -> Result<(), String> {
        match backend {
            crate::firewall::Backend::Nftables => match self.table_now()?.present {
                true => self.run_nft(&format!("delete table {}\n", self.table)),
                false => Ok(()),
            },
            crate::firewall::Backend::Iptables => self.unload_iptables(),
        }
    }

    /// Runs one nft script as a single transaction.
    fn run_nft(&self, script: &str) -> Result<(), String> {
        let ran = crate::command::run("nft", &["-f", "-"], script.as_bytes())?;
        if ran.status.success() {
            Ok(())
        } else {
            Err(ran.failed(&format!("nft refused {}", self.what)))
        }
    }

    /// What the rules' table has now.
    fn table_now(&self) -> Result<Loaded, String> {
        let mut args = vec!["-t", "list", "table"];
        args.extend(self.table.split_whitespace());
        let listing = crate::command::run("nft", &args, &[])?;
        if listing.status.success() {
            return Ok(read_listing(&listing.stdout));
        }
        if listing.stderr.contains("No such file or directory") {
            return Ok(Loaded::default());
        }
        Err(listing.failed(&format!("the table of {} cannot be listed", self.what)))
    }
}

/// Runs `program` with `args` and `input`; an error naming it when it fails.
#[cfg(unix)]
fn run_ok(program: &str, args: &[&str], input: &[u8]) -> Result<(), String> {
    let ran = crate::command::run(program, args, input)?;
    match ran.status.success() {
        true => Ok(()),
        false => Err(ran.failed(program)),
    }
}

/// Whether `program` with `args` succeeds, as a check such as -C or -S does.
#[cfg(unix)]
fn succeeds(program: &str, args: &[&str]) -> Result<bool, String> {
    Ok(crate::command::run(program, args, &[])?.status.success())
}

/// Each family's iptables command, the restore command that loads a
/// table's text, and whether its rules must load. IPv6 need not: a host
/// whose ip6tables the firewall's start could not load goes without.
#[cfg(unix)]
fn iptables_families() -> [(&'static str, &'static str, bool); 2] {
    use crate::firewall::{iptables, iptables_restore};
    [
        (iptables(true), iptables_restore(true), true),
        (iptables(false), iptables_restore(false), false),
    ]
}

/// The most ports one multiport match takes.
const MULTIPORT_MOST: usize = 15;

impl Place {
    /// Makes the legacy iptables rules match `input`: ipset loads the sets,
    /// then each family's chain is rewritten in one restore. `v4` and `v6`
    /// are the listed networks as `blocks` writes them.
    #[cfg(unix)]
    fn load_iptables(&self, input: &RuleInput, v4: &[String], v6: &[String]) -> Result<(), String> {
        let (chain, drops) = (self.chain, self.drops);
        let script = self.ipset_loads(input, v4, v6);
        let ran = crate::command::run("ipset", &["-exist", "restore"], script.as_bytes())?;
        if !ran.status.success() {
            return Err(ran.failed(&format!("ipset refused {}", self.what)));
        }
        for (family, (program, restore, needed)) in iptables_families().into_iter().enumerate() {
            if !needed && !succeeds(program, &["-w", "-S", "INPUT"])? {
                continue;
            }
            for name in [drops, chain] {
                if !succeeds(program, &["-w", "-S", name])? {
                    run_ok(program, &["-w", "-N", name], &[])?;
                }
            }
            if !succeeds(program, &["-w", "-C", drops, "-j", "DROP"])? {
                run_ok(program, &["-w", "-A", drops, "-j", "DROP"], &[])?;
            }
            if !succeeds(program, &["-w", "-C", "INPUT", "-j", chain])? {
                run_ok(program, &["-w", "-I", "INPUT", "1", "-j", chain], &[])?;
            }
            run_ok(
                restore,
                &["--noflush", "-w"],
                self.iptables_rules(input.rule, family, &input.ports)
                    .as_bytes(),
            )?;
        }
        Ok(())
    }

    /// Takes out the legacy iptables rules a load made: each family's chain
    /// is emptied, and the sets they read go. Without such a load nothing is
    /// touched, so a host without ipset's modules never has to load them. The
    /// sets stay where ipset was removed after the load, and no rule reads
    /// them.
    #[cfg(unix)]
    fn unload_iptables(&self) -> Result<(), String> {
        let mut loaded = false;
        for (program, _restore, _needed) in iptables_families() {
            if succeeds(program, &["-w", "-S", self.chain])? {
                run_ok(program, &["-w", "-F", self.chain], &[])?;
                loaded = true;
            }
        }
        if !loaded {
            return Ok(());
        }
        let listed = crate::command::run_if_installed("ipset", &["-n", "list"], &[])?;
        let Some(listing) = listed else {
            return Ok(());
        };
        if !listing.status.success() {
            return Err(listing.failed("ipset"));
        }
        for name in self.exempt_sets().into_iter().chain(self.listed_sets()) {
            if listing.stdout.lines().any(|line| line == name) {
                run_ok("ipset", &["destroy", &name], &[])?;
            }
        }
        Ok(())
    }

    /// The ipset sets of the exempt networks, for IPv4 and for IPv6.
    fn exempt_sets(&self) -> [String; 2] {
        ["4", "6"].map(|family| format!("{}-exempt{family}", self.sets))
    }

    /// The ipset sets of the listed networks, for IPv4 and for IPv6.
    fn listed_sets(&self) -> [String; 2] {
        ["4", "6"].map(|family| format!("{}-listed{family}", self.sets))
    }

    /// The `ipset -exist restore` script that loads the sets: each made
    /// where missing, and its -next twin made, emptied, filled, swapped in
    /// and dropped. `v4` and `v6` are the listed networks as `blocks` writes
    /// them.
    fn ipset_loads(&self, input: &RuleInput, v4: &[String], v6: &[String]) -> String {
        let mut exempt: [Vec<String>; 2] = [
            ALWAYS_V4.iter().map(|net| (*net).to_owned()).collect(),
            ALWAYS_V6.iter().map(|net| (*net).to_owned()).collect(),
        ];
        for network in &input.exempt {
            let list = &mut exempt[usize::from(!network.is_ipv4())];
            for part in network.ipset_parts() {
                if !list.contains(&part) {
                    list.push(part);
                }
            }
        }
        let net = |family: &str| format!("hash:net family {family} maxelem {}", u32::MAX);
        let ([exempt4, exempt6], [listed4, listed6]) = (self.exempt_sets(), self.listed_sets());
        let sets = [
            (exempt4, net("inet"), exempt[0].as_slice()),
            (exempt6, net("inet6"), exempt[1].as_slice()),
            (listed4, net("inet"), v4),
            (listed6, net("inet6"), v6),
        ];
        let mut script = String::new();
        for (name, kind, items) in sets {
            script.push_str(&format!(
                "create {name} {kind}\ncreate {name}-next {kind}\nflush {name}-next\n"
            ));
            for item in items {
                script.push_str(&format!("add {name}-next {item}\n"));
            }
            script.push_str(&format!("swap {name}-next {name}\ndestroy {name}-next\n"));
        }
        script
    }

    /// The table text `iptables-restore --noflush` loads for one family, 0
    /// for IPv4 and 1 for IPv6: the rules' chain, emptied and filled anew in
    /// one commit, guarding `ports` with multiport matches, its drops going
    /// through the drop chain. Its returns let INPUT go on to the firewall's
    /// own rules.
    fn iptables_rules(&self, rule: Rule, family: usize, ports: &[u16]) -> String {
        let (chain, drop) = (self.chain, self.drops);
        let exempt = &self.exempt_sets()[family];
        let listed = &self.listed_sets()[family];
        let mut text = format!(
            "*filter\n\
             :{chain} - [0:0]\n\
             -A {chain} -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n\
             -A {chain} -i lo -j RETURN\n\
             -A {chain} -i {TUNNELS}+ -j RETURN\n\
             -A {chain} -m set --match-set {exempt} src -j RETURN\n"
        );
        let guarded: Vec<String> = ports
            .chunks(MULTIPORT_MOST)
            .flat_map(|chunk| {
                let list: Vec<String> = chunk.iter().map(u16::to_string).collect();
                let list = list.join(",");
                ["tcp", "udp"].map(|protocol| format!("-p {protocol} -m multiport --dports {list}"))
            })
            .collect();
        match rule {
            Rule::Block => {
                for ports in &guarded {
                    text.push_str(&format!(
                        "-A {chain} {ports} -m set --match-set {listed} src -j {drop}\n"
                    ));
                }
            }
            Rule::Allow => {
                text.push_str(&format!(
                    "-A {chain} -m set --match-set {listed} src -j RETURN\n"
                ));
                for ports in &guarded {
                    text.push_str(&format!("-A {chain} {ports} -j {drop}\n"));
                }
            }
        }
        text.push_str("COMMIT\n");
        text
    }
}

/// Brings the firewall's country rules up to date at start, before ocserv
/// runs: COUNTRY_RULE and COUNTRIES where the environment sets them, else
/// the rules the panel stored, on the firewall PANEL_FIREWALL names. While
/// rules are set and no country database is here yet, as on a plain
/// host before the helper's first download, it changes nothing and returns
/// why, so the start goes on and that download loads the rules.
#[cfg(unix)]
pub fn sync<F>(get: &F) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let config_dir = crate::config::config_dir(get).map_err(|error| error.to_string())?;
    let backend = firewall_of(get)?;
    let environment = Environment::from_env(get)?;
    let stored = read_stored(&stored_path(&config_dir))?;
    let input = input_for(&effective(&environment, &stored), &environment)?;
    if input.is_some()
        && let Err(why) = database_path(&config_dir)
    {
        return Ok(Some(format!(
            "the country rules wait for a country database: {why}"
        )));
    }
    load(input.as_ref(), &config_dir, backend)?;
    Ok(None)
}

/// The firewall PANEL_FIREWALL names, which firewall.sh sets to the one it
/// loaded.
#[cfg(unix)]
fn firewall_of<F>(get: &F) -> Result<crate::firewall::Backend, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    match crate::config::text(get, "PANEL_FIREWALL").map_err(|error| error.to_string())? {
        Some(value) => crate::firewall::Backend::parse(&value)
            .map_err(|error| format!("PANEL_FIREWALL: {error}")),
        None => Err(
            "PANEL_FIREWALL is not set; firewall.sh sets it to the firewall it loaded".to_owned(),
        ),
    }
}

/// The named counter the drop rules count into. It belongs to the table, not
/// to a rule, so it keeps counting across the reloads that replace the
/// rules; the alert sender reads and zeroes it on the hour.
pub const DROP_COUNTER: &str = "dropped";

/// Reads and zeroes the country rules' drop counter in one step: what it
/// counted since the last reading, or nothing while the rules are off and
/// their table is gone.
#[cfg(unix)]
pub fn reset_drop_counter() -> crate::alerts::Counter {
    drop_counter("reset")
}

/// Reads the country rules' drop counter and leaves it counting: what it
/// counted since the alert sender last zeroed it, for the metrics.
#[cfg(unix)]
pub fn read_drop_counter() -> crate::alerts::Counter {
    drop_counter("list")
}

/// The drop counter of the firewall PANEL_FIREWALL names, `verb` being list
/// or reset as for `nft <verb> counter`.
#[cfg(unix)]
fn drop_counter(verb: &str) -> crate::alerts::Counter {
    use crate::alerts::Counter;
    use crate::firewall::Backend;

    match firewall_of(&|name: &str| std::env::var_os(name)) {
        Ok(Backend::Nftables) => nft_drop_counter(verb),
        Ok(Backend::Iptables) => iptables_drop_counter(verb == "reset"),
        Err(error) => Counter::Unreadable(error),
    }
}

/// The legacy iptables drop counter: what both families' drop chains
/// counted, zeroed as it is read when `zero`; nothing while no load made
/// them.
#[cfg(unix)]
fn iptables_drop_counter(zero: bool) -> crate::alerts::Counter {
    use crate::alerts::Counter;

    let mut counted: Option<(u64, u64)> = None;
    for (program, _restore, needed) in iptables_families() {
        let mut args = vec!["-w", "-L", IPTABLES_DROP_CHAIN, "-v", "-x", "-n"];
        if zero {
            args.push("-Z");
        }
        let ran = match crate::command::run(program, &args, &[]) {
            Ok(ran) => ran,
            Err(error) => return Counter::Unreadable(error),
        };
        if !ran.status.success() {
            if !needed || ran.stderr.contains("No chain/target/match by that name") {
                continue;
            }
            return Counter::Unreadable(
                ran.failed("iptables could not read the country rules' drop counter"),
            );
        }
        match iptables_count(&ran.stdout) {
            Ok((packets, bytes)) => {
                counted = Some(match counted {
                    Some((before, before_bytes)) => (before + packets, before_bytes + bytes),
                    None => (packets, bytes),
                });
            }
            Err(error) => return Counter::Unreadable(error),
        }
    }
    match counted {
        Some((packets, bytes)) => Counter::Read { packets, bytes },
        None => Counter::Absent,
    }
}

/// The packets and bytes the DROP rules in an `iptables -L -v -x -n`
/// listing counted.
fn iptables_count(listing: &str) -> Result<(u64, u64), String> {
    let mut counted: Option<(u64, u64)> = None;
    for line in listing.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let [packets, bytes, "DROP", ..] = words.as_slice() {
            let packets: u64 = packets
                .parse()
                .map_err(|error| format!("the drop rule's packets '{packets}': {error}"))?;
            let bytes: u64 = bytes
                .parse()
                .map_err(|error| format!("the drop rule's bytes '{bytes}': {error}"))?;
            counted = Some(match counted {
                Some((before, before_bytes)) => (before + packets, before_bytes + bytes),
                None => (packets, bytes),
            });
        }
    }
    counted.ok_or_else(|| format!("iptables listed no drop rule: {}", listing.trim()))
}

/// The nftables drop counter, as `nft <verb> counter` shows it.
#[cfg(unix)]
fn nft_drop_counter(verb: &str) -> crate::alerts::Counter {
    use crate::alerts::Counter;

    let mut args = vec![verb, "counter"];
    args.extend(TABLE.split_whitespace());
    args.push(DROP_COUNTER);
    let ran = match crate::command::run("nft", &args, &[]) {
        Ok(ran) => ran,
        Err(error) => return Counter::Unreadable(error),
    };
    if ran.status.success() {
        return match drop_count(&ran.stdout) {
            Ok((packets, bytes)) => Counter::Read { packets, bytes },
            Err(error) => Counter::Unreadable(error),
        };
    }
    if ran.stderr.contains("No such file or directory") {
        return Counter::Absent;
    }
    Counter::Unreadable(ran.failed("nft could not read the country rules' drop counter"))
}

/// The packets and bytes a counter's listing shows, as `nft list counter`
/// and `nft reset counter` print it.
pub fn drop_count(listing: &str) -> Result<(u64, u64), String> {
    for line in listing.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let ["packets", packets, "bytes", bytes] = words.as_slice() {
            let packets = packets
                .parse()
                .map_err(|error| format!("the counter's packets '{packets}': {error}"))?;
            let bytes = bytes
                .parse()
                .map_err(|error| format!("the counter's bytes '{bytes}': {error}"))?;
            return Ok((packets, bytes));
        }
    }
    Err(format!(
        "nft listed no packets and bytes for the drop counter: {}",
        listing.trim()
    ))
}

/// Elements per nft script, and per set of listed networks. A script is one
/// netlink batch, which must fit the socket's send buffer, and a container
/// in a user namespace cannot raise that buffer past the host's
/// net.core.wmem_max: there, with the default limit, a batch of about 5,600
/// ranges loads and one of about 11,000 does not. Before an add element into
/// an interval set, or into a set with auto-merge, nft 1.1 reads back the
/// elements of every set in the ruleset, so each batch of listed networks is
/// a set of its own, declared with its elements, which nft does not read
/// back.
const BATCH: usize = 4000;

/// Loopback, private, link-local and shared ranges, which belong to no
/// country and always pass.
const ALWAYS_V4: [&str; 6] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
];
const ALWAYS_V6: [&str; 3] = ["::1/128", "fc00::/7", "fe80::/10"];

/// What the rules do with the listed countries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Drop the listed countries.
    Block,
    /// Drop every country but the listed ones, and addresses in none.
    Allow,
}

/// The country rules, checked: what they do, to which countries, on which
/// ports, and the networks that always pass besides the fixed ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleInput {
    pub rule: Rule,
    /// ISO 3166 codes in capitals, each once.
    pub codes: Vec<String>,
    /// TCP and UDP ports, each once.
    pub ports: Vec<u16>,
    pub exempt: Vec<Network>,
}

impl RuleInput {
    /// Whether the rules let a new connection from `address`, which the
    /// database places in `country`, go to a port they guard.
    pub fn admits(&self, address: IpAddr, country: Option<&str>) -> Result<bool, String> {
        let address = address.to_canonical();
        for text in ALWAYS_V4.iter().chain(ALWAYS_V6.iter()) {
            if Network::parse(text)?.contains(address) {
                return Ok(true);
            }
        }
        if self.exempt.iter().any(|network| network.contains(address)) {
            return Ok(true);
        }
        let listed = country.is_some_and(|code| self.codes.iter().any(|listed| listed == code));
        Ok(match self.rule {
            Rule::Block => !listed,
            Rule::Allow => listed,
        })
    }
}

/// True for a two-letter ISO 3166 code in either case.
pub fn valid_code(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic())
}

/// The items of a list separated by commas or white space.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|word| !word.is_empty())
}

/// Checks the country rules asked for: `rule` is block or allow, `codes`
/// two-letter country codes separated by commas or spaces, `ports` the
/// ports the rules guard, and `exempt` the networks that always pass.
pub fn rule_input(
    rule: &str,
    codes: &str,
    ports: &[u16],
    exempt: &[Network],
) -> Result<RuleInput, String> {
    let rule = match rule {
        "block" => Rule::Block,
        "allow" => Rule::Allow,
        other => {
            return Err(format!(
                "the country rule {other} is neither block nor allow"
            ));
        }
    };
    let mut listed: Vec<String> = Vec::new();
    for code in words(codes).map(str::to_ascii_uppercase) {
        if !valid_code(&code) {
            return Err(format!("{code} is not a two-letter country code"));
        }
        if !listed.contains(&code) {
            listed.push(code);
        }
    }
    if rule == Rule::Allow && listed.is_empty() {
        return Err(
            "allowing only listed countries needs at least one country, or every port it guards \
             would close"
                .to_owned(),
        );
    }
    let mut guarded: Vec<u16> = Vec::new();
    for &port in ports {
        if port == 0 {
            return Err("0 is not a port the country rules can guard".to_owned());
        }
        if !guarded.contains(&port) {
            guarded.push(port);
        }
    }
    if guarded.is_empty() {
        return Err("the country rules need a port to guard".to_owned());
    }
    let mut kept: Vec<Network> = Vec::new();
    for network in exempt {
        if !kept.contains(network) {
            kept.push(*network);
        }
    }
    Ok(RuleInput {
        rule,
        codes: listed,
        ports: guarded,
        exempt: kept,
    })
}

/// One of the table's two generations of sets. A reload fills the
/// generation the rules do not read, points the rules at it in one
/// transaction, then deletes the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    A,
    B,
}

impl Generation {
    /// What the names of the generation's sets begin with.
    fn prefix(self) -> &'static str {
        match self {
            Generation::A => "a_",
            Generation::B => "b_",
        }
    }
}

/// A table of a `Place` as `nft -t list table` shows it: whether it is there,
/// the names of its sets, and the generation its rules read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Loaded {
    pub present: bool,
    pub sets: Vec<String>,
    pub live: Option<Generation>,
}

/// Reads a terse listing of the table.
pub fn read_listing(listing: &str) -> Loaded {
    let sets = listing
        .lines()
        .filter_map(|line| line.trim().strip_prefix("set "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    let live = if listing.contains("@a_exempt4") {
        Some(Generation::A)
    } else if listing.contains("@b_exempt4") {
        Some(Generation::B)
    } else {
        None
    };
    Loaded {
        present: true,
        sets,
        live,
    }
}

impl Place {
    /// Points the rules at the sets whose names begin with `p`, `listed4` and
    /// `listed6` among them, in one transaction. The guarded ports are
    /// matched for TCP and UDP alike, as ocserv takes TLS on one and DTLS on
    /// the other.
    fn rules(&self, rule: Rule, p: &str, listed4: &[String], listed6: &[String]) -> String {
        let table = self.table;
        let guarded = format!("meta l4proto {{ tcp, udp }} th dport @{p}ports");
        let drop = format!("counter name \"{DROP_COUNTER}\" drop");
        let mut script = format!(
            "flush chain {table} input\n\
             add rule {table} input ct state established,related accept\n\
             add rule {table} input iifname \"lo\" accept\n\
             add rule {table} input iifname \"{TUNNELS}*\" accept\n\
             add rule {table} input ip saddr @{p}exempt4 accept\n\
             add rule {table} input ip6 saddr @{p}exempt6 accept\n"
        );
        match rule {
            Rule::Block => {
                for name in listed4 {
                    script.push_str(&format!(
                        "add rule {table} input ip saddr @{name} {guarded} {drop}\n"
                    ));
                }
                for name in listed6 {
                    script.push_str(&format!(
                        "add rule {table} input ip6 saddr @{name} {guarded} {drop}\n"
                    ));
                }
            }
            Rule::Allow => {
                for name in listed4 {
                    script.push_str(&format!("add rule {table} input ip saddr @{name} accept\n"));
                }
                for name in listed6 {
                    script.push_str(&format!(
                        "add rule {table} input ip6 saddr @{name} accept\n"
                    ));
                }
                script.push_str(&format!("add rule {table} input {guarded} {drop}\n"));
            }
        }
        script
    }
}

/// The first and last address of `network` as numbers, and whether it is
/// IPv4.
fn span(network: &Network) -> (bool, u128, u128) {
    match network.edges() {
        (IpAddr::V4(first), IpAddr::V4(last)) => (
            true,
            u128::from(u32::from(first)),
            u128::from(u32::from(last)),
        ),
        (first, last) => (false, number(first), number(last)),
    }
}

fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// `networks`, all of one family, as the fewest ranges that cover the same
/// addresses, in order: overlapping and adjacent networks join, and a range
/// is written as a network where it is one, else as first-last.
pub fn ranges(networks: &[Network]) -> Result<Vec<String>, String> {
    let (v4, joined) = spans(networks)?;
    Ok(joined
        .into_iter()
        .map(|(first, last)| range_text(v4, first, last))
        .collect())
}

/// `networks`, all of one family, as the fewest networks that cover the
/// same addresses, each with a prefix of at least 1, as ipset's hash:net
/// sets take them, since they cannot contain a first-last range of IPv6 addresses.
pub fn blocks(networks: &[Network]) -> Result<Vec<String>, String> {
    let (v4, joined) = spans(networks)?;
    let widest = if v4 { 31 } else { 127 };
    let mut blocks = Vec::new();
    for (first, last) in joined {
        let mut start = first;
        loop {
            let mut size = start.trailing_zeros().min(widest);
            while start.checked_add(ones(size)).is_none_or(|end| end > last) {
                size -= 1;
            }
            let end = start + ones(size);
            blocks.push(range_text(v4, start, end));
            match end.checked_add(1) {
                Some(next) if next <= last => start = next,
                Some(_) | None => break,
            }
        }
    }
    Ok(blocks)
}

/// The number whose lowest `bits` bits are set, `bits` at most 127.
fn ones(bits: u32) -> u128 {
    (1u128 << bits) - 1
}

/// `networks`, all of one family, as the fewest spans of addresses that
/// cover them, in order, and whether they are IPv4: overlapping and
/// adjacent networks join.
fn spans(networks: &[Network]) -> Result<(bool, Vec<(u128, u128)>), String> {
    let mut family = None;
    let mut spans = Vec::with_capacity(networks.len());
    for network in networks {
        let (v4, first, last) = span(network);
        match family {
            Some(seen) if seen != v4 => {
                return Err(format!(
                    "{network} is not of the same family as the networks before it"
                ));
            }
            Some(_) => {}
            None => family = Some(v4),
        }
        spans.push((first, last));
    }
    spans.sort_unstable();
    let mut joined: Vec<(u128, u128)> = Vec::with_capacity(spans.len());
    for (first, last) in spans {
        match joined.last_mut() {
            Some(previous) if first <= previous.1.saturating_add(1) => {
                previous.1 = previous.1.max(last);
            }
            Some(_) | None => joined.push((first, last)),
        }
    }
    Ok((family == Some(true), joined))
}

/// The addresses from `first` to `last` as nft writes them: a network when
/// they are one, else first-last.
fn range_text(v4: bool, first: u128, last: u128) -> String {
    // An IPv4 span's ends come from 32-bit addresses, so they fit in u32.
    let address = |n: u128| {
        if v4 {
            IpAddr::V4(Ipv4Addr::from(n as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(n))
        }
    };
    let host = last - first;
    if host & host.wrapping_add(1) == 0 && first & host == 0 {
        let bits = if v4 { 32 } else { 128 };
        format!("{}/{}", address(first), bits - host.count_ones())
    } else {
        format!("{}-{}", address(first), address(last))
    }
}

impl Place {
    /// The nftables scripts that load the rules into the table, in order,
    /// each one transaction, given what the table has now, and `v4` and
    /// `v6`, the listed networks as `ranges` joins them.
    ///
    /// The first script makes the table and chain where missing and deletes
    /// every set the rules do not read. The new generation's sets follow,
    /// each declared with its elements: the ports, the exempt networks joined
    /// as `ranges` joins them, and the listed networks, BATCH to a set. A set
    /// of more than BATCH elements, which only a long exempt list makes,
    /// takes the rest by add element. One script then points the rules at the
    /// sets, and the last deletes the generation they read before.
    pub fn nft_loads(
        &self,
        input: &RuleInput,
        v4: &[String],
        v6: &[String],
        loaded: &Loaded,
    ) -> Result<Vec<String>, String> {
        let table = self.table;
        let new = match loaded.live {
            Some(Generation::A) => Generation::B,
            Some(Generation::B) | None => Generation::A,
        };
        let p = new.prefix();
        let old = loaded.live.map(Generation::prefix);
        let mut first = format!(
            "table {table} {{\n    counter {DROP_COUNTER} {{ }}\n    chain input {{ type filter hook input priority {}; policy accept; }}\n}}\n",
            self.priority
        );
        for name in &loaded.sets {
            if old.is_none_or(|prefix| !name.starts_with(prefix)) {
                first.push_str(&format!("delete set {table} {name}\n"));
            }
        }
        let mut loads = vec![first];

        let (mut exempt4, mut exempt6) = (Vec::new(), Vec::new());
        for text in ALWAYS_V4.iter().chain(ALWAYS_V6.iter()) {
            let network = Network::parse(text)?;
            if network.is_ipv4() {
                exempt4.push(network);
            } else {
                exempt6.push(network);
            }
        }
        for network in &input.exempt {
            if network.is_ipv4() {
                exempt4.push(*network);
            } else {
                exempt6.push(*network);
            }
        }
        let ports: Vec<String> = input.ports.iter().map(u16::to_string).collect();
        let mut script = String::new();
        let mut count = 0;
        for (name, kind, interval, items) in [
            ("ports", "inet_service", false, ports),
            ("exempt4", "ipv4_addr", true, ranges(&exempt4)?),
            ("exempt6", "ipv6_addr", true, ranges(&exempt6)?),
        ] {
            if items.is_empty() {
                script.push_str(&self.declared(&format!("{p}{name}"), kind, interval, &[]));
            }
            for (k, chunk) in items.chunks(BATCH).enumerate() {
                if count + chunk.len() > BATCH {
                    loads.push(std::mem::take(&mut script));
                    count = 0;
                }
                if k == 0 {
                    script.push_str(&self.declared(&format!("{p}{name}"), kind, interval, chunk));
                } else {
                    script.push_str(&format!(
                        "add element {table} {p}{name} {{ {} }}\n",
                        chunk.join(", ")
                    ));
                }
                count += chunk.len();
            }
        }
        loads.push(script);

        let mut listed: [Vec<String>; 2] = [Vec::new(), Vec::new()];
        for (index, (family, kind, items)) in [("4", "ipv4_addr", v4), ("6", "ipv6_addr", v6)]
            .into_iter()
            .enumerate()
        {
            for (k, chunk) in items.chunks(BATCH).enumerate() {
                let name = format!("{p}listed{family}_{k}");
                loads.push(self.declared(&name, kind, true, chunk));
                listed[index].push(name);
            }
        }
        loads.push(self.rules(input.rule, p, &listed[0], &listed[1]));

        if let Some(prefix) = old {
            let gone: String = loaded
                .sets
                .iter()
                .filter(|name| name.starts_with(prefix))
                .map(|name| format!("delete set {table} {name}\n"))
                .collect();
            if !gone.is_empty() {
                loads.push(gone);
            }
        }
        Ok(loads)
    }

    /// The script that declares the set `name` of the table, of type `kind`,
    /// an interval set when `interval`, with `elements` where there are any.
    /// nft reads no set's elements back to load it.
    fn declared(&self, name: &str, kind: &str, interval: bool, elements: &[String]) -> String {
        let table = self.table;
        let mut set = format!("table {table} {{\n\tset {name} {{\n\t\ttype {kind}\n");
        if interval {
            set.push_str("\t\tflags interval\n");
        }
        if !elements.is_empty() {
            set.push_str(&format!("\t\telements = {{ {} }}\n", elements.join(", ")));
        }
        set.push_str("\t}\n}\n");
        set
    }
}

/// Databases built in memory for the tests, in the MaxMind DB format:
/// country databases with a GeoIP2 Country record of a code and an English
/// name for each network, and any other kind from records built with the
/// encoders here. Their search trees have IPv4 addresses only and 24-bit
/// numbers, unless a test chooses others.
#[cfg(test)]
pub mod sample {
    use std::net::IpAddr;

    /// A text, whose length stands in the control byte, or from 29 on in the
    /// byte after it.
    pub fn string(text: &str) -> Vec<u8> {
        let length = u8::try_from(text.len()).unwrap();
        let mut out = match length < 29 {
            true => vec![(2 << 5) | length],
            false => vec![(2 << 5) | 29, length - 29],
        };
        out.extend_from_slice(text.as_bytes());
        out
    }

    pub fn double(value: f64) -> Vec<u8> {
        let mut out = vec![(3 << 5) | 8];
        out.extend(value.to_be_bytes());
        out
    }

    pub fn map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![(7 << 5) | u8::try_from(pairs.len()).unwrap()];
        for (key, value) in pairs {
            out.extend(string(key));
            out.extend(value);
        }
        out
    }

    pub fn uint16(value: u16) -> Vec<u8> {
        let mut out = vec![(5 << 5) | 2];
        out.extend(value.to_be_bytes());
        out
    }

    pub fn uint32(value: u32) -> Vec<u8> {
        let mut out = vec![(6 << 5) | 4];
        out.extend(value.to_be_bytes());
        out
    }

    /// An extended type: the type in the byte after the control byte.
    fn uint64(value: u64) -> Vec<u8> {
        let mut out = vec![8, 9 - 7];
        out.extend(value.to_be_bytes());
        out
    }

    pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![u8::try_from(items.len()).unwrap(), 11 - 7];
        for item in items {
            out.extend(item);
        }
        out
    }

    #[derive(Clone, Copy)]
    enum Slot {
        Empty,
        Node(u32),
        Data(u32),
    }

    /// A database that places each `(network, code, name)` in its country.
    pub fn database(countries: &[(&str, &str, &str)]) -> Vec<u8> {
        let records: Vec<(&str, Vec<u8>)> = countries
            .iter()
            .map(|(network, code, name)| {
                (
                    *network,
                    map(&[(
                        "country",
                        map(&[
                            ("iso_code", string(code)),
                            ("names", map(&[("en", string(name))])),
                        ]),
                    )]),
                )
            })
            .collect();
        database_of("Test-Country", &records)
    }

    /// A database of `kind` that gives each `(network, record)` its record,
    /// encoded with the functions here.
    pub fn database_of(kind: &str, records: &[(&str, Vec<u8>)]) -> Vec<u8> {
        database_with(kind, 24, false, records)
    }

    /// A database as [`database_of`] makes it, whose search tree has numbers
    /// of 24, 28 or 32 bits and, with `ipv6`, IPv6 addresses, an IPv4 one
    /// being the last 32 bits of an address that begins with 96 zero bits.
    pub fn database_with(
        kind: &str,
        number_bits: u16,
        ipv6: bool,
        records: &[(&str, Vec<u8>)],
    ) -> Vec<u8> {
        let mut data: Vec<u8> = Vec::new();
        let mut nodes = vec![[Slot::Empty, Slot::Empty]];
        for (network, record) in records {
            let offset = u32::try_from(data.len()).unwrap();
            data.extend(record);
            let (address, prefix) = network.split_once('/').unwrap();
            let prefix: u32 = prefix.parse().unwrap();
            let (bits, prefix) = match address.parse::<IpAddr>().unwrap() {
                IpAddr::V4(address) if ipv6 => (u128::from(address.to_bits()), prefix + 96),
                IpAddr::V4(address) => (u128::from(address.to_bits()) << 96, prefix),
                IpAddr::V6(address) => (address.to_bits(), prefix),
            };
            let mut node = 0;
            for depth in 0..prefix {
                let side = usize::from((bits >> (127 - depth)) & 1 == 1);
                if depth + 1 == prefix {
                    nodes[node][side] = Slot::Data(offset);
                    continue;
                }
                node = match nodes[node][side] {
                    Slot::Node(next) => usize::try_from(next).unwrap(),
                    Slot::Empty => {
                        nodes.push([Slot::Empty, Slot::Empty]);
                        let next = nodes.len() - 1;
                        nodes[node][side] = Slot::Node(u32::try_from(next).unwrap());
                        next
                    }
                    Slot::Data(_) => panic!("{network} lies inside another network"),
                };
            }
        }
        let count = u32::try_from(nodes.len()).unwrap();
        let mut out = Vec::new();
        for node in &nodes {
            let [zero, one] = node.map(|slot| {
                let number = match slot {
                    Slot::Empty => count,
                    Slot::Node(next) => next,
                    Slot::Data(offset) => count + 16 + offset,
                };
                number.to_be_bytes()
            });
            match number_bits {
                24 => {
                    out.extend(&zero[1..]);
                    out.extend(&one[1..]);
                }
                28 => {
                    out.extend(&zero[1..]);
                    out.push((zero[0] << 4) | one[0]);
                    out.extend(&one[1..]);
                }
                _ => {
                    out.extend(zero);
                    out.extend(one);
                }
            }
        }
        out.extend([0; 16]);
        out.extend(data);
        out.extend(b"\xAB\xCD\xEFMaxMind.com");
        out.extend(map(&[
            ("binary_format_major_version", uint16(2)),
            ("binary_format_minor_version", uint16(0)),
            ("build_epoch", uint64(0)),
            ("database_type", string(kind)),
            (
                "description",
                map(&[("en", string("countries for the tests"))]),
            ),
            ("ip_version", uint16(if ipv6 { 6 } else { 4 })),
            ("languages", array(&[string("en")])),
            ("node_count", uint32(count)),
            ("record_size", uint16(number_bits)),
        ]));
        out
    }

    /// The database the tests share: 192.0.2.0/24 in China, 203.0.113.0/24
    /// in the United States, and 198.51.100.0/24 in no country.
    pub fn named() -> super::Named {
        let countries = super::Countries::from_bytes(database(&[
            ("192.0.2.0/24", "CN", "China"),
            ("203.0.113.0/24", "US", "United States"),
        ]))
        .unwrap();
        let names = countries.names().unwrap();
        super::Named { countries, names }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    #[test]
    fn a_new_server_blocks_iran_and_north_korea_unless_it_is_in_one_of_them() {
        let listed = vec!["IR".to_owned(), "KP".to_owned()];
        let dir = crate::testdir::TestDir::new();
        let path = stored_path(dir.path());
        let started = start_new_server(&path, Some("DE")).unwrap();
        let blocking = Stored {
            rule: "block".to_owned(),
            countries: listed.clone(),
        };
        assert_eq!(started, Some(blocking.clone()));
        assert_eq!(read_stored(&path).unwrap(), blocking);
        let kept = Stored {
            rule: "allow".to_owned(),
            countries: vec!["DE".to_owned()],
        };
        write_stored(&path, &kept).unwrap();
        assert_eq!(start_new_server(&path, None).unwrap(), None);
        assert_eq!(read_stored(&path).unwrap(), kept);

        let inside = crate::testdir::TestDir::new();
        let inside_path = stored_path(inside.path());
        assert_eq!(start_new_server(&inside_path, Some("KP")).unwrap(), None);
        assert_eq!(read_stored(&inside_path).unwrap(), Stored::default());

        let unknown = crate::testdir::TestDir::new();
        let unknown_path = stored_path(unknown.path());
        let started = start_new_server(&unknown_path, None).unwrap();
        assert_eq!(started.map(|stored| stored.countries), Some(listed));
    }

    #[test]
    fn the_database_is_maxminds_then_the_newest_dbip_copy_then_the_images() {
        use crate::geoip::{Locator, database_file, lite_file};
        let dir = crate::testdir::TestDir::new();
        let config = dir.path();
        let bundled = Path::new(DBIP_DB);
        match database_path(config) {
            Ok(path) => assert_eq!(path, bundled, "only the image's own copy is there"),
            Err(why) => {
                assert!(!bundled.exists());
                assert!(why.contains("no country database is here yet"), "{why}");
            }
        }
        fs::create_dir(config.join("geoip")).unwrap();
        for month in [(2026, 11), (2026, 10)] {
            fs::write(lite_file(config, Locator::Country, month), "DB-IP").unwrap();
        }
        assert_eq!(
            database_path(config).unwrap(),
            lite_file(config, Locator::Country, (2026, 11))
        );
        fs::write(database_file(config), "GeoLite2").unwrap();
        assert_eq!(database_path(config).unwrap(), database_file(config));
    }

    #[test]
    fn the_rules_asked_for_are_checked() {
        let input = rule_input(
            "block",
            "cn, ru cn",
            &[4443, 8443, 4443],
            &[net("203.0.113.0/24")],
        )
        .unwrap();
        assert_eq!(input.rule, Rule::Block);
        assert_eq!(input.codes, ["CN", "RU"]);
        assert_eq!(input.ports, [4443, 8443]);
        assert_eq!(input.exempt, [net("203.0.113.0/24")]);
        for (rule, codes, ports, fault) in [
            ("deny", "CN", &[4443][..], "neither block nor allow"),
            ("block", "CHN", &[4443][..], "two-letter"),
            ("allow", "", &[4443][..], "at least one country"),
            ("block", "CN", &[][..], "a port to guard"),
            ("block", "CN", &[0][..], "0 is not a port"),
        ] {
            let error = rule_input(rule, codes, ports, &[]).unwrap_err();
            assert!(error.contains(fault), "{error}");
        }
    }

    #[test]
    fn networks_join_into_the_fewest_ranges() {
        let joined = ranges(&[
            net("10.0.1.0/24"),
            net("10.0.0.0/24"),
            net("10.0.3.0/24"),
            net("10.0.0.128/25"),
        ])
        .unwrap();
        assert_eq!(joined, ["10.0.0.0/23", "10.0.3.0/24"]);
        let odd = ranges(&[net("10.0.1.0/24"), net("10.0.2.0/24")]).unwrap();
        assert_eq!(odd, ["10.0.1.0-10.0.2.255"]);
        assert_eq!(
            ranges(&[net("2001:db8::/33"), net("2001:db8:8000::/33")]).unwrap(),
            ["2001:db8::/32"]
        );
        assert!(ranges(&[net("10.0.0.0/8"), net("2001:db8::/32")]).is_err());
    }

    #[test]
    fn a_load_fills_the_other_generation_in_batches_and_swaps_in_one_step() {
        let input = rule_input("block", "CN", &[4443, 8443], &[net("198.51.100.7/32")]).unwrap();
        let v4: Vec<String> = (0..4001)
            .map(|n| format!("11.{}.{}.0/24", n / 256, n % 256))
            .collect();
        let loaded = read_listing(
            "table inet vpn_countries {\n\tset a_ports {\n\tset a_exempt4 {\n\tset a_listed4_0 {\n\
             \tset stray {\n\t\tip saddr @a_exempt4 accept\n}",
        );
        assert_eq!(loaded.live, Some(Generation::A));
        let loads = COUNTRIES.nft_loads(&input, &v4, &[], &loaded).unwrap();
        assert!(loads[0].contains("delete set inet vpn_countries stray"));
        assert!(!loads[0].contains("a_ports"));
        assert!(
            loads[1].contains(
                "table inet vpn_countries {\n\tset b_ports {\n\t\ttype inet_service\n\t\t\
                 elements = { 4443, 8443 }\n\t}\n}\n"
            ),
            "{}",
            loads[1]
        );
        assert!(loads[1].contains("198.51.100.7/32") && loads[1].contains("127.0.0.0/8"));
        assert!(loads[2].contains("b_listed4_0") && loads[3].contains("b_listed4_1"));
        assert!(
            loads[2].starts_with(
                "table inet vpn_countries {\n\tset b_listed4_0 {\n\t\ttype ipv4_addr\n\t\t\
                 flags interval\n\t\telements = { 11.0.0.0/24, "
            ),
            "{}",
            loads[2]
        );
        assert_eq!(loads[3].matches("11.").count(), 1);
        assert!(
            loads
                .iter()
                .all(|load| !load.contains("add element") && !load.contains("auto-merge")),
            "{loads:?}"
        );
        let swap = &loads[4];
        assert!(
            swap.starts_with(
                "flush chain inet vpn_countries input\n\
                 add rule inet vpn_countries input ct state established,related accept\n\
                 add rule inet vpn_countries input iifname \"lo\" accept\n\
                 add rule inet vpn_countries input iifname \"vpns*\" accept\n\
                 add rule inet vpn_countries input ip saddr @b_exempt4 accept\n"
            ),
            "{swap}"
        );
        let blocked = "ip saddr @b_listed4_0 meta l4proto { tcp, udp } th dport @b_ports \
                       counter name \"dropped\" drop";
        assert!(swap.contains(blocked), "{swap}");
        assert!(loads[0].contains("counter dropped { }"), "{}", loads[0]);
        assert!(loads[5].contains("delete set inet vpn_countries a_listed4_0"));
        assert_eq!(loads.len(), 6);
        let allow = rule_input("allow", "DE", &[4443], &[]).unwrap();
        let listed = ["5.0.0.0/8".to_owned()];
        let fresh = COUNTRIES
            .nft_loads(&allow, &listed, &[], &Loaded::default())
            .unwrap();
        let swap = &fresh[fresh.len() - 1];
        assert!(swap.contains("ip saddr @a_listed4_0 accept"));
        assert!(swap.ends_with(
            "meta l4proto { tcp, udp } th dport @a_ports counter name \"dropped\" drop\n"
        ));
    }

    #[test]
    fn the_lockdowns_rules_have_a_table_chains_and_sets_of_their_own() {
        let input = rule_input("allow", "DE", &[4443], &[]).unwrap();
        let listed = ["203.0.113.0/24".to_owned()];
        let loads = LOCKDOWN
            .nft_loads(&input, &listed, &[], &Loaded::default())
            .unwrap();
        assert!(
            loads[0].contains("table inet vpn_lockdown {")
                && loads[0].contains("hook input priority filter - 9; policy accept;"),
            "{}",
            loads[0]
        );
        let countries = COUNTRIES
            .nft_loads(&input, &listed, &[], &Loaded::default())
            .unwrap();
        assert!(countries[0].contains("hook input priority filter - 10; policy accept;"));
        assert!(loads.iter().all(|load| !load.contains("vpn_countries")));
        assert!(countries.iter().all(|load| !load.contains("vpn_lockdown")));

        let script = LOCKDOWN.ipset_loads(&input, &listed, &[]);
        assert!(script.contains("add lockdown-listed4-next 203.0.113.0/24\n"));
        assert!(script.contains("swap lockdown-exempt6-next lockdown-exempt6\n"));
        assert!(!script.contains("countries"));
        let rules = LOCKDOWN.iptables_rules(Rule::Allow, 0, &[4443]);
        assert!(rules.contains("-A VPN_LOCKDOWN -m set --match-set lockdown-listed4 src"));
        assert!(rules.contains("-A VPN_LOCKDOWN -p udp -m multiport --dports 4443"));
        assert!(rules.contains("-j VPN_LOCKDOWN_DROP\n") && !rules.contains("VPN_COUNTR"));
    }

    #[test]
    fn exempt_networks_are_joined_and_a_long_list_continues_by_add_element() {
        let exempt = [
            net("10.1.0.0/16"),
            net("192.0.2.0/25"),
            net("192.0.2.128/25"),
            net("2001:db8::/32"),
        ];
        let input = rule_input("block", "CN", &[443], &exempt).unwrap();
        let loads = COUNTRIES
            .nft_loads(&input, &[], &[], &Loaded::default())
            .unwrap();
        assert!(
            loads[1].contains(
                "\tset a_exempt4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { \
                 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, \
                 192.0.2.0/24, 192.168.0.0/16 }\n"
            ),
            "{}",
            loads[1]
        );
        assert!(
            loads[1].contains(
                "\tset a_exempt6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { \
                 ::1/128, 2001:db8::/32, fc00::/7, fe80::/10 }\n"
            ),
            "{}",
            loads[1]
        );
        assert_eq!(loads.len(), 3);

        let many: Vec<Network> = (0..4001)
            .map(|n| net(&format!("198.18.{}.{}/32", (2 * n) / 256, (2 * n) % 256)))
            .collect();
        let input = rule_input("block", "CN", &[443], &many).unwrap();
        let loads = COUNTRIES
            .nft_loads(&input, &[], &[], &Loaded::default())
            .unwrap();
        assert!(loads[1].contains("\tset a_ports {") && !loads[1].contains("a_exempt4"));
        assert!(loads[2].contains("\tset a_exempt4 {"), "{}", loads[2]);
        assert_eq!(loads[2].matches(", ").count(), BATCH - 1);
        assert!(
            loads[3].starts_with("add element inet vpn_countries a_exempt4 { "),
            "{}",
            loads[3]
        );
        assert!(loads[3].contains("\tset a_exempt6 {"), "{}", loads[3]);
        assert!(loads.iter().all(|load| !load.contains("auto-merge")));
        assert_eq!(loads.len(), 5);
    }

    #[test]
    fn the_drop_counter_reads_as_nft_prints_it() {
        let listing =
            "table inet vpn_countries {\n\tcounter dropped {\n\t\tpackets 4 bytes 360\n\t}\n}\n";
        assert_eq!(drop_count(listing).unwrap(), (4, 360));
        assert!(drop_count("table inet vpn_countries {\n}\n").is_err());
        assert!(drop_count("\t\tpackets many bytes 360\n").is_err());
    }

    #[test]
    fn ipset_takes_the_networks_as_the_fewest_aligned_blocks() {
        assert_eq!(
            blocks(&[net("10.0.1.0/24"), net("10.0.2.0/24")]).unwrap(),
            ["10.0.1.0/24", "10.0.2.0/24"]
        );
        assert_eq!(
            blocks(&[net("10.0.0.0/24"), net("10.0.1.0/24")]).unwrap(),
            ["10.0.0.0/23"]
        );
        assert_eq!(
            blocks(&[net("10.0.0.3/32"), net("10.0.0.4/30"), net("10.0.0.8/32")]).unwrap(),
            ["10.0.0.3/32", "10.0.0.4/30", "10.0.0.8/32"]
        );
        assert_eq!(
            blocks(&[net("0.0.0.0/0")]).unwrap(),
            ["0.0.0.0/1", "128.0.0.0/1"]
        );
        assert_eq!(
            blocks(&[net("2001:db8::/33"), net("2001:db8:8000::/33")]).unwrap(),
            ["2001:db8::/32"]
        );
        assert_eq!(blocks(&[net("::/0")]).unwrap(), ["::/1", "8000::/1"]);
    }

    #[test]
    fn ipset_fills_each_set_s_twin_and_swaps_it_in() {
        let input = rule_input(
            "block",
            "CN",
            &[4443, 8443],
            &[net("198.51.100.7/32"), net("2001:db8::/32")],
        )
        .unwrap();
        let script = COUNTRIES.ipset_loads(
            &input,
            &["5.0.0.0/8".to_owned()],
            &["2001:db9::/32".to_owned()],
        );
        assert!(
            script.starts_with(
                "create countries-exempt4 hash:net family inet maxelem 4294967295\n\
                 create countries-exempt4-next hash:net family inet maxelem 4294967295\n\
                 flush countries-exempt4-next\n\
                 add countries-exempt4-next 127.0.0.0/8\n"
            ),
            "{script}"
        );
        assert!(!script.contains("4443"), "{script}");
        assert!(script.contains("add countries-exempt4-next 127.0.0.0/8\n"));
        assert!(script.contains("add countries-exempt4-next 198.51.100.7/32\n"));
        assert!(script.contains("add countries-exempt6-next 2001:db8::/32\n"));
        assert!(script.contains("add countries-listed4-next 5.0.0.0/8\n"));
        assert!(script.ends_with(
            "add countries-listed6-next 2001:db9::/32\n\
             swap countries-listed6-next countries-listed6\n\
             destroy countries-listed6-next\n"
        ));
    }

    #[test]
    fn iptables_rules_drop_through_the_counting_chain_and_return_the_rest() {
        let block = COUNTRIES.iptables_rules(Rule::Block, 0, &[443, 8443]);
        assert!(
            block.starts_with("*filter\n:VPN_COUNTRIES - [0:0]\n"),
            "{block}"
        );
        assert!(
            block.contains(
                "-A VPN_COUNTRIES -i lo -j RETURN\n\
                 -A VPN_COUNTRIES -i vpns+ -j RETURN\n\
                 -A VPN_COUNTRIES -m set --match-set countries-exempt4 src -j RETURN\n"
            ),
            "{block}"
        );
        assert!(block.contains(
            "-A VPN_COUNTRIES -p udp -m multiport --dports 443,8443 -m set --match-set countries-listed4 src -j VPN_COUNTRY_DROP\n"
        ));
        assert!(block.ends_with("COMMIT\n"));
        let allow = COUNTRIES.iptables_rules(Rule::Allow, 1, &[443]);
        assert!(
            allow.contains("-A VPN_COUNTRIES -m set --match-set countries-listed6 src -j RETURN\n")
        );
        assert!(
            allow.contains(
                "-A VPN_COUNTRIES -p tcp -m multiport --dports 443 -j VPN_COUNTRY_DROP\n"
            )
        );
        assert!(!allow.contains("-j DROP"), "{allow}");
        let many: Vec<u16> = (1000..1016).collect();
        let split = COUNTRIES.iptables_rules(Rule::Allow, 0, &many);
        assert!(split.contains(
            "--dports 1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,1010,1011,1012,1013,1014 -j"
        ));
        assert!(split.contains("--dports 1015 -j"), "{split}");
    }

    #[test]
    fn the_drop_counter_reads_as_iptables_lists_it() {
        let listing = "Chain VPN_COUNTRY_DROP (2 references)\n    \
                       pkts      bytes target     prot opt in     out     source               destination\n      \
                       12      720 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0\n";
        assert_eq!(iptables_count(listing).unwrap(), (12, 720));
        assert!(iptables_count("Chain VPN_COUNTRY_DROP (0 references)\n").is_err());
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_database_places_addresses_and_names_countries() {
        let named = sample::named();
        let database = &named.countries;
        assert_eq!(database.kind(), "Test-Country");
        assert_eq!(
            database.lookup(ip("203.0.113.9")).unwrap().as_deref(),
            Some("US")
        );
        assert_eq!(
            database.lookup(ip("::ffff:192.0.2.5")).unwrap().as_deref(),
            Some("CN"),
            "an IPv4 address in IPv6 form is looked up as IPv4"
        );
        assert_eq!(database.lookup(ip("198.51.100.1")).unwrap(), None);
        assert_eq!(
            named.names.into_iter().collect::<Vec<_>>(),
            [
                ("CN".to_owned(), "China".to_owned()),
                ("US".to_owned(), "United States".to_owned())
            ]
        );
        let (v4, v6) = database.networks(&["us".to_owned()]).unwrap();
        assert_eq!((v4, v6), (vec![net("203.0.113.0/24")], Vec::new()));
    }

    #[test]
    fn the_rules_admit_what_the_firewall_lets_through() {
        let block = rule_input("block", "CN", &[4443], &[net("192.0.2.128/25")]).unwrap();
        assert!(!block.admits(ip("192.0.2.5"), Some("CN")).unwrap());
        assert!(
            block.admits(ip("192.0.2.200"), Some("CN")).unwrap(),
            "exempt"
        );
        assert!(block.admits(ip("203.0.113.9"), Some("US")).unwrap());
        assert!(block.admits(ip("198.51.100.1"), None).unwrap());
        let allow = rule_input("allow", "US", &[4443], &[]).unwrap();
        assert!(allow.admits(ip("203.0.113.9"), Some("US")).unwrap());
        assert!(!allow.admits(ip("192.0.2.5"), Some("CN")).unwrap());
        assert!(!allow.admits(ip("198.51.100.1"), None).unwrap());
        assert!(allow.admits(ip("10.1.2.3"), None).unwrap(), "private");
        assert!(allow.admits(ip("::ffff:192.168.1.20"), None).unwrap());
    }

    #[test]
    fn stored_rules_round_trip_and_are_checked() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join("country-rules.json");
        assert_eq!(read_stored(&path).unwrap(), Stored::default());
        let stored = Stored {
            rule: "allow".to_owned(),
            countries: vec!["US".to_owned(), "CA".to_owned()],
        };
        write_stored(&path, &stored).unwrap();
        assert_eq!(read_stored(&path).unwrap(), stored);
        fs::write(&path, r#"{"rule":"deny","countries":[]}"#).unwrap();
        assert!(
            read_stored(&path)
                .unwrap_err()
                .contains("not off, block or allow")
        );
        fs::write(&path, r#"{"rule":"block","countries":["CHN"]}"#).unwrap();
        assert!(read_stored(&path).unwrap_err().contains("CHN"));
    }

    #[test]
    fn the_environment_overrides_where_it_sets_a_value() {
        let get = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            }
        };
        let environment = Environment::from_env(&get(&[
            ("COUNTRY_RULE", "Block"),
            ("COUNTRIES", ""),
            ("COUNTRY_PORTS", "4443 4443 8443"),
            ("COUNTRY_EXEMPT", "203.0.113.0/24"),
        ]))
        .unwrap();
        assert_eq!(environment.rule.as_deref(), Some("block"));
        assert_eq!(environment.countries, None, "empty is unset");
        assert_eq!(environment.ports, [4443, 4443, 8443]);
        let stored = Stored {
            rule: "allow".to_owned(),
            countries: vec!["US".to_owned()],
        };
        assert_eq!(
            effective(&environment, &stored),
            Effective {
                rule: "block".to_owned(),
                countries: "US".to_owned()
            }
        );
        let input = input_for(&effective(&environment, &stored), &environment)
            .unwrap()
            .unwrap();
        assert_eq!(
            (input.ports, input.exempt),
            (vec![4443, 8443], vec![net("203.0.113.0/24")])
        );
        let off = Stored::default();
        assert_eq!(
            input_for(&effective(&Environment::default(), &off), &environment).unwrap(),
            None
        );
        assert!(
            Environment::from_env(&get(&[("COUNTRY_RULE", "deny"), ("COUNTRY_PORTS", "1")]))
                .unwrap_err()
                .contains("off, block or allow")
        );
        assert!(
            Environment::from_env(&get(&[]))
                .unwrap_err()
                .contains("COUNTRY_PORTS")
        );
        assert_eq!(codes("cn, ru RU,xx1"), ["CN", "RU"]);
    }
}
