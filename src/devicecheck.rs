//! The device check: whether the device a VPN user connects with is one that
//! Microsoft Entra ID lists as compliant. The VPN client presents the
//! device's certificate, which names the device by its ID in Entra ID, and
//! Microsoft Graph returns how that device stands. A group can need a
//! compliant device for the VPN, and an app of the user portal for opening
//! it.
//!
//! DEVICE_CHECK_CLOUD, DEVICE_CHECK_TENANT, DEVICE_CHECK_CLIENT_ID and
//! DEVICE_CHECK_CLIENT_SECRET set the connection to Microsoft: each from the
//! environment where it is set, else from the Settings page.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::path::Path;

#[cfg(any(unix, test))]
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use x509_parser::extensions::GeneralName;

use crate::alerts::Secret;
use crate::occtl::Session;
use crate::totp::percent_encode;
use crate::vpnusers::VpnUser;
use crate::{clock, files, kit, oidcexchange};

pub const CLOUD: &str = "DEVICE_CHECK_CLOUD";
pub const TENANT: &str = "DEVICE_CHECK_TENANT";
pub const CLIENT_ID: &str = "DEVICE_CHECK_CLIENT_ID";
pub const CLIENT_SECRET: &str = "DEVICE_CHECK_CLIENT_SECRET";

/// The variables that set the connection to Microsoft.
pub const VARIABLES: [&str; 4] = [CLOUD, TENANT, CLIENT_ID, CLIENT_SECRET];

/// The setting for the minutes between checks of the running sessions'
/// devices.
pub const MINUTES: &str = "DEVICE_CHECK_MINUTES";

/// Minutes between checks when DEVICE_CHECK_MINUTES is unset.
pub const DEFAULT_MINUTES: u64 = 5;

/// The most minutes between checks: as long as a result is used.
const MOST_MINUTES: u64 = USED_FOR / 60;

/// The file in the panel's data directory that names the groups whose
/// members need a compliant device.
pub const NEEDS_FILE: &str = "device-check.json";

/// The file in the panel's data directory that stores the last result for
/// each device.
pub const RESULTS_FILE: &str = "device-results.json";

/// The file in the helper's runtime directory that stores what each VPN
/// session presented of its device.
pub const SESSIONS_FILE: &str = "device-sessions.json";

/// The file beside the VPN's own certificates with the certificate of the CA
/// that issues the devices' certificates.
pub const CA_FILE: &str = "device-ca.pem";

/// The ocserv option that names the devices' CA, which ocpanel's patch adds.
pub const CA_OPTION: &str = "device-ca-cert";

/// The path of the page inside the VPN that finds out which device a portal
/// user's browser runs on, up to the code in its link.
pub const STEP_PATH: &str = "/device/";

/// Seconds the last result for a device is used while no newer one can be
/// had.
pub const USED_FOR: u64 = 24 * 3600;

/// How long ocserv's session script waits for the helper's reply, in
/// seconds: longer than a token request and a lookup, each made twice, can
/// take.
#[cfg(unix)]
pub const CHECK_WAIT_SECONDS: u64 = 45;

/// Seconds before a token's end from which it is no longer used.
const TOKEN_MARGIN: u64 = 60;

/// The most devices one request to Microsoft Graph lists, which is
/// Microsoft's limit for a batch.
const BATCH: usize = 20;

/// Seconds an entry of a session no longer listed is kept, so that one whose
/// connect script is still running is not lost.
const UNLISTED_FOR: u64 = 3600;

/// Seconds by which a session's connect script may seem to have run before
/// the session began.
const CLOCK_SKEW: u64 = 2;

/// What of a device's record in Entra ID the check reads.
const FIELDS: &str = "deviceId,displayName,operatingSystem,operatingSystemVersion,isCompliant,\
                      complianceExpirationDateTime,accountEnabled";

/// One of Microsoft's clouds, each with its own sign-in service and
/// Microsoft Graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cloud {
    Worldwide,
    UsGovHigh,
    UsGovDod,
    China,
}

impl Cloud {
    /// Each cloud's value of DEVICE_CHECK_CLOUD and its name on the Settings
    /// page.
    pub const CHOICES: &'static [(&'static str, &'static str)] = &[
        ("worldwide", "Worldwide"),
        ("us-gov-high", "US Government (GCC High)"),
        ("us-gov-dod", "US Government (DoD)"),
        ("china", "China (21Vianet)"),
    ];

    pub fn parse(value: &str) -> Result<Cloud, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "worldwide" => Ok(Cloud::Worldwide),
            "us-gov-high" => Ok(Cloud::UsGovHigh),
            "us-gov-dod" => Ok(Cloud::UsGovDod),
            "china" => Ok(Cloud::China),
            other => Err(format!(
                "{CLOUD}: '{other}' is not worldwide, us-gov-high, us-gov-dod or china"
            )),
        }
    }

    /// Where the cloud's sign-in service and Microsoft Graph are.
    pub fn endpoints(self) -> Endpoints {
        let (login, graph) = match self {
            Cloud::Worldwide => (
                "https://login.microsoftonline.com",
                "https://graph.microsoft.com",
            ),
            Cloud::UsGovHigh => (
                "https://login.microsoftonline.us",
                "https://graph.microsoft.us",
            ),
            Cloud::UsGovDod => (
                "https://login.microsoftonline.us",
                "https://dod-graph.microsoft.us",
            ),
            Cloud::China => (
                "https://login.chinacloudapi.cn",
                "https://microsoftgraph.chinacloudapi.cn",
            ),
        };
        Endpoints {
            login: login.to_owned(),
            graph: graph.to_owned(),
        }
    }
}

/// The addresses of Microsoft's sign-in service and of Microsoft Graph,
/// which tests point at a stand-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub login: String,
    pub graph: String,
}

/// The connection to Microsoft: the app registration's tenant, client ID and
/// client secret, at one of the clouds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    pub endpoints: Endpoints,
    pub tenant: String,
    pub client_id: String,
    pub client_secret: Secret,
}

/// The variables of the connection that `get` reads from the environment,
/// each without surrounding spaces; one set empty counts as unset.
pub fn environment<F>(get: &F) -> Result<BTreeMap<String, String>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut found = BTreeMap::new();
    for name in VARIABLES {
        if let Some(value) = crate::config::secret_text(get, name)? {
            found.insert(name.to_owned(), value);
        }
    }
    Ok(found)
}

/// The connection in force: each variable `environment` sets, else the one
/// the Settings page stored in `stored`. None while neither the tenant, the
/// client ID nor the client secret is set.
pub fn setup_in_force(
    environment: &BTreeMap<String, String>,
    stored: &BTreeMap<String, String>,
) -> Result<Option<Setup>, String> {
    let value = |name: &str| match environment.get(name) {
        Some(value) => Some(value.clone()),
        None => stored
            .get(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
    };
    let cloud = match value(CLOUD) {
        Some(cloud) => Cloud::parse(&cloud)?,
        None => Cloud::Worldwide,
    };
    match (value(TENANT), value(CLIENT_ID), value(CLIENT_SECRET)) {
        (None, None, None) => Ok(None),
        (Some(tenant), Some(client_id), Some(secret)) => Ok(Some(Setup {
            endpoints: cloud.endpoints(),
            tenant,
            client_id,
            client_secret: Secret::new(secret),
        })),
        (tenant, client_id, secret) => {
            let missing: Vec<&str> = [
                (TENANT, tenant.is_none()),
                (CLIENT_ID, client_id.is_none()),
                (CLIENT_SECRET, secret.is_none()),
            ]
            .into_iter()
            .filter(|(_, missing)| *missing)
            .map(|(name, _)| name)
            .collect();
            Err(format!(
                "the device check needs a tenant, a client ID and a client secret; not set: {}",
                missing.join(", ")
            ))
        }
    }
}

/// The minutes between checks of the running sessions' devices:
/// DEVICE_CHECK_MINUTES, a whole number from 1 to MOST_MINUTES, else
/// DEFAULT_MINUTES.
pub fn minutes(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<u64, String> {
    let Some(text) = get(MINUTES)?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
    else {
        return Ok(DEFAULT_MINUTES);
    };
    match text.parse::<u64>() {
        Ok(minutes) if (1..=MOST_MINUTES).contains(&minutes) => Ok(minutes),
        Ok(_other) => Err(format!(
            "{MINUTES} must be from 1 to {MOST_MINUTES}, since a result is used for at most 24 \
             hours"
        )),
        Err(error) => Err(format!(
            "{MINUTES} is not a whole number of minutes: {error}"
        )),
    }
}

/// The devices' CA that an owner enters as `text` at `now`: its
/// certificates as the PEM file ocserv reads, and their names. Text with a
/// private key, with a certificate that is not a CA's or with one that
/// ended is refused.
pub fn read_ca(text: &str, now: u64) -> Result<(String, Vec<String>), String> {
    if text.contains("PRIVATE KEY-----") {
        return Err("it contains a private key; enter only the CA's certificate".to_owned());
    }
    let mut pem = String::new();
    let mut names = Vec::new();
    for certificate in crate::tls::certificates(text, "the CA's certificate")? {
        let der = certificate.as_ref();
        let facts = kit::facts_of(der)?;
        let name = facts.subject;
        let (_, parsed) =
            x509_parser::parse_x509_certificate(der).map_err(|error| format!("{name}: {error}"))?;
        if !parsed.is_ca() {
            return Err(format!(
                "{name} is not a CA's certificate; enter the one of the CA that issues the \
                 devices' certificates"
            ));
        }
        if facts.not_after <= now {
            return Err(format!(
                "the CA certificate {name} ended at {}",
                clock::rfc3339(facts.not_after)
            ));
        }
        pem.push_str(&kit::certificate_pem(der));
        names.push(name);
    }
    Ok((pem, names))
}

/// The characters of a GUID: 32 hexadecimal digits and 4 hyphens.
const GUID_LENGTH: usize = 36;

/// Whether `text` is a GUID: hexadecimal digits in groups of 8, 4, 4, 4 and
/// 12 with a hyphen between them.
fn is_guid(text: &str) -> bool {
    text.len() == GUID_LENGTH
        && text.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// A device's ID in Entra ID: a GUID, in lowercase.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceId(String);

impl DeviceId {
    /// The ID that `text` is, apart from its case.
    pub fn parse(text: &str) -> Option<DeviceId> {
        is_guid(text).then(|| DeviceId(text.to_ascii_lowercase()))
    }

    /// The first ID in `text` that stands apart from the letters and digits
    /// around it.
    fn within(text: &str) -> Option<DeviceId> {
        let apart = |byte: Option<&u8>| !byte.is_some_and(u8::is_ascii_alphanumeric);
        let bytes = text.as_bytes();
        (0..bytes.len().saturating_sub(GUID_LENGTH - 1)).find_map(|start| {
            let end = start + GUID_LENGTH;
            let before = start.checked_sub(1).and_then(|at| bytes.get(at));
            let candidate = text.get(start..end)?;
            match apart(before) && apart(bytes.get(end)) {
                true => DeviceId::parse(candidate),
                false => None,
            }
        })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for DeviceId {
    type Error = String;

    fn try_from(text: String) -> Result<DeviceId, String> {
        DeviceId::parse(&text).ok_or_else(|| format!("'{text}' is not a device ID"))
    }
}

impl From<DeviceId> for String {
    fn from(id: DeviceId) -> String {
        id.0
    }
}

/// The ID in Entra ID that the DER certificate `der` names its device by:
/// in a URI among its alternative names, else as the first label of a DNS
/// name there, else as its subject's common name. A URI that begins with
/// IntuneDeviceId is passed over, since it has the device's ID in Intune.
fn device_of(der: &[u8]) -> Result<Option<DeviceId>, String> {
    let (_, certificate) =
        x509_parser::parse_x509_certificate(der).map_err(|error| error.to_string())?;
    let alternatives = certificate
        .subject_alternative_name()
        .map_err(|error| format!("its alternative names cannot be read: {error}"))?;
    let names: Vec<&GeneralName> = alternatives
        .iter()
        .flat_map(|extension| &extension.value.general_names)
        .collect();
    let by_uri = names.iter().find_map(|name| match name {
        GeneralName::URI(uri) if !uri.to_ascii_lowercase().starts_with("intunedeviceid") => {
            DeviceId::within(uri)
        }
        _ => None,
    });
    let by_dns = || {
        names.iter().find_map(|name| match name {
            GeneralName::DNSName(dns) => dns.split('.').next().and_then(DeviceId::parse),
            _ => None,
        })
    };
    if let Some(found) = by_uri.or_else(by_dns) {
        return Ok(Some(found));
    }
    for name in certificate.subject().iter_common_name() {
        let text = name
            .as_str()
            .map_err(|error| format!("its common name cannot be read: {error}"))?;
        if let Some(found) = DeviceId::parse(text.trim()) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// What a VPN client presented of its device when it connected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "presented", content = "detail", rename_all = "snake_case")]
pub enum Presented {
    /// A certificate that names this device.
    Device(DeviceId),
    /// ocserv passed no device certificate on, as one without ocpanel's
    /// patch.
    Unsupported,
    /// No certificate that the devices' CA issued.
    Nothing,
    /// A certificate that names no device.
    Nameless,
    /// A certificate that cannot be read, and why.
    Unreadable(String),
}

impl Presented {
    /// What ocserv's session script was given as DEVICE_CERT: the device's
    /// certificate in base64, empty when the client sent none, and unset by
    /// an ocserv that does not pass it on.
    #[cfg(any(unix, test))]
    pub fn from_script(value: Option<&str>) -> Presented {
        let text = match value.map(str::trim) {
            None => return Presented::Unsupported,
            Some("") => return Presented::Nothing,
            Some(text) => text,
        };
        let read = BASE64
            .decode(text.as_bytes())
            .map_err(|error| format!("it is not base64: {error}"))
            .and_then(|der| device_of(&der));
        match read {
            Ok(Some(device)) => Presented::Device(device),
            Ok(None) => Presented::Nameless,
            Err(why) => Presented::Unreadable(why),
        }
    }

    /// Whether the client sent a certificate from the devices' CA.
    pub fn is_certificate(&self) -> bool {
        match self {
            Presented::Device(..) | Presented::Nameless | Presented::Unreadable(..) => true,
            Presented::Unsupported | Presented::Nothing => false,
        }
    }

    /// The device's ID, or why there is no device to check, in words.
    pub fn device(&self) -> Result<&DeviceId, String> {
        match self {
            Presented::Device(device) => Ok(device),
            Presented::Unsupported => Err(
                "this server's ocserv does not pass device certificates on, which takes \
                 ocpanel's patched ocserv"
                    .to_owned(),
            ),
            Presented::Nothing => {
                Err("the client sent no certificate from the devices' CA".to_owned())
            }
            Presented::Nameless => {
                Err("the device's certificate names no Entra ID device ID".to_owned())
            }
            Presented::Unreadable(why) => {
                Err(format!("the device's certificate cannot be read: {why}"))
            }
        }
    }
}

/// How Entra ID lists a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Standing {
    /// Compliant, until the moment given in Unix seconds, if any.
    Compliant {
        until: Option<u64>,
    },
    NotCompliant,
    /// Listed without a compliance result, as a device no management
    /// service reports on.
    Unrated,
    /// Its account in Entra ID is turned off.
    Disabled,
    /// Entra ID has no device with its ID.
    Missing,
}

/// What Microsoft returned about one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    /// When Microsoft returned it, in Unix seconds.
    pub at: u64,
    pub standing: Standing,
    /// The device's display name; empty when it has none.
    pub name: String,
    /// Its operating system and version; empty when Entra ID lists neither.
    pub system: String,
}

impl Found {
    /// Whether the device is compliant at `now`.
    pub fn is_compliant(&self, now: u64) -> bool {
        match self.standing {
            Standing::Compliant { until } => until.is_none_or(|until| now < until),
            Standing::NotCompliant | Standing::Unrated | Standing::Disabled | Standing::Missing => {
                false
            }
        }
    }

    /// Whether the result is recent enough at `now` to be used.
    pub fn is_usable(&self, now: u64) -> bool {
        now.saturating_sub(self.at) <= USED_FOR
    }

    /// The device by its display name, else by its ID.
    pub fn called<'a>(&'a self, id: &'a DeviceId) -> &'a str {
        match self.name.is_empty() {
            true => id.as_str(),
            false => &self.name,
        }
    }
}

/// Why the device `id` is refused at `now`, in words; none when its last
/// result, `found`, lets it in. `failure` is why the latest lookup found
/// nothing newer.
pub fn refusal(
    id: &DeviceId,
    found: Option<&Found>,
    failure: Option<&str>,
    now: u64,
) -> Option<String> {
    let Some(found) = found.filter(|found| found.is_usable(now)) else {
        return Some(match failure {
            Some(why) => format!(
                "the device {id} could not be checked, and there is no result for it from the \
                 last 24 hours: {why}"
            ),
            None => format!("the device {id} has no result from the last 24 hours"),
        });
    };
    let called = found.called(id);
    match found.standing {
        Standing::Compliant { until: Some(until) } if now >= until => Some(format!(
            "the compliance of {called} in Entra ID ended at {}",
            clock::rfc3339(until)
        )),
        Standing::Compliant { .. } => None,
        Standing::NotCompliant => Some(format!("the device {called} is not compliant in Entra ID")),
        Standing::Unrated => Some(format!("Entra ID has no compliance result for {called}")),
        Standing::Disabled => Some(format!("the device {called} is disabled in Entra ID")),
        Standing::Missing => Some(format!("Entra ID has no device with the ID {id}")),
    }
}

/// A connected VPN session's device, as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDevice {
    /// The device's display name, else its ID in Entra ID.
    pub name: String,
    /// Whether it is compliant; none while there is no usable result.
    pub compliant: Option<bool>,
}

impl SessionDevice {
    /// The device `id` with its last result, `found`, at `now`.
    pub fn of(id: &DeviceId, found: Option<&Found>, now: u64) -> SessionDevice {
        let found = found.filter(|found| found.is_usable(now));
        SessionDevice {
            name: match found {
                Some(found) => found.called(id).to_owned(),
                None => id.to_string(),
            },
            compliant: found.map(|found| found.is_compliant(now)),
        }
    }
}

/// What the panel keeps of a device: its last result and the VPN user who
/// last connected with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub found: Found,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// The last result for each device.
pub type Results = BTreeMap<DeviceId, Kept>;

/// Adds `newer` to `results`, each device's later result in place of the
/// earlier one, and forgets those no longer usable at `now`.
pub fn merge(results: &mut Results, newer: Results, now: u64) {
    for (id, kept) in newer {
        match results.get_mut(&id) {
            Some(known) if known.found.at > kept.found.at => {}
            Some(known) => {
                let user = kept.user.or_else(|| known.user.clone());
                *known = Kept {
                    found: kept.found,
                    user,
                };
            }
            None => {
                results.insert(id, kept);
            }
        }
    }
    results.retain(|_, kept| kept.found.is_usable(now));
}

/// The groups whose members need a compliant device for the VPN.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Needs {
    #[serde(default)]
    pub groups: BTreeSet<String>,
}

impl Needs {
    /// The groups named at `path`; none yet when the file does not exist.
    pub fn read(path: &Path) -> Result<Needs, String> {
        files::read_json(path)
    }

    /// Stores these groups at `path`.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        files::write_private_json(path, self)
    }

    /// The first of `groups` that needs a compliant device.
    pub fn of<'a>(&self, groups: &'a [String]) -> Option<&'a String> {
        groups.iter().find(|group| self.groups.contains(*group))
    }
}

/// The groups of a VPN session of `user` that signed in to `group`: those
/// the user's line of the password file, among `users`, names, and `group`.
pub fn groups_of(user: &str, group: Option<&str>, users: &[VpnUser]) -> Vec<String> {
    let mut groups = match users.iter().find(|known| known.name == user) {
        Some(known) => known.groups.clone(),
        None => Vec::new(),
    };
    if let Some(group) = group
        && !groups.iter().any(|known| known == group)
    {
        groups.push(group.to_owned());
    }
    groups
}

/// What one VPN session presented of its device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub user: String,
    /// When its connect script ran, in Unix seconds.
    pub at: u64,
    pub presented: Presented,
}

/// What each VPN session presented of its device, by the session's ID as
/// occtl lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Devices(BTreeMap<u64, Entry>);

impl Devices {
    /// The sessions stored at `path`; none yet when the file does not exist.
    pub fn read(path: &Path) -> Result<Devices, String> {
        files::read_json(path)
    }

    /// Stores these sessions at `path`.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        files::write_private_json(path, self)
    }

    /// Notes what the session `id` presented.
    pub fn note(&mut self, id: u64, entry: Entry) {
        self.0.insert(id, entry);
    }

    /// What `session` presented; none when nothing was noted for it. The
    /// entry of an earlier session that had the same ID does not count.
    pub fn of(&self, session: &Session) -> Option<&Presented> {
        self.0
            .get(&session.id)
            .filter(|entry| {
                entry.user == session.user && entry.at + CLOCK_SKEW >= session.connected_at
            })
            .map(|entry| &entry.presented)
    }

    /// Forgets the sessions that `listed` leaves out at `now`; whether any
    /// was.
    pub fn keep(&mut self, listed: &[Session], now: u64) -> bool {
        let before = self.0.len();
        self.0.retain(|id, entry| {
            listed.iter().any(|session| session.id == *id)
                || now.saturating_sub(entry.at) < UNLISTED_FOR
        });
        self.0.len() != before
    }
}

/// A token for Microsoft Graph, and the connection it was requested for.
#[derive(Debug, Clone)]
pub struct Token {
    secret: Secret,
    /// When it ends, in Unix seconds.
    ends: u64,
    setup: Setup,
}

impl Token {
    /// Whether the token is for `setup` and may still be used at `now`.
    fn serves(&self, setup: &Setup, now: u64) -> bool {
        self.setup == *setup && now + TOKEN_MARGIN < self.ends
    }
}

/// A lookup to make at Microsoft while the service is free for others.
#[derive(Debug, Clone)]
pub struct Job {
    pub setup: Setup,
    /// The token of an earlier lookup.
    pub token: Option<Token>,
    /// The devices to look up. With none, the lookup shows whether the
    /// connection works.
    pub devices: Vec<DeviceId>,
}

/// What a lookup came to.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The token to use for the next lookup.
    pub token: Option<Token>,
    pub found: BTreeMap<DeviceId, Found>,
    /// The devices Microsoft returned an error for, each with it.
    pub failed: BTreeMap<DeviceId, String>,
    /// Why the connection to Microsoft does not work; none when it does.
    pub failure: Option<String>,
}

impl Outcome {
    /// Why the lookup found nothing about `id`; none when it did.
    pub fn problem(&self, id: &DeviceId) -> Option<&str> {
        match self.failed.get(id) {
            Some(why) => Some(why.as_str()),
            None => self.failure.as_deref(),
        }
    }

    /// How many devices the lookup found, or why it did not find all.
    pub fn summary(&self) -> Result<usize, String> {
        match (&self.failure, self.failed.values().next()) {
            (Some(why), _) => Err(why.clone()),
            (None, Some(why)) => Err(format!(
                "{} of {} devices could not be looked up: {why}",
                self.failed.len(),
                self.failed.len() + self.found.len()
            )),
            (None, None) => Ok(self.found.len()),
        }
    }
}

impl Job {
    /// Makes the lookup at `now`. A token Microsoft Graph refuses is
    /// replaced once. Lookups after the first request that fails are left
    /// out, since they would fail the same way.
    pub fn run(self, agent: &ureq::Agent, now: u64) -> Outcome {
        let mut outcome = Outcome {
            token: self.token.filter(|token| token.serves(&self.setup, now)),
            found: BTreeMap::new(),
            failed: BTreeMap::new(),
            failure: None,
        };
        let batches: Vec<&[DeviceId]> = match self.devices.is_empty() {
            true => vec![&[]],
            false => self.devices.chunks(BATCH).collect(),
        };
        for devices in batches {
            if let Err(why) = look_up(agent, &self.setup, devices, now, &mut outcome) {
                outcome.failure = Some(why);
                break;
            }
        }
        outcome
    }
}

/// Why a request to Microsoft Graph failed.
enum Failed {
    /// Microsoft Graph refused the token.
    Token(String),
    Other(String),
}

/// Looks `devices` up in one request and adds what Microsoft returned to
/// `outcome`, whose token it uses and replaces.
fn look_up(
    agent: &ureq::Agent,
    setup: &Setup,
    devices: &[DeviceId],
    now: u64,
    outcome: &mut Outcome,
) -> Result<(), String> {
    let earlier = outcome.token.take();
    let replaceable = earlier.is_some();
    let mut token = match earlier {
        Some(token) => token,
        None => request_token(agent, setup, now)?,
    };
    let mut sent = batch(agent, &token, devices);
    if replaceable && matches!(&sent, Err(Failed::Token(..))) {
        token = request_token(agent, setup, now)?;
        sent = batch(agent, &token, devices);
    }
    let replies = match sent {
        Ok(replies) => replies,
        Err(Failed::Token(why)) => return Err(why),
        Err(Failed::Other(why)) => {
            outcome.token = Some(token);
            return Err(why);
        }
    };
    outcome.token = Some(token);
    if devices.is_empty() {
        return match replies.first() {
            Some(Reply { status: 200, .. }) => Ok(()),
            Some(reply) => Err(reply.problem()),
            None => Err("Microsoft Graph's reply is empty".to_owned()),
        };
    }
    for (at, id) in devices.iter().enumerate() {
        let read = match replies.iter().find(|reply| reply.id == at.to_string()) {
            Some(reply) => reply.device(now),
            None => Err("Microsoft Graph left the device out of its reply".to_owned()),
        };
        match read {
            Ok(found) => {
                outcome.found.insert(id.clone(), found);
            }
            Err(why) => {
                outcome.failed.insert(id.clone(), why);
            }
        }
    }
    Ok(())
}

/// A token for Microsoft Graph by the client credentials of `setup`.
fn request_token(agent: &ureq::Agent, setup: &Setup, now: u64) -> Result<Token, String> {
    const WHAT: &str = "Microsoft's sign-in service";
    let url = format!(
        "{}/{}/oauth2/v2.0/token",
        setup.endpoints.login,
        percent_encode(&setup.tenant)
    );
    let form = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
        percent_encode(&setup.client_id),
        percent_encode(setup.client_secret.expose()),
        percent_encode(&format!("{}/.default", setup.endpoints.graph)),
    );
    let (status, body) = oidcexchange::post_form(agent, WHAT, &url, form, &[])?;
    let reply = oidcexchange::object(&body, &format!("{WHAT}'s reply (HTTP {status})"))?;
    if status != 200 {
        return Err(
            match reply.get("error_description").and_then(Value::as_str) {
                Some(text) => format!("{WHAT} refused the connection: {}", without_trace(text)),
                None => format!("{WHAT} replied with HTTP {status}"),
            },
        );
    }
    let secret = reply
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{WHAT} sent no access token"))?;
    let seconds = reply
        .get("expires_in")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{WHAT} did not send how long the token lasts"))?;
    Ok(Token {
        secret: Secret::new(secret.to_owned()),
        ends: now.saturating_add(seconds),
        setup: setup.clone(),
    })
}

/// The error text `text` of Microsoft's sign-in service without the trace
/// IDs and the time that follow it.
fn without_trace(text: &str) -> &str {
    match text.split_once("Trace ID:") {
        Some((message, _trace)) => message.trim(),
        None => text.trim(),
    }
}

/// One reply in a batch.
struct Reply {
    id: String,
    status: u64,
    body: Value,
}

/// Microsoft Graph's reply about each of `devices`, whose place in the list
/// is the reply's ID; with none, its reply to a request for any one device.
fn batch(agent: &ureq::Agent, token: &Token, devices: &[DeviceId]) -> Result<Vec<Reply>, Failed> {
    const WHAT: &str = "Microsoft Graph";
    let urls: Vec<String> = match devices {
        [] => vec!["/devices?$top=1&$select=deviceId".to_owned()],
        devices => devices
            .iter()
            .map(|id| format!("/devices(deviceId='{id}')?$select={FIELDS}"))
            .collect(),
    };
    let requests: Vec<Value> = urls
        .iter()
        .enumerate()
        .map(|(at, url)| json!({ "id": at.to_string(), "method": "GET", "url": url }))
        .collect();
    let sent = agent
        .post(format!("{}/v1.0/$batch", token.setup.endpoints.graph))
        .header("Authorization", format!("Bearer {}", token.secret.expose()))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .send(json!({ "requests": requests }).to_string());
    let (status, body) = oidcexchange::read(WHAT, sent).map_err(Failed::Other)?;
    let reply = oidcexchange::object(&body, &format!("{WHAT}'s reply (HTTP {status})"))
        .map_err(Failed::Other)?;
    if status != 200 {
        let text = problem_of(u64::from(status), &Value::Object(reply));
        return Err(match status {
            401 => Failed::Token(text),
            _ => Failed::Other(text),
        });
    }
    let Some(responses) = reply.get("responses").and_then(Value::as_array) else {
        return Err(Failed::Other(format!("{WHAT}'s reply has no responses")));
    };
    responses
        .iter()
        .map(|response| {
            let id = response.get("id").and_then(Value::as_str);
            let status = response.get("status").and_then(Value::as_u64);
            match (id, status) {
                (Some(id), Some(status)) => Ok(Reply {
                    id: id.to_owned(),
                    status,
                    body: response["body"].clone(),
                }),
                (_, _) => Err(Failed::Other(format!(
                    "{WHAT}'s reply has a response without an ID or a status"
                ))),
            }
        })
        .collect()
}

/// What Microsoft Graph's error with HTTP `status` and `body` means, in
/// words.
fn problem_of(status: u64, body: &Value) -> String {
    let message = body["error"]["message"].as_str().map(str::trim);
    match (status, message) {
        (403, Some(message)) => format!(
            "Microsoft Graph refused the lookup: {message} The app registration needs the \
             application permission Device.Read.All, with admin consent"
        ),
        (429, _) => "Microsoft Graph takes no more requests for now (HTTP 429)".to_owned(),
        (status, Some(message)) if !message.is_empty() => {
            format!("Microsoft Graph replied with HTTP {status}: {message}")
        }
        (status, _) => format!("Microsoft Graph replied with HTTP {status}"),
    }
}

impl Reply {
    /// Why this reply is an error, in words.
    fn problem(&self) -> String {
        problem_of(self.status, &self.body)
    }

    /// The device this reply lists, as Microsoft returned it at `now`.
    fn device(&self, now: u64) -> Result<Found, String> {
        let text = |name: &str| match self.body[name].as_str() {
            Some(text) => text.trim(),
            None => "",
        };
        let standing = match self.status {
            200 => {
                let enabled = self.body["accountEnabled"].as_bool();
                match (enabled, self.body["isCompliant"].as_bool()) {
                    (Some(false), _) => Standing::Disabled,
                    (_, Some(true)) => Standing::Compliant {
                        until: match self.body["complianceExpirationDateTime"].as_str() {
                            Some(text) => moment(text)?,
                            None => None,
                        },
                    },
                    (_, Some(false)) => Standing::NotCompliant,
                    (_, None) => Standing::Unrated,
                }
            }
            404 => Standing::Missing,
            _ => return Err(self.problem()),
        };
        Ok(Found {
            at: now,
            standing,
            name: text("displayName").to_owned(),
            system: format!(
                "{} {}",
                text("operatingSystem"),
                text("operatingSystemVersion")
            )
            .trim()
            .to_owned(),
        })
    }
}

/// The Unix seconds of `text`, a time in UTC in the form of
/// [`clock::rfc3339`], with or without a fraction of the second. None for a
/// time before 1970, which Microsoft writes where there is no time.
fn moment(text: &str) -> Result<Option<u64>, String> {
    let unread = || format!("Microsoft Graph's time '{text}' cannot be read");
    let (date, rest) = text.split_once('T').ok_or_else(unread)?;
    if date < "1970" {
        return Ok(None);
    }
    let day = clock::date_start(date).map_err(|error| format!("{}: {error}", unread()))?;
    let time = rest.strip_suffix('Z').ok_or_else(unread)?;
    let whole = match time.split_once('.') {
        Some((whole, _fraction)) => whole,
        None => time,
    };
    let parts: Vec<&str> = whole.split(':').collect();
    let [hours, minutes, seconds] = parts[..] else {
        return Err(unread());
    };
    let number = |part: &str, most: u64| -> Result<u64, String> {
        let number: u64 = part
            .parse()
            .map_err(|error| format!("{}: {error}", unread()))?;
        match number <= most {
            true => Ok(number),
            false => Err(unread()),
        }
    };
    Ok(Some(
        day + number(hours, 23)? * 3600 + number(minutes, 59)? * 60 + number(seconds, 60)?,
    ))
}

/// Stand-ins for Microsoft and other web servers, each on a loopback port,
/// for the tests and the development server.
#[cfg(any(test, debug_assertions))]
pub mod loopback {
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    use super::Endpoints;

    /// What a stand-in replies: the status, such as `200 OK`, and a JSON
    /// body.
    pub type Reply = (&'static str, String);

    /// Starts a stand-in. It sends what `reply` returns for the text of each
    /// request, and ends at the first request that gets none.
    pub fn start(
        reply: impl Fn(&str) -> Option<Reply> + Send + 'static,
    ) -> Result<Endpoints, String> {
        let unusable = |error: io::Error| format!("a stand-in web server: {error}");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(unusable)?;
        let base = format!("http://{}", listener.local_addr().map_err(unusable)?);
        std::thread::Builder::new()
            .name("stand-in".to_owned())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream.and_then(|stream| serve(stream, &reply)) {
                        Ok(true) => {}
                        Ok(false) => return,
                        Err(error) => eprintln!("a stand-in web server: {error}"),
                    }
                }
            })
            .map_err(unusable)?;
        Ok(Endpoints {
            login: base.clone(),
            graph: base,
        })
    }

    /// Sends what `reply` returns for the request on `stream`; whether it
    /// returned anything.
    fn serve(mut stream: TcpStream, reply: &impl Fn(&str) -> Option<Reply>) -> io::Result<bool> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request = String::new();
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().map_err(io::Error::other)?;
            }
            request.push_str(&line);
            if line.trim_end().is_empty() {
                break;
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        request.push_str(&String::from_utf8(body).map_err(io::Error::other)?);
        let Some((status, body)) = reply(&request) else {
            return Ok(false);
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )?;
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::mpsc;

    use rcgen::{CertificateParams, DnType, KeyPair, SanType};

    use super::*;
    use crate::testdir::TestDir;

    const NOW: u64 = 1_800_000_000;
    const FIRST: &str = "1f0e7a52-9c1d-4b8a-8a39-2f6f6f0c1d2e";
    const SECOND: &str = "2b7f6b1e-53a0-4b0c-9a55-0d3c1f5a7e91";

    pub(crate) fn id(text: &str) -> DeviceId {
        DeviceId::parse(text).unwrap()
    }

    /// A stand-in for Microsoft on a loopback port. `reply` gives the status
    /// and body for each request from its text, which also goes to the
    /// receiver.
    pub(crate) fn stand_in(
        reply: impl Fn(&str) -> loopback::Reply + Send + 'static,
    ) -> (Endpoints, mpsc::Receiver<String>) {
        let (sender, received) = mpsc::channel();
        let endpoints = loopback::start(move |request| {
            let reply = reply(request);
            sender.send(request.to_owned()).is_ok().then_some(reply)
        })
        .unwrap();
        (endpoints, received)
    }

    fn setup(endpoints: Endpoints) -> Setup {
        Setup {
            endpoints,
            tenant: "contoso.example".to_owned(),
            client_id: "client-1".to_owned(),
            client_secret: Secret::new("a secret+1".to_owned()),
        }
    }

    fn job(endpoints: Endpoints, devices: Vec<DeviceId>) -> Job {
        Job {
            setup: setup(endpoints),
            token: None,
            devices,
        }
    }

    pub(crate) fn token_reply(name: &str) -> (&'static str, String) {
        (
            "200 OK",
            json!({ "token_type": "Bearer", "expires_in": 3599, "access_token": name }).to_string(),
        )
    }

    /// The requests in the batch that `request` sends.
    fn batched(request: &str) -> Vec<Value> {
        let (_head, body) = request.split_once("\r\n\r\n").unwrap();
        serde_json::from_str::<Value>(body).unwrap()["requests"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// A reply to the batch `request` that lists each device by `device`,
    /// from the URL in the batch.
    pub(crate) fn listed(
        request: &str,
        device: impl Fn(&str) -> (u64, Value),
    ) -> (&'static str, String) {
        let responses: Vec<Value> = batched(request)
            .iter()
            .map(|request| {
                let (status, body) = device(request["url"].as_str().unwrap());
                json!({ "id": request["id"], "status": status, "body": body })
            })
            .collect();
        ("200 OK", json!({ "responses": responses }).to_string())
    }

    pub(crate) fn compliant(name: &str) -> (u64, Value) {
        (
            200,
            json!({
                "displayName": name, "operatingSystem": "Windows",
                "operatingSystemVersion": "10.0.26100.1", "isCompliant": true,
                "accountEnabled": true, "complianceExpirationDateTime": "0001-01-01T00:00:00Z",
            }),
        )
    }

    fn certificate(common_name: &str, names: Vec<SanType>) -> Vec<u8> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.subject_alt_names = names;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn uri(text: &str) -> SanType {
        SanType::URI(text.try_into().unwrap())
    }

    fn dns(text: &str) -> SanType {
        SanType::DnsName(text.try_into().unwrap())
    }

    #[test]
    fn a_certificate_names_its_device_in_a_uri_a_dns_name_or_its_common_name() {
        let device =
            |common_name: &str, names| device_of(&certificate(common_name, names)).unwrap();
        assert_eq!(device(FIRST, Vec::new()), Some(id(FIRST)));
        assert_eq!(
            device(&FIRST.to_ascii_uppercase(), Vec::new()),
            Some(id(FIRST))
        );
        let by_dns = format!("{FIRST}.devices.example.com");
        assert_eq!(device("sam", vec![dns(&by_dns)]), Some(id(FIRST)));
        assert_eq!(
            device("sam", vec![uri(&format!("urn:device:{FIRST}"))]),
            Some(id(FIRST))
        );
        // The device's ID in Intune is another number.
        let intune = uri(&format!("IntuneDeviceId://{SECOND}"));
        assert_eq!(device("sam", vec![intune.clone()]), None);
        assert_eq!(device(FIRST, vec![intune]), Some(id(FIRST)));
        assert_eq!(
            device(SECOND, vec![dns(&by_dns), uri("https://example.com/")]),
            Some(id(FIRST))
        );
        assert_eq!(device("LAPTOP-7", vec![dns("laptop-7.example.com")]), None);
        assert!(device_of(b"no certificate").is_err());
    }

    #[test]
    fn a_device_id_stands_apart_from_the_text_around_it() {
        assert_eq!(DeviceId::within(&format!("x/{FIRST}/y")), Some(id(FIRST)));
        assert_eq!(DeviceId::within(&format!("a{FIRST}")), None);
        assert_eq!(DeviceId::within(&format!("{FIRST}0")), None);
        assert_eq!(DeviceId::within(&format!("é{FIRST}é")), Some(id(FIRST)));
        assert_eq!(DeviceId::within("short"), None);
        assert_eq!(DeviceId::parse(&FIRST[1..]), None);
        assert_eq!(DeviceId::parse(&FIRST.replace('-', "0")), None);
    }

    #[test]
    fn what_the_session_script_was_given_shows_why_there_is_no_device() {
        let named = BASE64.encode(&certificate(FIRST, Vec::new()));
        assert_eq!(
            Presented::from_script(Some(&named)),
            Presented::Device(id(FIRST))
        );
        assert_eq!(Presented::from_script(None), Presented::Unsupported);
        assert_eq!(Presented::from_script(Some("")), Presented::Nothing);
        let nameless = BASE64.encode(&certificate("sam", Vec::new()));
        assert_eq!(Presented::from_script(Some(&nameless)), Presented::Nameless);
        for unread in ["%%%", "bm8gY2VydGlmaWNhdGU="] {
            let presented = Presented::from_script(Some(unread));
            assert!(
                matches!(&presented, Presented::Unreadable(..)),
                "{presented:?}"
            );
            assert!(presented.device().is_err());
        }
        let device = Presented::Device(id(FIRST));
        assert_eq!(device.device(), Ok(&id(FIRST)));
        let stored = serde_json::to_string(&device).unwrap();
        assert_eq!(serde_json::from_str::<Presented>(&stored).unwrap(), device);
    }

    #[test]
    fn a_lookup_requests_a_token_and_lists_each_device() {
        let (endpoints, received) = stand_in(|request| {
            match request.starts_with("POST /contoso.example/oauth2/v2.0/token ") {
                true => token_reply("token-1"),
                false => listed(request, |url| match url.contains(FIRST) {
                    true => compliant("LAPTOP-7"),
                    false => (404, json!({ "error": { "message": "Not found." } })),
                }),
            }
        });
        let outcome = job(endpoints.clone(), vec![id(FIRST), id(SECOND)])
            .run(&oidcexchange::public_agent(), NOW);
        assert_eq!(outcome.failure, None);
        assert_eq!(outcome.failed, BTreeMap::new());
        assert_eq!(outcome.summary(), Ok(2));
        assert_eq!(
            outcome.found[&id(FIRST)],
            Found {
                at: NOW,
                standing: Standing::Compliant { until: None },
                name: "LAPTOP-7".to_owned(),
                system: "Windows 10.0.26100.1".to_owned(),
            }
        );
        assert_eq!(outcome.found[&id(SECOND)].standing, Standing::Missing);
        let requests: Vec<String> = received.try_iter().collect();
        assert_eq!(requests.len(), 2);
        let scope = percent_encode(&format!("{}/.default", endpoints.graph));
        for part in [
            "grant_type=client_credentials",
            "client_id=client-1",
            "client_secret=a%20secret%2B1",
            &format!("scope={scope}"),
        ] {
            assert!(requests[0].contains(part), "{part}: {}", requests[0]);
        }
        assert!(requests[1].starts_with("POST /v1.0/$batch "));
        assert!(requests[1].contains("Bearer token-1"));
        let looked_up = batched(&requests[1]);
        assert_eq!(looked_up.len(), 2);
        assert_eq!(
            looked_up[0]["url"],
            format!("/devices(deviceId='{FIRST}')?$select={FIELDS}")
        );
    }

    #[test]
    fn a_token_is_used_again_until_it_ends_or_the_connection_changes() {
        let (endpoints, received) = stand_in(|request| match request.contains("/token ") {
            true => token_reply("token-1"),
            false => listed(request, |_url| compliant("LAPTOP-7")),
        });
        let agent = oidcexchange::public_agent();
        let first = job(endpoints.clone(), vec![id(FIRST)]).run(&agent, NOW);
        assert_eq!(received.try_iter().count(), 2);
        let tokens_requested = |token: Option<Token>, client: &str, now: u64| {
            let mut job = job(endpoints.clone(), vec![id(FIRST)]);
            job.token = token;
            job.setup.client_id = client.to_owned();
            assert_eq!(job.run(&agent, now).failure, None);
            received
                .try_iter()
                .filter(|request| request.contains("/token "))
                .count()
        };
        let token = || first.token.clone();
        assert_eq!(tokens_requested(token(), "client-1", NOW + 600), 0);
        assert_eq!(tokens_requested(token(), "client-2", NOW + 600), 1);
        assert_eq!(tokens_requested(token(), "client-1", NOW + 3_599), 1);
    }

    #[test]
    fn a_refused_token_is_replaced_once() {
        let refused = || {
            (
                "401 Unauthorized",
                json!({ "error": { "message": "Access token has expired." } }).to_string(),
            )
        };
        let (endpoints, received) = stand_in(move |request| {
            if request.contains("/token ") {
                return token_reply("token-2");
            }
            match request.contains("Bearer token-2") {
                true => listed(request, |_url| compliant("LAPTOP-7")),
                false => refused(),
            }
        });
        let mut later = job(endpoints.clone(), vec![id(FIRST)]);
        later.token = Some(Token {
            secret: Secret::new("token-1".to_owned()),
            ends: NOW + 3_000,
            setup: setup(endpoints),
        });
        let outcome = later.run(&oidcexchange::public_agent(), NOW);
        assert_eq!(outcome.failure, None);
        assert!(outcome.found.contains_key(&id(FIRST)));
        assert_eq!(received.try_iter().count(), 3);

        let (endpoints, received) = stand_in(move |request| match request.contains("/token ") {
            true => token_reply("token-3"),
            false => refused(),
        });
        let outcome = job(endpoints, vec![id(FIRST)]).run(&oidcexchange::public_agent(), NOW);
        assert_eq!(
            outcome.failure.as_deref(),
            Some("Microsoft Graph replied with HTTP 401: Access token has expired.")
        );
        assert!(outcome.token.is_none());
        assert_eq!(received.try_iter().count(), 2);
    }

    #[test]
    fn devices_are_looked_up_twenty_to_a_request() {
        let (endpoints, received) = stand_in(|request| match request.contains("/token ") {
            true => token_reply("token-1"),
            false => listed(request, |_url| compliant("LAPTOP-7")),
        });
        let devices: Vec<DeviceId> = (0..45)
            .map(|number| id(&format!("00000000-0000-0000-0000-0000000000{number:02}")))
            .collect();
        let outcome = job(endpoints, devices).run(&oidcexchange::public_agent(), NOW);
        assert_eq!(outcome.found.len(), 45);
        let sizes: Vec<usize> = received
            .try_iter()
            .skip(1)
            .map(|request| batched(&request).len())
            .collect();
        assert_eq!(sizes, [20, 20, 5]);
    }

    #[test]
    fn a_lookup_without_devices_shows_whether_the_connection_works() {
        let (endpoints, received) = stand_in(|request| match request.contains("/token ") {
            true => token_reply("token-1"),
            false => listed(request, |_url| {
                (
                    403,
                    json!({ "error": {
                        "code": "Authorization_RequestDenied",
                        "message": "Insufficient privileges to complete the operation.",
                    } }),
                )
            }),
        });
        let outcome = job(endpoints, Vec::new()).run(&oidcexchange::public_agent(), NOW);
        assert_eq!(
            outcome.summary(),
            Err(
                "Microsoft Graph refused the lookup: Insufficient privileges to complete the \
                 operation. The app registration needs the application permission \
                 Device.Read.All, with admin consent"
                    .to_owned()
            )
        );
        let requests: Vec<String> = received.try_iter().collect();
        assert_eq!(
            batched(&requests[1])[0]["url"],
            "/devices?$top=1&$select=deviceId"
        );
    }

    #[test]
    fn microsofts_refusal_of_the_secret_is_passed_on_without_its_trace() {
        let (endpoints, _received) = stand_in(|_request| {
            (
                "401 Unauthorized",
                json!({
                    "error": "invalid_client",
                    "error_description": "AADSTS7000215: Invalid client secret provided. Trace \
                                          ID: 0 Correlation ID: 1",
                })
                .to_string(),
            )
        });
        let outcome = job(endpoints, vec![id(FIRST)]).run(&oidcexchange::public_agent(), NOW);
        assert_eq!(
            outcome.problem(&id(FIRST)),
            Some(
                "Microsoft's sign-in service refused the connection: AADSTS7000215: Invalid \
                 client secret provided."
            )
        );
    }

    #[test]
    fn every_standing_and_every_error_is_told_apart() {
        let record = |compliant: Value, enabled: bool, until: Option<&str>| {
            (
                200,
                json!({
                    "isCompliant": compliant, "accountEnabled": enabled,
                    "complianceExpirationDateTime": until,
                }),
            )
        };
        let replies = [
            record(json!(true), true, Some("2027-01-15T08:00:01.25Z")),
            record(json!(false), true, None),
            record(Value::Null, true, None),
            record(json!(true), false, None),
            record(json!(true), true, Some("soon")),
            (429, json!({ "error": { "message": "Too many requests." } })),
        ];
        let numbered = |number: usize| id(&format!("00000000-0000-0000-0000-00000000000{number}"));
        let devices: Vec<DeviceId> = (0..replies.len()).map(numbered).collect();
        let (endpoints, _received) = stand_in(move |request| match request.contains("/token ") {
            true => token_reply("token-1"),
            false => listed(request, |url| {
                let digit = url.split('\'').nth(1).unwrap().chars().last().unwrap();
                replies[digit.to_digit(10).unwrap() as usize].clone()
            }),
        });
        let outcome = job(endpoints, devices).run(&oidcexchange::public_agent(), NOW);
        assert_eq!(clock::rfc3339(NOW), "2027-01-15T08:00:00Z");
        let standing = |number: usize| outcome.found[&numbered(number)].standing;
        assert_eq!(
            standing(0),
            Standing::Compliant {
                until: Some(NOW + 1)
            }
        );
        assert_eq!(standing(1), Standing::NotCompliant);
        assert_eq!(standing(2), Standing::Unrated);
        assert_eq!(standing(3), Standing::Disabled);
        assert_eq!(
            outcome.problem(&numbered(4)),
            Some("Microsoft Graph's time 'soon' cannot be read")
        );
        assert_eq!(
            outcome.problem(&numbered(5)),
            Some("Microsoft Graph takes no more requests for now (HTTP 429)")
        );
        assert_eq!(outcome.problem(&numbered(0)), None);
        assert_eq!(
            outcome.summary(),
            Err(
                "2 of 6 devices could not be looked up: Microsoft Graph's time 'soon' cannot be \
                 read"
                    .to_owned()
            )
        );
        let first = &outcome.found[&numbered(0)];
        assert!(first.is_compliant(NOW));
        assert!(!first.is_compliant(NOW + 1));
    }

    #[test]
    fn a_result_is_used_for_24_hours_and_a_refusal_names_its_reason() {
        let found = |standing| Found {
            at: NOW,
            standing,
            name: "LAPTOP-7".to_owned(),
            system: String::new(),
        };
        let device = id(FIRST);
        let refused = |found: Option<&Found>, failure: Option<&str>, now: u64| {
            refusal(&device, found, failure, now)
        };
        let good = found(Standing::Compliant { until: None });
        assert_eq!(refused(Some(&good), None, NOW), None);
        assert_eq!(refused(Some(&good), Some("no route"), NOW + USED_FOR), None);
        assert_eq!(
            refused(Some(&good), Some("no route"), NOW + USED_FOR + 1),
            Some(format!(
                "the device {FIRST} could not be checked, and there is no result for it from the \
                 last 24 hours: no route"
            ))
        );
        assert_eq!(
            refused(None, None, NOW),
            Some(format!(
                "the device {FIRST} has no result from the last 24 hours"
            ))
        );
        for (standing, words) in [
            (
                Standing::NotCompliant,
                "the device LAPTOP-7 is not compliant in Entra ID",
            ),
            (
                Standing::Unrated,
                "Entra ID has no compliance result for LAPTOP-7",
            ),
            (
                Standing::Disabled,
                "the device LAPTOP-7 is disabled in Entra ID",
            ),
            (
                Standing::Compliant { until: Some(NOW) },
                "the compliance of LAPTOP-7 in Entra ID ended at 2027-01-15T08:00:00Z",
            ),
        ] {
            assert_eq!(
                refused(Some(&found(standing)), None, NOW).as_deref(),
                Some(words)
            );
        }
        let shown = |found: Option<&Found>, now| SessionDevice::of(&device, found, now);
        let seen = shown(Some(&good), NOW);
        assert_eq!(
            (seen.name.as_str(), seen.compliant),
            ("LAPTOP-7", Some(true))
        );
        let refused_one = found(Standing::NotCompliant);
        assert_eq!(shown(Some(&refused_one), NOW).compliant, Some(false));
        for unknown in [shown(Some(&good), NOW + USED_FOR + 1), shown(None, NOW)] {
            assert_eq!((unknown.name.as_str(), unknown.compliant), (FIRST, None));
        }
        let mut missing = found(Standing::Missing);
        missing.name = String::new();
        assert_eq!(missing.called(&device), FIRST);
        assert_eq!(
            refused(Some(&missing), None, NOW),
            Some(format!("Entra ID has no device with the ID {FIRST}"))
        );
    }

    #[test]
    fn the_connection_needs_all_three_values_and_the_environment_overrides() {
        let map = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        let none = map(&[]);
        assert_eq!(setup_in_force(&none, &none).unwrap(), None);
        assert_eq!(
            setup_in_force(&none, &map(&[(CLOUD, "china")])).unwrap(),
            None
        );
        let stored = map(&[
            (TENANT, "contoso.example"),
            (CLIENT_ID, "client-1"),
            (CLIENT_SECRET, "s3cret"),
        ]);
        let found = setup_in_force(&none, &stored).unwrap().unwrap();
        assert_eq!(found.endpoints, Cloud::Worldwide.endpoints());
        let environment = map(&[(TENANT, "fabrikam.example"), (CLOUD, "us-gov-dod")]);
        let found = setup_in_force(&environment, &stored).unwrap().unwrap();
        assert_eq!(found.tenant, "fabrikam.example");
        assert_eq!(found.endpoints.graph, "https://dod-graph.microsoft.us");
        assert_eq!(
            setup_in_force(&environment, &none).unwrap_err(),
            "the device check needs a tenant, a client ID and a client secret; not set: \
             DEVICE_CHECK_CLIENT_ID, DEVICE_CHECK_CLIENT_SECRET"
        );
        assert!(setup_in_force(&map(&[(CLOUD, "moon")]), &stored).is_err());
        for (value, _label) in Cloud::CHOICES {
            assert!(Cloud::parse(value).is_ok(), "{value}");
        }
        let read = environment_of(&[(TENANT, " contoso.example "), (CLIENT_ID, "")]);
        assert_eq!(read, map(&[(TENANT, "contoso.example")]));
    }

    fn environment_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        environment(&|name: &str| {
            pairs
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, value)| OsString::from(value))
        })
        .unwrap()
    }

    #[test]
    fn the_minutes_between_checks_are_at_most_a_day() {
        let read = |value: Option<&str>| {
            let value = value.map(str::to_owned);
            minutes(&move |_name| Ok(value.clone()))
        };
        assert_eq!(read(None), Ok(DEFAULT_MINUTES));
        assert_eq!(read(Some(" 30 ")), Ok(30));
        assert_eq!(read(Some("1440")), Ok(1440));
        for refused in ["0", "1441", "soon"] {
            assert!(read(Some(refused)).is_err(), "{refused}");
        }
    }

    /// A self-signed certificate named `name` in PEM that ends in 2030, a
    /// CA's when `ca`.
    pub(crate) fn authority(name: &str, ca: bool) -> String {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        if ca {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        }
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn a_devices_ca_is_stored_as_its_certificates_alone() {
        let (issuing, root) = (authority("Issuing CA", true), authority("Root CA", true));
        let text = format!("From our CA:\r\n{issuing}\r\nand above it\r\n{root}");
        let (pem, names) = read_ca(&text, NOW).unwrap();
        assert_eq!(names, ["Issuing CA", "Root CA"]);
        assert_eq!(pem, format!("{issuing}{root}").replace("\r\n", "\n"));
        assert_eq!(read_ca(&pem, NOW).unwrap(), (pem.clone(), names));

        let later = clock::date_start("2030-01-01").unwrap();
        assert_eq!(
            read_ca(&issuing, later).unwrap_err(),
            "the CA certificate Issuing CA ended at 2030-01-01T00:00:00Z"
        );
        let own = authority("LAPTOP-7", false);
        assert!(
            read_ca(&own, NOW)
                .unwrap_err()
                .starts_with("LAPTOP-7 is not a CA's certificate")
        );
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        assert_eq!(
            read_ca(&format!("{issuing}{}", key.serialize_pem()), NOW).unwrap_err(),
            "it contains a private key; enter only the CA's certificate"
        );
        assert_eq!(
            read_ca("nothing of the kind", NOW).unwrap_err(),
            "the CA's certificate contains no certificate"
        );
    }

    #[test]
    fn a_later_result_replaces_an_earlier_one_and_old_ones_go() {
        let kept = |at: u64, user: Option<&str>| Kept {
            found: Found {
                at,
                standing: Standing::NotCompliant,
                name: String::new(),
                system: String::new(),
            },
            user: user.map(str::to_owned),
        };
        let mut results = Results::from([(id(FIRST), kept(NOW, Some("sam")))]);
        merge(
            &mut results,
            Results::from([(id(FIRST), kept(NOW - 1, Some("ida")))]),
            NOW,
        );
        assert_eq!(results[&id(FIRST)], kept(NOW, Some("sam")));
        merge(
            &mut results,
            Results::from([
                (id(FIRST), kept(NOW + 1, None)),
                (id(SECOND), kept(NOW, None)),
            ]),
            NOW + 1,
        );
        assert_eq!(results[&id(FIRST)], kept(NOW + 1, Some("sam")));
        assert_eq!(results.len(), 2);
        merge(&mut results, Results::new(), NOW + 1 + USED_FOR);
        assert_eq!(results.keys().collect::<Vec<_>>(), [&id(FIRST)]);

        let dir = TestDir::new();
        let path = dir.path().join(RESULTS_FILE);
        assert_eq!(files::read_json::<Results>(&path).unwrap(), Results::new());
        files::write_private_json(&path, &results).unwrap();
        assert_eq!(files::read_json::<Results>(&path).unwrap(), results);
    }

    #[test]
    fn a_session_is_known_by_its_id_its_user_and_when_it_began() {
        let session = |number: u64, user: &str, connected_at: u64| Session {
            id: number,
            user: user.to_owned(),
            group: None,
            state: "connected".to_owned(),
            remote_ip: None,
            vpn_ipv4: None,
            vpn_ipv6: None,
            server_ipv4: None,
            server_ipv6: None,
            user_agent: None,
            hostname: None,
            connected_at,
            received: None,
            sent: None,
            udp: false,
            tls_group: None,
            method: None,
            device: None,
            sign_in: None,
        };
        let mut devices = Devices::default();
        devices.note(
            7,
            Entry {
                user: "sam".to_owned(),
                at: NOW,
                presented: Presented::Nothing,
            },
        );
        assert_eq!(
            devices.of(&session(7, "sam", NOW - 240)),
            Some(&Presented::Nothing)
        );
        assert_eq!(devices.of(&session(7, "ida", NOW)), None);
        assert_eq!(devices.of(&session(8, "sam", NOW)), None);
        assert_eq!(devices.of(&session(7, "sam", NOW + 60)), None);
        assert!(!devices.keep(&[], NOW + 60));
        assert!(!devices.keep(&[session(7, "sam", NOW)], NOW + UNLISTED_FOR));
        assert!(devices.keep(&[], NOW + UNLISTED_FOR));
        assert_eq!(devices, Devices::default());

        let dir = TestDir::new();
        let path = dir.path().join(SESSIONS_FILE);
        devices.note(
            9,
            Entry {
                user: "ida".to_owned(),
                at: NOW,
                presented: Presented::Device(id(FIRST)),
            },
        );
        devices.write(&path).unwrap();
        assert_eq!(Devices::read(&path).unwrap(), devices);
    }

    #[test]
    fn a_group_of_the_password_file_or_of_the_session_can_need_a_device() {
        let needs = Needs {
            groups: BTreeSet::from(["staff".to_owned()]),
        };
        let users = crate::vpnusers::parse_passwd("sam:staff,sales:x\nida:sales:x\n", &[]).unwrap();
        let needed =
            |user: &str, group: Option<&str>| needs.of(&groups_of(user, group, &users)).cloned();
        assert_eq!(needed("sam", None).as_deref(), Some("staff"));
        // Choosing another group at sign-in does not go around it.
        assert_eq!(needed("sam", Some("sales")).as_deref(), Some("staff"));
        assert_eq!(needed("ida", None), None);
        assert_eq!(needed("ida", Some("staff")).as_deref(), Some("staff"));
        // A user of an outside provider is in no password file.
        assert_eq!(needed("kim", Some("staff")).as_deref(), Some("staff"));
        assert_eq!(needed("kim", None), None);

        let dir = TestDir::new();
        let path = dir.path().join(NEEDS_FILE);
        assert_eq!(Needs::read(&path).unwrap(), Needs::default());
        needs.write(&path).unwrap();
        assert_eq!(Needs::read(&path).unwrap(), needs);
    }
}
