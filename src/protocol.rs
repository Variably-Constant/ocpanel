//! The protocol between the web process and the helper, over helper.sock:
//! JSON messages, each preceded by its length as a 4-byte big-endian number.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(any(unix, test))]
use std::io::{ErrorKind, Read, Write};

#[cfg(any(unix, test))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use zeroize::Zeroize;

use crate::alerts::{Events, Security, Status as ChannelStatus, Topic};
use crate::appchecks::Checks;
use crate::applook::{Look, View};
use crate::audit::Record;
use crate::blocklist::{AutoBlock, Block};
use crate::clientcerts::{Cipher, Method, Revocation};
use crate::config::KeyType;
use crate::devicecheck::{DeviceId, Found, Presented};
use crate::domain_watch::{Doubt, Lookup};
use crate::domains::{Domain, Given};
use crate::events::{Live, Logged, Shown};
use crate::failover::Kind;
use crate::fileshares::Over;
use crate::guard;
use crate::history::Sample;
use crate::kit::{Authenticator, Facts, Kit};
use crate::location::{Device, Edition, Kind as AccountKind};
use crate::neighbors::Neighbor;
use crate::occtl::{Ban, BanPoints, Session as VpnSession, Status};
use crate::overrides::{Form as OverridesForm, Overrides, Owner, Section};
use crate::pki::Graded;
use crate::policy::{
    Action, Address, AddressGroup, Device as PolicyDevice, NetworkObject, Policy, Schedule,
    Service, ServiceGroup, ServiceObject,
};
use crate::portal::PortalScope;
use crate::scan::{Progress as ScanProgress, Settings as ScanSettings};
use crate::server_settings::Setting;
use crate::serverconf::BanPolicy;
use crate::sessions::Scope;
use crate::store::Role;
use crate::vpnusers::VpnUser;

/// The largest message the helper reads, in bytes. It refuses a longer one
/// from its length alone, before any of it is read. The helper's replies can
/// be longer, since a large server has long lists of users and sessions.
pub const MAX_MESSAGE: u32 = 1 << 20;

/// What the web process requests from the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Its response is `Pong`.
    Ping,
    /// The launch message as it is now, whose response is `Launch`: the web
    /// process requests it when the helper sends it SIGHUP.
    #[cfg(unix)]
    Launch,
    /// Checks a password; `from` is the address the browser connected from,
    /// and `browser` its cookie that tells the browsers of earlier sign-ins.
    Login {
        name: String,
        password: String,
        from: String,
        #[serde(default)]
        browser: Option<String>,
    },
    /// Records the browser that a session was just signed in with, which has
    /// the cookie `browser` from earlier sign-ins; the cookie it gets.
    RememberBrowser {
        session: String,
        #[serde(default)]
        browser: Option<String>,
    },
    /// Ends a session when `csrf` is its token.
    Logout { session: String, csrf: String },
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
    /// The attack protection's state, with the page `page`, from 0, of the
    /// accounts whose names contain `search`.
    AttackProtection {
        session: String,
        search: String,
        page: u64,
    },
    /// Locks the server down for `minutes`, or until an admin ends it when
    /// that is 0. Needs an operator.
    LockDown {
        session: String,
        csrf: String,
        minutes: u64,
    },
    /// Ends the lockdown. Needs an operator.
    EndLockdown { session: String, csrf: String },
    /// Lifts the lock that failed sign-ins put on the account. Needs an
    /// operator, and an owner for an admin's account.
    LiftAccountLock {
        session: String,
        csrf: String,
        kind: AccountKind,
        name: String,
    },
    /// Forgets the networks and browsers the account signed in from, which
    /// needs the same role.
    ForgetNetworks {
        session: String,
        csrf: String,
        kind: AccountKind,
        name: String,
    },
    /// Starts completing a sign-in whose password was accepted with a
    /// passkey: the options for the browser's passkey prompt.
    PasskeySignInBegin { pending: String },
    /// Completes the sign-in with the browser's response, as JSON. A refused
    /// response ends the pending sign-in and counts toward the lockout.
    PasskeySignIn { pending: String, credential: String },
    /// The identity providers admins may sign in through, for the buttons on
    /// the sign-in page, and who may still use the password form. Changes
    /// nothing.
    SignInProviders,
    /// Starts a sign-in through the identity provider `provider` for
    /// `purpose`; `from` is the address the browser connected from. Its
    /// response is `ProviderRedirect`.
    ProviderSignInBegin {
        provider: String,
        from: String,
        purpose: ProviderPurpose,
    },
    /// Finishes the sign-in started with `state`, with the `code` the
    /// provider sent back or the `error` it named, from the browser whose
    /// cookie has `binding`; `iss` is the issuer the provider's reply named,
    /// when it names one (RFC 9207). The provider is called with the
    /// helper's lock released.
    ProviderSignInFinish {
        state: String,
        code: Option<String>,
        error: Option<String>,
        iss: Option<String>,
        binding: String,
        from: String,
    },
    /// The identity providers, the password-form setting and the address
    /// providers send people back to, for the Identity providers page.
    /// Needs an owner.
    IdentityProviders { session: String },
    /// Adds an identity provider when `adding`, refused when one has its
    /// ID; otherwise replaces the one with its ID, where an empty client
    /// secret or service account key keeps the one saved. Needs an owner.
    PutIdentityProvider {
        session: String,
        csrf: String,
        provider: Box<crate::identities::Provider>,
        adding: bool,
    },
    /// Removes the identity provider `id`. Needs an owner.
    RemoveIdentityProvider {
        session: String,
        csrf: String,
        id: String,
    },
    /// Sets who may use the password form. Needs an owner.
    SetPasswordForm {
        session: String,
        csrf: String,
        form: crate::identities::PasswordForm,
    },
    /// Reads the identity provider `id`'s discovery document and keys now,
    /// to show that its settings work. Needs an owner; changes nothing.
    TestIdentityProvider {
        session: String,
        csrf: String,
        id: String,
    },
    /// Signs in through the LDAP directory `directory` with the person's
    /// directory `name` and `password`, for `purpose`; `from` is the address
    /// the browser connected from. The directory is called with the
    /// helper's lock released, and an admin's second factor follows as
    /// after a password.
    DirectorySignIn {
        directory: String,
        name: String,
        password: String,
        from: String,
        #[serde(default)]
        browser: Option<String>,
        purpose: ProviderPurpose,
    },
    /// Adds an LDAP directory when `adding`, refused when a provider or a
    /// directory has its ID; otherwise replaces the one with its ID, where
    /// an empty service account password keeps the one saved. Needs an
    /// owner.
    PutDirectory {
        session: String,
        csrf: String,
        directory: Box<crate::ldapdirs::Directory>,
        adding: bool,
    },
    /// Removes the LDAP directory `id`. Needs an owner.
    RemoveDirectory {
        session: String,
        csrf: String,
        id: String,
    },
    /// Looks the person `name` up at the LDAP directory `id` now, and checks
    /// `password` when one is given, to show what a sign-in would read.
    /// Needs an owner; changes nothing.
    TestDirectory {
        session: String,
        csrf: String,
        id: String,
        name: String,
        password: Option<String>,
    },
    /// Unlinks the provider account with `issuer` and `subject` from the
    /// admin `admin`: the session's own, or anyone's for an owner.
    UnlinkIdentity {
        session: String,
        csrf: String,
        admin: String,
        issuer: String,
        subject: String,
    },
    /// A one-time address the admin `admin` opens to link their provider
    /// account, valid for 24 hours. Needs an owner.
    MakeLinkInvitation {
        session: String,
        csrf: String,
        admin: String,
        /// The address the request came in on, such as
        /// `https://vpn.example.com:8443`: the link's address when
        /// PANEL_PUBLIC_URL is unset. It must name the panel's host.
        origin: String,
    },
    /// Unlinks the provider account with `issuer` and `subject` from the
    /// VPN user `user`. Needs an owner or an operator.
    UnlinkVpnIdentity {
        session: String,
        csrf: String,
        user: String,
        issuer: String,
        subject: String,
    },
    /// A one-time address on the user portal that the VPN user `user` opens
    /// to link their provider account, valid for 24 hours. Needs an owner
    /// or an operator.
    MakeVpnLinkInvitation {
        session: String,
        csrf: String,
        user: String,
    },
    /// Sets who may use the user portal's password form. Needs an owner.
    SetPortalPasswordForm {
        session: String,
        csrf: String,
        form: crate::identities::PortalPasswordForm,
    },
    /// Checks a request to `place` from the address `from`, with the
    /// Cloudflare Access token it had, if any. The reply says whether the
    /// request goes on to the normal sign-in, as the account the token's
    /// user ID is linked to, as an identity linked to no account, or as a
    /// service token where `service_tokens` lets one pass. Otherwise it says
    /// why the request is refused. Changes nothing.
    AccessCheck {
        token: Option<String>,
        place: AccessPlace,
        from: String,
        service_tokens: bool,
    },
    /// Uses the Cloudflare Access token, sent from the address `from`, for
    /// `purpose`. It signs in the admin linked to the token's user ID, as a
    /// provider sign-in does. Or it links the user ID to the admin of a
    /// session or of a link invitation.
    AccessSignIn {
        token: String,
        purpose: ProviderPurpose,
        from: String,
    },
    /// The VPN server's state. Needs a session with full access.
    ServerStatus { session: String },
    /// What needs the session admin's attention. Needs a session with full
    /// access.
    Attention { session: String },
    /// The session admin's notifications numbered after `after`, or all of
    /// them. Needs a session with full access.
    Notifications { session: String, after: Option<u64> },
    /// Records that the session admin has seen their notifications through
    /// number `through`. Needs a session with full access.
    SeeNotifications {
        session: String,
        csrf: String,
        through: u64,
    },
    /// Archives the session admin's notifications numbered in `numbers`.
    /// Needs a session with full access.
    ArchiveNotifications {
        session: String,
        csrf: String,
        numbers: Vec<u64>,
    },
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
    /// Makes `change` to each VPN user in `names`, each as ChangeVpnUser
    /// would and audited apiece. Needs an owner or operator.
    ChangeVpnUsers {
        session: String,
        csrf: String,
        names: Vec<String>,
        change: BulkChange,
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
    /// showed, with `password` and `key` in it, with the password when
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
    /// A page of the audit log, newest first, from the lines wholly before
    /// byte `before` of the file, or from the newest. Needs an owner with
    /// full access.
    ListAudit {
        session: String,
        before: Option<u64>,
        /// The lines the page shows.
        filter: crate::audit::Filter,
        /// Whether to count the lines the filter matches and list the log's
        /// actors and actions too, which reads the whole log.
        survey: bool,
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
    /// Makes the CA that replaces the panel's own client CA, which ocserv
    /// trusts beside it until it is retired. Needs an owner, and `accept`
    /// when the new CA is ML-DSA.
    ReplaceClientCa {
        session: String,
        csrf: String,
        accept: bool,
    },
    /// Emails each VPN user who has no certificate from the CA that replaces
    /// the VPN users' CA, and has an email address, a link to the portal's
    /// page that gives them one.
    EmailKeyFileLinks { session: String, csrf: String },
    /// Retires the client CA a replacement waits for. Needs an owner, and
    /// `accept` when the CA that waits is ML-DSA.
    RetireClientCa {
        session: String,
        csrf: String,
        accept: bool,
    },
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
    /// Restarts ocserv on a plain host, so the settings that wait for its
    /// restart take effect. Needs an owner with full access.
    RestartOcserv { session: String, csrf: String },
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
    /// Saves this server's CrowdSec bouncer settings. Needs an owner with
    /// full access; a replica takes it, since each server has its own.
    SetCrowdsec {
        session: String,
        csrf: String,
        form: crate::crowdsec::Form,
    },
    /// Removes the CrowdSec settings saved on this server's panel. Needs an
    /// owner with full access.
    RemoveCrowdsec { session: String, csrf: String },
    /// The CrowdSec bans in force that block an address. Needs full access.
    CrowdsecLookup { session: String, address: String },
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
    /// Adds a channel for the session's admin, taking the live events and
    /// audit actions `events` names. Needs full access, and an owner for
    /// audit actions.
    AddAlertChannel {
        session: String,
        csrf: String,
        channel: ChannelEntry,
        events: EventsEntry,
    },
    /// Replaces the live events and audit actions the session's admin's
    /// channel `id` takes. Needs full access, and an owner for audit
    /// actions.
    SetChannelEvents {
        session: String,
        csrf: String,
        id: u32,
        events: EventsEntry,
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
    /// The newest `count` of the live events that `shown` describes, newest
    /// first, among those numbered after `after` and, when it is given,
    /// before `before`; at most `events::PAGE` of them. Needs a session with
    /// full access.
    ListEvents {
        session: String,
        shown: Shown,
        after: u64,
        before: Option<u64>,
        count: usize,
    },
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
    /// The users and groups that publish networks, for the Sites page.
    /// Needs a session with full access.
    SiteRules { session: String },
    /// The firewall policy, its draft, the draft's changes and each rule's
    /// hit count, for the Firewall page. Needs a session with full access.
    Firewall { session: String },
    /// Page `page`, counted from 1, of the addresses that count for the
    /// domain name `domain` in the rules in force. Needs a session with full
    /// access.
    DomainAddresses {
        session: String,
        domain: String,
        page: usize,
    },
    /// The VPN clients connected now and the neighbors the server has seen,
    /// for the Firewall page's Devices tab. Needs a session with full
    /// access.
    NetworkDevices { session: String },
    /// The pages, headings, settings, objects and live data that match
    /// `query`, of those the session's admin may see. Needs a session with
    /// full access.
    Search { session: String, query: String },
    /// Starts a scan of a network by the scan settings, unless one is
    /// running. Needs an owner or operator.
    StartScan {
        session: String,
        csrf: String,
        network: String,
    },
    /// Stops the running scan. Needs an owner or operator.
    StopScan { session: String, csrf: String },
    /// Stores how scans run. Needs an owner or operator.
    SaveScanSettings {
        session: String,
        csrf: String,
        settings: ScanSettings,
    },
    /// Puts hosts the last scan found into the firewall policy's draft, as
    /// devices and an address group containing them. Needs an owner or
    /// operator.
    AddFound {
        session: String,
        csrf: String,
        addresses: Vec<std::net::IpAddr>,
        group: String,
    },
    /// Makes one change to the firewall policy's draft. Needs an owner or
    /// operator.
    EditFirewall {
        session: String,
        csrf: String,
        edit: FirewallEdit,
    },
    /// Makes the draft the firewall policy the firewall enforces. Needs an
    /// owner or operator.
    ApplyFirewall { session: String, csrf: String },
    /// Drops the draft. Needs an owner or operator.
    DiscardFirewall { session: String, csrf: String },
    /// Lets the networks `user` publishes connect beyond the VPN, or keeps
    /// them inside it. Needs an owner or operator.
    SetSiteEgress {
        session: String,
        csrf: String,
        user: String,
        on: bool,
    },
    /// The IPsec tunnel `id`, how it stands, and what the other gateway needs
    /// to know of this server. Needs a session with full access.
    Tunnel { session: String, id: u32 },
    /// Adds the IPsec tunnel `form` describes, or with `id` changes that
    /// one. Needs an owner or operator.
    PutTunnel {
        session: String,
        csrf: String,
        id: Option<u32>,
        form: Box<crate::ipsec::Form>,
    },
    /// Turns the IPsec tunnel `id` on or off. Needs an owner or operator.
    SwitchTunnel {
        session: String,
        csrf: String,
        id: u32,
        on: bool,
    },
    /// Has new pre-shared keys made for the IPsec tunnel `id`. Needs an owner
    /// or operator.
    NewTunnelKeys {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Removes the IPsec tunnel `id` with its keys. Needs an owner or
    /// operator.
    RemoveTunnel {
        session: String,
        csrf: String,
        id: u32,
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
    /// Makes a new key for the image's VPN server, with its certificate from
    /// the image's CA, to wait beside the server's own. Needs an owner, and
    /// `accept` when the key is ML-DSA.
    PrepareServerKey {
        session: String,
        csrf: String,
        accept: bool,
    },
    /// Makes the CA that replaces the image's, which clients are offered
    /// beside it until it is retired, on `kind`, one of the kinds the
    /// certificates page offers for it, or on the classical one when none.
    /// Needs an owner, and `accept` when the kind is ML-DSA.
    ReplaceImageCa {
        session: String,
        csrf: String,
        kind: Option<KeyType>,
        accept: bool,
    },
    /// Retires the image's CA for the one that waits: the VPN server's and
    /// the panel's certificates are issued again from it. Needs an owner, and
    /// `accept` when the CA that waits is ML-DSA.
    RetireImageCa {
        session: String,
        csrf: String,
        accept: bool,
    },
    /// Moves the image's panel certificate to a new key, with a certificate
    /// for it from the image's CA. Needs an owner.
    NewPanelKey { session: String, csrf: String },
    /// Moves the image's VPN server to the new key that waits. Needs an
    /// owner, and `accept` when that key is ML-DSA.
    SwitchServerKey {
        session: String,
        csrf: String,
        accept: bool,
    },
    /// Starts replacing the cluster's CA, on the primary: every member takes
    /// a certificate from a new CA and switches to it, and the old CA is
    /// retired. Needs an owner.
    ReplaceFailoverCa { session: String, csrf: String },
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
    /// The apps of every kind the user portal opens, with the VPN users and
    /// groups each can name.
    WebApps { session: String },
    /// Keeps `view` as the one the session's admin chose for the Apps page,
    /// on this server alone.
    SetAppsView {
        session: String,
        csrf: String,
        view: String,
    },
    /// Adds the web app `name`, or puts it in place of the one called `was`.
    /// An https app whose certificate no trusted CA signed is saved only
    /// with that certificate's pin. Needs an owner or operator.
    PutWebApp {
        session: String,
        csrf: String,
        was: Option<String>,
        name: String,
        form: WebAppForm,
    },
    /// Takes the web app `name` out. Needs an owner or operator.
    RemoveWebApp {
        session: String,
        csrf: String,
        name: String,
    },
    /// Adds the SSH host `name`, or puts it in place of the one called
    /// `was`. Needs an owner or operator.
    PutSshHost {
        session: String,
        csrf: String,
        was: Option<String>,
        name: String,
        form: SshHostForm,
    },
    /// Takes the SSH host `name` out. Needs an owner or operator.
    RemoveSshHost {
        session: String,
        csrf: String,
        name: String,
    },
    /// Adds the VNC desktop `name`, or puts it in place of the one called
    /// `was`. Needs an owner or operator.
    PutVncDesktop {
        session: String,
        csrf: String,
        was: Option<String>,
        name: String,
        form: VncDesktopForm,
    },
    /// Takes the VNC desktop `name` out. Needs an owner or operator.
    RemoveVncDesktop {
        session: String,
        csrf: String,
        name: String,
    },
    /// Adds the RDP desktop `name`, or puts it in place of the one called
    /// `was`. Needs an owner or operator.
    PutRdpDesktop {
        session: String,
        csrf: String,
        was: Option<String>,
        name: String,
        form: RdpDesktopForm,
    },
    /// Takes the RDP desktop `name` out. Needs an owner or operator.
    RemoveRdpDesktop {
        session: String,
        csrf: String,
        name: String,
    },
    /// Adds the file share `name`, or puts it in place of the one called
    /// `was`. Needs an owner or operator.
    PutFileShare {
        session: String,
        csrf: String,
        was: Option<String>,
        name: String,
        form: FileShareForm,
    },
    /// Takes the file share `name` out. Needs an owner or operator.
    RemoveFileShare {
        session: String,
        csrf: String,
        name: String,
    },
    /// Starts receiving an image of `size` bytes an admin uploads as an
    /// app's `role`, `icon` or `preview`. Needs an owner or operator.
    BeginAppImage {
        session: String,
        csrf: String,
        role: String,
        size: u64,
    },
    /// The next piece, in base64, of the image the upload `id` receives.
    AppImagePart {
        session: String,
        id: String,
        bytes: String,
    },
    /// Checks the image the upload `id` received, whole, and keeps it for the
    /// app's form to name. Needs an owner or operator.
    KeepAppImage {
        session: String,
        csrf: String,
        id: String,
    },
    /// The piece of the uploaded app image `file` that starts at `offset`,
    /// for a signed-in admin.
    AppImage {
        session: String,
        file: String,
        offset: u64,
    },
    /// Registers the app `name` as an OpenID Connect client, or puts it in
    /// place of the one called `was`. A new app gets a secret, shown
    /// once. Needs an owner or operator.
    PutOidcClient {
        session: String,
        csrf: String,
        was: Option<String>,
        name: String,
        form: OidcClientForm,
    },
    /// Gives the app `name` a new client secret, shown once, and ends
    /// what the old one was issued. Needs an owner or operator.
    NewOidcSecret {
        session: String,
        csrf: String,
        name: String,
    },
    /// Takes the app `name` out and ends what it was issued. Needs an owner
    /// or operator.
    RemoveOidcClient {
        session: String,
        csrf: String,
        name: String,
    },
    /// Replaces the portal's signing key now; the old one stays published
    /// for seven days. Needs an owner.
    RotateOidcKey { session: String, csrf: String },
    /// Who of the users and groups each app the portal opens names cannot
    /// open it now, and the changes to the firewall draft that would let
    /// them; `resolved` has the addresses the web process found for the apps'
    /// host names.
    WebAppsAccess {
        session: String,
        resolved: Vec<Resolved>,
    },
    /// Makes the change `choice` to the firewall draft, one of those
    /// WebAppsAccess offers to let `who` open `app`, an app's kind and name
    /// such as `web/wiki`. Needs an owner or operator.
    FixWebAppAccess {
        session: String,
        csrf: String,
        app: String,
        who: Principal,
        choice: FixChoice,
        resolved: Vec<Resolved>,
    },
    /// What the Settings page's Intrusion detection tab shows.
    Intrusions { session: String },
    /// What the Settings page's Dynamic DNS tab shows.
    DynamicDns { session: String },
    /// What the Speed card on the Settings page's Connections tab shows.
    Speed { session: String },
    /// What the Settings page's Device check tab shows, with the page `page`
    /// of its devices, the first page being 0. Needs an owner.
    DeviceCheck { session: String, page: usize },
    /// Looks up the devices of every running session now, or with none
    /// checks the connection to Microsoft. Needs an owner.
    CheckDevices { session: String, csrf: String },
    /// Stores `certificate`, in PEM, as the certificate of the CA that
    /// issues the devices' certificates, or removes the stored one when it
    /// is none, and has ocserv take the change up. Needs an owner.
    SetDeviceCa {
        session: String,
        csrf: String,
        certificate: Option<String>,
    },
    /// Whether the members of `group` need a compliant device for the VPN.
    DeviceNeed { session: String, group: String },
    /// Sets whether the members of `group` need a compliant device for the
    /// VPN. Needs an owner or operator.
    SetDeviceNeed {
        session: String,
        csrf: String,
        group: String,
        needed: bool,
    },
    /// The SCIM directories, what each pushed, and the adoptions waiting for
    /// an owner, for the Identity providers page. Needs an owner.
    ScimDirectories { session: String },
    /// Adds a SCIM directory named `name`; its token is shown once. Needs an
    /// owner.
    AddScimDirectory {
        session: String,
        csrf: String,
        name: String,
    },
    /// Gives the SCIM directory `id` a new token, shown once; its old one
    /// stops working. Needs an owner.
    NewScimToken {
        session: String,
        csrf: String,
        id: u64,
    },
    /// Removes the SCIM directory `id`, doing `users` to the VPN users it
    /// provided. Needs an owner.
    RemoveScimDirectory {
        session: String,
        csrf: String,
        id: u64,
        users: crate::scimdirs::AfterRemoval,
    },
    /// Sets the directory `id`'s group mappings, each a pushed group's
    /// displayName and the VPN group it gives, and what a name clash does.
    /// Needs an owner.
    SetScimDirectory {
        session: String,
        csrf: String,
        id: u64,
        mappings: Vec<(String, String)>,
        clash: crate::scimdirs::Clash,
    },
    /// Approves or refuses linking the VPN user `user` to the directory
    /// that pushed a user of that name. Needs an owner.
    DecideScimAdoption {
        session: String,
        csrf: String,
        user: String,
        approve: bool,
    },
    /// Adds a directory that pulls the members of the Google groups the
    /// identity provider `provider` maps to VPN groups. Needs an owner.
    AddGooglePull {
        session: String,
        csrf: String,
        provider: String,
    },
    /// Starts a pull of the pull directory `id` now. Needs an owner.
    PullNow {
        session: String,
        csrf: String,
        id: u64,
    },
    /// Lets the directory `directory` request again to take over the VPN user
    /// `user`, which an owner refused. Needs an owner.
    AllowScimAdoption {
        session: String,
        csrf: String,
        directory: u64,
        user: String,
    },
    /// The Log streaming page's destinations. Needs an owner.
    LogStreaming { session: String },
    /// Adds the log streaming destination `form` describes, first sending it
    /// what the panel has already recorded when `history`. Needs an owner.
    AddLogDestination {
        session: String,
        csrf: String,
        form: crate::siemdests::Form,
        history: bool,
    },
    /// Changes the log streaming destination `id` to what `form` describes.
    /// Needs an owner.
    ChangeLogDestination {
        session: String,
        csrf: String,
        id: u32,
        form: crate::siemdests::Form,
    },
    /// Removes the log streaming destination `id` and the events it has
    /// waiting. Needs an owner.
    RemoveLogDestination {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Sends the log streaming destination `id` a test event. Needs an
    /// owner.
    TestLogDestination {
        session: String,
        csrf: String,
        id: u32,
    },
    /// This server, and the other servers the admin may use, each as its
    /// last check found it.
    Servers { session: String },
    /// Adds the server `form` describes, once it accepts the token. Needs an
    /// owner.
    AddServer {
        session: String,
        csrf: String,
        form: Box<crate::servers::Form>,
    },
    /// Changes server `id` to what `form` describes: once it accepts the
    /// token, when the address, the token or the CA is new. Needs an owner.
    ChangeServer {
        session: String,
        csrf: String,
        id: u32,
        form: Box<crate::servers::Form>,
    },
    /// Removes server `id` and its token. Needs an owner.
    RemoveServer {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Adds a group of admins, for servers to be open to, or with `id` gives
    /// that one this name and these members. Needs an owner.
    KeepAdminGroup {
        session: String,
        csrf: String,
        id: Option<u32>,
        name: String,
        members: BTreeSet<String>,
    },
    /// Removes the group of admins `id`, also from the servers open to it.
    /// Needs an owner.
    RemoveAdminGroup {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Checks server `id` now. Needs an admin who may use it.
    CheckServer {
        session: String,
        csrf: String,
        id: u32,
    },
    /// Reads `part` of server `id` through its REST API. Needs an admin who
    /// may use it.
    ReadServer {
        session: String,
        id: u32,
        part: crate::serverapi::Part,
    },
    /// Makes `change` on server `id` through its REST API. Needs an owner or
    /// an operator who may use it.
    ChangeOnServer {
        session: String,
        csrf: String,
        id: u32,
        change: Box<crate::serverapi::Change>,
    },
    /// The admin's own REST API tokens, and for an owner the service
    /// tokens.
    ApiTokens { session: String },
    /// Makes a REST API token named `name`, ending at `expires` when one is
    /// given: the admin's own, or with `role` a service token, which needs
    /// an owner. The token is shown once.
    AddApiToken {
        session: String,
        csrf: String,
        name: String,
        role: Option<crate::store::Role>,
        expires: Option<u64>,
    },
    /// Removes the REST API token `id`: one of the admin's own, or a
    /// service token, which needs an owner.
    RemoveApiToken {
        session: String,
        csrf: String,
        id: u64,
    },
    /// A REST API request to the panel's /api/v1: the bearer token, the
    /// address the client connected from, the method, the path after
    /// /api/v1, the query's parameters decoded, and the body. The helper
    /// runs it as the page it matches would, through a session that lasts
    /// for this request alone, and replies with `Response::Api`. `acting_for`
    /// is the person the program names as the one it acts for.
    Api {
        token: String,
        acting_for: Option<String>,
        from: String,
        method: String,
        path: String,
        params: Vec<(String, String)>,
        body: String,
    },
    /// Whether `token` is the bearer token of a directory that pushes users
    /// and groups over SCIM; sent before the portal reads a body.
    ScimToken { token: String },
    /// A SCIM request a directory sent to the portal's /scim/v2: the
    /// method, the path after /scim/v2, the query's parameters decoded, and
    /// the body. The helper checks the token again and replies in SCIM's
    /// own terms, refusing a change itself on a server that takes none.
    Scim {
        token: String,
        method: String,
        path: String,
        params: Vec<(String, String)>,
        body: String,
    },
    /// Mutes the signature `sid`, which an alert on Live events names. Needs
    /// an owner.
    MuteSignature {
        session: String,
        csrf: String,
        sid: u64,
    },
    /// Unmutes the signature `sid`. Needs an owner.
    UnmuteSignature {
        session: String,
        csrf: String,
        sid: u64,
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
    /// Whether the request may wait on something outside the helper: a mail
    /// server, an identity provider, Cloudflare Access's signing keys,
    /// Microsoft Graph, a directory, a log destination, a homeserver, another
    /// ocpanel server or a backup's files; or reads the whole audit log, as a
    /// search with a pattern does. The helper runs that part with its service
    /// released
    /// (service/slow.rs), and the web process sends the request over a helper
    /// connection of its own (client.rs), so no other request waits behind
    /// it.
    pub fn is_slow(&self) -> bool {
        if let Request::ListAudit { filter, .. } = self {
            return filter.has_pattern();
        }
        matches!(
            self,
            Request::MakeBackup { .. }
                | Request::CheckRestore { .. }
                | Request::EmailSetupLink { .. }
                | Request::EmailKit { .. }
                | Request::EmailKeyFileLinks { .. }
                | Request::ProviderSignInBegin { .. }
                | Request::ProviderSignInFinish { .. }
                | Request::TestIdentityProvider { .. }
                | Request::DirectorySignIn { .. }
                | Request::TestDirectory { .. }
                | Request::AccessCheck { .. }
                | Request::Scim { .. }
                | Request::SetScimDirectory { .. }
                | Request::DecideScimAdoption { .. }
                | Request::TestLogDestination { .. }
                | Request::AddServer { .. }
                | Request::ChangeServer { .. }
                | Request::CheckServer { .. }
                | Request::ReadServer { .. }
                | Request::ChangeOnServer { .. }
                | Request::AddAlertChannel { .. }
                | Request::TestAlertChannel { .. }
                | Request::CheckDevices { .. }
                | Request::Portal {
                    request: PortalRequest::ProviderSignInBegin { .. }
                        | PortalRequest::ProviderSignInFinish { .. }
                        | PortalRequest::DirectorySignIn { .. }
                }
        )
    }

    /// Whether the request changes what every server of a cluster shares.
    /// Only a primary that accepts changes may do that. Signing in, ending
    /// sessions on this server and reading are not changes, and a replica
    /// handles them, as it does a promotion, the one change a replica accepts.
    pub fn changes(&self) -> bool {
        match self {
            Request::ChangePassword { .. }
            | Request::ReplaceClientCa { .. }
            | Request::EmailKeyFileLinks { .. }
            | Request::RetireClientCa { .. }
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
            | Request::ChangeVpnUsers { .. }
            | Request::EmailSetupLink { .. }
            | Request::EmailKit { .. }
            | Request::IssueClientCertificate { .. }
            | Request::RenewClientCertificate { .. }
            | Request::RevokeClientCertificate { .. }
            | Request::SetServerSettings { .. }
            | Request::RestartOcserv { .. }
            | Request::SetSignInGroup { .. }
            | Request::ChangeAdmin { .. }
            | Request::PutIdentityProvider { .. }
            | Request::RemoveIdentityProvider { .. }
            | Request::PutDirectory { .. }
            | Request::RemoveDirectory { .. }
            | Request::SetPasswordForm { .. }
            | Request::UnlinkIdentity { .. }
            | Request::MakeLinkInvitation { .. }
            | Request::UnlinkVpnIdentity { .. }
            | Request::MakeVpnLinkInvitation { .. }
            | Request::SetPortalPasswordForm { .. }
            | Request::AddScimDirectory { .. }
            | Request::NewScimToken { .. }
            | Request::RemoveScimDirectory { .. }
            | Request::SetScimDirectory { .. }
            | Request::DecideScimAdoption { .. }
            | Request::AllowScimAdoption { .. }
            | Request::AddGooglePull { .. }
            | Request::PullNow { .. }
            | Request::Block { .. }
            | Request::Unblock { .. }
            | Request::KeepBlock { .. }
            | Request::SetCountries { .. }
            | Request::SetMaxmindKey { .. }
            | Request::RemoveMaxmindKey { .. }
            | Request::SetAlertTopics { .. }
            | Request::AddAlertChannel { .. }
            | Request::SetChannelEvents { .. }
            | Request::RemoveAlertChannel { .. }
            | Request::SetMailServer { .. }
            | Request::RemoveMailServer { .. }
            | Request::SetOverrides { .. }
            | Request::SetLimit { .. }
            | Request::SetDeviceCa { .. }
            | Request::SetDeviceNeed { .. }
            | Request::EditFirewall { .. }
            | Request::StartScan { .. }
            | Request::StopScan { .. }
            | Request::SaveScanSettings { .. }
            | Request::AddFound { .. }
            | Request::ApplyFirewall { .. }
            | Request::DiscardFirewall { .. }
            | Request::SetSiteEgress { .. }
            | Request::PutTunnel { .. }
            | Request::SwitchTunnel { .. }
            | Request::NewTunnelKeys { .. }
            | Request::RemoveTunnel { .. }
            | Request::MakeJoinToken { .. }
            | Request::CancelJoinToken { .. }
            | Request::RemoveMember { .. }
            | Request::ReplaceFailoverCa { .. }
            | Request::PrepareServerKey { .. }
            | Request::ReplaceImageCa { .. }
            | Request::RetireImageCa { .. }
            | Request::NewPanelKey { .. }
            | Request::SwitchServerKey { .. }
            | Request::AddMetricsToken { .. }
            | Request::RemoveMetricsToken { .. }
            | Request::PutWebApp { .. }
            | Request::RemoveWebApp { .. }
            | Request::PutSshHost { .. }
            | Request::RemoveSshHost { .. }
            | Request::PutVncDesktop { .. }
            | Request::RemoveVncDesktop { .. }
            | Request::PutRdpDesktop { .. }
            | Request::RemoveRdpDesktop { .. }
            | Request::PutFileShare { .. }
            | Request::RemoveFileShare { .. }
            | Request::BeginAppImage { .. }
            | Request::AppImagePart { .. }
            | Request::KeepAppImage { .. }
            | Request::PutOidcClient { .. }
            | Request::NewOidcSecret { .. }
            | Request::RemoveOidcClient { .. }
            | Request::RotateOidcKey { .. }
            | Request::FixWebAppAccess { .. }
            | Request::MuteSignature { .. }
            | Request::UnmuteSignature { .. }
            | Request::BeginRestore { .. }
            | Request::RestorePart { .. }
            | Request::CheckRestore { .. }
            | Request::CancelRestore { .. }
            | Request::AddLogDestination { .. }
            | Request::ChangeLogDestination { .. }
            | Request::RemoveLogDestination { .. }
            | Request::TestLogDestination { .. }
            | Request::AddServer { .. }
            | Request::ChangeServer { .. }
            | Request::RemoveServer { .. }
            | Request::KeepAdminGroup { .. }
            | Request::RemoveAdminGroup { .. }
            | Request::AddApiToken { .. }
            | Request::RemoveApiToken { .. }
            | Request::LockDown { .. }
            | Request::EndLockdown { .. }
            | Request::LiftAccountLock { .. }
            | Request::ForgetNetworks { .. } => true,
            #[cfg(unix)]
            Request::Launch => false,
            Request::Ping
            | Request::Login { .. }
            | Request::RememberBrowser { .. }
            | Request::AttackProtection { .. }
            | Request::Logout { .. }
            | Request::Whoami { .. }
            | Request::SecondFactor { .. }
            | Request::TotpPending { .. }
            | Request::SecondFactorOptions { .. }
            | Request::PasskeySignInBegin { .. }
            | Request::PasskeySignIn { .. }
            | Request::SignInProviders
            | Request::ProviderSignInBegin { .. }
            | Request::ProviderSignInFinish { .. }
            | Request::IdentityProviders { .. }
            | Request::ScimDirectories { .. }
            | Request::TestIdentityProvider { .. }
            | Request::DirectorySignIn { .. }
            | Request::TestDirectory { .. }
            | Request::AccessCheck { .. }
            | Request::AccessSignIn { .. }
            | Request::ServerStatus { .. }
            | Request::Attention { .. }
            | Request::Notifications { .. }
            | Request::SeeNotifications { .. }
            | Request::ArchiveNotifications { .. }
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
            | Request::SetCrowdsec { .. }
            | Request::RemoveCrowdsec { .. }
            | Request::CrowdsecLookup { .. }
            | Request::Alerts { .. }
            | Request::TestAlertChannel { .. }
            | Request::ListEvents { .. }
            | Request::UserDevices { .. }
            | Request::UserProfile { .. }
            | Request::ListGroups { .. }
            | Request::GetOverrides { .. }
            | Request::GetLimit { .. }
            | Request::SiteRules { .. }
            | Request::Tunnel { .. }
            | Request::Firewall { .. }
            | Request::DomainAddresses { .. }
            | Request::NetworkDevices { .. }
            | Request::Search { .. }
            | Request::Failover { .. }
            | Request::Promote { .. }
            | Request::Metrics { .. }
            | Request::MetricsPlain
            | Request::MetricsTokens { .. }
            | Request::WebApps { .. }
            | Request::SetAppsView { .. }
            | Request::AppImage { .. }
            | Request::WebAppsAccess { .. }
            | Request::Intrusions { .. }
            | Request::DynamicDns { .. }
            | Request::Speed { .. }
            | Request::DeviceCheck { .. }
            | Request::CheckDevices { .. }
            | Request::DeviceNeed { .. }
            | Request::ScimToken { .. }
            | Request::Scim { .. }
            | Request::Backups { .. }
            | Request::MakeBackup { .. }
            | Request::ReadBackup { .. }
            | Request::DropBackup { .. }
            | Request::LogStreaming { .. }
            | Request::Servers { .. }
            | Request::CheckServer { .. }
            | Request::ReadServer { .. }
            | Request::ChangeOnServer { .. }
            | Request::ApiTokens { .. }
            | Request::Api { .. } => false,
            Request::Portal { request } => request.changes(),
        }
    }

    /// Wipes the passwords, codes, keys and tokens in the request, as
    /// the helper wipes them once it has replied to the request.
    pub fn wipe(&mut self) {
        match self {
            Request::Login { password, .. } => password.zeroize(),
            Request::ChangePassword { current, new, .. } => {
                current.zeroize();
                new.zeroize();
            }
            Request::SecondFactor { code, .. } | Request::TotpConfirm { code, .. } => {
                code.zeroize();
            }
            Request::ChangeVpnUser { change, .. } => change.wipe(),
            Request::EmailKit { password, key, .. } => {
                password.zeroize();
                key.zeroize();
            }
            Request::SetMaxmindKey { license, .. } => license.zeroize(),
            Request::SetCrowdsec { form, .. } => {
                form.key.zeroize();
                form.password.zeroize();
            }
            Request::AddAlertChannel { channel, .. } => channel.wipe(),
            Request::SetMailServer { server, .. } => server.wipe(),
            Request::Metrics { token } => token.zeroize(),
            Request::Api { token, body, .. } => {
                token.zeroize();
                body.zeroize();
            }
            Request::MakeBackup { passphrase, .. } | Request::CheckRestore { passphrase, .. } => {
                passphrase.zeroize();
            }
            Request::RestorePart { bytes, .. } => bytes.zeroize(),
            Request::Portal { request } => request.wipe(),
            _other => {}
        }
    }
}

/// Whether a request for an app opens it, or is for one the user has open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visit {
    /// The user opens the app, which takes a passkey or one-time code used
    /// lately and a compliant device when the app needs them.
    Opening,
    /// The app is open already; `active` when the user used it since the
    /// last request, by keyboard or pointer for a terminal or desktop.
    Open { active: bool },
}

impl Visit {
    /// Whether the user used the app: opened it, or used one that is open.
    pub fn is_use(self) -> bool {
        match self {
            Visit::Opening => true,
            Visit::Open { active } => active,
        }
    }
}

/// Where a browser requests a web app on the web apps' port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AppPlace {
    /// Under `/apps/<name>/`, at the address all apps without a host name
    /// share.
    Path { name: String },
    /// At a host name other than that address's, in lower case.
    Host { host: String },
}

/// What a browser sent the web apps' port to show that it is signed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AppPass {
    /// The portal session's token, from the portal's own cookie: a browser
    /// sends it to every port of the portal's host name.
    Portal(String),
    /// The token a browser got at the place itself, with a code from the
    /// portal.
    Place(String),
}

/// What the requests that confirm the user of a portal session call the
/// user's own account, in place of an app's kind and name.
pub const OWN_ACCOUNT: &str = "account";

/// What the web process requests from the helper for the VPN user portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalRequest {
    /// Signs a VPN user in with their VPN password, and their code when the
    /// VPN asks for one; `from` is the address the browser connected from,
    /// and `browser` its cookie that tells the browsers of earlier sign-ins.
    Login {
        name: String,
        password: String,
        code: Option<String>,
        from: String,
        #[serde(default)]
        browser: Option<String>,
    },
    /// Does for the portal what [`Request::RememberBrowser`] does for the
    /// panel.
    RememberBrowser {
        session: String,
        #[serde(default)]
        browser: Option<String>,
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
    /// whether they may change the password and what signs them in now.
    Account { session: String },
    /// Replaces the session's user's password, which must be `current`
    /// unless the session signed in through a provider, and ends their
    /// other sessions: every VPN session but the one the browser signed in
    /// through, and every other portal session.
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
    /// What the portal's home page shows the session's user: how to connect to
    /// the server and set up a client, as the onboarding kit gives it
    /// without a password or a key.
    Home { session: String },
    /// The web apps, terminals and desktops the session's user may open,
    /// for the portal's Apps tab; none for a session that may only set up a
    /// password or a key.
    Apps { session: String },
    /// The piece of the uploaded app image `file` that starts at `offset`,
    /// for a session of the full portal.
    AppImage {
        session: String,
        file: String,
        offset: u64,
    },
    /// The AnyConnect profile ocserv sends Cisco clients, for a session of
    /// the full portal.
    AnyConnectProfile { session: String },
    /// Keeps `view` as the Apps page's view for the session's user.
    AppsView {
        session: String,
        csrf: String,
        view: String,
    },
    /// Pins the app `app`, as `kind/name`, to the top of its section on the
    /// session's user's Apps page, or unpins it.
    PinApp {
        session: String,
        csrf: String,
        app: String,
        pinned: bool,
    },
    /// Ends a portal session when `csrf` is its token.
    Logout { session: String, csrf: String },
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
    /// Issues the session's user a key file, encrypted with `cipher`, while
    /// the portal offers one: from the CA that replaces the VPN users' CA,
    /// or a first one for a user who signed in through a provider.
    NewKeyFile {
        session: String,
        csrf: String,
        cipher: Cipher,
    },
    /// The identity providers VPN users may sign in to the portal through,
    /// for the buttons on its sign-in page, and whether the portal still
    /// takes VPN passwords. Changes nothing.
    SignInProviders,
    /// Starts a sign-in to the portal through the identity provider
    /// `provider` for `purpose`; `from` is the address the browser
    /// connected from. Its response is `ProviderRedirect`.
    ProviderSignInBegin {
        provider: String,
        from: String,
        purpose: ProviderPurpose,
    },
    /// Finishes the portal sign-in started with `state`, as
    /// [`Request::ProviderSignInFinish`] finishes the panel's.
    ProviderSignInFinish {
        state: String,
        code: Option<String>,
        error: Option<String>,
        iss: Option<String>,
        binding: String,
        from: String,
    },
    /// Signs in to the portal through the LDAP directory `directory`, as
    /// [`Request::DirectorySignIn`] signs in to the panel; the VPN's code
    /// follows as after a VPN password.
    DirectorySignIn {
        directory: String,
        name: String,
        password: String,
        from: String,
        #[serde(default)]
        browser: Option<String>,
        purpose: ProviderPurpose,
    },
    /// Unlinks the provider account with `issuer` and `subject` from the
    /// session's user.
    UnlinkIdentity {
        session: String,
        csrf: String,
        issuer: String,
        subject: String,
    },
    /// Does for the portal what [`Request::AccessSignIn`] does for the
    /// panel.
    AccessSignIn {
        token: String,
        purpose: ProviderPurpose,
        from: String,
    },
    /// Where the portal's proxy sends a browser's requests for the web app at
    /// `place`, when the user of the portal session `pass` refers to may
    /// open it: the first of `addresses` the firewall policy lets the user
    /// connect to. With no addresses, for an app whose host is a name, the
    /// reply names the host for the web process to resolve, and the request
    /// comes again with its addresses.
    App {
        place: AppPlace,
        pass: Option<AppPass>,
        addresses: Vec<std::net::IpAddr>,
        visit: Visit,
    },
    /// Where the web app `name` opens for the portal session's user, and a
    /// code that signs a browser in there.
    AppCode { session: String, name: String },
    /// Turns `code` into the token a browser keeps at `host`, or at the
    /// address the apps without a host name share.
    AppEnter { host: Option<String>, code: String },
    /// Where the portal's terminal connects for the SSH host `name`, when
    /// the session's user may open it: the first of `addresses` the
    /// firewall policy lets the user connect to, with the host key the user
    /// accepted for it. With no addresses, for a host that is a name, the
    /// reply names the host for the web process to resolve, and the request
    /// comes again with its addresses. The session's idle timer restarts
    /// when the user opened or used the terminal, or when
    /// PORTAL_CONNECTIONS_KEEP_ALIVE is on.
    Ssh {
        session: String,
        name: String,
        addresses: Vec<std::net::IpAddr>,
        visit: Visit,
    },
    /// Keeps `key`, as OpenSSH writes it, as the host key the session's user
    /// accepted for the SSH host `name`.
    SshTrust {
        session: String,
        name: String,
        key: String,
    },
    /// Records in the audit log that the session's user signed in to the SSH
    /// host `name` as `ssh_user`, at `address`; the reply numbers the
    /// terminal for its end.
    SshStarted {
        session: String,
        name: String,
        ssh_user: String,
        address: std::net::IpAddr,
    },
    /// Records in the audit log that the terminal numbered `terminal` ended,
    /// for `reason`. It needs no session, since the end of the portal
    /// session is one of the reasons a terminal ends.
    SshEnded { terminal: u64, reason: String },
    /// Where the portal's relay connects for the VNC desktop `name`, when
    /// the session's user may open it: the first of `addresses` the
    /// firewall policy lets the user connect to. With no addresses, for a desktop
    /// whose host is a name, the reply names the host for the web process to
    /// resolve, and the request comes again with its addresses. The
    /// session's idle timer restarts as for [`PortalRequest::Ssh`].
    Vnc {
        session: String,
        name: String,
        addresses: Vec<std::net::IpAddr>,
        visit: Visit,
    },
    /// Keeps `key`, `rsa` and the RA2 public key in base64, as the server key
    /// the session's user accepted for the VNC desktop `name`.
    VncTrust {
        session: String,
        name: String,
        key: String,
    },
    /// Records in the audit log that the relay connected the session's user
    /// to the VNC desktop `name` at `address`; the reply numbers the viewer
    /// for its end.
    VncStarted {
        session: String,
        name: String,
        address: std::net::IpAddr,
    },
    /// Records in the audit log that the viewer numbered `viewer` ended, for
    /// `reason`. It needs no session, since the end of the portal session is
    /// one of the reasons a viewer ends.
    VncEnded { viewer: u64, reason: String },
    /// Where the portal's gateway connects for the RDP desktop `name`, as
    /// [`PortalRequest::Vnc`] returns for a VNC desktop, with the
    /// certificate the session's user accepted for it. The session's idle
    /// timer restarts as for [`PortalRequest::Ssh`].
    Rdp {
        session: String,
        name: String,
        addresses: Vec<std::net::IpAddr>,
        visit: Visit,
    },
    /// Keeps `certificate`, `sha256` and the SHA-256 of the desktop's TLS
    /// certificate in base64, as the one the session's user accepted for the
    /// RDP desktop `name`.
    RdpTrust {
        session: String,
        name: String,
        certificate: String,
    },
    /// Records in the audit log that the gateway connected the session's
    /// user to the RDP desktop `name` at `address`; the reply numbers the
    /// viewer for its end.
    RdpStarted {
        session: String,
        name: String,
        address: std::net::IpAddr,
    },
    /// Records in the audit log that the RDP viewer numbered `viewer` ended,
    /// for `reason`. It needs no session, as for [`PortalRequest::VncEnded`].
    RdpEnded { viewer: u64, reason: String },
    /// Where the portal's file pages connect for the file share `name`, as
    /// [`PortalRequest::Ssh`] returns for an SSH host, and what its users may
    /// do there. The session's idle timer restarts when the user opened or
    /// used the share, or when PORTAL_CONNECTIONS_KEEP_ALIVE is on.
    Files {
        session: String,
        name: String,
        addresses: Vec<std::net::IpAddr>,
        visit: Visit,
    },
    /// Keeps `key`, as OpenSSH writes it, as the host key the session's user
    /// accepted for the file share `name`, which opens over SFTP.
    FilesTrust {
        session: String,
        name: String,
        key: String,
    },
    /// Records in the audit log that the session's user signed in to the
    /// file share `name` as `account`, at `address`; the reply numbers the
    /// visit for what the user does in it and for its end.
    FilesStarted {
        session: String,
        name: String,
        account: String,
        address: std::net::IpAddr,
    },
    /// Records in the audit log what the user did in the visit numbered
    /// `files`. It needs no session: a download may end after the page that
    /// began it is closed.
    FilesDid { files: u64, did: FileAction },
    /// Records in the audit log that the visit numbered `files` ended, for
    /// `reason`. It needs no session, as for [`PortalRequest::SshEnded`].
    FilesEnded { files: u64, reason: String },
    /// What the session's user gives before the app `app` opens, as the page
    /// that asks for it shows: a compliant device first, then a passkey or
    /// one-time code. `app` is its kind and name, such as `web/wiki` or
    /// `sso/grafana`, or [`OWN_ACCOUNT`] before the user changes what signs
    /// them in. `from` is the address the browser connected from, which tells
    /// its device when it came through the VPN.
    ConfirmPage {
        session: String,
        app: String,
        from: std::net::IpAddr,
    },
    /// The address inside the VPN at which the session's browser finds out
    /// which device it runs on: a page at `at`, the server's own address in
    /// a tunnel of the user's. It sends the browser back to `page`, the
    /// portal's own.
    DeviceLink {
        session: String,
        csrf: String,
        at: std::net::IpAddr,
        page: String,
    },
    /// The device of a browser that came to that page from `from`, its
    /// address in the VPN, with the `code` and the `page` of its link. It
    /// needs no session: the code names the portal session, whose cookie no
    /// browser sends there.
    DeviceStep {
        code: String,
        page: String,
        from: std::net::IpAddr,
    },
    /// Keeps `device` as the one the session's browser runs on, when `proof`
    /// is that page's for this session and device.
    DeviceProof {
        session: String,
        device: DeviceId,
        proof: String,
    },
    /// Confirms the session's user with `code`, from their authenticator
    /// app, for `app`.
    ConfirmCode {
        session: String,
        csrf: String,
        app: String,
        code: String,
    },
    /// Starts confirming the session's user with one of their passkeys, for
    /// `app`: the options for the browser's passkey prompt.
    ConfirmPasskeyBegin {
        session: String,
        csrf: String,
        app: String,
    },
    /// Completes that confirmation with the browser's response to the
    /// prompt, as JSON.
    ConfirmPasskey {
        session: String,
        csrf: String,
        app: String,
        credential: String,
    },
    /// An app's authorization request as its parameters came to the portal:
    /// `session` is the browser's portal session when it has one, and
    /// `since` when the request first came to the portal, which a sign-in
    /// after it satisfies for prompt=login and max_age.
    OidcAuthorize {
        session: Option<String>,
        parameters: BTreeMap<String, String>,
        since: u64,
    },
    /// The token endpoint's request: the client's ID and secret when it sent
    /// them by HTTP Basic, and the form.
    OidcToken {
        basic: Option<(String, String)>,
        form: BTreeMap<String, String>,
    },
    /// The UserInfo endpoint's request with its bearer access token.
    OidcUserInfo { access_token: String },
    /// The provider's discovery document and JWK Set.
    OidcPublic,
    /// An app's request to end the browser's portal session: `parameters`
    /// as they came to the end-session endpoint, and `confirmed` with the
    /// session's CSRF token when the user said yes on the portal's page.
    OidcLogout {
        session: Option<String>,
        parameters: BTreeMap<String, String>,
        confirmed: Option<String>,
    },
    /// The logout tokens for the apps that portal sessions which ended since
    /// the last request had signed in to.
    OidcLogouts,
    /// Records in the audit log that the app `client` was not told of a
    /// sign-out in `tries` tries, the last failing for `reason`. It needs no
    /// session.
    OidcLogoutUndelivered {
        client: String,
        tries: u32,
        reason: String,
    },
}

impl PortalRequest {
    /// Whether the request changes what every server of a cluster shares,
    /// as [`Request::changes`] tells. A passkey sign-in or confirmation is
    /// no change, as an admin's is not: a replica forwards the passkey's use.
    pub fn changes(&self) -> bool {
        match self {
            PortalRequest::KeyBegin { .. }
            | PortalRequest::ChangePassword { .. }
            | PortalRequest::KeyConfirm { .. }
            | PortalRequest::SetupBegin { .. }
            | PortalRequest::SetupPassword { .. }
            | PortalRequest::PasskeyAddBegin { .. }
            | PortalRequest::PasskeyAdd { .. }
            | PortalRequest::PasskeyRemove { .. }
            | PortalRequest::NewKeyFile { .. }
            | PortalRequest::UnlinkIdentity { .. }
            | PortalRequest::SshTrust { .. }
            | PortalRequest::VncTrust { .. }
            | PortalRequest::RdpTrust { .. }
            | PortalRequest::FilesTrust { .. }
            | PortalRequest::AppsView { .. }
            | PortalRequest::PinApp { .. } => true,
            PortalRequest::Login { .. }
            | PortalRequest::RememberBrowser { .. }
            | PortalRequest::Code { .. }
            | PortalRequest::Whoami { .. }
            | PortalRequest::Account { .. }
            | PortalRequest::EndSession { .. }
            | PortalRequest::Home { .. }
            | PortalRequest::Apps { .. }
            | PortalRequest::AppImage { .. }
            | PortalRequest::AnyConnectProfile { .. }
            | PortalRequest::Logout { .. }
            | PortalRequest::SetupLink { .. }
            | PortalRequest::PasskeyBegin { .. }
            | PortalRequest::PasskeySignIn { .. }
            | PortalRequest::SignInProviders
            | PortalRequest::ProviderSignInBegin { .. }
            | PortalRequest::ProviderSignInFinish { .. }
            | PortalRequest::DirectorySignIn { .. }
            | PortalRequest::AccessSignIn { .. }
            | PortalRequest::App { .. }
            | PortalRequest::AppCode { .. }
            | PortalRequest::AppEnter { .. }
            | PortalRequest::Ssh { .. }
            | PortalRequest::SshStarted { .. }
            | PortalRequest::SshEnded { .. }
            | PortalRequest::Vnc { .. }
            | PortalRequest::VncStarted { .. }
            | PortalRequest::VncEnded { .. }
            | PortalRequest::Rdp { .. }
            | PortalRequest::RdpStarted { .. }
            | PortalRequest::RdpEnded { .. }
            | PortalRequest::Files { .. }
            | PortalRequest::FilesStarted { .. }
            | PortalRequest::FilesDid { .. }
            | PortalRequest::FilesEnded { .. }
            | PortalRequest::ConfirmPage { .. }
            | PortalRequest::DeviceLink { .. }
            | PortalRequest::DeviceStep { .. }
            | PortalRequest::DeviceProof { .. }
            | PortalRequest::ConfirmCode { .. }
            | PortalRequest::ConfirmPasskeyBegin { .. }
            | PortalRequest::ConfirmPasskey { .. }
            | PortalRequest::OidcAuthorize { .. }
            | PortalRequest::OidcToken { .. }
            | PortalRequest::OidcUserInfo { .. }
            | PortalRequest::OidcPublic
            | PortalRequest::OidcLogout { .. }
            | PortalRequest::OidcLogouts
            | PortalRequest::OidcLogoutUndelivered { .. } => false,
        }
    }

    /// Wipes the passwords, codes and tokens in the request, as
    /// [`Request::wipe`] does.
    pub fn wipe(&mut self) {
        match self {
            PortalRequest::Login { password, code, .. } => {
                password.zeroize();
                code.zeroize();
            }
            PortalRequest::Code { code, .. }
            | PortalRequest::KeyConfirm { code, .. }
            | PortalRequest::ConfirmCode { code, .. }
            | PortalRequest::DeviceStep { code, .. }
            | PortalRequest::AppEnter { code, .. } => code.zeroize(),
            PortalRequest::DeviceProof { proof, .. } => proof.zeroize(),
            PortalRequest::KeyBegin { old_code, .. } => old_code.zeroize(),
            PortalRequest::ChangePassword { current, new, .. } => {
                current.zeroize();
                new.zeroize();
            }
            PortalRequest::SetupPassword { new, .. } => new.zeroize(),
            PortalRequest::SetupLink { token } | PortalRequest::SetupBegin { token, .. } => {
                token.zeroize();
            }
            _other => {}
        }
    }
}

/// A logout token for one app's back-channel logout address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogoutNotice {
    /// The app's client ID.
    pub client: String,
    pub uri: String,
    pub token: String,
    /// When the token ends, in Unix seconds; nothing is sent after it.
    pub expires: u64,
}

/// What an app's form says about how the portal's Apps page shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookForm {
    pub description: String,
    /// `kind`, `builtin:<name>`, or `image:<file>` for an uploaded image the
    /// helper kept.
    pub icon: String,
    /// An accent's name; empty for none.
    pub accent: String,
    /// The file of an uploaded preview image the helper kept; empty for
    /// none.
    pub preview: String,
}

/// A web app as the form on the panel's Apps page sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAppForm {
    pub title: String,
    /// The address the server connects to.
    pub target: String,
    /// The host name it opens at; empty for its name under
    /// PORTAL_APPS_DOMAIN, or its path without that setting.
    #[serde(default)]
    pub host: String,
    /// The VPN users and the groups that may open it, comma-separated.
    pub users: String,
    pub groups: String,
    /// The SHA-256 of the certificate the admin confirmed, for an https app
    /// whose certificate no trusted CA signed; empty otherwise.
    pub pin: String,
    #[serde(default)]
    pub look: LookForm,
    #[serde(default)]
    pub checks: Checks,
}

/// A web app as the panel's Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAppView {
    pub name: String,
    pub title: String,
    pub target: String,
    /// The host name an admin gave it.
    pub host: Option<String>,
    /// The host name it opens at; none when it opens at its path.
    pub opens_at: Option<String>,
    /// Why it opens at its path in place of the host name it should have.
    pub host_problem: Option<String>,
    /// The pinned certificate's SHA-256, for an app trusted by its pin.
    pub pin: Option<String>,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub look: Look,
    pub checks: Checks,
}

/// A web app, terminal, desktop or remote app the portal lists for its
/// user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalApp {
    pub name: String,
    pub title: String,
    pub look: Look,
    /// What the server connects to for it, as the Details view shows it: a
    /// web app's address, or a host and port.
    pub place: String,
    /// The host name a web app opens at in the browser; none when it opens
    /// at its path, and for every other kind of app.
    pub host: Option<String>,
    /// When the user last opened it, in Unix seconds.
    pub opened: Option<u64>,
    /// Whether the user pinned it to the top of its section.
    pub pinned: bool,
    /// The days and hours it opens in, while it is closed.
    pub opens: Option<String>,
}

/// Where the portal's proxy connects for a web app: the address the
/// firewall policy lets the user connect to, the host name requests to the app
/// have, and how its certificate is trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenApp {
    pub title: String,
    /// http or https.
    pub scheme: String,
    /// The app's host as the address names it, sent as its Host and, for
    /// https, the name its certificate is checked against.
    pub host: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    /// The path the app's pages start at, ending with a slash.
    pub base: String,
    pub pin: Option<String>,
}

/// An SSH host as the form on the panel's Apps page sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHostForm {
    pub title: String,
    /// The host name or address the server connects to.
    pub host: String,
    /// The port, empty for 22.
    pub port: String,
    /// The VPN users and the groups that may open it, comma-separated.
    pub users: String,
    pub groups: String,
    #[serde(default)]
    pub look: LookForm,
    #[serde(default)]
    pub checks: Checks,
}

/// An SSH host as the panel's Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHostView {
    pub name: String,
    pub title: String,
    /// The host as the form takes it, and the port.
    pub host: String,
    pub port: u16,
    /// The host and port as the page shows them, the port left out when
    /// it is 22.
    pub place: String,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub look: Look,
    pub checks: Checks,
}

/// Where the portal's terminal connects for an SSH host: the address the
/// firewall policy lets the user connect to, and the host key the user accepted
/// for it, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenSsh {
    pub title: String,
    /// The host and port as the panel shows them.
    pub place: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    /// The accepted key, as OpenSSH writes it.
    pub known_key: Option<String>,
}

/// A VNC desktop as the form on the panel's Apps page sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VncDesktopForm {
    pub title: String,
    /// The host name or address of its VNC server.
    pub host: String,
    /// The port, empty for 5900.
    pub port: String,
    /// The VPN users and the groups that may open it, comma-separated.
    pub users: String,
    pub groups: String,
    #[serde(default)]
    pub look: LookForm,
    #[serde(default)]
    pub checks: Checks,
}

/// A VNC desktop as the panel's Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VncDesktopView {
    pub name: String,
    pub title: String,
    /// The host as the form takes it, and the port.
    pub host: String,
    pub port: u16,
    /// The host and port as the page shows them, the port left out when
    /// it is 5900.
    pub place: String,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub look: Look,
    pub checks: Checks,
}

/// Where the portal's relay connects for a VNC desktop: the address the
/// firewall policy lets the user connect to, and the server key the user
/// accepted for it, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVnc {
    pub title: String,
    /// The host and port as the panel shows them.
    pub place: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    /// The accepted key, `rsa` and the RA2 public key in base64.
    pub known_key: Option<String>,
}

/// An app registered for single sign-on, as the form on the panel's Apps page
/// sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcClientForm {
    pub title: String,
    /// The redirect URIs, one per line.
    pub redirect_uris: String,
    /// The post-logout redirect URIs, one per line.
    pub post_logout_redirect_uris: String,
    /// The back-channel logout URI, empty for none.
    pub backchannel_logout_uri: String,
    /// The VPN users and the groups that may sign in, comma-separated.
    pub users: String,
    pub groups: String,
    #[serde(default)]
    pub checks: Checks,
}

/// An RDP desktop as the form on the panel's Apps page sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpDesktopForm {
    pub title: String,
    /// The host name or address of its RDP server.
    pub host: String,
    /// The port, empty for 3389.
    pub port: String,
    /// The VPN users and the groups that may open it, comma-separated.
    pub users: String,
    pub groups: String,
    #[serde(default)]
    pub look: LookForm,
    /// The program to run as a RemoteApp, empty for the whole desktop.
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub checks: Checks,
}

/// An RDP desktop as the panel's Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpDesktopView {
    pub name: String,
    pub title: String,
    /// The host as the form takes it, and the port.
    pub host: String,
    pub port: u16,
    /// The host and port as the page shows them, the port left out when
    /// it is 3389.
    pub place: String,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub look: Look,
    /// The program it runs as a RemoteApp, empty for the whole desktop.
    #[serde(default)]
    pub program: String,
    pub checks: Checks,
}

/// A single sign-on app as the panel's Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcClientView {
    /// Its client ID.
    pub name: String,
    pub title: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub checks: Checks,
}

/// The portal's single sign-on provider as the panel's Apps page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderView {
    /// The issuer, the portal's own origin; none while the portal is off.
    pub issuer: Option<String>,
    /// The signing key; none before the first sign-in makes one.
    pub key: Option<OidcKeyView>,
}

/// The portal's signing key as the panel's Apps page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcKeyView {
    /// The key's ID, its RFC 7638 thumbprint.
    pub id: String,
    /// When it was made, and when a new key replaces it, in Unix seconds.
    pub created: u64,
    pub replaced: u64,
}

/// Where the portal's gateway connects for an RDP desktop: the address the
/// firewall policy lets the user connect to, and the certificate the user
/// accepted for it, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRdp {
    pub title: String,
    /// The host and port as the panel shows them.
    pub place: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    /// The accepted certificate, `sha256` and its SHA-256 in base64.
    pub known_certificate: Option<String>,
    /// The program the portal opens as a RemoteApp; empty for the whole
    /// desktop.
    pub program: String,
}

/// A file share as the form on the panel's Apps page sends it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileShareForm {
    pub title: String,
    /// What it is opened over, `smb` or `sftp`.
    pub over: String,
    /// The host name or address of its server.
    pub host: String,
    /// The port, empty for 445 over SMB and 22 over SFTP.
    pub port: String,
    /// The share's name on the server; empty over SFTP.
    pub share: String,
    /// The folder its users see as the top one; empty for the whole share,
    /// or over SFTP for the account's home folder.
    pub folder: String,
    /// Whether a connection over SMB is encrypted.
    pub encrypt: bool,
    /// Whether its users may change nothing in it.
    pub read_only: bool,
    /// The VPN users and the groups that may open it, comma-separated.
    pub users: String,
    pub groups: String,
    #[serde(default)]
    pub look: LookForm,
    #[serde(default)]
    pub checks: Checks,
}

/// A file share as the panel's Apps page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileShareView {
    pub name: String,
    pub title: String,
    pub over: Over,
    /// The host as the form takes it, and the port.
    pub host: String,
    pub port: u16,
    pub folder: String,
    pub read_only: bool,
    /// What it opens, such as `smb://nas.lan/team`.
    pub place: String,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub look: Look,
    pub checks: Checks,
}

/// Where the portal's file pages connect for a file share: the address the
/// firewall policy lets the user connect to, and what the user may do there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenFiles {
    pub title: String,
    /// What it opens, as the panel shows it.
    pub place: String,
    /// The host as its admin named it, which an SMB server is told.
    pub server: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    pub over: Over,
    pub folder: String,
    pub read_only: bool,
    /// The bytes of the largest file the user may upload; none for no limit.
    pub upload_limit: Option<u64>,
    /// The SSH host key the user accepted for it, as OpenSSH writes it.
    pub known_key: Option<String>,
}

/// What a user did with a file or folder of a file share. A path starts at
/// the share's top folder, with a slash in front.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileAction {
    /// The browser began to download the file.
    Downloaded {
        path: String,
        size: u64,
    },
    /// The browser showed the file in a tab of its own.
    Shown {
        path: String,
        size: u64,
    },
    /// `replaced` when a file of the same name got its content. `temporary` is
    /// the name of the upload's temporary file in the same folder, when that is
    /// still there.
    Uploaded {
        path: String,
        size: u64,
        replaced: bool,
        temporary: Option<String>,
    },
    /// The upload was not finished, and nothing at `path` changed. Its
    /// `temporary` file is still there, with a part of it or all.
    UploadBroken {
        path: String,
        size: u64,
        temporary: String,
    },
    /// The `temporary` file has all of the upload. Its copy into the file at
    /// `path` broke off, which has a part of it.
    UploadCopyBroken {
        path: String,
        size: u64,
        temporary: String,
    },
    FolderMade {
        path: String,
    },
    /// The item at `path` has the name `name` now.
    Renamed {
        path: String,
        name: String,
    },
    /// `folder` when it was one, with everything in it. Not `complete` when
    /// only some of that was deleted.
    Deleted {
        path: String,
        folder: bool,
        complete: bool,
    },
}

/// A VPN user, or the members of a group, as an access advisory names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Principal {
    User(String),
    Group(String),
}

/// A host name, and the addresses the web process resolved it to for the
/// helper, which does no network I/O for web apps; why it found none, when
/// it found none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolved {
    pub host: String,
    pub addresses: Vec<std::net::IpAddr>,
    pub problem: Option<String>,
}

/// Who of the users and groups an app names cannot open it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppAccess {
    /// The app's kind and name, such as `web/wiki`.
    pub app: String,
    /// Why the app's host has no address to judge, when it has none.
    pub unresolved: Option<String>,
    pub advisories: Vec<AccessAdvisory>,
}

/// A user or group a web app names who cannot open it now, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessAdvisory {
    pub who: Principal,
    /// Why the applied firewall policy refuses them.
    pub reason: String,
    /// Whether the firewall draft, once applied, lets them open it.
    pub draft_allows: bool,
    pub fixes: Vec<AccessFix>,
}

/// A change to the firewall draft that lets a user or group open a web app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessFix {
    /// Adds them to the address group `group`, which the allow rule `rule`
    /// lets connect to the app; `widens` names the other rules and groups that
    /// name the address group, which the change widens too.
    JoinGroup {
        group: String,
        rule: u64,
        widens: Vec<String>,
    },
    /// A new allow rule from them to the app's addresses on its TCP port,
    /// first in the list.
    NewRule {
        addresses: Vec<std::net::IpAddr>,
        port: u16,
    },
}

/// Which of the offered fixes an admin chose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixChoice {
    JoinGroup { group: String },
    NewRule,
}

/// The key file the portal offers a VPN user: one from the CA that replaces
/// the VPN users' CA, or a first one after a sign-in through a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyFileOffer {
    /// Nothing: no replacement waits, or the user has no certificate that
    /// signs in from the old CA.
    Nothing,
    /// A key file from the new CA, which this session may take.
    Ready,
    /// A key file from the new CA, once the user signs in with an
    /// authenticator code or a passkey.
    NeedsSecondFactor,
    /// Nothing more: the user has a certificate from the new CA.
    Moved,
    /// A first key file for the VPN, which this session may take: the user
    /// signed in through a provider, certificate sign-in is on, and they
    /// have no certificate that signs in.
    First,
}

/// What a user of an app that needs a compliant device does next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceStep {
    /// Connects the device to the VPN: none of the user's is.
    Connect,
    /// Has a device made compliant, or connects another: none of the user's
    /// connected devices will do, each for one of `reasons`. Their results
    /// are looked up again every `minutes` minutes.
    Refused { reasons: Vec<String>, minutes: u64 },
    /// Finds out which of the user's connected devices the browser runs on,
    /// at the server's address in one of `tunnels`.
    Find { tunnels: Vec<TunnelEnd> },
}

/// The server's own address in the tunnels of some of a user's devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelEnd {
    pub at: std::net::IpAddr,
    /// The compliant devices connected there, by name.
    pub devices: Vec<String>,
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
        /// Whether the sign-in created the user, so the portal shows how
        /// to get onto the VPN first.
        created: bool,
    },
    /// Send the browser to `url` at the identity provider; `binding` goes
    /// in the browser's cookie until it comes back.
    ProviderRedirect {
        url: String,
        binding: String,
    },
    /// The identity providers and LDAP directories whose buttons the
    /// portal's sign-in page shows, and whether it shows the password form.
    SignInProviders {
        providers: Vec<ProviderButton>,
        directories: Vec<DirectoryButton>,
        password_form: bool,
    },
    /// A sign-in through an identity provider was refused; `message` is for
    /// the person.
    ProviderRefused {
        message: String,
    },
    /// The location checks refused a sign-in whose credentials were right.
    LocationRefused,
    /// Password sign-ins from networks and browsers new to the account are
    /// paused. Whether the credentials were right is not told.
    Paused,
    /// The cookie for the browser the session was signed in with, which keeps
    /// it for `lifetime` seconds; none when it keeps the one it has.
    Browser {
        cookie: Option<String>,
        lifetime: u64,
    },
    /// The provider account was linked to the VPN user `user`; `already`
    /// when it was linked before.
    IdentityLinked {
        user: String,
        already: bool,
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
        /// The key file the portal offers the user.
        key_file: KeyFileOffer,
        /// The name of the identity provider the session signed in through;
        /// none for a sign-in here.
        provider: Option<String>,
        /// Whether the page offers a VPN password without the current one:
        /// the session signed in through a provider, and no RADIUS server
        /// checks the VPN passwords.
        vpn_password: bool,
        /// The web apps the user may open, in name order.
        apps: Vec<PortalApp>,
        /// The SSH hosts the user may open a terminal to, in name order.
        ssh_hosts: Vec<PortalApp>,
        /// The VNC desktops the user may open, in name order.
        vnc_desktops: Vec<PortalApp>,
        /// The RDP desktops the user may open, in name order.
        rdp_desktops: Vec<PortalApp>,
        /// The programs the user may open as RemoteApps, in name order.
        remote_apps: Vec<PortalApp>,
        /// The file shares the user may open, in name order.
        file_shares: Vec<PortalApp>,
    },
    /// What the user may open from the portal, each list in name order, and
    /// how the Apps page lays them out.
    Apps {
        user: String,
        csrf: String,
        apps: Vec<PortalApp>,
        ssh_hosts: Vec<PortalApp>,
        vnc_desktops: Vec<PortalApp>,
        rdp_desktops: Vec<PortalApp>,
        remote_apps: Vec<PortalApp>,
        file_shares: Vec<PortalApp>,
        /// The user's view, else the one the page opens in.
        view: View,
        /// The views the page offers, in the order of its switch.
        views: Vec<View>,
    },
    /// A piece of an uploaded app image, base64-encoded, with the image's
    /// Content-Type and its whole size in bytes.
    Image {
        media_type: String,
        size: u64,
        bytes: String,
    },
    /// The AnyConnect profile: its file name, under which clients keep it,
    /// and its XML.
    AnyConnectProfile {
        name: String,
        xml: String,
    },
    /// The host of the web app, SSH host or desktop the session's user
    /// opens, a name the web process resolves before it repeats the request
    /// with the addresses.
    AppHost {
        host: String,
        port: u16,
    },
    /// Where the proxy connects for the web app the session's user opens.
    App {
        app: Box<OpenApp>,
    },
    /// The browser is not signed in to the portal, or the web app `name`
    /// needs a passkey, a one-time code or a compliant device: the portal's
    /// own address for the app asks for what is needed and leads back.
    AppSignIn {
        name: String,
    },
    /// The web app `name` opens somewhere else than where it was requested: at
    /// `host`, or at its path without one. Its pages are under `base` at a
    /// host name.
    AppMoved {
        name: String,
        host: Option<String>,
        base: String,
    },
    /// No web app opens at the host name.
    NoApp,
    /// Where a web app opens, as for `AppMoved`, and the code that signs a
    /// browser in there.
    AppCode {
        host: Option<String>,
        base: String,
        code: String,
    },
    /// What the browser keeps to open the web app, or those that share an
    /// address.
    AppToken {
        token: String,
    },
    /// Where the terminal connects for the SSH host the session's user
    /// opens.
    Ssh {
        ssh: Box<OpenSsh>,
    },
    /// The number the audit log gave a terminal that started.
    Terminal {
        terminal: u64,
    },
    /// Where the relay connects for the VNC desktop the session's user
    /// opens.
    Vnc {
        vnc: Box<OpenVnc>,
    },
    /// The number the audit log gave a viewer that started.
    Viewer {
        viewer: u64,
    },
    /// Where the gateway connects for the RDP desktop the session's user
    /// opens.
    Rdp {
        rdp: Box<OpenRdp>,
    },
    /// Where the file pages connect for the file share the session's user
    /// opens.
    Files {
        files: Box<OpenFiles>,
    },
    /// The number the audit log gave a visit to a file share that started.
    FilesOpened {
        files: u64,
    },
    /// The user may open the web app, SSH host or desktop, but not now, for
    /// `reason`: the firewall policy does not let them connect to its
    /// address, or it is closed at this time.
    Unreachable {
        reason: String,
    },
    /// The app needs a passkey or one-time code used lately, or a compliant
    /// device, which the portal's page for it asks for before the request is
    /// sent again.
    Confirm,
    /// What the portal's page shows before an app that needs a compliant
    /// device opens, while the browser runs on none that is known.
    DevicePage {
        user: String,
        csrf: String,
        /// The app's title.
        title: String,
        step: DeviceStep,
    },
    /// Send the browser to `url`, the page inside the VPN that finds out
    /// which device it runs on.
    DeviceLink {
        url: String,
    },
    /// The browser runs on `device`, which `proof` proves to the portal.
    DeviceFound {
        device: DeviceId,
        proof: String,
    },
    /// What the portal's page that asks for a passkey or one-time code
    /// shows.
    ConfirmPage {
        user: String,
        csrf: String,
        /// The app's title or the account's, and for how many minutes a
        /// passkey or code is good.
        title: String,
        minutes: u16,
        /// Whether the VPN asks for codes, and whether the user has a key.
        codes: bool,
        has_key: bool,
        has_passkey: bool,
        /// Why the portal cannot offer passkeys, as for `Account`.
        passkeys_unavailable: Option<String>,
    },
    /// A key file the portal issued the session's user, shown once, and the
    /// session's form token; `first` for a first key file after a sign-in
    /// through a provider, or else one from the CA that replaces the VPN
    /// users' CA.
    KeyFileIssued {
        issued: Box<IssuedCertificate>,
        csrf: String,
        first: bool,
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
        /// Whether the user may change the password now, without a passkey, a
        /// code or a new sign-in first.
        recent: bool,
        /// The same for adding and removing what signs them in: a first
        /// authenticator key, a passkey or a linked account.
        may_add: bool,
        /// The user's VPN sessions.
        sessions: Vec<VpnSession>,
        /// The VPN session the browser signed in through, if it did.
        this_session: Option<u64>,
        /// The user's portal passkeys, in the order they were added.
        passkeys: Vec<PasskeyView>,
        /// Why the portal cannot offer passkeys, in its words, when it
        /// cannot.
        passkeys_unavailable: Option<String>,
        /// The name of the identity provider the session signed in through,
        /// as for `Home`.
        provider: Option<String>,
        /// The user's linked provider and directory accounts, and the
        /// providers and LDAP directories they may link an account of.
        linked: Vec<crate::identities::LinkedIdentity>,
        link_options: Vec<ProviderButton>,
        link_directories: Vec<DirectoryButton>,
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
    /// Send the browser to `location`: an app's redirect URI with a code or
    /// an error.
    OidcRedirect {
        location: String,
    },
    /// Tell the user `message` on the portal's own page: the app or the
    /// address to return to cannot be trusted with a response.
    OidcProblem {
        message: String,
    },
    /// Sign the user in at the portal first, then send the request again.
    OidcSignIn,
    /// A JSON response with its HTTP status, and the WWW-Authenticate
    /// challenge that goes with a refused bearer token.
    OidcJson {
        http_status: u16,
        body: String,
        challenge: Option<String>,
    },
    /// The provider's discovery document and JWK Set, as JSON.
    OidcPublic {
        discovery: String,
        jwks: String,
    },
    /// Ask the user whether to sign out of the portal, for the app named
    /// `app` when the request named one; `csrf` goes back with a yes.
    OidcConfirmLogout {
        app: Option<String>,
        csrf: String,
    },
    /// The portal session ended, or there was none, and there is no
    /// registered address to send the browser back to.
    OidcSignedOut,
    /// Logout tokens to post to apps' back-channel logout addresses.
    OidcLogouts {
        notices: Vec<LogoutNotice>,
    },
    /// Refused: a wrong password or code, an unknown or locked user, a
    /// session that ended. The page says no more than that.
    Denied,
    /// The portal session of an open terminal or desktop ended, idle for too
    /// long or past its lifetime.
    Expired,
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
/// the location socket, which root alone opens and which takes nothing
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
    /// How the user signed in, as an ocserv with ocpanel's patch gives it in
    /// AUTH_METHOD; none from other ones.
    #[serde(default)]
    pub method: Option<String>,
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
            method: text("AUTH_METHOD"),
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
    /// Refused by the attack protection, for `why`.
    Locked { why: String },
    /// Let in without a check, which could not run.
    Unchecked { problem: String },
}

/// A VPN sign-in's device, which ocserv's session script sends the helper to
/// check on the device socket. Root alone opens that socket, and it takes
/// nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSignIn {
    pub user: String,
    /// The group the session signed in to.
    pub group: Option<String>,
    /// The address the client connects from.
    pub from: Option<String>,
    /// The session's ID as occtl lists it.
    pub session: Option<u64>,
    /// What the client presented of its device.
    pub presented: Presented,
}

impl DeviceSignIn {
    /// The sign-in ocserv's session script reports, from the variables
    /// ocserv sets for it: USERNAME, GROUPNAME, IP_REAL, ID and DEVICE_CERT,
    /// which only an ocserv with ocpanel's patch sets.
    #[cfg(any(unix, test))]
    pub fn from_script(get: impl Fn(&str) -> Option<String>) -> Result<DeviceSignIn, String> {
        let text = |name: &str| get(name).filter(|value| !value.is_empty());
        Ok(DeviceSignIn {
            user: text("USERNAME").ok_or_else(|| "USERNAME is not set".to_owned())?,
            group: text("GROUPNAME"),
            from: text("IP_REAL"),
            session: match text("ID") {
                Some(id) => Some(
                    id.parse()
                        .map_err(|error| format!("ID is not a whole number: '{id}': {error}"))?,
                ),
                None => None,
            },
            presented: Presented::from_script(get("DEVICE_CERT").as_deref()),
        })
    }
}

/// Whether the device check lets a VPN sign-in in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceVerdict {
    /// Its device is compliant, or none of the user's groups needs one.
    Allow,
    /// Refused, and why. The refusal is on the Live events page and in the
    /// alerts already.
    Refuse { reason: String },
    /// The check could not run, and why. The session script then refuses the
    /// sign-in of a user with a group that needs a compliant device.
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
    /// Adds a user; `groups` is the comma-separated list typed in the form,
    /// and `email`, when not empty, becomes their email. When the VPN asks
    /// for codes, the user also gets an authenticator key.
    Add {
        name: String,
        groups: String,
        password: Option<String>,
        email: String,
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

/// A change the VPN users page makes to several users at once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum BulkChange {
    Lock,
    Unlock,
    Remove,
    ResetUsage,
    /// Sets each user's groups to `groups`, the comma-separated list typed
    /// in the form.
    SetGroups {
        groups: String,
    },
}

impl BulkChange {
    /// The same change to the user `name`.
    pub fn for_user(&self, name: &str) -> UserChange {
        let name = name.to_owned();
        match self {
            BulkChange::Lock => UserChange::Lock { name },
            BulkChange::Unlock => UserChange::Unlock { name },
            BulkChange::Remove => UserChange::Remove { name },
            BulkChange::ResetUsage => UserChange::ResetUsage { name },
            BulkChange::SetGroups { groups } => UserChange::SetGroups {
                name,
                groups: groups.clone(),
            },
        }
    }

    /// What the audit log calls the change.
    pub fn action(&self) -> &'static str {
        self.for_user("").action()
    }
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

/// What a certificate the Keys and certificates page lists is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    /// The VPN server's, which ocserv.conf's server-cert names.
    VpnServer,
    /// The image's certificate for a new VPN server key, waiting to take the
    /// server certificate's place.
    VpnServerNext,
    /// The image's CA, which issues the VPN server's and the panel's.
    ImageCa,
    /// The CA that replaces the image's, waiting to be offered beside it
    /// until the image's is retired.
    ImageCaNext,
    /// The admin panel's.
    Panel,
    /// The user portal's, when it has its own.
    Portal,
    /// Those of the host names web apps open at.
    WebApps,
    /// The CA that issues VPN users' certificates.
    ClientCa,
    /// The CA that replaces it, trusted beside it until it is retired.
    ClientCaNext,
    /// The CA that issues the certificates the device check knows devices
    /// by.
    DeviceCa,
    /// The failover cluster's CA.
    FailoverCa,
    /// This server's certificate in its failover cluster.
    FailoverMember,
}

impl Slot {
    /// What uses it, in words.
    pub fn label(self) -> &'static str {
        match self {
            Slot::VpnServer => "VPN server",
            Slot::VpnServerNext => "VPN server's new key",
            Slot::ImageCa => "Certificate authority",
            Slot::ImageCaNext => "New certificate authority",
            Slot::Panel => "Admin panel",
            Slot::Portal => "User portal",
            Slot::WebApps => "Web apps",
            Slot::ClientCa => "VPN users' CA",
            Slot::ClientCaNext => "VPN users' new CA",
            Slot::DeviceCa => "Devices' CA",
            Slot::FailoverCa => "Failover CA",
            Slot::FailoverMember => "Failover certificate",
        }
    }
}

/// A certificate the server or the panel uses, as the Keys and certificates
/// page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateEntry {
    pub slot: Slot,
    pub path: String,
    pub facts: Option<Facts>,
    /// Why its facts could not be read.
    pub problem: Option<String>,
    /// Whether the admin brought it, through a setting, ocserv.conf or a
    /// file put in place by hand, so that only they can replace it.
    pub brought: bool,
    /// The file clients install it from, for a CA they trust the server by.
    pub download: Option<crate::kit::CaFile>,
}

/// The key exchange of the TLS connections the server and the panel take,
/// as the Keys and certificates page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyExchange {
    /// The groups ocpanel's own TLS offers, preferred first: the panel's,
    /// the user portal's and the failover port's.
    pub panel: Vec<Graded>,
    /// The groups ocserv's TLS priorities enable, preferred first, as this
    /// host's GnuTLS lists them; or why they could not be listed.
    pub server: Result<Vec<Graded>, String>,
    /// The groups the connected VPN sessions' TLS uses, each with how many
    /// sessions use it, the most used first; or why the sessions could not
    /// be listed.
    pub sessions: Result<Vec<(Graded, u64)>, String>,
}

/// While a replacement of the VPN users' CA waits, the VPN users with a
/// certificate that signs in, by name: those with one the new CA issued,
/// and the others, whose certificates stop signing in once the old CA
/// retires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaMove {
    pub moved: Vec<String>,
    pub left: Vec<String>,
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
    /// Its public key, graded; or why its certificate cannot be read.
    pub key: Result<Graded, String>,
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
    /// The URL a client opens and every pin of the server's key it accepts
    /// now, for the instructions that come with the certificate.
    pub url: String,
    pub pins: Vec<String>,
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

/// A new metrics token or client secret on its way to the page that shows
/// it once. Its `Debug` leaves the value out.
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

/// The REST API tokens a page lists, none with the token itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTokensView {
    /// The session admin's own tokens, oldest first.
    pub personal: Vec<ApiTokenView>,
    /// The service tokens, for an owner; none for another admin.
    pub service: Option<Vec<ApiTokenView>>,
}

/// A REST API token as the pages list it, without the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTokenView {
    pub id: u64,
    pub name: String,
    /// A service token's role; none for a personal token, which acts with
    /// its admin's.
    pub role: Option<Role>,
    /// The admin who made it, and when, in Unix seconds.
    pub by: String,
    pub created: u64,
    /// When it stops working, in Unix seconds; none while it lasts until
    /// removed.
    pub expires: Option<u64>,
    /// When a client last presented it since the helper started.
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
    /// When the backup was made, in Unix seconds, in which container, and
    /// by which versions of the image and of ocpanel.
    pub made: u64,
    pub instance: String,
    pub image: String,
    pub ocpanel: Option<String>,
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
    /// Whether it contains ocserv's files from outside CONFIG_DIR, as a plain
    /// host's backup does.
    pub ocserv_files: bool,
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
    /// A webhook; an empty bearer token or signing secret is none.
    Webhook {
        url: String,
        token: String,
        signing: String,
    },
    /// The URL of a Microsoft Teams Workflows webhook.
    Teams {
        url: String,
    },
    /// A Gotify server and application token; an empty priority is the
    /// application's default.
    Gotify {
        server: String,
        token: String,
        priority: String,
    },
    /// A Pushover user or group key, application token and priority.
    Pushover {
        user: String,
        token: String,
        priority: String,
    },
    /// A Matrix homeserver, room ID or alias, and access token.
    Matrix {
        server: String,
        room: String,
        token: String,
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
            ChannelEntry::Webhook {
                url,
                token,
                signing,
            } => {
                url.zeroize();
                token.zeroize();
                signing.zeroize();
            }
            ChannelEntry::Teams { url } => url.zeroize(),
            ChannelEntry::Gotify { token, .. } | ChannelEntry::Matrix { token, .. } => {
                token.zeroize();
            }
            ChannelEntry::Pushover { user, token, .. } => {
                user.zeroize();
                token.zeroize();
            }
            ChannelEntry::Email { .. } => {}
        }
    }
}

/// The live events and audit actions ticked in a channel's dialog.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsEntry {
    pub live: Vec<Live>,
    pub actions: Vec<String>,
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
    /// The provider accounts linked to the admin.
    pub identities: Vec<crate::identities::LinkedIdentity>,
    /// The ID of the provider whose groups set the admin's role, while they
    /// do.
    pub role_from: Option<String>,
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

/// Which Cloudflare Access application a request came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessPlace {
    Panel,
    Portal,
}

/// The reply to a check of a request to a place behind Cloudflare Access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessVerdict {
    /// The request has no token and came from the LAN, not through a tunnel
    /// connector. It takes the normal sign-in.
    Open,
    /// The token is valid and its user ID is linked to the account `name`:
    /// an admin's on the panel, a VPN user's on the portal.
    Linked { name: String },
    /// The token is valid, but its user ID `sub` is linked to no account.
    /// `email` is the email address the token names.
    Unlinked { sub: String, email: Option<String> },
    /// The token is a valid service token, which names no user, and the
    /// request lets one pass.
    Service,
    /// The request is refused. It needs a valid token and has none, or its
    /// token fails a check, or names no user where one is needed.
    Refused { reason: String },
}

/// Why a sign-in through an identity provider starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderPurpose {
    /// To sign in.
    SignIn,
    /// To link a provider account to the account of `session`: an admin's
    /// on the panel, a VPN user's on the portal.
    Link { session: String, csrf: String },
    /// To link a provider account to the account a link invitation names.
    Invitation { token: String },
}

/// An identity provider's button on the sign-in page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderButton {
    pub id: String,
    pub name: String,
    /// The kind of provider, whose mark the button shows.
    pub preset: crate::identities::Preset,
}

/// An LDAP directory's button on a sign-in page, which opens its form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryButton {
    pub id: String,
    pub name: String,
}

/// An identity provider as the Identity providers page shows it, its
/// secrets as their last characters only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderView {
    pub id: String,
    pub name: String,
    pub preset: crate::identities::Preset,
    pub issuer: String,
    pub client_id: String,
    /// The client secret's last characters; empty for a public client.
    pub secret_hint: String,
    pub scopes: Vec<String>,
    pub applies: crate::identities::Applies,
    pub groups: GroupSourceView,
    pub allowed_domains: Vec<String>,
    /// The PEM certificate of the private CA the provider uses, which is
    /// public.
    pub ca_certificate: Option<String>,
    pub mappings: Vec<crate::identities::Mapping>,
    pub email_from: crate::identities::EmailFrom,
}

/// Where an identity provider's groups come from, as the Identity providers
/// page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GroupSourceView {
    Claim {
        name: String,
    },
    MicrosoftGraph,
    /// The service account's email and the Workspace user it acts as.
    GoogleAdmin {
        service_account: String,
        admin: String,
    },
    None,
}

/// An LDAP directory as the Identity providers page shows it, its service
/// account's password as its last characters only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub starttls: bool,
    /// The PEM certificate of the private CA the directory uses, which is
    /// public.
    pub ca_certificate: Option<String>,
    pub bind: BindView,
    pub groups: crate::ldapdirs::Groups,
    pub stable_id: String,
    pub email_attribute: String,
    pub email_from: crate::identities::EmailFrom,
    pub applies: crate::identities::Applies,
    pub mappings: Vec<crate::identities::Mapping>,
}

/// How an LDAP directory checks a password, as the Identity providers page
/// shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BindView {
    Search {
        service_dn: String,
        /// The service account password's last characters.
        password_hint: String,
        base: String,
        attribute: String,
    },
    Pattern {
        pattern: String,
    },
}

/// What an LDAP directory said about a person in an owner's test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryFound {
    pub dn: String,
    pub stable_id: String,
    pub email: Option<String>,
    /// Each group's DN and name.
    pub groups: Vec<(String, String)>,
    /// The admin role the groups map to.
    pub role: Option<Role>,
    /// The VPN groups the groups map to.
    pub vpn_groups: Vec<String>,
    /// Whether the person's password was checked as well.
    pub password_checked: bool,
}

/// The helper's response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Pong {
        version: String,
    },
    /// The launch message as it is now, for the web process to serve with.
    #[cfg(unix)]
    Launch {
        launch: Box<crate::launch::Launch>,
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
    /// Send the browser to `url` at the identity provider; `binding` goes in
    /// the browser's cookie until it comes back.
    ProviderRedirect {
        url: String,
        binding: String,
    },
    /// The identity providers and LDAP directories whose buttons the
    /// sign-in page shows, and who may still use the password form.
    SignInProviders {
        providers: Vec<ProviderButton>,
        directories: Vec<DirectoryButton>,
        password_form: crate::identities::PasswordForm,
    },
    /// A sign-in through an identity provider was refused; `message` is for
    /// the person.
    ProviderRefused {
        message: String,
    },
    /// The reply to [`Request::AccessCheck`].
    AccessVerdict {
        verdict: AccessVerdict,
    },
    /// The provider account was linked to the admin `admin`; `already` when
    /// it was linked before.
    IdentityLinked {
        admin: String,
        already: bool,
    },
    /// The identity providers for the Identity providers page, with the
    /// address providers send people back to on the panel, and on the
    /// portal while it is on.
    IdentityProviders {
        providers: Vec<ProviderView>,
        directories: Vec<DirectoryView>,
        password_form: crate::identities::PasswordForm,
        portal_password_form: crate::identities::PortalPasswordForm,
        redirect_uri: String,
        portal_redirect_uri: Option<String>,
    },
    /// The provider's discovery document and keys were read now: its issuer
    /// and how many signing keys it publishes.
    ProviderChecked {
        issuer: String,
        keys: usize,
    },
    /// What an LDAP directory said about a person just now.
    DirectoryChecked {
        found: Box<DirectoryFound>,
    },
    /// A one-time link invitation and the Unix time it stops working.
    LinkInvitation {
        url: String,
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
    /// Password sign-ins from networks and browsers new to the account are
    /// paused. Whether the password was right is not told.
    Paused,
    /// The cookie for the browser the session was signed in with, which keeps
    /// it for `lifetime` seconds; none when it keeps the one it has.
    Browser {
        cookie: Option<String>,
        lifetime: u64,
    },
    AttackProtection {
        view: Box<AttackView>,
    },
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
        /// The admin's notifications they have neither seen nor archived,
        /// and the number of their newest; 0 when they have none.
        unread: usize,
        newest: u64,
    },
    Done,
    /// An app was saved; `secret` is its new client secret when it got one,
    /// which nothing shows again.
    OidcSaved {
        secret: Option<ShownToken>,
    },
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
    Attention {
        /// The problems, the most pressing first, each an owner's only
        /// when the admin is an owner.
        concerns: Vec<crate::attention::Concern>,
        /// Saved settings that wait for ocserv's restart or the next
        /// container start, and whether ocserv restarts from the panel, on
        /// a plain host.
        waiting: usize,
        restart: bool,
    },
    Notifications {
        /// Newest first.
        notifications: Vec<crate::notifications::Listed>,
        unread: usize,
    },
    Sessions {
        sessions: Vec<VpnSession>,
        /// The countries of the addresses the sessions come from, or why
        /// there is no country database to find them in.
        places: Result<Located, String>,
    },
    VpnUsers {
        users: Vec<VpnUser>,
        /// The users no enabled allow rule of the applied firewall policy
        /// takes traffic from.
        uncovered: Vec<String>,
        /// Whether the VPN asks every user for a code after the password,
        /// so that a user without an authenticator key cannot sign in.
        codes: bool,
        /// Whether a RADIUS server checks the VPN users' passwords, so the
        /// passwords and keys the password file stores are not used.
        radius: bool,
        /// The VPN users' sign-ins the location checks refused in the events
        /// kept, newest first, and the countries of their addresses.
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
        /// Each user's linked provider accounts, by name; a user with none
        /// is left out.
        identities: BTreeMap<String, Vec<crate::identities::LinkedIdentity>>,
        /// The ID of the provider whose groups set each user's VPN groups,
        /// by name.
        groups_from: BTreeMap<String, String>,
        /// Every identity provider, by ID with its name, to name linked
        /// accounts.
        providers: Vec<ProviderButton>,
        /// Every LDAP directory, by ID with its name, to name linked
        /// accounts.
        directories: Vec<DirectoryButton>,
        /// Whether a provider or a directory, or Cloudflare Access in front
        /// of the portal, signs VPN users in to the portal, so the page
        /// offers link invitations.
        invitations: bool,
        /// The SCIM directory that provides or provided each user, by name;
        /// a user no directory provided is left out.
        scim_sources: BTreeMap<String, crate::scimdirs::Source>,
    },
    /// The users a change to several of them changed, and those it refused
    /// with why.
    UsersChanged {
        changed: Vec<String>,
        refused: Vec<(String, String)>,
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
        crowdsec: Box<crate::crowdsec::View>,
    },
    /// The CrowdSec bans in force that block `address`, the longest first.
    CrowdsecBans {
        address: String,
        bans: Vec<crate::crowdsec::BanView>,
    },
    Events {
        events: Vec<Logged>,
        /// When there are older ones, the number they come before.
        older: Option<u64>,
        /// The number of the newest of all live events; 0 before the first.
        newest: u64,
        /// The helper's retention for events, in hours.
        hours: u64,
        /// The countries of the addresses the events name, or why there is
        /// no country database to find them in.
        places: Result<Located, String>,
        /// The signatures owners muted, whose alerts Live events hides
        /// unless an admin shows them.
        muted: BTreeSet<u64>,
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
        older: Option<u64>,
        /// The count and the menus, when requested.
        survey: Option<crate::audit::Survey>,
        /// Why the filter's pattern could not be read, which leaves the page
        /// empty.
        #[serde(default)]
        refused: Option<String>,
    },
    Admins {
        admins: Vec<AdminSummary>,
        /// Whether the location checks are on, so vacations count.
        locations_on: bool,
    },
    Certificates {
        certificates: Vec<CertificateEntry>,
        exchange: KeyExchange,
        /// The key a new CA of VPN users' certificates is made on, graded.
        new_ca_key: Graded,
        /// While a replacement of that CA waits, who has a certificate from
        /// it yet.
        ca_move: Option<CaMove>,
        /// The failover CA, on a server in a cluster.
        failover_ca: Option<FailoverCaView>,
        /// The key a new VPN server key is made on, graded, while the
        /// image's server certificate is its own and no new key waits.
        new_server_key: Option<Graded>,
        /// The kinds of key an owner may make a CA replacing the image's on,
        /// the classical one first, while the image has its CA's key and
        /// no replacement waits; none otherwise.
        new_image_ca_kinds: Vec<KeyType>,
        /// While a CA waits to replace the image's, the VPN users no kit or
        /// portal page has given it yet.
        image_ca_left: Vec<String>,
        /// The key a new panel key is made on, graded, while the image made
        /// the panel's certificate and has its CA's key.
        new_panel_key: Option<Graded>,
    },
    /// The VPN users emailed a link to their new key file, those whose email
    /// could not be sent, and those left out for having no email address.
    KeyFileLinks {
        sent: Vec<String>,
        failed: Vec<String>,
        without_address: Vec<String>,
    },
    /// The VPN users' client certificates, newest first, the days a new one
    /// is valid, and on a plain host the lines ocserv.conf needs to sign
    /// users in with them; none in the image, whose entrypoint writes them.
    ClientCertificates {
        certificates: Vec<ClientCertificate>,
        days: u64,
        ocserv_lines: Vec<String>,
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
        /// Whether ocserv runs on a plain host, where an owner restarts it
        /// to finish a change that waits for its restart.
        restart: bool,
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
        /// The groups no enabled allow rule of the applied firewall policy
        /// takes traffic from.
        uncovered: Vec<String>,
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
        /// For a user, what a session gets in each group they can sign in
        /// with, or in no group when they have none; empty for a group.
        sessions: Vec<crate::session_lists::GroupSession>,
        /// Whether the server's routes follow every session's own, as
        /// append-routes = true in the server's configuration makes them.
        append_routes: bool,
    },
    /// A user's or group's allowance and last day.
    Limit {
        view: Box<LimitView>,
    },
    /// The Sites page's contents.
    SiteRules {
        view: Box<SitesView>,
    },
    /// One IPsec tunnel, and what the other gateway needs to know of this
    /// server.
    Tunnel {
        view: Box<TunnelView>,
        here: TunnelsHere,
    },
    /// An IPsec tunnel was added or changed: its ID, and the pre-shared key
    /// ocpanel made for each of the gateway's addresses, in their order.
    TunnelKept {
        id: u32,
        keys: Vec<Option<crate::alerts::Secret>>,
    },
    /// The Firewall page's contents.
    Firewall {
        view: Box<FirewallView>,
    },
    /// Page `page` of `pages` of the `total` addresses that count for a
    /// domain name, each with how DNS gave it.
    DomainAddresses {
        domain: Domain,
        total: usize,
        page: usize,
        pages: usize,
        addresses: Vec<(std::net::IpAddr, Given)>,
    },
    /// The Firewall page's Devices tab: the VPN sessions and the neighbor
    /// table, with why either could not be read.
    NetworkDevices {
        clients: Vec<VpnSession>,
        neighbors: Vec<Neighbor>,
        problems: Vec<String>,
        /// The last scan since the helper started, if one ran.
        scan: Option<ScanProgress>,
        scan_settings: ScanSettings,
    },
    /// What a search found, best first, and what could not be searched and
    /// why.
    Search {
        hits: Vec<crate::search::Hit>,
        problems: Vec<String>,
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
    /// The REST API tokens the session's admin sees.
    ApiTokens {
        view: ApiTokensView,
    },
    /// A REST API token was made. It is shown only now: the helper keeps
    /// its digest.
    ApiTokenAdded {
        id: u64,
        name: String,
        token: ShownToken,
    },
    /// The response to a REST API request: the HTTP status code, the JSON
    /// body, none for an empty one, whether the body is a problem detail
    /// (RFC 9457), and the headers it goes out with, such as the bearer
    /// challenge a refused token gets (RFC 6750).
    Api {
        code: u16,
        body: Option<serde_json::Value>,
        problem: bool,
        headers: Vec<(String, String)>,
    },
    /// An upload began receiving an app image under `id`.
    AppImageBegun {
        id: String,
    },
    /// An uploaded app image was kept under the name `file`.
    AppImage {
        file: String,
    },
    /// A piece of an uploaded app image, base64-encoded, with the image's
    /// Content-Type and its whole size in bytes.
    Image {
        media_type: String,
        size: u64,
        bytes: String,
    },
    /// The web apps, in name order, with the VPN users and groups an app can
    /// name, and whether the user portal is on to open them.
    WebApps {
        apps: Vec<WebAppView>,
        /// The SSH hosts the portal opens terminals to.
        ssh_hosts: Vec<SshHostView>,
        /// The VNC desktops the portal opens.
        vnc_desktops: Vec<VncDesktopView>,
        /// The RDP desktops the portal opens.
        rdp_desktops: Vec<RdpDesktopView>,
        /// The file shares the portal opens.
        file_shares: Vec<FileShareView>,
        /// The apps that sign users in through the portal, and the portal
        /// as their provider.
        sso_apps: Vec<OidcClientView>,
        sso: OidcProviderView,
        users: Vec<String>,
        groups: Vec<String>,
        portal: bool,
        /// The view the session's admin chose for the page, else Details.
        view: View,
        /// The date on the server's clock, written YYYY-MM-DD.
        today: String,
        /// PORTAL_APPS_DOMAIN: the domain apps without a host name of their
        /// own open under, when set.
        apps_domain: Option<String>,
        /// The names apps open at that no certificate covers, as in a
        /// certificate: `*.example.com` for all under a domain.
        uncertified: Vec<String>,
        /// Why a certificate for the apps' host names is missing.
        certificate_problem: Option<String>,
        /// What has to be set up before an app can need a compliant device;
        /// none when it is.
        device_missing: Option<String>,
    },
    /// Who of the users and groups each app the portal opens names cannot
    /// open it now, and the changes of the firewall draft not yet applied.
    WebAppsAccess {
        apps: Vec<AppAccess>,
        changes: Vec<String>,
    },
    /// What the Settings page's Intrusion detection tab shows.
    Intrusions {
        view: IntrusionsView,
    },
    /// What the Settings page's Dynamic DNS tab shows.
    DynamicDns {
        view: DynamicDnsView,
    },
    /// What the Speed card on the Settings page's Connections tab shows.
    Speed {
        view: SpeedView,
    },
    /// What the Settings page's Device check tab shows.
    DeviceCheck {
        view: Box<DeviceCheckView>,
    },
    /// Whether a group's members need a compliant device for the VPN.
    DeviceNeed {
        view: DeviceNeedView,
    },
    /// Whether a SCIM token names a directory.
    ScimTokenValid {
        valid: bool,
    },
    /// A SCIM reply: the HTTP status code and the JSON body, empty for
    /// none.
    Scim {
        code: u16,
        body: String,
    },
    /// What the Identity providers page's Directories section shows.
    ScimDirectories {
        view: ScimDirectoriesView,
    },
    /// What the Log streaming page shows.
    LogStreaming {
        view: LogStreamingView,
    },
    /// What the Servers page shows.
    Servers {
        view: ServersView,
    },
    /// What reading a part of another server came to.
    ServerPart {
        result: Result<crate::serverapi::Found, crate::serverapi::Failure>,
    },
    /// What a change on another server came to: done, with what the client of
    /// a VPN user added there needs, or refused.
    ServerChanged {
        result: Result<Option<crate::serverapi::Entrance>, crate::serverapi::Failure>,
    },
    /// A SCIM directory's new token, after the directory was added or given
    /// a new one. It is shown only now: the helper keeps its digest.
    ScimTokenShown {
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
    /// This server's member name, and the address the other members connect
    /// to, empty until one is known.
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
    /// Unix time since which this replica has had every change its
    /// primary made.
    pub in_step_since: Option<u64>,
    /// Unix time since which this replica's primary has run another panel
    /// version, which cannot hand its role over; none while it runs this
    /// server's.
    pub primary_other_version: Option<u64>,
    pub members: Vec<MemberView>,
    /// The join tokens that still work, oldest first.
    pub tokens: Vec<TokenView>,
    /// The folders of copies this server kept aside when it rejoined, newest
    /// first.
    pub kept: Vec<String>,
    /// The replacement of the failover CA under way.
    pub rotation: Option<RotationView>,
}

/// The failover CA as the Keys and certificates page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailoverCaView {
    /// Whether this server is the primary, where an owner replaces it.
    pub primary: bool,
    /// The key a new failover CA is made on, graded.
    pub key: Graded,
    /// While it is replaced, where that stands, in a sentence.
    pub replacing: Option<String>,
}

/// A replacement of the failover CA under way, as the Failover page shows
/// it: the owner who started it and when, where it stands in a sentence,
/// and on the primary where each member stands, by name, in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationView {
    pub by: String,
    pub started: u64,
    pub summary: String,
    pub members: Vec<(String, String)>,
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
    /// Why the last exchange with it failed, when it did, or why syncing
    /// with it waits on another version.
    pub problem: Option<String>,
    /// The number of its saved VPN sessions that are copied here, or why
    /// they are not; none for this server, a witness, and while no session
    /// is saved.
    pub sessions: Option<Result<usize, String>>,
    /// Whether it is this server.
    pub this: bool,
}

/// Suricata's intrusion detection as the Settings page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntrusionsView {
    /// Suricata as the helper finds it; none while intrusion detection is
    /// off.
    pub suricata: Option<SuricataView>,
    /// On a plain host without Suricata, the command that installs it.
    pub install: Option<String>,
    /// What the last check of ET Open found; none before the first.
    pub rules: Option<crate::ids::RulesState>,
    /// The muted signatures, lowest signature ID first.
    pub muted: Vec<MutedView>,
}

/// Suricata as the helper finds it while intrusion detection is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuricataView {
    /// What it does now, or why that cannot be told.
    pub found: Result<crate::ids::Found, String>,
    /// Why it cannot start; none when nothing keeps it from starting.
    pub why: Option<String>,
    /// What of IDS_ACTIONS this server cannot do; none when it can do all.
    pub unmet: Option<crate::ids::Unmet>,
}

/// The Settings page's Dynamic DNS tab: the last check of the server's
/// public addresses, the updater's records and the VPN's name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicDnsView {
    /// Why this server makes no checks now, as a replica; none when it
    /// does.
    pub idle: Option<String>,
    /// When the last check ran, in Unix seconds, and what it found; none
    /// before the first.
    pub last: Option<(u64, crate::ddns::Outcome)>,
}

/// The Speed card on the Settings page's Connections tab: what this server
/// uses to move the VPN's traffic faster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpeedView {
    /// Whether a session that begins now passes its packets in bursts, as
    /// far as the settings go.
    pub bursts: bool,
    /// Whether ocserv prefers ChaCha20 to AES.
    pub chacha20_first: bool,
    /// What the kernel shows, or why that could not be read.
    pub found: Result<crate::speed::Found, String>,
}

/// The Settings page's Device check tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCheckView {
    /// Why no device can be looked up at Microsoft; none when the
    /// connection is set.
    pub unset: Option<String>,
    /// When the last check ran, in Unix seconds, and how many devices it
    /// looked up or why it failed; none before the first.
    pub last: Option<(u64, Result<usize, String>)>,
    /// The minutes between checks of the running sessions' devices.
    pub minutes: u64,
    /// The CA whose certificates name the devices; none when none is set.
    pub ca: Option<DeviceCa>,
    /// Whether ocserv passed no device certificate on for a running session,
    /// as one without ocpanel's patch.
    pub unsupported: bool,
    /// The groups whose members need a compliant device for the VPN.
    pub groups: Vec<String>,
    /// The apps in the user portal that need one, each by its kind and name,
    /// as in "the web app wiki", and its title.
    pub apps: Vec<(String, String)>,
    /// One page of the devices with a result from the last 24 hours: those
    /// that are not compliant first, then by name.
    pub devices: Vec<SeenDevice>,
    /// The page's number, from 0, and how many pages there are.
    pub page: usize,
    pub pages: usize,
    /// How many devices there are, and how many of them are not compliant.
    pub total: usize,
    pub not_compliant: usize,
}

/// The CA whose certificates name the devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCa {
    /// The file ocserv reads.
    pub file: String,
    /// Whether it is the file the Device check tab writes.
    pub own: bool,
    /// Whether ocserv's configuration names it. A configuration file of the
    /// admin's own needs the line added by hand.
    pub named: bool,
    /// The certificates in it, or why it cannot be read.
    pub certificates: Result<Vec<Facts>, String>,
}

/// A device the device check has a result for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenDevice {
    /// Its ID in Entra ID.
    pub id: DeviceId,
    pub found: Found,
    /// Whether it is compliant now.
    pub compliant: bool,
    /// The VPN user who last connected with it.
    pub user: Option<String>,
    /// Whether a VPN session with it is running.
    pub connected: bool,
}

/// Whether a group's members need a compliant device for the VPN, as the
/// group's settings page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceNeedView {
    pub needed: bool,
    /// What has to be set up before a group can need one; none when it is.
    pub missing: Option<String>,
}

/// The Identity providers page's Directories section: where directories
/// send users and groups, each directory with what it pushed, and the
/// pushed users that wait for an owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimDirectoriesView {
    /// The SCIM base URL on the user portal; none while the portal is off.
    pub base_url: Option<String>,
    pub directories: Vec<ScimDirectoryView>,
    pub waiting: Vec<ScimWaitingView>,
    pub refused: Vec<ScimRefusedView>,
    /// The VPN groups there are, for the mappings.
    pub vpn_groups: Vec<String>,
    /// The identity providers that read groups through Google's Admin SDK
    /// and are not pulled yet, by ID with their names.
    pub google_providers: Vec<(String, String)>,
    /// The minutes between pulls, or why the setting cannot be used.
    pub pull_minutes: Result<u64, String>,
}

/// A takeover an owner refused, as the Identity providers page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimRefusedView {
    pub directory_id: u64,
    pub directory: String,
    pub user: String,
    /// The owner who refused it, and when, in Unix seconds.
    pub by: String,
    pub at: u64,
}

/// A SCIM directory as the Identity providers page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimDirectoryView {
    pub id: u64,
    pub name: String,
    /// The owner who added it, and when, in Unix seconds.
    pub by: String,
    pub created: u64,
    pub clash: crate::scimdirs::Clash,
    pub mappings: Vec<crate::scimdirs::Mapping>,
    pub users: Vec<ScimUserView>,
    /// The groups it pushed, by displayName, with how many users each
    /// lists.
    pub groups: Vec<(String, usize)>,
    /// What the panel pulls, for a directory it pulls from Google
    /// Workspace; none for one that pushes over SCIM.
    pub pull: Option<PullView>,
}

/// A Google Workspace pull as the Identity providers page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullView {
    /// The identity provider's name, or its ID once it is gone.
    pub provider: String,
    /// The Google groups its mappings give VPN groups.
    pub groups: Vec<String>,
    /// The last pull since the helper started.
    pub last: Option<PullPass>,
}

/// A Google Workspace pull's pass: when, in Unix seconds, how many people
/// it found or why it failed, and why it could not tell who is suspended,
/// when it could not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullPass {
    pub at: u64,
    pub outcome: Result<usize, String>,
    pub unchecked: Option<String>,
}

/// What the Log streaming page shows: the destinations, why this server
/// sends nothing itself when it does not, and why events could not be
/// queued when the last try failed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStreamingView {
    pub destinations: Vec<LogDestinationView>,
    pub elsewhere: Option<String>,
    pub failure: Option<String>,
}

/// A log streaming destination as the page shows it, without its token or
/// client key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogDestinationView {
    pub id: u32,
    pub summary: String,
    pub target: crate::siemdests::Target,
    pub kinds: BTreeSet<crate::siem::Kind>,
    /// The end of its token, when it has one.
    pub token: Option<String>,
    pub ca: Option<String>,
    /// The client certificate it presents; its key stays with the helper.
    pub certificate: Option<String>,
    pub by: String,
    pub added: u64,
    /// Whether its events travel unencrypted.
    pub plain: bool,
    pub stopped: Option<crate::siemdests::Stopped>,
    /// The bytes waiting in its queue, or why they cannot be counted.
    pub waiting: Result<u64, String>,
    /// When the last send failed and why, until a send delivers.
    pub failed: Option<(u64, String)>,
    /// When a send last delivered, since the helper started.
    pub delivered: Option<u64>,
}

/// What the Servers page shows: this server, the others the admin may use,
/// and why the list cannot be changed on this server when it cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServersView {
    /// This server's VPN server while it runs, and its versions.
    pub online: Option<crate::serverapi::Online>,
    pub versions: crate::serverapi::Versions,
    pub servers: Vec<ServerView>,
    /// For an owner, the names of the admins who are not owners, whom a
    /// server can be open to.
    pub admins: Vec<String>,
    /// For an owner, the groups of admins made here.
    pub groups: Vec<crate::servers::AdminGroup>,
    pub elsewhere: Option<String>,
}

/// Another server, as the pages show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerView {
    pub id: u32,
    pub name: String,
    pub address: String,
    /// The last check; none before the first one of this server as it is.
    pub check: Option<crate::serverapi::Check>,
    /// What only owners see.
    pub kept: Option<ServerKept>,
}

/// What an owner's form filled in for a server, without its token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerKept {
    /// The end of its token.
    pub token: String,
    pub ca: Option<String>,
    pub access: crate::servers::Access,
    /// Whether it and this server tell each other about attacks, and lock the
    /// users Suricata locks on the other.
    pub signals: bool,
    pub locks: bool,
    pub by: String,
    pub added: u64,
}

/// A user a directory pushed, as the Identity providers page lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimUserView {
    pub vpn_user: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub active: bool,
    /// The VPN groups its mappings give it.
    pub vpn_groups: Vec<String>,
    /// When the directory last changed it, in Unix seconds.
    pub modified: u64,
}

/// A pushed user that waits for an owner to approve linking it to the VPN
/// user of the same name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimWaitingView {
    pub user: String,
    pub directory: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    /// When the directory pushed it, in Unix seconds.
    pub asked: u64,
}

/// A signature an owner muted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutedView {
    pub sid: u64,
    pub signature: String,
    pub by: String,
    pub at: u64,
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
    /// Whether this is a plain host, where the panel downloads DB-IP Lite
    /// itself and the env file sets a MaxMind key.
    pub on_host: bool,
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

/// A VPN user's sign-in the location checks refused, as the VPN users page
/// lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedSignIn {
    /// The refusal's event number, which clearing it names.
    pub number: u64,
    pub user: String,
    pub from: String,
    /// Whether it was a sign-in to the user portal; false for the VPN.
    pub portal: bool,
    /// Unix seconds.
    pub time: u64,
    pub score: u32,
    pub reasons: Vec<String>,
    /// Whether the place is among the user's usual places now, as once an
    /// admin allowed it.
    pub known: bool,
}

/// The attack protection as the Bans page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackView {
    /// The settings in force.
    pub rules: guard::Rules,
    /// Since when the server records where its accounts sign in from; none
    /// while the protection is off.
    pub since: Option<u64>,
    /// From when the server may lock itself down; none once it may, and while
    /// the settings have it lock itself down never.
    pub locks_from: Option<u64>,
    pub attack: Option<guard::Attack>,
    pub lockdown: Option<guard::Lockdown>,
    /// The failed sign-ins from unknown networks of the last minutes, and how
    /// many of them count as an attack now.
    pub tally: guard::Tally,
    pub enough: u64,
    /// When the guard::WINDOW seconds of the last days with the most of them
    /// began, and how many those were; none while there was no failure.
    pub busiest: Option<(u64, u64)>,
    /// Why everyone can still connect to the VPN during a lockdown; none when
    /// the firewall keeps unknown networks out.
    pub open_firewall: Option<String>,
    /// Whether the database of internet providers is there, which comes with
    /// the location checks.
    pub providers: bool,
    /// The accounts of the page that was requested: the locked ones first,
    /// then by the last sign-in. `matching` is how many there are on all
    /// `pages` pages, and `page` is this one, from 0: the last page when the
    /// one requested is past it.
    pub accounts: Vec<AccountStanding>,
    pub matching: u64,
    pub page: u64,
    pub pages: u64,
    /// The servers whose signals were heard.
    pub servers: Vec<ServerSignals>,
}

/// What the attack protection recorded of an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountStanding {
    pub kind: AccountKind,
    pub name: String,
    /// The networks it signed in from, and the numbers of their internet
    /// providers, each with the last sign-in.
    pub networks: BTreeMap<String, u64>,
    pub providers: BTreeMap<u32, u64>,
    /// How many browsers it signed in with.
    pub browsers: u64,
    /// When it last signed in from one of them.
    pub last: Option<u64>,
    /// Its failed sign-ins from unknown networks since the last lock.
    pub failed: u64,
    /// Until when it takes sign-ins only from its own networks; none while it
    /// is not locked, and while the lock does not end by itself.
    pub until: Option<u64>,
    /// Who probably has its password.
    pub guessed: Option<guard::Guess>,
}

/// How the exchange of attack signals with another server goes, and what the
/// server last told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSignals {
    pub name: String,
    /// When its signals last came, in Unix seconds; none before the first.
    pub at: Option<u64>,
    /// Whether they came too long ago to count.
    pub silent: bool,
    /// Why there was no exchange the last time; none when there was one.
    pub problem: Option<String>,
    /// Its failed sign-ins from unknown networks that count here now.
    pub failures: u64,
    pub locked_down: bool,
    /// How many networks it blocks.
    pub blocks: u64,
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
    /// The events it takes; none until its admin first saves a choice.
    pub events: Option<Events>,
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SitesView {
    /// Each user or group that publishes networks.
    pub sites: Vec<Site>,
    /// Whether clients send only the networks the server routes to them
    /// through the tunnel.
    pub split: bool,
    /// The IPsec tunnels, oldest first.
    pub tunnels: Vec<TunnelView>,
}

/// An IPsec tunnel as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelView {
    /// The tunnel without its keys.
    pub tunnel: crate::ipsec::Tunnel,
    /// Whether a pre-shared key of it is so short that it can be guessed.
    pub weak_key: bool,
    pub state: crate::ipsec::State,
}

/// What the gateways at the other end of the IPsec tunnels need to know of
/// this server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelsHere {
    /// The name or the address the server's settings give it; none while they
    /// give none.
    pub host: Option<String>,
    /// The address that name has, which the server signs in as where a
    /// tunnel names no ID; none while it is not known.
    pub address: Option<std::net::IpAddr>,
    /// The networks of the VPN's clients.
    pub pools: Vec<crate::net::Network>,
    /// The server's own addresses in the tunnels that name none.
    pub inside: Vec<crate::ipsec::Inside>,
}

/// What the Firewall page shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallView {
    pub applied: Policy,
    pub draft: Option<Policy>,
    /// What the draft changes, a line each, for Apply's preview.
    pub changes: Vec<String>,
    /// The packets each rule matched, by counter name.
    pub counts: BTreeMap<String, u64>,
    /// Whether CLIENT_TO_CLIENT in the environment keeps the isolation rule.
    pub isolation_kept: bool,
    pub applied_by: String,
    pub applied_at: u64,
    /// Whether the firewall checks where tunnel traffic comes from, without
    /// which an allow rule for some sources opens nothing.
    pub checked: bool,
    /// Whether the firewall is legacy iptables, whose counts start over as
    /// sessions come and go.
    pub iptables: bool,
    /// The server's date, written YYYY-MM-DD: a rule whose last day is
    /// before it has ended.
    pub today: String,
    pub names: DomainsView,
}

/// What is known of the domain names in the rules in force.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainsView {
    pub domains: Vec<DomainView>,
    /// The DNS servers whose replies to VPN clients are read.
    pub servers: Vec<std::net::IpAddr>,
    /// What keeps addresses from the firewall.
    pub problems: Vec<String>,
}

/// A domain name in the rules in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainView {
    pub domain: Domain,
    /// The ids of the rules that name it, directly or through an object.
    pub rules: Vec<u64>,
    /// How many addresses count for it.
    pub addresses: usize,
    /// ocpanel's last lookup of a single name; none for every name below a
    /// domain, which only DNS replies to VPN clients give.
    pub lookup: Option<Lookup>,
    /// The last address a VPN client got for it that does not count.
    pub doubt: Option<Doubt>,
}

/// A rule as the Firewall page's form gives it: what a rule contains besides
/// its id, author and time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleForm {
    pub action: Action,
    pub from: Address,
    pub to: Address,
    pub service: Service,
    pub log: bool,
    pub schedule: Option<Schedule>,
    /// The last day the rule is in force, written YYYY-MM-DD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_day: Option<String>,
    pub remark: String,
}

/// One change to the firewall policy's draft. An object put with
/// `replacing` takes the place of the object of that name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FirewallEdit {
    /// Adds a rule at position `at`, counting from 0, or at the end, above
    /// the deny that ends the list.
    AddRule {
        at: Option<usize>,
        rule: RuleForm,
    },
    UpdateRule {
        id: u64,
        rule: RuleForm,
    },
    MoveRule {
        id: u64,
        to: usize,
    },
    SetRuleOn {
        id: u64,
        on: bool,
    },
    RemoveRule {
        id: u64,
    },
    PutNetwork {
        object: NetworkObject,
        replacing: Option<String>,
    },
    RemoveNetwork {
        name: String,
    },
    PutDevice {
        object: PolicyDevice,
        replacing: Option<String>,
    },
    RemoveDevice {
        name: String,
    },
    PutService {
        object: ServiceObject,
        replacing: Option<String>,
    },
    RemoveService {
        name: String,
    },
    PutAddressGroup {
        object: AddressGroup,
        replacing: Option<String>,
    },
    RemoveAddressGroup {
        name: String,
    },
    PutServiceGroup {
        object: ServiceGroup,
        replacing: Option<String>,
    },
    RemoveServiceGroup {
        name: String,
    },
}

/// A user or group that publishes networks, as the Sites page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub owner: Owner,
    pub name: String,
    pub networks: Vec<String>,
    /// Whether its networks connect beyond the VPN.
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
            ("AUTH_METHOD", "certificate+plain"),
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
                method: Some("certificate+plain".to_owned()),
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
                method: None,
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
    fn a_sign_ins_device_is_read_from_the_connect_variables() {
        let read = |variables: &[(&str, &str)]| {
            DeviceSignIn::from_script(|name: &str| {
                variables
                    .iter()
                    .find(|(key, _value)| *key == name)
                    .map(|(_key, value)| (*value).to_owned())
            })
        };
        let session = [
            ("USERNAME", "alex"),
            ("GROUPNAME", "staff"),
            ("IP_REAL", "203.0.113.9"),
            ("ID", "4242"),
            ("DEVICE_CERT", ""),
        ];
        let expected = DeviceSignIn {
            user: "alex".to_owned(),
            group: Some("staff".to_owned()),
            from: Some("203.0.113.9".to_owned()),
            session: Some(4242),
            presented: Presented::Nothing,
        };
        assert_eq!(read(&session).unwrap(), expected);
        // An ocserv without ocpanel's patch sets no DEVICE_CERT.
        assert_eq!(
            read(&session[..4]).unwrap().presented,
            Presented::Unsupported
        );
        assert!(read(&session[1..]).is_err());
        assert!(read(&[("USERNAME", "sam"), ("ID", "x")]).is_err());
        let wire = encode(&expected).unwrap();
        assert_eq!(decode::<DeviceSignIn>(&wire).unwrap(), expected);
    }

    #[test]
    fn an_oversized_request_is_refused_unread_and_a_reply_can_be_as_long() {
        let mut wire = Vec::new();
        let long = vec![0u8; (MAX_MESSAGE + 1) as usize];
        write_message(&mut wire, &long).unwrap();
        assert_eq!(wire.len(), long.len() + 4);
        let mut reader = Cursor::new(wire);
        assert!(read_message(&mut reader).is_err());
        assert_eq!(reader.position(), 4);
    }

    #[test]
    fn requests_have_a_stable_json_form() {
        let login = Request::Login {
            name: "alex".to_owned(),
            password: "pw".to_owned(),
            from: "192.168.1.20".to_owned(),
            browser: None,
        };
        let json = String::from_utf8(encode(&login).unwrap()).unwrap();
        assert_eq!(
            json,
            r#"{"op":"login","name":"alex","password":"pw","from":"192.168.1.20","browser":null}"#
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
        assert!(
            decode::<Request>(br#"{"op":"logout","session":"t","csrf":"c","extra":1}"#).is_err()
        );
        assert!(decode::<Request>(br#"{"op":"logout","session":"t"}"#).is_err());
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
