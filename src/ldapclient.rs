//! Checking a person's password at an LDAP or Active Directory directory and
//! reading who they are, run with the service's lock released. Every
//! connection is TLS from its start, or upgraded with StartTLS before a bind,
//! and checks the directory's certificate against the public CAs or the
//! directory's own CA. A connection waits at most `CONNECT_TIMEOUT` to open
//! and `REPLY_TIMEOUT` for each reply; group searches read every page.

use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry, dn_escape, ldap_escape};
use rustls::{ClientConfig, RootCertStore};

use crate::ldapdirs::{self, Bind, Directory, Group, Groups};

/// Longest wait for a directory's connection: TCP, TLS and StartTLS
/// together.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest wait for each of a directory's replies: a bind, or a search's
/// next entry or page.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// The entries each page of a search asks for. Every page is read, so this
/// sets the size of one reply, not how many entries are read.
const PAGE_SIZE: i32 = 500;

/// LDAP's result code for a bind with a wrong name or password (RFC 4511,
/// appendix A.1).
const INVALID_CREDENTIALS: u32 = 49;

/// Active Directory's matching rule that follows nested groups,
/// LDAP_MATCHING_RULE_IN_CHAIN.
const IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

/// The attribute list that asks a search for entries' DNs alone (RFC 4511,
/// 4.5.1.8).
const NO_ATTRIBUTES: &str = "1.1";

/// A person the directory knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub dn: String,
    /// The value of the directory's stable ID attribute, as text.
    pub stable_id: String,
    pub email: Option<String>,
    pub groups: Vec<Group>,
}

/// Why a sign-in or a lookup came back without a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The name or the password is wrong, or the name finds no one or more
    /// than one person: the person's mistake. The text is for the audit log.
    Refused(String),
    /// The directory could not be reached, refused the service account, or
    /// answered with an error: not the person's mistake.
    Unavailable(String),
}

/// Checks `password` for the person `name` names at `directory` and reads
/// who they are. An empty name or password is refused before anything is
/// sent: a simple bind with an empty password is an unauthenticated bind,
/// which a directory accepts without checking anything (RFC 4513, 5.1.2).
pub fn sign_in(directory: &Directory, name: &str, password: &str) -> Result<Person, Failure> {
    if password.is_empty() {
        return Err(Failure::Refused("an empty password".to_owned()));
    }
    guarded(|| run(directory, name, Some(password)))
}

/// Finds the person `name` names with the directory's service account, and
/// reads who they are, without their password: an owner's test.
pub fn look_up(directory: &Directory, name: &str) -> Result<Person, Failure> {
    guarded(|| run(directory, name, None))
}

/// `work`'s result, or `Unavailable` when it panicked: the LDAP client
/// panics on a reply it cannot parse.
fn guarded(work: impl FnOnce() -> Result<Person, Failure>) -> Result<Person, Failure> {
    match panic::catch_unwind(AssertUnwindSafe(work)) {
        Ok(result) => result,
        Err(payload) => {
            let reason = match (
                payload.downcast_ref::<&str>(),
                payload.downcast_ref::<String>(),
            ) {
                (Some(text), _) => (*text).to_owned(),
                (None, Some(text)) => text.clone(),
                (None, None) => "no reason given".to_owned(),
            };
            Err(Failure::Unavailable(format!(
                "the directory's reply could not be read: {reason}"
            )))
        }
    }
}

/// Text from a directory, without control characters, for the audit log.
fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// A diagnostic message after a colon, or nothing when there is none.
fn said(text: &str) -> String {
    match plain(text).trim() {
        "" => String::new(),
        message => format!(": {message}"),
    }
}

/// The TLS settings for `directory`: the public CAs, or its own CA alone.
fn tls(directory: &Directory) -> Result<Arc<ClientConfig>, Failure> {
    let mut roots = RootCertStore::empty();
    match &directory.ca_certificate {
        Some(pem) => {
            let what = format!("the CA certificate of the directory '{}'", directory.id);
            for certificate in crate::tls::certificates(pem, &what).map_err(Failure::Unavailable)? {
                roots.add(certificate).map_err(|error| {
                    Failure::Unavailable(format!("{what} is not usable: {error}"))
                })?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let config = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| Failure::Unavailable(format!("TLS could not be set up: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A connection to `directory`, over TLS.
fn connect(directory: &Directory) -> Result<LdapConn, Failure> {
    let settings = LdapConnSettings::new()
        .set_conn_timeout(CONNECT_TIMEOUT)
        .set_starttls(directory.starttls)
        .set_config(tls(directory)?);
    LdapConn::with_settings(settings, &directory.url).map_err(|error| {
        Failure::Unavailable(format!("{} could not be reached: {error}", directory.url))
    })
}

/// What a bind came to.
enum Bound {
    Accepted,
    /// The directory said the DN or password is wrong; its diagnostic text.
    Wrong(String),
}

/// Binds as `dn` with `password`.
fn bind(ldap: &mut LdapConn, dn: &str, password: &str) -> Result<Bound, Failure> {
    let result = ldap
        .with_timeout(REPLY_TIMEOUT)
        .simple_bind(dn, password)
        .map_err(|error| Failure::Unavailable(format!("the bind as {dn} failed: {error}")))?;
    match result.rc {
        0 => Ok(Bound::Accepted),
        INVALID_CREDENTIALS => Ok(Bound::Wrong(said(&result.text))),
        code => Err(Failure::Unavailable(format!(
            "the directory refused the bind as {dn} with result {code}{}",
            said(&result.text)
        ))),
    }
}

/// Binds as the service account, whose refusal is not the person's mistake.
fn bind_service(ldap: &mut LdapConn, service_dn: &str, password: &str) -> Result<(), Failure> {
    match bind(ldap, service_dn, password)? {
        Bound::Accepted => Ok(()),
        Bound::Wrong(said) => Err(Failure::Unavailable(format!(
            "the directory refused the service account {service_dn}'s password{said}"
        ))),
    }
}

/// Every entry a search finds, read page by page.
fn search(
    ldap: &mut LdapConn,
    base: &str,
    scope: Scope,
    filter: &str,
    attributes: &[String],
) -> Result<Vec<SearchEntry>, Failure> {
    let failed = |error: &dyn std::fmt::Display| {
        Failure::Unavailable(format!(
            "the search for {filter} under {base} failed: {error}"
        ))
    };
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(PAGE_SIZE)),
    ];
    let mut stream = ldap
        .with_timeout(REPLY_TIMEOUT)
        .streaming_search_with(adapters, base, scope, filter, attributes.to_vec())
        .map_err(|error| failed(&error))?;
    let mut entries = Vec::new();
    while let Some(entry) = stream.next().map_err(|error| failed(&error))? {
        entries.push(SearchEntry::construct(entry));
    }
    let result = stream.result();
    match result.rc {
        0 => Ok(entries),
        code => Err(failed(&format!("result {code}{}", said(&result.text)))),
    }
}

/// Every value of `attribute` on `entry`, as bytes, its name's case
/// ignored.
fn values(entry: &SearchEntry, attribute: &str) -> Vec<Vec<u8>> {
    let text = entry
        .attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .flat_map(|(_, values)| values.iter().map(|value| value.as_bytes().to_vec()));
    let binary = entry
        .bin_attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .flat_map(|(_, values)| values.iter().cloned());
    text.chain(binary).collect()
}

/// Every text value of `attribute` on `entry`.
fn texts(entry: &SearchEntry, attribute: &str) -> Vec<String> {
    entry
        .attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .flat_map(|(_, values)| values.iter().cloned())
        .collect()
}

/// Every value of the multi-valued `attribute` of `entry`: those it holds
/// and, where Active Directory sent them in ranges of values, those of as
/// many reads of the next range as it takes.
fn all_texts(
    ldap: &mut LdapConn,
    entry: &SearchEntry,
    attribute: &str,
) -> Result<Vec<String>, Failure> {
    let mut found = texts(entry, attribute);
    let ranged_prefix = format!("{};range=", attribute.to_ascii_lowercase());
    let mut current = entry.clone();
    loop {
        let ranged = current
            .attrs
            .iter()
            .find(|(name, _)| name.to_ascii_lowercase().starts_with(&ranged_prefix));
        let Some((name, values)) = ranged else {
            return Ok(found);
        };
        found.extend(values.iter().cloned());
        let range = &name[ranged_prefix.len()..];
        let Some((_low, high)) = range.split_once('-') else {
            return Err(Failure::Unavailable(format!(
                "the directory sent {attribute} in the range '{range}', which has no end"
            )));
        };
        if high == "*" {
            return Ok(found);
        }
        let next = high.parse::<u64>().map_err(|error| {
            Failure::Unavailable(format!(
                "the directory sent {attribute} in a range ending '{high}': {error}"
            ))
        })? + 1;
        let request = vec![format!("{attribute};range={next}-*")];
        let mut read = search(ldap, &entry.dn, Scope::Base, "(objectClass=*)", &request)?;
        current = match read.pop() {
            Some(read) => read,
            None => {
                return Err(Failure::Unavailable(format!(
                    "{} was gone when the rest of its {attribute} was read",
                    entry.dn
                )));
            }
        };
    }
}

/// The attributes to read from a person's entry for `directory`.
fn person_attributes(directory: &Directory) -> Vec<String> {
    let mut attributes = vec![directory.stable_id.clone()];
    if !directory.email_attribute.is_empty() {
        attributes.push(directory.email_attribute.clone());
    }
    match &directory.groups {
        Groups::MemberOf => attributes.push("memberOf".to_owned()),
        Groups::Search { posix: true, .. } => attributes.push("uid".to_owned()),
        Groups::ActiveDirectory { .. } => {
            attributes.push("objectSid".to_owned());
            attributes.push("primaryGroupID".to_owned());
        }
        Groups::Search { posix: false, .. } | Groups::None => {}
    }
    attributes
}

/// The one entry `entries` holds, or why there is not one.
fn only(mut entries: Vec<SearchEntry>, looked: &str) -> Result<SearchEntry, Failure> {
    match entries.len() {
        1 => entries
            .pop()
            .ok_or_else(|| Failure::Refused(format!("no entry has {looked}"))),
        0 => Err(Failure::Refused(format!("no entry has {looked}"))),
        many => Err(Failure::Refused(format!("{many} entries have {looked}"))),
    }
}

/// Signs in, or with no password looks up, the person `name` names.
fn run(directory: &Directory, name: &str, password: Option<&str>) -> Result<Person, Failure> {
    let name = name.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err(Failure::Refused(
            "a name that is empty or holds control characters".to_owned(),
        ));
    }
    let mut ldap = connect(directory)?;
    let attributes = person_attributes(directory);
    let entry = match &directory.bind {
        Bind::Search {
            service_dn,
            service_password,
            base,
            attribute,
        } => {
            bind_service(&mut ldap, service_dn, service_password.expose())?;
            let filter = format!("({attribute}={})", ldap_escape(name));
            let looked = format!("{attribute}={name} under {base}");
            let entry = only(
                search(&mut ldap, base, Scope::Subtree, &filter, &attributes)?,
                &looked,
            )?;
            if let Some(password) = password {
                if let Bound::Wrong(said) = bind(&mut ldap, &entry.dn, password)? {
                    return Err(Failure::Refused(format!(
                        "a wrong password for {}{said}",
                        entry.dn
                    )));
                }
                bind_service(&mut ldap, service_dn, service_password.expose())?;
            }
            entry
        }
        Bind::Pattern { pattern } => {
            let Some(password) = password else {
                return Err(Failure::Unavailable(
                    "a directory that binds to a DN pattern looks a person up only with their password"
                        .to_owned(),
                ));
            };
            let dn = pattern.replace("{user}", &dn_escape(name));
            if let Bound::Wrong(said) = bind(&mut ldap, &dn, password)? {
                return Err(Failure::Refused(format!("a wrong password for {dn}{said}")));
            }
            only(
                search(&mut ldap, &dn, Scope::Base, "(objectClass=*)", &attributes)?,
                &format!("the DN {dn}"),
            )?
        }
    };
    let stable_id = match values(&entry, &directory.stable_id).first() {
        Some(value) => ldapdirs::stable_id_text(&directory.stable_id, value),
        None => {
            return Err(Failure::Unavailable(format!(
                "{} has no {} the panel can read",
                entry.dn, directory.stable_id
            )));
        }
    };
    let email = match directory.email_attribute.is_empty() {
        true => None,
        false => texts(&entry, &directory.email_attribute)
            .into_iter()
            .map(|email| email.trim().to_owned())
            .find(|email| !email.is_empty()),
    };
    let groups = groups(&mut ldap, directory, &entry, name)?;
    Ok(Person {
        dn: entry.dn,
        stable_id,
        email,
        groups,
    })
}

/// The groups of the person whose entry is `entry`, each once.
fn groups(
    ldap: &mut LdapConn,
    directory: &Directory,
    entry: &SearchEntry,
    name: &str,
) -> Result<Vec<Group>, Failure> {
    let no_attributes = [NO_ATTRIBUTES.to_owned()];
    let dns: Vec<String> = match &directory.groups {
        Groups::None => Vec::new(),
        Groups::MemberOf => all_texts(ldap, entry, "memberOf")?,
        Groups::Search { base, posix: false } => {
            let dn = ldap_escape(&entry.dn);
            let filter = format!("(|(member={dn})(uniqueMember={dn}))");
            search(ldap, base, Scope::Subtree, &filter, &no_attributes)?
                .into_iter()
                .map(|group| group.dn)
                .collect()
        }
        Groups::Search { base, posix: true } => {
            let uid = texts(entry, "uid")
                .into_iter()
                .next()
                .unwrap_or_else(|| name.to_owned());
            let filter = format!("(memberUid={})", ldap_escape(&uid));
            search(ldap, base, Scope::Subtree, &filter, &no_attributes)?
                .into_iter()
                .map(|group| group.dn)
                .collect()
        }
        Groups::ActiveDirectory { base } => {
            let in_chain = |dn: &str| format!("(member:{IN_CHAIN}:={})", ldap_escape(dn));
            let mut dns: Vec<String> = search(
                ldap,
                base,
                Scope::Subtree,
                &in_chain(&entry.dn),
                &no_attributes,
            )?
            .into_iter()
            .map(|group| group.dn)
            .collect();
            if let Some(filter) = primary_group_filter(entry)? {
                let primary: Vec<String> =
                    search(ldap, base, Scope::Subtree, &filter, &no_attributes)?
                        .into_iter()
                        .map(|group| group.dn)
                        .collect();
                for dn in primary {
                    dns.extend(
                        search(ldap, base, Scope::Subtree, &in_chain(&dn), &no_attributes)?
                            .into_iter()
                            .map(|group| group.dn),
                    );
                    dns.push(dn);
                }
            }
            dns
        }
    };
    let mut groups: Vec<Group> = Vec::new();
    for dn in dns {
        let compared = ldapdirs::compared_dn(&dn);
        if !groups
            .iter()
            .any(|known| ldapdirs::compared_dn(&known.dn) == compared)
        {
            groups.push(Group::of(&dn));
        }
    }
    Ok(groups)
}

/// The filter that finds an Active Directory user's primary group, which
/// the member attribute leaves out: the group whose objectSid is the user's
/// own with its last part replaced by the user's primaryGroupID. None when
/// the entry has neither attribute.
fn primary_group_filter(entry: &SearchEntry) -> Result<Option<String>, Failure> {
    let sid = values(entry, "objectSid").into_iter().next();
    let rid = texts(entry, "primaryGroupID").into_iter().next();
    let (Some(sid), Some(rid)) = (sid, rid) else {
        return Ok(None);
    };
    let rid: u32 = rid.trim().parse().map_err(|error| {
        Failure::Unavailable(format!(
            "{}'s primaryGroupID '{rid}' is not a number: {error}",
            entry.dn
        ))
    })?;
    let parts = match sid.get(1) {
        Some(count) => usize::from(*count),
        None => 0,
    };
    if parts == 0 || sid.len() != 8 + 4 * parts {
        return Err(Failure::Unavailable(format!(
            "{}'s objectSid of {} bytes is not a security identifier",
            entry.dn,
            sid.len()
        )));
    }
    let mut group = sid;
    let last = group.len() - 4;
    group[last..].copy_from_slice(&rid.to_le_bytes());
    let escaped: String = group.iter().map(|byte| format!("\\{byte:02x}")).collect();
    Ok(Some(format!("(&(objectClass=group)(objectSid={escaped}))")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn entry(attrs: &[(&str, &[&str])], bin_attrs: &[(&str, &[&[u8]])]) -> SearchEntry {
        SearchEntry {
            dn: "CN=Ada,OU=Staff,DC=corp,DC=example,DC=com".to_owned(),
            attrs: attrs
                .iter()
                .map(|(name, values)| {
                    (
                        (*name).to_owned(),
                        values.iter().map(|value| (*value).to_owned()).collect(),
                    )
                })
                .collect::<HashMap<_, _>>(),
            bin_attrs: bin_attrs
                .iter()
                .map(|(name, values)| {
                    (
                        (*name).to_owned(),
                        values.iter().map(|value| value.to_vec()).collect(),
                    )
                })
                .collect::<HashMap<_, _>>(),
        }
    }

    fn directory(bind: Bind, groups: Groups, stable_id: &str) -> Directory {
        Directory {
            id: "corp".to_owned(),
            name: "Corp".to_owned(),
            url: "ldaps://dc1.corp.example.com".to_owned(),
            starttls: false,
            ca_certificate: None,
            bind,
            groups,
            stable_id: stable_id.to_owned(),
            email_attribute: "mail".to_owned(),
            email_from: crate::identities::EmailFrom::FirstSignIn,
            applies: crate::identities::Applies::Both,
            mappings: Vec::new(),
        }
    }

    #[test]
    fn values_ignore_the_case_of_names_and_read_both_kinds() {
        let read = entry(&[("objectguid", &["abc"])], &[("objectSid", &[&[1, 2]])]);
        assert_eq!(values(&read, "objectGUID"), [b"abc".to_vec()]);
        assert_eq!(values(&read, "OBJECTSID"), [vec![1, 2]]);
        assert!(values(&read, "mail").is_empty());
    }

    #[test]
    fn the_primary_group_is_the_users_sid_with_its_rid() {
        let sid: Vec<u8> = [
            [1, 5, 0, 0, 0, 0, 0, 5].as_slice(),
            &21u32.to_le_bytes(),
            &1u32.to_le_bytes(),
            &2u32.to_le_bytes(),
            &3u32.to_le_bytes(),
            &1104u32.to_le_bytes(),
        ]
        .concat();
        let read = entry(&[("primaryGroupID", &["513"])], &[("objectSid", &[&sid])]);
        let filter = primary_group_filter(&read).unwrap().unwrap();
        assert!(
            filter.starts_with("(&(objectClass=group)(objectSid=\\01\\05\\00"),
            "{filter}"
        );
        assert!(
            filter.ends_with("\\03\\00\\00\\00\\01\\02\\00\\00))"),
            "{filter}"
        );
        let short = entry(
            &[("primaryGroupID", &["513"])],
            &[("objectSid", &[&sid[..20]])],
        );
        assert!(matches!(
            primary_group_filter(&short),
            Err(Failure::Unavailable(_))
        ));
        let odd = entry(&[("primaryGroupID", &["many"])], &[("objectSid", &[&sid])]);
        assert!(matches!(
            primary_group_filter(&odd),
            Err(Failure::Unavailable(_))
        ));
        assert_eq!(primary_group_filter(&entry(&[], &[])), Ok(None));
    }

    #[test]
    fn a_person_entry_is_read_for_what_the_directory_needs() {
        let ad = directory(
            Bind::Pattern {
                pattern: "uid={user},ou=people,dc=example,dc=com".to_owned(),
            },
            Groups::ActiveDirectory {
                base: "dc=example,dc=com".to_owned(),
            },
            "objectGUID",
        );
        assert_eq!(
            person_attributes(&ad),
            ["objectGUID", "mail", "objectSid", "primaryGroupID"]
        );
        let posix = directory(
            Bind::Pattern {
                pattern: "uid={user},ou=people,dc=example,dc=com".to_owned(),
            },
            Groups::Search {
                base: "ou=groups,dc=example,dc=com".to_owned(),
                posix: true,
            },
            "entryUUID",
        );
        assert_eq!(person_attributes(&posix), ["entryUUID", "mail", "uid"]);
    }

    #[test]
    fn an_empty_password_is_refused_before_connecting() {
        let corp = directory(
            Bind::Pattern {
                pattern: "uid={user},dc=example".to_owned(),
            },
            Groups::None,
            "entryUUID",
        );
        assert_eq!(
            sign_in(&corp, "ada", ""),
            Err(Failure::Refused("an empty password".to_owned()))
        );
    }
}
