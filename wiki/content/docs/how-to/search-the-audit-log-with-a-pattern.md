---
title: Search The Audit Log With A Pattern
weight: 9
---

The **Pattern** box on **Audit log** finds entries by what their fields hold: an address inside a network, a time, or one field's value. It takes a pattern in [TREX](https://wiki.variablyconstant.com/trex/)'s syntax, which reads each entry as the JSON object it is, so the address in `from` is an address and the time in `time` is a time, not just text.

## Examples

| Pattern | Finds |
|---|---|
| `\I{in:10.0.0.0/8}` | Entries holding an address inside `10.0.0.0/8`. |
| `\T{age<24h}` | Entries holding a time in the last 24 hours. |
| `\{name}{=actor} \{string}{=sam}` | Entries whose `actor` is `sam`. |
| `\{name}{=from} \{string}{:10.*}` | Entries whose `from` begins with `10.`. |
| `\{member}{name=server}` | Entries that name a `server`, which only a cluster's entries do. |

An address or time form, such as `\I{in:10.0.0.0/8}`, matches anywhere in the entry, the detail included; to test one member, match its text, as the `from` row does. The search box, **Who**, **Action**, **Result** and the dates narrow the entries as well, and an entry must pass every one of them and the pattern.

## An entry's fields

Each entry is one line of JSON with these members:

| Member | Holds |
|---|---|
| `time` | When it happened, UTC, as `2026-12-20T05:10:00Z`. |
| `actor` | The admin or VPN user who acted, or the name typed at a sign-in. |
| `from` | The address the request came from. |
| `action` | What was attempted, as `area.verb`. |
| `result` | `allowed` or `denied`. |
| `detail` | What it applied to and how it went. |
| `server` | In a cluster, the server that recorded it. |

## How a search runs

- It reads the log as far as it went when you asked; an entry written while it runs shows in the next search.
- It reads the whole log, however long, so a pattern search of a long log takes longer than the search box.
- A pattern that cannot be read shows why under the box, and no entries.
- **Export as CSV** exports the entries the pattern matches.

TREX's [pattern syntax](https://wiki.variablyconstant.com/trex/reference/pattern-syntax/) lists every form, among them the address, time and structured-data forms above.
