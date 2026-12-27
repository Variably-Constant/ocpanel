---
title: Search The Audit Log With A Pattern
weight: 4
---

The normal search of the audit log finds words. With a pattern, you can search for more: all entries from one network, all entries of the last 24 hours, or all entries in which one field has a certain value.

To use a pattern, open **Audit log** in the panel, enter the pattern in the field **Pattern**, and select **Apply the filters** at the bottom right of the form. Only owners can read the audit log.

![The page Audit log with a pattern in the field Pattern. Below the form, the page lists the four entries that match](/images/panel/audit-pattern.png?box=40,190,2023,1270&mark=735,286,1969,366)

## Examples

You can copy these patterns and change the values:

| Pattern | What the pattern finds |
|---|---|
| `\I{in:10.0.0.0/8}` | Entries that contain an address in the network `10.0.0.0/8`. |
| `\T{age<24h}` | Entries of the last 24 hours. |
| `\{name}{=actor} \{string}{=sam}` | Entries in which the field `actor` is `sam`. |
| `\{name}{=from} \{string}{:10.*}` | Entries in which the field `from` begins with `10.`. |
| `\{member}{name=server}` | Entries that have the field `server`. Only the servers of a failover cluster write this field. |

The first two patterns search in all fields of an entry. The next two search in only one field.

If you also fill in other fields of the form, such as **Who** or **Action**, the page shows only entries that match all of them.

The patterns use the syntax of the search program TREX. Its page [pattern syntax](https://wiki.variablyconstant.com/trex/reference/pattern-syntax/) lists everything that a pattern can contain.

## The fields of an entry

Each entry is one line of JSON with these fields:

| Field | Contents |
|---|---|
| `time` | The time in UTC, such as `2026-12-20T05:10:00Z`. |
| `actor` | The admin or the VPN user. For a sign-in, the name that the person typed. |
| `from` | The address from which the person was connected. |
| `action` | What the person tried to do, such as `vpn.user.add`. |
| `result` | `allowed` or `denied`. |
| `detail` | What was changed, and further information. |
| `server` | In a failover cluster, the server that recorded the entry. |

## Good to know

- A search with a pattern reads the whole audit log. If the log is long, this takes longer than a normal search.
- Entries that are written while the search runs appear only in your next search.
- If the panel cannot read a pattern, it shows the reason below the field and lists no entries.
- **Export as CSV** saves only the entries that match the pattern.
