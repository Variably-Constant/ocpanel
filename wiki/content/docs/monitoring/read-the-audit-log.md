---
title: Read The Audit Log
weight: 3
---

The audit log shows who did what in the panel and the portal. It records every sign-in, every refused sign-in and every change, with the time, the address and the result. Only owners can read it. To open it, select **Audit log** in the panel.

![The page Audit log with the form to find entries and the five newest entries. Each entry shows the time, the person, the address, the action, the result and the details](/images/panel/audit.png?box=40,185,2020,1332)

## Find an entry

The newest entry is at the top, and each page shows 100 entries. Use the form above the list to find certain entries:

- **Search** finds words anywhere in an entry.
- **Pattern** checks single fields of an entry. For example, it can find all entries from one network. See [Search The Audit Log With A Pattern](../search-the-audit-log-with-a-pattern/).
- **Who**, **Action** and **Result** show only the entries of one person, one kind of action or one result.
- **From** and **To** show only the entries from the first to the last day that you choose. The days are in UTC.

The page shows how many entries match your search. Your search becomes a part of the page's address, so you can save it as a bookmark or send it to another owner.

To save the matching entries in a file, select **Export as CSV**. If the text of a field could run as a formula in a spreadsheet, the panel puts an apostrophe in front of it.

## Many refused sign-ins during an attack

An attack can cause hundreds of refused sign-ins in a second. The audit log records the first 100 one by one. After that, it adds one entry every 10 seconds with the action `login.refused`. This entry contains the number of refused sign-ins, and the name and the address of the last one.

## Without the panel

The audit log is the file `panel/audit.log` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). This command shows the last 20 entries:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect tail -n 20 /config/panel/audit.log
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo tail -n 20 /var/lib/ocpanel/panel/audit.log
```
{{< /tab >}}
{{< /tabs >}}

The same entries are also in the log of ocpanel. If you want a copy on another computer, for example because an attacker could delete the file, [send the audit log to another system](../stream-logs-to-a-siem/).
