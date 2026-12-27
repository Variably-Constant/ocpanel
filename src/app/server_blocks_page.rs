//! The firewall blocks of every server: each address or network once, with
//! the servers that block it, and the dialogs that block one and lift a
//! block on several servers at once.

use super::form_fields::Fields;
use super::servers_page::{
    Head, Instead, Spot, change_all, chosen, enter, load, moment, read_all, spots,
};
use super::*;
use crate::protocol::ServersView;
use crate::serverapi::{Change, Found, Part, RemoteBlock};

/// Where the page is.
pub(super) const PAGE: &str = "/servers/blocks";

fn blocks_of(found: Found) -> Option<Vec<RemoteBlock>> {
    match found {
        Found::Blocks(blocks) => Some(blocks),
        _ => None,
    }
}

/// A server that blocks a network: until when and why.
struct Place {
    server: String,
    lifts: String,
    why: String,
}

/// A network as the page lists it.
struct BlockLine {
    /// The part of its dialog's element IDs.
    dom: String,
    network: String,
    places: Vec<Place>,
    /// The servers its block can be lifted on, all ticked.
    spots: Vec<Spot>,
    can_lift: bool,
}

#[derive(Template)]
#[template(path = "servers_blocks.html")]
struct AllBlocksPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    head: Head,
    csrf: String,
    rows: Vec<BlockLine>,
    can_operate: bool,
    /// The servers the dialog offers for a new block.
    spots: Vec<Spot>,
}

async fn blocks_view(
    app: &App,
    who: &Who,
    view: &ServersView,
    notices: Vec<Notice>,
) -> Result<Response, Instead> {
    let spots = spots(view);
    let (read, lines) = read_all(app, who, &spots, Part::Blocks, blocks_of).await?;
    let now = moment()?;
    let servers = read.len();
    let mut networks: BTreeMap<String, Vec<(Spot, RemoteBlock)>> = BTreeMap::new();
    for (spot, blocks) in read {
        for block in blocks {
            networks
                .entry(block.network.clone())
                .or_default()
                .push((spot.clone(), block));
        }
    }
    let can_operate = !matches!(who.role, Role::Viewer);
    let rows: Vec<BlockLine> = networks
        .into_iter()
        .enumerate()
        .map(|(index, (network, found))| BlockLine {
            dom: format!("block-{index}"),
            network,
            can_lift: can_operate && found.iter().any(|(spot, _block)| spot.fixed.is_none()),
            spots: found.iter().map(|(spot, _block)| spot.ticked()).collect(),
            places: found
                .into_iter()
                .map(|(spot, block)| Place {
                    server: spot.name,
                    lifts: match block.until {
                        Some(until) => format!("Lifts in {}", span(until.saturating_sub(now))),
                        None => "Stays until lifted".to_owned(),
                    },
                    why: capitalized(&block.reason),
                })
                .collect(),
        })
        .collect();
    let count = |count: usize, what: &str| match count {
        1 => format!("1 {what}"),
        count => format!("{count} {what}s"),
    };
    let summary = format!(
        "{} blocked on {}",
        count(rows.len(), "network"),
        count(servers, "server")
    );
    let mut head = Head::new(PAGE, "Blocks on every server", summary);
    head.notices = notices;
    head.left_out = lines;
    Ok(html(&AllBlocksPage {
        title: "Blocks on every server - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, servers_page::PAGE),
        head,
        csrf: who.csrf.clone(),
        rows,
        can_operate,
        spots,
    }))
}

/// Every server's blocks, for every admin.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let view = load(&app, &who).await?;
    let done = match query.done.as_deref() {
        Some("blocked") => Some("Blocked it on every server you chose."),
        Some("lifted") => Some("Lifted the block on every server you chose."),
        Some(_) | None => None,
    };
    let notices = done.map(Notice::done).into_iter().collect();
    blocks_view(&app, &who, &view, notices).await
}

/// Makes `change` on the servers a form's `fields` name, or shows why not.
async fn make(
    app: &App,
    who: &Who,
    fields: &Fields,
    change: &Change,
    done: &'static str,
) -> Result<Response, Instead> {
    let view = load(app, who).await?;
    let notices = match chosen(&spots(&view), fields) {
        Ok(chosen) => {
            let results = change_all(app, who, fields.one("csrf"), &chosen, change).await?;
            if results.refused.is_empty() {
                return Ok(see_other(done, &[]));
            }
            results.notices(change)
        }
        Err(message) => vec![Notice::refused(sentence(&message))],
    };
    blocks_view(app, who, &view, notices).await
}

/// Blocks an address or network on the servers chosen.
pub(super) async fn block(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let hours = fields
        .only(&["csrf", "network", "duration", "server"])
        .and_then(|()| match fields.one("duration") {
            "lifted" => Ok(None),
            text => text
                .parse::<u64>()
                .map(Some)
                .map_err(|error| format!("'{text}' is not a duration: {error}")),
        })
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let change = Change::AddBlock {
        network: fields.one("network").trim().to_owned(),
        hours,
    };
    make(&app, &who, &fields, &change, "/servers/blocks?done=blocked").await
}

/// Lifts a block on the servers chosen.
pub(super) async fn unblock(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    fields
        .only(&["csrf", "network", "server"])
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let change = Change::RemoveBlock {
        network: fields.one("network").to_owned(),
    };
    make(&app, &who, &fields, &change, "/servers/blocks?done=lifted").await
}

#[cfg(test)]
mod tests {
    use super::super::servers_page::tests::{has, lacks, panel, posted, shown};
    use super::super::testing;
    use super::*;

    const NETWORK: &str = "198.51.100.0/24";

    /// One network blocked everywhere, and another on vpn3 alone.
    fn parts(id: u32, part: Part) -> Found {
        assert_eq!(part, Part::Blocks);
        let block = |network: &str, until: Option<u64>, reason: &str| RemoteBlock {
            network: network.to_owned(),
            until,
            by: "sam".to_owned(),
            reason: reason.to_owned(),
        };
        let mut blocks = vec![block(NETWORK, None, "scans <b>the</b> ports")];
        if id == 2 {
            blocks.push(block("203.0.113.7/32", Some(1), ""));
        }
        Found::Blocks(blocks)
    }

    #[test]
    fn each_network_is_listed_once_with_the_servers_that_block_it() {
        testing::run(async {
            let (port, _changes) = panel(Role::Operator, parts).await;
            let page = shown(port, PAGE).await;
            has(
                &page,
                &[
                    "2 networks blocked on 3 servers",
                    "This server: Stays until lifted",
                    "vpn2: Stays until lifted",
                    "Scans &#60;b&#62;the&#60;/b&#62; ports",
                    "vpn3: Lifts in",
                    "aria-label=\"Lift the block of 198.51.100.0/24\"",
                    "id=\"all-blocks-add-dialog\"",
                    "vpn4 is left out",
                ],
            );
            // The block of vpn3 alone cannot be lifted with a viewer's token.
            lacks(&page, &["Lift the block of 203.0.113.7/32"]);
            let (port, _changes) = panel(Role::Viewer, parts).await;
            lacks(
                &shown(port, PAGE).await,
                &["-dialog\"", "action=\"/servers"],
            );
        });
    }

    #[test]
    fn a_network_is_blocked_and_lifted_on_the_servers_chosen() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator, parts).await;
            let to = |done: &str| Ok(format!("/servers/blocks?done={done}"));
            let block = "network=+203.0.113.0%2F24+&duration=24&server=0&server=1";
            assert_eq!(posted(port, "/servers/block", block).await, to("blocked"));
            let blocked = |id: u32, hours: Option<u64>| {
                let network = "203.0.113.0/24".to_owned();
                (id, Change::AddBlock { network, hours })
            };
            assert_eq!(
                changes.try_iter().collect::<Vec<_>>(),
                [blocked(0, Some(24)), blocked(1, Some(24))]
            );
            let forever = "network=203.0.113.0%2F24&duration=lifted&server=1";
            assert_eq!(posted(port, "/servers/block", forever).await, to("blocked"));
            assert_eq!(changes.try_iter().collect::<Vec<_>>(), [blocked(1, None)]);
            let lift = "network=198.51.100.0%2F24&server=1";
            assert_eq!(posted(port, "/servers/unblock", lift).await, to("lifted"));
            let lifted = Change::RemoveBlock {
                network: NETWORK.to_owned(),
            };
            assert_eq!(changes.try_iter().collect::<Vec<_>>(), [(1, lifted)]);
            for (path, fields, why) in [
                (
                    "/servers/unblock",
                    "network=198.51.100.0%2F24&server=2",
                    "vpn3: could not lift the block of 198.51.100.0/24: its token is a viewer",
                ),
                (
                    "/servers/block",
                    "network=198.51.100.0%2F24&duration=24",
                    "Choose at least one server.",
                ),
                (
                    "/servers/block",
                    "network=198.51.100.0%2F24&duration=soon&server=1",
                    "'soon' is not a duration",
                ),
            ] {
                let page = posted(port, path, fields).await.unwrap_err();
                has(&page, &[why]);
            }
        });
    }
}
