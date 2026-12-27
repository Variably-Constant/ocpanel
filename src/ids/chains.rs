//! The firewall's part in intrusion detection on a plain host: the rules that
//! give Suricata the tunnels' packets, beside the admin's own rules, which
//! stay as they are. Copies go to an NFLOG group, and where the kernel can
//! have packets wait, the packets themselves go through netfilter queues,
//! where they pass while no program reads them, unless IDS_UNCHECKED says
//! otherwise. With nftables the rules are a table of their own, with iptables
//! chains of their own in the raw and mangle tables.

#[cfg(unix)]
use crate::firewall::Backend;
use crate::host_firewall::TUNNELS;
use crate::net::Network;

use super::{FIRST_QUEUE, LOG_GROUP, Unchecked};

/// The nftables table.
pub const TABLE: &str = "inet vpn_ids";

/// The chains made with iptables, each with its table.
pub const IPTABLES_CHAINS: [(&str, &str); 5] = [
    ("raw", POOLS),
    ("raw", QUEUE_IN),
    ("mangle", COPY_IN),
    ("mangle", COPY_OUT),
    ("mangle", QUEUE_OUT),
];
const POOLS: &str = "VPN_IDS_POOLS";
const QUEUE_IN: &str = "VPN_QUEUE_IN";
const COPY_IN: &str = "VPN_IDS_IN";
const COPY_OUT: &str = "VPN_IDS_OUT";
const QUEUE_OUT: &str = "VPN_QUEUE_OUT";

/// What the rules are made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chains {
    /// How many queues the packets are spread over, one for each processor.
    pub queues: u64,
    /// Whether the kernel can have packets wait in them.
    pub can_queue: bool,
    /// Whether the kernel can check where a packet comes from.
    pub source_check: bool,
    /// The networks VPN clients get their addresses from.
    pub pools: Vec<Network>,
    /// What happens to a packet while no program reads its queue.
    pub unchecked: Unchecked,
}

impl Chains {
    /// The queues as a range with `between` between its ends, or the one
    /// there is.
    fn range(&self, between: char) -> String {
        range(self.queues, between)
    }

    /// The nft script that replaces the table whole, in one transaction.
    ///
    /// A packet from a tunnel is checked where it arrives, before the
    /// firewall policy can drop it, and one to a tunnel where it leaves,
    /// unless it came from one, so a packet between two clients is checked
    /// once. A packet that names another client's address as its source never
    /// gets that far, from a tunnel or from outside, so no one can have a
    /// user locked with it. Suricata does not check the checksums of copies,
    /// so the copies are made behind the connection tracking, which has: a
    /// faulty packet of a TCP connection, which its receiver would ignore, is
    /// left out.
    pub fn nft(&self) -> String {
        let mut text = format!("table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n");
        if self.can_queue {
            text.push_str(&self.nft_queues("ids_queue_in", "daddr"));
            text.push_str(&self.nft_queues("ids_queue_out", "saddr"));
        }
        text.push_str(
            "    chain ids_in {\n        type filter hook prerouting priority raw; policy accept;\n",
        );
        if self.source_check {
            text.push_str(&format!(
                "        iifname \"{TUNNELS}*\" fib saddr . iif oif missing drop\n"
            ));
            for pool in &self.pools {
                let ip = match pool.is_ipv4() {
                    true => "ip",
                    false => "ip6",
                };
                text.push_str(&format!(
                    "        iifname != \"{TUNNELS}*\" {ip} saddr {pool} fib saddr . iif oif \
                     missing drop\n"
                ));
            }
        }
        if self.can_queue {
            text.push_str(&format!(
                "        iifname \"{TUNNELS}*\" jump ids_queue_in\n"
            ));
        }
        text.push_str(&format!(
            "    }}\n    chain ids_copies {{\n        \
             type filter hook prerouting priority mangle; policy accept;\n        \
             iifname \"{TUNNELS}*\" ct state invalid tcp flags & (ack | rst) != 0 accept\n        \
             iifname \"{TUNNELS}*\" log group {LOG_GROUP}\n    }}\n    \
             chain ids_out {{\n        \
             type filter hook postrouting priority filter; policy accept;\n        \
             oifname \"{TUNNELS}*\" iifname != \"{TUNNELS}*\" log group {LOG_GROUP}\n"
        ));
        if self.can_queue {
            text.push_str(&format!(
                "        oifname \"{TUNNELS}*\" iifname != \"{TUNNELS}*\" jump ids_queue_out\n"
            ));
        }
        text.push_str("    }\n}\n");
        text
    }

    /// The chain `name`, which has packets wait in the queues. `side` is the
    /// address of a packet that is this server's own when the packet goes to
    /// it or comes from it. With [`Unchecked::Drop`] only such a packet passes
    /// while no program reads the queue.
    fn nft_queues(&self, name: &str, side: &str) -> String {
        let range = self.range('-');
        let mut text = format!("    chain {name} {{\n");
        if self.unchecked == Unchecked::Drop && self.source_check {
            text.push_str(&format!(
                "        fib {side} type local queue num {range} bypass\n"
            ));
        }
        let bypass = match self.unchecked {
            Unchecked::Pass => " bypass",
            Unchecked::Drop | Unchecked::DropAll => "",
        };
        text.push_str(&format!("        queue num {range}{bypass}\n    }}\n"));
        text
    }

    /// The chains of one address family for iptables, which has no hook that
    /// sees both the interface a packet came in on and the one it leaves
    /// through but the forwarding one; the packets this server sends itself
    /// come through the outgoing one.
    pub fn iptables(&self, v4: bool) -> Vec<Chain> {
        let from = format!("-i {TUNNELS}+");
        let to = format!("! -i {TUNNELS}+ -o {TUNNELS}+");
        let mut chains = Vec::new();
        if self.source_check {
            chains.push(Chain {
                table: "raw",
                name: POOLS,
                parents: &["PREROUTING"],
                last: false,
                rules: self
                    .pools
                    .iter()
                    .filter(|pool| pool.is_ipv4() == v4)
                    .map(|pool| format!("! {from} -s {pool} -m rpfilter --invert -j DROP"))
                    .collect(),
            });
        }
        let copies = format!("-j NFLOG --nflog-group {LOG_GROUP}");
        let faulty = |flag: &str| {
            format!(
                "{from} -p tcp --tcp-flags {flag} {flag} -m conntrack --ctstate INVALID -j RETURN"
            )
        };
        chains.push(Chain {
            table: "mangle",
            name: COPY_IN,
            parents: &["PREROUTING"],
            last: false,
            rules: vec![faulty("ACK"), faulty("RST"), format!("{from} {copies}")],
        });
        chains.push(Chain {
            table: "mangle",
            name: COPY_OUT,
            parents: &["FORWARD", "OUTPUT"],
            last: false,
            rules: vec![format!("{to} {copies}")],
        });
        if self.can_queue {
            // The target ends its table's rules for a packet, so the jumps to
            // these go behind every other rule.
            chains.push(Chain {
                table: "raw",
                name: QUEUE_IN,
                parents: &["PREROUTING"],
                last: true,
                rules: self.iptables_queues(&from, "--dst-type"),
            });
            chains.push(Chain {
                table: "mangle",
                name: QUEUE_OUT,
                parents: &["FORWARD", "OUTPUT"],
                last: true,
                rules: self.iptables_queues(&to, "--src-type"),
            });
        }
        chains
    }

    /// The rules that have the packets `matched` names wait in the queues, as
    /// [`Chains::nft_queues`] has them.
    fn iptables_queues(&self, matched: &str, side: &str) -> Vec<String> {
        let queue = iptables_queue(self.queues);
        match self.unchecked {
            Unchecked::Pass => vec![format!("{matched} {queue} --queue-bypass")],
            Unchecked::Drop => vec![
                format!("{matched} -m addrtype {side} LOCAL {queue} --queue-bypass"),
                format!("{matched} {queue}"),
            ],
            Unchecked::DropAll => vec![format!("{matched} {queue}")],
        }
    }
}

/// `count` queues as a range with `between` between its ends: 800-823 as nft
/// reads one, or 800:823 as iptables and Suricata do; a single queue as its
/// number alone.
pub fn range(count: u64, between: char) -> String {
    match count {
        0 | 1 => FIRST_QUEUE.to_string(),
        more => format!("{FIRST_QUEUE}{between}{}", FIRST_QUEUE + more - 1),
    }
}

/// The iptables target that has a packet wait in one of `count` queues.
fn iptables_queue(count: u64) -> String {
    match count {
        0 | 1 => format!("-j NFQUEUE --queue-num {FIRST_QUEUE}"),
        more => format!("-j NFQUEUE --queue-balance {}", range(more, ':')),
    }
}

/// One of the chains for iptables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub table: &'static str,
    pub name: &'static str,
    /// The built-in chains that jump to it.
    pub parents: &'static [&'static str],
    /// Whether those jumps stand behind every other rule there, or before.
    pub last: bool,
    /// What follows `-A <name>` for each of its rules.
    pub rules: Vec<String>,
}

#[cfg(unix)]
mod system {
    use super::{Backend, Chain, Chains, IPTABLES_CHAINS, TABLE, iptables_queue, range};
    use crate::firewall::{has_ipv6, iptables, run};

    /// Runs `program` and reports whether it succeeded.
    fn succeeds(program: &str, args: &[&str], input: &[u8]) -> Result<bool, String> {
        Ok(crate::command::run(program, args, input)?.status.success())
    }

    /// The arguments of an iptables command: `start`, and then the words of
    /// `rest`.
    fn with<'text>(start: &[&'text str], rest: &'text str) -> Vec<&'text str> {
        start
            .iter()
            .copied()
            .chain(rest.split_whitespace())
            .collect()
    }

    /// Loads the rules on `backend` in place of those that are there. With
    /// nftables that is one change; with iptables the jumps stay while each
    /// chain gets its new rules.
    pub fn load(chains: &Chains, backend: Backend) -> Result<(), String> {
        if backend == Backend::Nftables {
            return run("nft", &["-f", "-"], chains.nft().as_bytes()).map(|_printed| ());
        }
        for v4 in [true, false] {
            if v4 || has_ipv6() {
                for chain in chains.iptables(v4) {
                    load_chain(iptables(v4), &chain)?;
                }
            }
        }
        Ok(())
    }

    fn load_chain(program: &str, chain: &Chain) -> Result<(), String> {
        let Chain {
            table,
            name,
            parents,
            last,
            rules,
        } = chain;
        let make = match succeeds(program, &["-w", "-t", table, "-S", name], b"")? {
            true => "-F",
            false => "-N",
        };
        run(program, &["-w", "-t", table, make, name], b"")?;
        for rule in rules {
            run(program, &with(&["-w", "-t", table, "-A", name], rule), b"")?;
        }
        for parent in *parents {
            let there = succeeds(program, &["-w", "-t", table, "-C", parent, "-j", name], b"")?;
            // A rule that another program added since stands behind the jump
            // that has to be the last one.
            if there && *last {
                run(program, &["-w", "-t", table, "-D", parent, "-j", name], b"")?;
            }
            match (last, there) {
                (true, _) => run(program, &["-w", "-t", table, "-A", parent, "-j", name], b"")?,
                (false, false) => run(
                    program,
                    &["-w", "-t", table, "-I", parent, "1", "-j", name],
                    b"",
                )?,
                (false, true) => continue,
            };
        }
        Ok(())
    }

    /// Whether the rules are still loaded on `backend`: another program can
    /// take them out, as nftables' own service does when it loads its file.
    pub fn loaded(backend: Backend) -> Result<bool, String> {
        match backend {
            Backend::Nftables => {
                let table: Vec<&str> = TABLE.split(' ').collect();
                succeeds("nft", &[&["list", "table"], table.as_slice()].concat(), b"")
            }
            Backend::Iptables => succeeds(
                iptables(true),
                &[
                    "-w",
                    "-t",
                    "mangle",
                    "-C",
                    "PREROUTING",
                    "-j",
                    super::COPY_IN,
                ],
                b"",
            ),
        }
    }

    /// Takes the rules out on `backend`; ones that are not there are no
    /// error.
    pub fn remove(backend: Backend) -> Result<(), String> {
        if backend == Backend::Nftables {
            let gone = format!("table {TABLE}\ndelete table {TABLE}\n");
            return run("nft", &["-f", "-"], gone.as_bytes()).map(|_printed| ());
        }
        for v4 in [true, false] {
            if v4 || has_ipv6() {
                for (table, name) in IPTABLES_CHAINS {
                    remove_chain(iptables(v4), table, name)?;
                }
            }
        }
        Ok(())
    }

    fn remove_chain(program: &str, table: &str, name: &str) -> Result<(), String> {
        if !succeeds(program, &["-w", "-t", table, "-S", name], b"")? {
            return Ok(());
        }
        let jump = format!("-j {name}");
        for line in run(program, &["-w", "-t", table, "-S"], b"")?.lines() {
            let Some(rule) = line.strip_prefix("-A ") else {
                continue;
            };
            if rule.ends_with(&jump) {
                run(program, &with(&["-w", "-t", table, "-D"], rule), b"")?;
            }
        }
        for how in ["-F", "-X"] {
            run(program, &["-w", "-t", table, how, name], b"")?;
        }
        Ok(())
    }

    /// Whether the kernel can have packets wait in `count` queues on
    /// `backend`: a rule that does so loads into a chain nothing jumps to,
    /// which is then taken out.
    pub fn can_queue(count: u64, backend: Backend) -> Result<bool, String> {
        if backend == Backend::Nftables {
            let probe = format!(
                "table inet ocpanel_queues {{\n    chain probe {{\n        \
                 queue num {} bypass\n    }}\n}}\n",
                range(count, '-')
            );
            let works = succeeds("nft", &["-f", "-"], probe.as_bytes())?;
            run(
                "nft",
                &["-f", "-"],
                b"table inet ocpanel_queues\ndelete table inet ocpanel_queues\n",
            )?;
            return Ok(works);
        }
        const PROBE: &str = "OCPANEL_QUEUES";
        let program = iptables(true);
        run(program, &["-w", "-t", "raw", "-N", PROBE], b"")?;
        let rule = format!("{} --queue-bypass", iptables_queue(count));
        let works = succeeds(
            program,
            &with(&["-w", "-t", "raw", "-A", PROBE], &rule),
            b"",
        )?;
        for how in ["-F", "-X"] {
            run(program, &["-w", "-t", "raw", how, PROBE], b"")?;
        }
        Ok(works)
    }
}

#[cfg(unix)]
pub use system::{can_queue, load, loaded, remove};

#[cfg(test)]
mod tests {
    use super::*;

    fn chains(unchecked: Unchecked) -> Chains {
        Chains {
            queues: 8,
            can_queue: true,
            source_check: true,
            pools: ["10.9.8.0/24", "fd00:9::/64"]
                .map(|text| Network::parse(text).unwrap())
                .to_vec(),
            unchecked,
        }
    }

    #[test]
    fn nftables_checks_each_packet_once_and_passes_it_while_nothing_reads_the_queues() {
        assert_eq!(
            chains(Unchecked::Pass).nft(),
            "table inet vpn_ids\n\
             delete table inet vpn_ids\n\
             table inet vpn_ids {\n    \
             chain ids_queue_in {\n        \
             queue num 800-807 bypass\n    \
             }\n    \
             chain ids_queue_out {\n        \
             queue num 800-807 bypass\n    \
             }\n    \
             chain ids_in {\n        \
             type filter hook prerouting priority raw; policy accept;\n        \
             iifname \"vpns*\" fib saddr . iif oif missing drop\n        \
             iifname != \"vpns*\" ip saddr 10.9.8.0/24 fib saddr . iif oif missing drop\n        \
             iifname != \"vpns*\" ip6 saddr fd00:9::/64 fib saddr . iif oif missing drop\n        \
             iifname \"vpns*\" jump ids_queue_in\n    \
             }\n    \
             chain ids_copies {\n        \
             type filter hook prerouting priority mangle; policy accept;\n        \
             iifname \"vpns*\" ct state invalid tcp flags & (ack | rst) != 0 accept\n        \
             iifname \"vpns*\" log group 8\n    \
             }\n    \
             chain ids_out {\n        \
             type filter hook postrouting priority filter; policy accept;\n        \
             oifname \"vpns*\" iifname != \"vpns*\" log group 8\n        \
             oifname \"vpns*\" iifname != \"vpns*\" jump ids_queue_out\n    \
             }\n\
             }\n"
        );
    }

    #[test]
    fn a_packet_nothing_checks_is_dropped_as_chosen() {
        let server = chains(Unchecked::Drop).nft();
        assert!(server.contains(
            "chain ids_queue_in {\n        fib daddr type local queue num 800-807 bypass\n        \
             queue num 800-807\n    }"
        ));
        assert!(server.contains(
            "chain ids_queue_out {\n        fib saddr type local queue num 800-807 bypass\n        \
             queue num 800-807\n    }"
        ));
        let none = chains(Unchecked::DropAll).nft();
        assert!(!none.contains("bypass"), "{none}");
        assert!(!none.contains("type local"), "{none}");
    }

    #[test]
    fn a_kernel_without_queues_or_routes_to_look_up_gets_the_copies_alone() {
        let plain = Chains {
            can_queue: false,
            source_check: false,
            ..chains(Unchecked::Pass)
        };
        let text = plain.nft();
        assert!(!text.contains("queue"), "{text}");
        assert!(!text.contains("fib"), "{text}");
        assert_eq!(text.matches("log group 8").count(), 2);
        let names: Vec<&str> = plain
            .iptables(true)
            .iter()
            .map(|chain| chain.name)
            .collect();
        assert_eq!(names, ["VPN_IDS_IN", "VPN_IDS_OUT"]);
    }

    #[test]
    fn iptables_puts_the_queues_behind_every_other_rule() {
        let made = chains(Unchecked::Pass).iptables(true);
        let shown: Vec<(&str, &str, &[&str], bool)> = made
            .iter()
            .map(|chain| (chain.table, chain.name, chain.parents, chain.last))
            .collect();
        assert_eq!(
            shown,
            [
                ("raw", "VPN_IDS_POOLS", &["PREROUTING"][..], false),
                ("mangle", "VPN_IDS_IN", &["PREROUTING"][..], false),
                ("mangle", "VPN_IDS_OUT", &["FORWARD", "OUTPUT"][..], false),
                ("raw", "VPN_QUEUE_IN", &["PREROUTING"][..], true),
                ("mangle", "VPN_QUEUE_OUT", &["FORWARD", "OUTPUT"][..], true),
            ]
        );
        assert_eq!(
            made[0].rules,
            ["! -i vpns+ -s 10.9.8.0/24 -m rpfilter --invert -j DROP"]
        );
        assert_eq!(
            made[1].rules,
            [
                "-i vpns+ -p tcp --tcp-flags ACK ACK -m conntrack --ctstate INVALID -j RETURN",
                "-i vpns+ -p tcp --tcp-flags RST RST -m conntrack --ctstate INVALID -j RETURN",
                "-i vpns+ -j NFLOG --nflog-group 8",
            ]
        );
        assert_eq!(
            made[2].rules,
            ["! -i vpns+ -o vpns+ -j NFLOG --nflog-group 8"]
        );
        assert_eq!(
            made[3].rules,
            ["-i vpns+ -j NFQUEUE --queue-balance 800:807 --queue-bypass"]
        );
        let six = chains(Unchecked::Pass).iptables(false);
        assert_eq!(
            six[0].rules,
            ["! -i vpns+ -s fd00:9::/64 -m rpfilter --invert -j DROP"]
        );
    }

    #[test]
    fn iptables_drops_what_nothing_checks_as_chosen() {
        let rules = |unchecked| {
            let made = chains(unchecked).iptables(true);
            made[4].rules.clone()
        };
        assert_eq!(
            rules(Unchecked::Drop),
            [
                "! -i vpns+ -o vpns+ -m addrtype --src-type LOCAL -j NFQUEUE --queue-balance \
                 800:807 --queue-bypass",
                "! -i vpns+ -o vpns+ -j NFQUEUE --queue-balance 800:807",
            ]
        );
        assert_eq!(
            rules(Unchecked::DropAll),
            ["! -i vpns+ -o vpns+ -j NFQUEUE --queue-balance 800:807"]
        );
    }

    #[test]
    fn one_processor_has_one_queue() {
        let single = Chains {
            queues: 1,
            ..chains(Unchecked::Pass)
        };
        assert!(single.nft().contains("queue num 800 bypass"));
        assert_eq!(
            single.iptables(true)[3].rules,
            ["-i vpns+ -j NFQUEUE --queue-num 800 --queue-bypass"]
        );
        assert_eq!(range(1, ':'), "800");
        assert_eq!(range(24, ':'), "800:823");
    }

    #[test]
    fn every_chain_made_is_one_that_is_taken_out_again() {
        for v4 in [true, false] {
            for chain in chains(Unchecked::Drop).iptables(v4) {
                assert!(
                    IPTABLES_CHAINS.contains(&(chain.table, chain.name)),
                    "{}",
                    chain.name
                );
            }
        }
    }
}
