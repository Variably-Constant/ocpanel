//! What one web worker tells every other: that a portal session signed out,
//! that an RDP page reported input, that the metrics port moved. Each item
//! goes into one SubEtha PubSubRing in this process's memory, which any
//! worker publishes to without waiting for the others, and SubEtha's
//! notifier set then wakes every worker's follower, which reads the items
//! after the last it read and acts on what its own worker has. A follower
//! that falls a whole ring behind skips what it missed; the terminals' and
//! viewers' own checks with the helper still end a signed-out session's
//! within their interval.

use std::sync::OnceLock;

use subetha_cxc::cross_process_notifier::NotifierSet;
use subetha_cxc::protocol_pubsub::{PUBSUB_PAYLOAD_BYTES, PubSubReadError, PubSubRing};

/// The items the ring has room for before a new one writes over the oldest.
pub const SLOTS: usize = 4096;

/// One thing a worker tells the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// The portal session whose token has this SHA-256 signed out.
    SignedOut([u8; 32]),
    /// The page of an open RDP desktop reported input: its session's token
    /// digest, and the desktop's key.
    RdpActive([u8; 32], [u8; 16]),
    /// The metrics port's settings changed.
    MetricsMoved,
}

const SIGNED_OUT: u8 = 1;
const RDP_ACTIVE: u8 = 2;
const METRICS_MOVED: u8 = 3;

impl Item {
    /// The item as a ring slot's payload: its kind, then its bytes.
    fn encode(self) -> [u8; PUBSUB_PAYLOAD_BYTES] {
        let mut bytes = [0; PUBSUB_PAYLOAD_BYTES];
        match self {
            Item::SignedOut(digest) => {
                bytes[0] = SIGNED_OUT;
                bytes[1..33].copy_from_slice(&digest);
            }
            Item::RdpActive(digest, desktop) => {
                bytes[0] = RDP_ACTIVE;
                bytes[1..33].copy_from_slice(&digest);
                bytes[33..49].copy_from_slice(&desktop);
            }
            Item::MetricsMoved => bytes[0] = METRICS_MOVED,
        }
        bytes
    }

    fn decode(bytes: &[u8; PUBSUB_PAYLOAD_BYTES]) -> Result<Item, String> {
        let mut digest = [0; 32];
        digest.copy_from_slice(&bytes[1..33]);
        match bytes[0] {
            SIGNED_OUT => Ok(Item::SignedOut(digest)),
            RDP_ACTIVE => {
                let mut desktop = [0; 16];
                desktop.copy_from_slice(&bytes[33..49]);
                Ok(Item::RdpActive(digest, desktop))
            }
            METRICS_MOVED => Ok(Item::MetricsMoved),
            other => Err(format!("an item of unknown kind {other} was published")),
        }
    }
}

/// The ring, and the notifiers of this process's followers.
struct Fanout {
    ring: PubSubRing,
    notifiers: NotifierSet,
}

/// This process's ring and notifiers, made on first use.
fn fanout() -> Result<&'static Fanout, String> {
    static FANOUT: OnceLock<Result<Fanout, String>> = OnceLock::new();
    FANOUT
        .get_or_init(|| {
            let ring = PubSubRing::create_anon(SLOTS)
                .map_err(|error| format!("the workers' ring could not be made: {error}"))?;
            Ok(Fanout {
                ring,
                notifiers: NotifierSet::anon(),
            })
        })
        .as_ref()
        .map_err(String::clone)
}

/// Tells every worker's follower `item`, this worker's own included.
pub fn publish(item: Item) -> Result<(), String> {
    let fanout = fanout()?;
    fanout.ring.publish(&item.encode());
    fanout.notifiers.signal();
    Ok(())
}

/// Passes `act` each item published after `position` and before the ring's
/// head, moving `position` past it; stops at one still being written, which
/// signals the notifiers once it lands. A position written over is skipped.
fn read_new(ring: &PubSubRing, position: &mut u64, act: &mut impl FnMut(Item)) {
    while *position < ring.head() {
        let mut bytes = [0; PUBSUB_PAYLOAD_BYTES];
        match ring.read_at(*position, &mut bytes) {
            Ok(()) => {
                *position += 1;
                match Item::decode(&bytes) {
                    Ok(item) => act(item),
                    Err(error) => crate::console::log_warn!("web", "{error}"),
                }
            }
            Err(PubSubReadError::Pending) => return,
            Err(PubSubReadError::Lost) => {
                let head = ring.head();
                crate::console::log_warn!(
                    "web",
                    "a worker fell {} items behind the others and skipped them",
                    head - *position
                );
                *position = head;
            }
        }
    }
}

/// Passes `act` every item published from now on, for as long as the worker
/// runs. A thread of the worker's own waits on its notifier and wakes the
/// follower, which reads the ring inside the worker's runtime. The thread
/// ends once the follower is gone, and ends the follower when the notifier
/// can no longer be waited on.
pub async fn follow(mut act: impl FnMut(Item)) -> Result<(), String> {
    let fanout = fanout()?;
    let notifier = fanout
        .notifiers
        .attach()
        .map_err(|error| format!("a worker could not attach to the others' ring: {error}"))?;
    let (wakes, mut woken) = tokio::sync::mpsc::unbounded_channel::<()>();
    std::thread::Builder::new()
        .name("fanout-wait".to_owned())
        .spawn(move || {
            loop {
                // wait gives false only when the notifier can no longer be
                // waited on; a signal does not end it.
                if !notifier.wait(-1) {
                    crate::console::log_warn!(
                        "web",
                        "a worker's notifier could not be waited on, so its follower stops"
                    );
                    return;
                }
                notifier.drain();
                if wakes.send(()).is_err() {
                    return;
                }
            }
        })
        .map_err(|error| format!("a worker's notifier thread could not start: {error}"))?;
    let mut position = fanout.ring.head();
    while woken.recv().await.is_some() {
        read_new(&fanout.ring, &mut position, &mut act);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_item_reads_back_as_it_was_published() {
        let items = [
            Item::SignedOut([7; 32]),
            Item::RdpActive([8; 32], [9; 16]),
            Item::MetricsMoved,
        ];
        for item in items {
            assert_eq!(Item::decode(&item.encode()), Ok(item));
        }
        let mut unknown = [0; PUBSUB_PAYLOAD_BYTES];
        unknown[0] = 99;
        assert!(Item::decode(&unknown).is_err());
    }

    #[test]
    fn a_reader_takes_each_new_item_once_and_skips_what_was_written_over() {
        let ring = PubSubRing::create_anon(4).unwrap();
        let mut position = ring.head();
        let mut seen = Vec::new();
        ring.publish(&Item::SignedOut([1; 32]).encode());
        ring.publish(&Item::MetricsMoved.encode());
        read_new(&ring, &mut position, &mut |item| seen.push(item));
        read_new(&ring, &mut position, &mut |item| seen.push(item));
        assert_eq!(seen, [Item::SignedOut([1; 32]), Item::MetricsMoved]);
        for byte in 2..=7 {
            ring.publish(&Item::SignedOut([byte; 32]).encode());
        }
        seen.clear();
        read_new(&ring, &mut position, &mut |item| seen.push(item));
        assert_eq!(position, ring.head());
        assert!(seen.len() < 6, "{seen:?}");
    }

    #[test]
    fn a_follower_wakes_for_items_published_on_another_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let digest = [42; 32];
        let seen = runtime.block_on(async {
            let (tell, told) = tokio::sync::oneshot::channel::<Item>();
            let mut tell = Some(tell);
            let follower = tokio::spawn(follow(move |item| {
                if item == Item::SignedOut(digest)
                    && let Some(tell) = tell.take()
                {
                    tell.send(item).unwrap();
                }
            }));
            tokio::task::yield_now().await;
            let publisher = std::thread::spawn(move || publish(Item::SignedOut(digest)));
            let seen = tokio::time::timeout(std::time::Duration::from_secs(5), told)
                .await
                .unwrap()
                .unwrap();
            publisher.join().unwrap().unwrap();
            follower.abort();
            seen
        });
        assert_eq!(seen, Item::SignedOut(digest));
    }
}
