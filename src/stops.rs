//! The signals that stop the helper, SIGTERM and SIGINT. Handlers take them
//! and no thread blocks them: a program starts with every signal blocked that
//! is blocked where it is started, so an ocserv the helper restarts could
//! never be stopped again. A handler ends with the start of a new program.

use std::future::poll_fn;
use std::task::Poll;

use nix::sys::signal::Signal;
use tokio::runtime::{Builder, Runtime};
use tokio::signal::unix::{self, SignalKind, signal};

/// SIGTERM and SIGINT, taken from the moment this was made.
pub struct Stops {
    runtime: Runtime,
    terminate: unix::Signal,
    interrupt: unix::Signal,
}

impl Stops {
    /// Takes both signals from now on. One that comes before [`Stops::wait`]
    /// ends that wait at once.
    pub fn take() -> std::io::Result<Stops> {
        let runtime = Builder::new_current_thread().enable_io().build()?;
        let inside = runtime.enter();
        let terminate = signal(SignalKind::terminate())?;
        let interrupt = signal(SignalKind::interrupt())?;
        drop(inside);
        Ok(Stops {
            runtime,
            terminate,
            interrupt,
        })
    }

    /// Waits for one of the signals and returns it.
    pub fn wait(self) -> Signal {
        let Stops {
            runtime,
            mut terminate,
            mut interrupt,
        } = self;
        runtime.block_on(poll_fn(|context| {
            if terminate.poll_recv(context).is_ready() {
                Poll::Ready(Signal::SIGTERM)
            } else if interrupt.poll_recv(context).is_ready() {
                Poll::Ready(Signal::SIGINT)
            } else {
                Poll::Pending
            }
        }))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;

    #[test]
    fn a_stop_ends_the_wait_and_is_not_blocked_in_a_program_started_meanwhile() {
        let stops = Stops::take().unwrap();
        let ran = crate::command::run("cat", &["/proc/self/status"], &[]).unwrap();
        let blocked = ran
            .stdout
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"));
        assert_eq!(blocked.map(str::trim), Some("0000000000000000"));
        kill(Pid::this(), Signal::SIGTERM).unwrap();
        assert_eq!(stops.wait(), Signal::SIGTERM);
    }
}
