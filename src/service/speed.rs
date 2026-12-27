//! The Speed card on the Settings page's Connections tab: what this server
//! uses to move the VPN's traffic faster.

use super::*;
use crate::protocol::SpeedView;

impl Service {
    /// What this server uses now to move the VPN's traffic faster.
    pub(super) fn speed_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let bursts = self.settings_record()?.is_some_and(|settings| {
            settings
                .iter()
                .any(|setting| setting.name == "PACKET_BURSTS" && setting.running == "true")
        });
        let config = ServerConfig::read(&self.ocserv_config)?;
        Ok(Response::Speed {
            view: SpeedView {
                bursts,
                chacha20_first: crate::speed::prefers_chacha20(&config.tls_priorities()),
                found: (self.read_speed)(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::speed::Found;

    /// What the card gets from a server whose record of settings has
    /// PACKET_BURSTS with `running` and whose ocserv.conf is `config`.
    fn speed(running: &str, config: &str, read: fn() -> Result<Found, String>) -> SpeedView {
        let mut fixture = Fixture::new(|_| {});
        let (session, _csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        record(
            &fixture,
            &format!("PACKET_BURSTS\treload\tdefault\t{running}\n"),
        );
        std::fs::write(&fixture.service.ocserv_config, config).unwrap();
        fixture.service.read_speed = read;
        assert_eq!(
            fixture.service.handle(
                Request::Speed {
                    session: "another".to_owned(),
                },
                MOMENT,
            ),
            Response::Denied
        );
        match fixture.service.handle(Request::Speed { session }, MOMENT) {
            Response::Speed { view } => view,
            other => panic!("expected the Speed card's view, got {other:?}"),
        }
    }

    #[test]
    fn the_speed_card_gets_the_setting_the_preferred_cipher_and_what_the_kernel_shows() {
        assert_eq!(
            speed(
                "true",
                "tls-priorities = \"NORMAL:-CIPHER-ALL:+CHACHA20-POLY1305:+AES-256-GCM\"\n",
                || {
                    Ok(Found {
                        sessions: 4,
                        in_bursts: 3,
                        aes: Some(false),
                    })
                },
            ),
            SpeedView {
                bursts: true,
                chacha20_first: true,
                found: Ok(Found {
                    sessions: 4,
                    in_bursts: 3,
                    aes: Some(false),
                }),
            }
        );
        assert_eq!(
            speed("false", "tcp-port = 4443\n", || {
                Err("/proc/cpuinfo: access denied".to_owned())
            }),
            SpeedView {
                bursts: false,
                chacha20_first: false,
                found: Err("/proc/cpuinfo: access denied".to_owned()),
            }
        );
    }
}
