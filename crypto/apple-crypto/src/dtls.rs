//! DTLS implementation using dimpl with Apple CommonCrypto backend.

use dimpl::{Config, Dtls, DtlsCertificate};
use std::sync::Arc;
use std::time::Instant;
use str0m_proto::crypto::CryptoError;
use str0m_proto::crypto::DtlsVersion;
use str0m_proto::crypto::dtls::ProtocolVersion;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider};

// Certificate Generation

fn generate_certificate_impl() -> Result<DtlsCert, CryptoError> {
    let private_key = crate::cryptokit::SigningKey::new(crate::cryptokit::Group::P256, &[])
        .map_err(|e| CryptoError::Other(format!("Failed to generate key pair: {e:?}")))?;
    let mut scalar = [0; 32];
    let mut public_key = [0; 65];
    private_key
        .export(&mut scalar, &mut public_key)
        .map_err(|e| CryptoError::Other(format!("Failed to export key pair: {e:?}")))?;

    let mut serial = [0u8; 16];
    security_framework::random::SecRandom::default()
        .copy_bytes(&mut serial)
        .map_err(|_| CryptoError::Other("Failed to generate random serial".into()))?;
    serial[0] &= 0x7F; // Ensure positive

    let certificate = crate::cert::build_self_signed_certificate(
        "WebRTC",
        serial,
        &public_key,
        |tbs_certificate| {
            let mut signature = [0; 72];
            let len = private_key
                .sign(tbs_certificate, &mut signature)
                .map_err(|e| CryptoError::Other(format!("Failed to sign: {e:?}")))?;
            Ok(signature[..len].to_vec())
        },
    )?;

    let private_key_der = crate::cert::build_pkcs8(&scalar, &public_key)?;

    Ok(DtlsCert {
        certificate,
        private_key: private_key_der,
    })
}

// DTLS Provider Implementation
#[derive(Debug)]
pub(crate) struct AppleCryptoDtlsProvider;

impl DtlsProvider for AppleCryptoDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        generate_certificate_impl().ok()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let dimpl_cert = DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };

        // Create a dimpl Config with Apple CommonCrypto crypto provider
        // ICE verifies return routability before DTLS, making server cookies redundant.
        let mut builder = Config::builder().use_server_cookie(false);
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        if self.is_test() {
            // We need the DTLS impl to be deterministic for the BWE tests.
            builder = builder.dangerously_set_rng_seed(42);
        }

        let config = builder
            .with_crypto_provider(crate::dimpl_provider::default_provider())
            .build()
            .map_err(|e| CryptoError::Other(format!("dimpl config creation failed: {e}")))?;

        let config = Arc::new(config);
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => Dtls::new_auto(config, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "Unsupported DTLS version: {dtls_version}"
                )));
            }
        };

        Ok(Box::new(AppleCryptoDtlsInstance { dtls }))
    }
}

// DTLS Instance Wrapper

struct AppleCryptoDtlsInstance {
    dtls: Dtls,
}

impl std::fmt::Debug for AppleCryptoDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppleCryptoDtlsInstance").finish()
    }
}

impl DtlsInstance for AppleCryptoDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn generate_self_signed_certificate() {
        let cert = super::generate_certificate_impl().unwrap();
        assert_eq!(150, cert.private_key.len());
    }

    #[test]
    fn handshake_and_application_data_for_both_versions() {
        for version in [DtlsVersion::Dtls12, DtlsVersion::Dtls13] {
            let now = Instant::now();
            let cert = generate_certificate_impl().unwrap();
            let provider = AppleCryptoDtlsProvider;
            let mut client = provider.new_dtls(&cert, now, version, None).unwrap();
            let mut server = provider.new_dtls(&cert, now, version, None).unwrap();
            client.set_active(true);
            server.set_active(false);
            let mut connected = [false; 2];
            let mut received = [false; 2];
            let mut buffer = [0; 2048];
            for tick in 0..100 {
                let time = now + Duration::from_millis(tick * 10);
                client.handle_timeout(time).unwrap();
                server.handle_timeout(time).unwrap();
                for side in 0..2 {
                    let (sender, receiver) = if side == 0 {
                        (&mut client, &mut server)
                    } else {
                        (&mut server, &mut client)
                    };
                    for _ in 0..100 {
                        match sender.poll_output(&mut buffer) {
                            DtlsOutput::Packet(packet) => receiver.handle_packet(packet).unwrap(),
                            DtlsOutput::Connected => {
                                connected[side] = true;
                                sender.send_application_data(b"hello").unwrap();
                            }
                            DtlsOutput::ApplicationData(data) => {
                                assert_eq!(data, b"hello");
                                received[side] = true;
                            }
                            DtlsOutput::Timeout(_) => break,
                            _ => {}
                        }
                    }
                }
                if received == [true; 2] {
                    break;
                }
            }
            assert_eq!(connected, [true; 2], "{version:?}");
            assert_eq!(received, [true; 2], "{version:?}");
            let expected = match version {
                DtlsVersion::Dtls12 => ProtocolVersion::DTLS1_2,
                DtlsVersion::Dtls13 => ProtocolVersion::DTLS1_3,
                _ => unreachable!(),
            };
            assert_eq!(client.protocol_version(), Some(expected));
            assert_eq!(server.protocol_version(), Some(expected));
        }
    }
}
