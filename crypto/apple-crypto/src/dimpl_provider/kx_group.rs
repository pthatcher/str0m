//! Ephemeral key agreement through the CryptoKit bridge.

use dimpl::crypto::{ActiveKeyExchange, Buf, NamedGroup, SupportedKxGroup};
use dimpl::{CryptoError, CryptoOperation};

use crate::cryptokit::{Agreement, Group};

#[derive(Debug)]
struct KxGroup(NamedGroup, Group);

impl SupportedKxGroup for KxGroup {
    fn name(&self) -> NamedGroup {
        self.0
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        buf.clear();
        buf.resize(self.1.public_len(), 0);
        let key = Agreement::new(self.1, &mut buf)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        Ok(Box::new(KeyExchange {
            key,
            public_key: buf,
            group: self.0,
        }))
    }
}

struct KeyExchange {
    key: Agreement,
    public_key: Buf,
    group: NamedGroup,
}

impl std::fmt::Debug for KeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyExchange")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for KeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let mut secret = [0; 48];
        let len = self
            .key
            .complete(peer_pub, &mut secret)
            .map_err(|_| CryptoError::InvalidPublicKey(self.group))?;
        out.clear();
        out.extend_from_slice(&secret[..len]);
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

pub(super) static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &KxGroup(NamedGroup::X25519, Group::X25519),
    &KxGroup(NamedGroup::Secp256r1, Group::P256),
    &KxGroup(NamedGroup::Secp384r1, Group::P384),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agree_and_reject_invalid_peers_for_every_group() {
        for group in ALL_KX_GROUPS {
            let alice = group.start_exchange(Buf::new()).unwrap();
            let bob = group.start_exchange(Buf::new()).unwrap();
            let alice_public = alice.pub_key().to_vec();
            let bob_public = bob.pub_key().to_vec();
            let mut alice_secret = Buf::new();
            let mut bob_secret = Buf::new();
            alice.complete(&bob_public, &mut alice_secret).unwrap();
            bob.complete(&alice_public, &mut bob_secret).unwrap();
            assert_eq!(&alice_secret[..], &bob_secret[..]);
            assert!(alice_secret.iter().any(|byte| *byte != 0));
            let expected_len = if group.name() == NamedGroup::Secp384r1 {
                48
            } else {
                32
            };
            assert_eq!(alice_secret.len(), expected_len);
            for peer in [&[][..], &vec![0; alice_public.len()][..]] {
                let exchange = group.start_exchange(Buf::new()).unwrap();
                let mut out = Buf::new();
                out.extend_from_slice(b"unchanged");
                assert!(exchange.complete(peer, &mut out).is_err());
                assert_eq!(&out[..], b"unchanged");
            }
        }
    }
}
