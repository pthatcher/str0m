//! ECDSA signing and verification through the CryptoKit bridge.

use der::Decode;
use dimpl::crypto::{Buf, HashAlgorithm, KeyProvider, NamedGroup};
use dimpl::crypto::{SignatureAlgorithm, SignatureVerifier, SigningKey as SigningKeyTrait};
use dimpl::{CryptoError, CryptoOperation};
use spki::ObjectIdentifier;
use x509_cert::Certificate as X509Certificate;

use crate::cryptokit::{self, Group};

#[derive(Debug)]
pub(super) struct AppleCryptoKeyProvider;

impl KeyProvider for AppleCryptoKeyProvider {
    fn load_private_key(&self, key_der: &[u8]) -> Result<Box<dyn SigningKeyTrait>, CryptoError> {
        if let Ok(pem) = std::str::from_utf8(key_der) {
            if pem.contains("-----BEGIN") {
                let (_, doc) =
                    pkcs8::Document::from_pem(pem).map_err(|_| CryptoError::InvalidPrivateKey)?;
                return self.load_private_key(doc.as_bytes());
            }
        }

        let info = pkcs8::PrivateKeyInfoRef::from_der(key_der).ok();
        let sec1_der = info
            .as_ref()
            .map_or(key_der, |info| info.private_key.as_bytes());
        let ec =
            sec1::EcPrivateKey::try_from(sec1_der).map_err(|_| CryptoError::InvalidPrivateKey)?;
        let outer_curve = if let Some(info) = &info {
            if info.algorithm.oid != OID_EC_PUBLIC_KEY {
                return Err(CryptoError::InvalidPrivateKey);
            }
            Some(
                info.algorithm
                    .parameters_oid()
                    .map_err(|_| CryptoError::InvalidPrivateKey)?,
            )
        } else {
            None
        };
        let inner_curve = ec.parameters.map(|sec1::EcParameters::NamedCurve(oid)| oid);
        let conflicting_curves =
            outer_curve.is_some() && inner_curve.is_some() && outer_curve != inner_curve;
        if conflicting_curves {
            return Err(CryptoError::InvalidPrivateKey);
        }
        let group = match outer_curve.or(inner_curve) {
            Some(OID_P256) => Group::P256,
            Some(OID_P384) => Group::P384,
            None if ec.private_key.len() == 32 => Group::P256,
            None if ec.private_key.len() == 48 => Group::P384,
            _ => return Err(CryptoError::InvalidPrivateKey),
        };
        if ec.private_key.is_empty() {
            return Err(CryptoError::InvalidPrivateKey);
        }
        let key = cryptokit::SigningKey::new(group, ec.private_key)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(EcdsaSigningKey { key, group }))
    }
}

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

struct EcdsaSigningKey {
    key: cryptokit::SigningKey,
    group: Group,
}

impl std::fmt::Debug for EcdsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdsaSigningKey")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl SigningKeyTrait for EcdsaSigningKey {
    fn sign(
        &mut self,
        data: &[u8],
        hash_alg: HashAlgorithm,
        out: &mut Buf,
    ) -> Result<(), CryptoError> {
        let key_hash = self.hash_algorithm();
        if hash_alg != key_hash {
            return Err(CryptoError::SigningKeyHashMismatch {
                key_hash,
                requested: hash_alg,
            });
        }
        let mut signature = [0; 104];
        let len = self
            .key
            .sign(data, &mut signature)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::Sign))?;
        out.clear();
        out.extend_from_slice(&signature[..len]);
        Ok(())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        match self.group {
            Group::P256 => HashAlgorithm::SHA256,
            Group::P384 => HashAlgorithm::SHA384,
            Group::X25519 => unreachable!("not a signing curve"),
        }
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        match self.group {
            Group::P256 => &[HashAlgorithm::SHA256],
            Group::P384 => &[HashAlgorithm::SHA384],
            Group::X25519 => unreachable!("not a signing curve"),
        }
    }
}

#[derive(Debug)]
pub(super) struct AppleCryptoSignatureVerifier;

impl SignatureVerifier for AppleCryptoSignatureVerifier {
    fn verify_signature(
        &self,
        cert_der: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: HashAlgorithm,
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        if sig_alg != SignatureAlgorithm::ECDSA {
            return Err(CryptoError::UnsupportedSignatureAlgorithm(sig_alg));
        }
        let cert =
            X509Certificate::from_der(cert_der).map_err(|_| CryptoError::CertificateParseFailed)?;
        let spki = cert.tbs_certificate().subject_public_key_info();
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err(CryptoError::UnsupportedPublicKeyAlgorithm);
        }
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|params| params.decode_as::<ObjectIdentifier>().ok());
        let (group, named_group) = match curve {
            Some(OID_P256) => (Group::P256, NamedGroup::Secp256r1),
            Some(OID_P384) => (Group::P384, NamedGroup::Secp384r1),
            _ => return Err(CryptoError::InvalidSubjectPublicKey),
        };
        let public_key = spki
            .subject_public_key
            .as_bytes()
            .ok_or(CryptoError::InvalidSubjectPublicKey)?;
        let hash_size = match hash_alg {
            HashAlgorithm::SHA256 => 32,
            HashAlgorithm::SHA384 => 48,
            _ => {
                return Err(CryptoError::UnsupportedSignaturePair {
                    signature: sig_alg,
                    hash: hash_alg,
                });
            }
        };
        cryptokit::verify(group, hash_size, public_key, data, signature).map_err(|_| {
            CryptoError::SignatureVerificationFailed {
                signature: sig_alg,
                hash: hash_alg,
                group: named_group,
            }
        })
    }
}

pub(super) static KEY_PROVIDER: AppleCryptoKeyProvider = AppleCryptoKeyProvider;
pub(super) static SIGNATURE_VERIFIER: AppleCryptoSignatureVerifier = AppleCryptoSignatureVerifier;

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;

    #[test]
    fn certificate_and_pkcs8_signatures_round_trip() {
        let cert = crate::default_provider()
            .dtls_provider
            .generate_certificate()
            .unwrap();
        #[derive(der::Sequence)]
        struct CertificateParts<'a> {
            tbs: der::asn1::AnyRef<'a>,
            algorithm: der::asn1::AnyRef<'a>,
            signature: der::asn1::BitStringRef<'a>,
        }
        let parsed = CertificateParts::from_der(&cert.certificate).unwrap();
        let tbs = parsed.tbs.to_der().unwrap();
        SIGNATURE_VERIFIER
            .verify_signature(
                &cert.certificate,
                &tbs,
                parsed.signature.as_bytes().unwrap(),
                HashAlgorithm::SHA256,
                SignatureAlgorithm::ECDSA,
            )
            .unwrap();

        let mut key = KEY_PROVIDER.load_private_key(&cert.private_key).unwrap();
        let mut signature = Buf::new();
        key.sign(
            b"handshake transcript",
            HashAlgorithm::SHA256,
            &mut signature,
        )
        .unwrap();
        SIGNATURE_VERIFIER
            .verify_signature(
                &cert.certificate,
                b"handshake transcript",
                &signature,
                HashAlgorithm::SHA256,
                SignatureAlgorithm::ECDSA,
            )
            .unwrap();
        assert!(
            SIGNATURE_VERIFIER
                .verify_signature(
                    &cert.certificate,
                    b"altered transcript",
                    &signature,
                    HashAlgorithm::SHA256,
                    SignatureAlgorithm::ECDSA,
                )
                .is_err()
        );
        assert!(
            key.sign(b"message", HashAlgorithm::SHA384, &mut signature)
                .is_err()
        );
    }

    #[test]
    fn import_sec1_without_public_point_and_reject_invalid_scalar() {
        let ec = sec1::EcPrivateKey {
            private_key: &[1; 32],
            parameters: Some(sec1::EcParameters::NamedCurve(OID_P256)),
            public_key: None,
        };
        let mut key = KEY_PROVIDER
            .load_private_key(&ec.to_der().unwrap())
            .unwrap();
        key.sign(b"message", HashAlgorithm::SHA256, &mut Buf::new())
            .unwrap();
        let empty = sec1::EcPrivateKey {
            private_key: &[],
            ..ec
        };
        assert!(
            KEY_PROVIDER
                .load_private_key(&empty.to_der().unwrap())
                .is_err()
        );
        let zero = sec1::EcPrivateKey {
            private_key: &[0; 32],
            ..ec
        };
        assert!(
            KEY_PROVIDER
                .load_private_key(&zero.to_der().unwrap())
                .is_err()
        );
    }
}
