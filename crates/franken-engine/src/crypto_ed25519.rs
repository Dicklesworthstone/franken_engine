//! Ed25519 primitives and RFC 8410 key codecs used by native WebCrypto.
//!
//! This adapter has no guest values or entropy source. Callers own policy,
//! provenance, resource admission and the random seed. The explicit ed25519
//! zeroize feature also wipes KeypairBytes and its private DER encoder scratch.

use ed25519::pkcs8::{
    DecodePublicKey, EncodePrivateKey, EncodePublicKey, KeypairBytes, PrivateKeyInfo,
    PublicKeyBytes,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ed25519KeyError;

pub(crate) fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub(crate) fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

pub(crate) fn ed25519_verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    // Dalek's decoder accepts ZIP-215 encodings. WebCrypto requires RFC 8032
    // point decoding, so reject a noncanonical A before strict verification.
    if key.to_edwards().compress().to_bytes() != *public {
        return false;
    }
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    // This rejects small-order A/R, noncanonical S and noncanonical R.
    key.verify_strict(message, &signature).is_ok()
}

pub(crate) fn ed25519_import_spki(bytes: &[u8]) -> Result<[u8; 32], Ed25519KeyError> {
    // Preserve all 32-byte encodings here. Curve-point validation belongs to
    // verification; raw, JWK and SPKI imports must have the same behavior.
    PublicKeyBytes::from_public_key_der(bytes)
        .map(|key| key.0)
        .map_err(|_| Ed25519KeyError)
}

pub(crate) fn ed25519_import_pkcs8(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, Ed25519KeyError> {
    let info = PrivateKeyInfo::try_from(bytes).map_err(|_| Ed25519KeyError)?;
    // Check the optional public length while the seed is still borrowed.
    // Otherwise the upstream decoder can copy it into a plain array before
    // discovering an invalid optional public key and constructing its owner.
    if info.public_key.is_some_and(|public| public.len() != 32) {
        return Err(Ed25519KeyError);
    }
    let pair = KeypairBytes::try_from(info).map_err(|_| Ed25519KeyError)?;
    let _validated = SigningKey::try_from(&pair).map_err(|_| Ed25519KeyError)?;
    Ok(Zeroizing::new(pair.secret_key))
}

pub(crate) fn ed25519_export_spki(public: &[u8; 32]) -> Result<Vec<u8>, Ed25519KeyError> {
    PublicKeyBytes(*public)
        .to_public_key_der()
        .map(|document| document.as_bytes().to_vec())
        .map_err(|_| Ed25519KeyError)
}

pub(crate) fn ed25519_export_pkcs8(seed: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, Ed25519KeyError> {
    let pair = KeypairBytes {
        secret_key: *seed,
        // WebCrypto exports PrivateKeyInfo version 0, not OneAsymmetricKey.
        public_key: None,
    };
    let document = pair.to_pkcs8_der().map_err(|_| Ed25519KeyError)?;
    Ok(Zeroizing::new(document.as_bytes().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);
        input
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid fixture hex"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    #[test]
    fn rfc8032_signatures_and_public_keys() {
        // RFC 8032 section 7.1, tests 1 and 2.
        for (seed, public, message, signature) in [
            (
                SEED,
                PUBLIC,
                "",
                concat!(
                    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
                ),
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                concat!(
                    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
                ),
            ),
        ] {
            let seed: [u8; 32] = hex(seed).try_into().unwrap();
            let public: [u8; 32] = hex(public).try_into().unwrap();
            let message = hex(message);
            let expected = hex(signature);
            assert_eq!(ed25519_public_key(&seed), public);
            assert_eq!(ed25519_sign(&seed, &message).as_slice(), expected);
            assert!(ed25519_verify(&public, &message, &expected));
            assert!(!ed25519_verify(&public, b"tampered", &expected));
        }
    }

    #[test]
    fn malformed_and_small_order_signatures_are_false() {
        let seed: [u8; 32] = hex(SEED).try_into().unwrap();
        let public: [u8; 32] = hex(PUBLIC).try_into().unwrap();
        let signature = ed25519_sign(&seed, b"");
        for length in [0, 1, 32, 63, 65, 128] {
            assert!(!ed25519_verify(&public, b"", &vec![0; length]));
        }
        let mut noncanonical_s = signature;
        noncanonical_s[63] |= 0x80;
        assert!(!ed25519_verify(&public, b"", &noncanonical_s));
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut identity_signature = [0; 64];
        identity_signature[0] = 1;
        assert!(!ed25519_verify(&identity, b"", &identity_signature));
        assert!(!ed25519_verify(&public, b"", &identity_signature));
        assert!(!ed25519_verify(&[0xff; 32], b"", &signature));
    }

    #[test]
    fn rfc8410_codecs_round_trip_exact_der() {
        let seed: [u8; 32] = hex(SEED).try_into().unwrap();
        let public: [u8; 32] = hex(PUBLIC).try_into().unwrap();
        let pkcs8 = hex(&format!("302e020100300506032b657004220420{SEED}"));
        let spki = hex(&format!("302a300506032b6570032100{PUBLIC}"));
        assert_eq!(*ed25519_import_pkcs8(&pkcs8).unwrap(), seed);
        assert_eq!(ed25519_import_spki(&spki).unwrap(), public);
        assert_eq!(*ed25519_export_pkcs8(&seed).unwrap(), pkcs8);
        assert_eq!(ed25519_export_spki(&public).unwrap(), spki);
    }

    #[test]
    fn codecs_reject_wrong_oid_parameters_trailing_and_nested_seed() {
        let pkcs8 = hex(&format!("302e020100300506032b657004220420{SEED}"));
        let spki = hex(&format!("302a300506032b6570032100{PUBLIC}"));
        for (bytes, is_private, oid_offset) in [(pkcs8, true, 11), (spki, false, 8)] {
            let rejected = |bytes: &[u8]| {
                if is_private {
                    ed25519_import_pkcs8(bytes).is_err()
                } else {
                    ed25519_import_spki(bytes).is_err()
                }
            };
            let mut wrong_oid = bytes.clone();
            wrong_oid[oid_offset] ^= 1;
            assert!(rejected(&wrong_oid));
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(rejected(&trailing));
            assert!(rejected(&bytes[..bytes.len() - 1]));
        }
        let null_private = hex(&format!("3030020100300706032b6570050004220420{SEED}"));
        let null_public = hex(&format!("302c300706032b65700500032100{PUBLIC}"));
        assert!(ed25519_import_pkcs8(&null_private).is_err());
        assert!(ed25519_import_spki(&null_public).is_err());
        let unnested_seed = hex(&format!("302c020100300506032b65700420{SEED}"));
        assert!(ed25519_import_pkcs8(&unnested_seed).is_err());
    }

    #[test]
    fn spki_preserves_non_curve_public_bytes_for_verify_to_reject() {
        for public in [[0xff; 32], [0; 32]] {
            let spki = ed25519_export_spki(&public).unwrap();
            assert_eq!(ed25519_import_spki(&spki).unwrap(), public);
            assert!(!ed25519_verify(&public, b"", &[0; 64]));
        }
    }

    #[test]
    fn optional_public_key_must_match_the_private_seed() {
        let seed: [u8; 32] = hex(SEED).try_into().unwrap();
        let public: [u8; 32] = hex(PUBLIC).try_into().unwrap();
        let pair = KeypairBytes {
            secret_key: seed,
            public_key: Some(PublicKeyBytes(public)),
        };
        let document = pair.to_pkcs8_der().unwrap();
        assert_eq!(*ed25519_import_pkcs8(document.as_bytes()).unwrap(), seed);
        let mut inconsistent = Zeroizing::new(document.as_bytes().to_vec());
        let last = inconsistent.last_mut().unwrap();
        *last ^= 1;
        assert!(ed25519_import_pkcs8(&inconsistent).is_err());
    }
}
