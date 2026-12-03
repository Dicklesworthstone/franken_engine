//! X25519 primitives and RFC 8410 codecs used by native WebCrypto.
//!
//! This adapter has no guest callbacks or entropy source. The caller supplies
//! private bytes and owns authority, provenance and resource admission.
//! x25519-dalek's explicit zeroize feature wipes StaticSecret and SharedSecret;
//! private codec buffers are allocated under Zeroizing before being populated.

use ed25519::pkcs8::{
    ObjectIdentifier, PrivateKeyInfo,
    spki::{
        AlgorithmIdentifierRef, SubjectPublicKeyInfoRef,
        der::{
            Decode, Encode,
            asn1::{BitStringRef, OctetStringRef},
        },
    },
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const X25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const X25519_ALGORITHM: AlgorithmIdentifierRef<'static> = AlgorithmIdentifierRef {
    oid: X25519_OID,
    parameters: None,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct X25519KeyError;

pub(crate) fn x25519_public_key(private: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private);
    PublicKey::from(&secret).to_bytes()
}

pub(crate) fn x25519_shared_secret(
    private: &[u8; 32],
    public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, X25519KeyError> {
    let secret = StaticSecret::from(*private);
    let shared = secret.diffie_hellman(&PublicKey::from(*public));
    // WebCrypto requires this constant-time check before any requested length
    // truncation, including a request for zero bits. Dalek applies RFC 7748's
    // scalar clamping, public high-bit masking and field reduction itself.
    if !shared.was_contributory() {
        return Err(X25519KeyError);
    }
    let mut result = Zeroizing::new([0; 32]);
    result.copy_from_slice(shared.as_bytes());
    Ok(result)
}

pub(crate) fn x25519_import_spki(bytes: &[u8]) -> Result<[u8; 32], X25519KeyError> {
    let info = SubjectPublicKeyInfoRef::from_der(bytes).map_err(|_| X25519KeyError)?;
    if info.algorithm.oid != X25519_OID || info.algorithm.parameters.is_some() {
        return Err(X25519KeyError);
    }
    // Public-key import preserves all 32 input bytes. In particular, it must
    // not reject a noncanonical field encoding or preemptively reject a small
    // order point: the required all-zero check belongs to key agreement.
    info.subject_public_key
        .as_bytes()
        .ok_or(X25519KeyError)?
        .try_into()
        .map_err(|_| X25519KeyError)
}

pub(crate) fn x25519_import_pkcs8(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, X25519KeyError> {
    let info = PrivateKeyInfo::try_from(bytes).map_err(|_| X25519KeyError)?;
    if info.algorithm.oid != X25519_OID || info.algorithm.parameters.is_some() {
        return Err(X25519KeyError);
    }
    // RFC 8410 nests CurvePrivateKey (an OCTET STRING) inside the PKCS#8
    // privateKey OCTET STRING. Validate borrowed material before copying it.
    let nested = OctetStringRef::from_der(info.private_key).map_err(|_| X25519KeyError)?;
    if nested.as_bytes().len() != 32 || info.public_key.is_some_and(|public| public.len() != 32) {
        return Err(X25519KeyError);
    }
    let mut private = Zeroizing::new([0; 32]);
    private.copy_from_slice(nested.as_bytes());
    if let Some(public) = info.public_key
        && !bool::from(public.ct_eq(x25519_public_key(&private).as_slice()))
    {
        return Err(X25519KeyError);
    }
    Ok(private)
}

pub(crate) fn x25519_export_spki(public: &[u8; 32]) -> Result<Vec<u8>, X25519KeyError> {
    SubjectPublicKeyInfoRef {
        algorithm: X25519_ALGORITHM,
        subject_public_key: BitStringRef::from_bytes(public).map_err(|_| X25519KeyError)?,
    }
    .to_der()
    .map_err(|_| X25519KeyError)
}

pub(crate) fn x25519_export_pkcs8(
    private: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, X25519KeyError> {
    let mut nested = Zeroizing::new([0; 34]);
    OctetStringRef::new(private)
        .map_err(|_| X25519KeyError)?
        .encode_to_slice(&mut nested[..])
        .map_err(|_| X25519KeyError)?;
    // Omit the optional public key: WebCrypto exports version-0 PrivateKeyInfo.
    let info = PrivateKeyInfo::new(X25519_ALGORITHM, &nested[..]);
    let length = usize::try_from(info.encoded_len().map_err(|_| X25519KeyError)?)
        .map_err(|_| X25519KeyError)?;
    let mut result = Zeroizing::new(vec![0; length]);
    info.encode_to_slice(result.as_mut_slice())
        .map_err(|_| X25519KeyError)?;
    Ok(result)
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
                let digit = |byte| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid fixture hex"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    fn key(input: &str) -> [u8; 32] {
        hex(input).try_into().unwrap()
    }

    // RFC 7748 section 6.1:
    // https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1
    const ALICE_PRIVATE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const BOB_PRIVATE: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    fn private_document(nested: &[u8], public: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
        let mut info = PrivateKeyInfo::new(X25519_ALGORITHM, nested);
        info.public_key = public;
        let length = usize::try_from(info.encoded_len().unwrap()).unwrap();
        let mut result = Zeroizing::new(vec![0; length]);
        info.encode_to_slice(result.as_mut_slice()).unwrap();
        result
    }

    #[test]
    fn rfc7748_public_keys_and_bilateral_shared_secret() {
        let alice = key(ALICE_PRIVATE);
        let bob = key(BOB_PRIVATE);
        assert_eq!(x25519_public_key(&alice), key(ALICE_PUBLIC));
        assert_eq!(x25519_public_key(&bob), key(BOB_PUBLIC));
        assert_eq!(
            *x25519_shared_secret(&alice, &key(BOB_PUBLIC)).unwrap(),
            key(SHARED)
        );
        assert_eq!(
            *x25519_shared_secret(&bob, &key(ALICE_PUBLIC)).unwrap(),
            key(SHARED)
        );
    }

    #[test]
    fn rfc7748_arbitrary_scalar_and_point_vectors() {
        // RFC 7748 section 5.2, including a public input with its high bit set.
        for (private, public, expected) in [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ] {
            assert_eq!(
                *x25519_shared_secret(&key(private), &key(public)).unwrap(),
                key(expected)
            );
        }
    }

    #[test]
    fn public_inputs_are_masked_and_reduced_only_during_agreement() {
        let private = key(ALICE_PRIVATE);
        let mut base = [0; 32];
        base[0] = 9;
        let mut high_bit = base;
        high_bit[31] = 0x80;
        // p + 9, where p = 2^255 - 19, is a noncanonical encoding of u = 9.
        let mut noncanonical = [0xff; 32];
        noncanonical[0] = 0xf6;
        noncanonical[31] = 0x7f;
        let mut both = noncanonical;
        both[31] |= 0x80;
        for public in [base, high_bit, noncanonical, both] {
            assert_eq!(
                *x25519_shared_secret(&private, &public).unwrap(),
                key(ALICE_PUBLIC)
            );
            let der = x25519_export_spki(&public).unwrap();
            assert_eq!(x25519_import_spki(&der).unwrap(), public);
        }
    }

    #[test]
    fn noncontributory_points_and_their_high_bit_aliases_are_rejected() {
        let mut one = [0; 32];
        one[0] = 1;
        let mut p_minus_one = [0xff; 32];
        p_minus_one[0] = 0xec;
        p_minus_one[31] = 0x7f;
        let mut p = p_minus_one;
        p[0] = 0xed;
        let mut p_plus_one = p_minus_one;
        p_plus_one[0] = 0xee;
        for private in [key(ALICE_PRIVATE), key(BOB_PRIVATE), [0; 32], [0xff; 32]] {
            for public in [[0; 32], one, p_minus_one, p, p_plus_one] {
                for set_high_bit in [false, true] {
                    let mut encoded = public;
                    if set_high_bit {
                        encoded[31] |= 0x80;
                    }
                    assert_eq!(
                        x25519_shared_secret(&private, &encoded),
                        Err(X25519KeyError)
                    );
                    // Importing a low-order public encoding is permitted;
                    // agreement is the operation that must reject it.
                    let der = x25519_export_spki(&encoded).unwrap();
                    assert_eq!(x25519_import_spki(&der).unwrap(), encoded);
                }
            }
        }
    }

    #[test]
    fn private_serialization_preserves_bits_that_agreement_clamps() {
        let private = key(ALICE_PRIVATE);
        let mut equivalent = private;
        equivalent[0] ^= 7;
        equivalent[31] ^= 0xc0;
        assert_eq!(x25519_public_key(&equivalent), key(ALICE_PUBLIC));
        assert_eq!(
            *x25519_shared_secret(&equivalent, &key(BOB_PUBLIC)).unwrap(),
            key(SHARED)
        );
        for candidate in [private, equivalent, [0; 32], [0xff; 32]] {
            let der = x25519_export_pkcs8(&candidate).unwrap();
            assert_eq!(*x25519_import_pkcs8(&der).unwrap(), candidate);
        }
        assert_ne!(
            *x25519_export_pkcs8(&private).unwrap(),
            *x25519_export_pkcs8(&equivalent).unwrap()
        );
    }

    #[test]
    fn rfc8410_codecs_match_exact_der() {
        // RFC 8410 sections 3, 4 and 7: id-X25519, absent parameters,
        // byte-aligned public BIT STRING and nested private OCTET STRING.
        // https://www.rfc-editor.org/rfc/rfc8410.html
        let private = key(ALICE_PRIVATE);
        let public = key(ALICE_PUBLIC);
        let pkcs8 = hex(&format!("302e020100300506032b656e04220420{ALICE_PRIVATE}"));
        let spki = hex(&format!("302a300506032b656e032100{ALICE_PUBLIC}"));
        assert_eq!(*x25519_import_pkcs8(&pkcs8).unwrap(), private);
        assert_eq!(x25519_import_spki(&spki).unwrap(), public);
        assert_eq!(*x25519_export_pkcs8(&private).unwrap(), pkcs8);
        assert_eq!(x25519_export_spki(&public).unwrap(), spki);
    }

    #[test]
    fn spki_rejects_bad_algorithm_lengths_alignment_and_der() {
        let public = key(ALICE_PUBLIC);
        let valid = hex(&format!("302a300506032b656e032100{ALICE_PUBLIC}"));
        for oid in [0x6f, 0x70, 0x71] {
            let mut wrong = valid.clone();
            wrong[8] = oid;
            assert!(x25519_import_spki(&wrong).is_err());
        }
        for parameters in ["0500", "0400"] {
            let encoded = hex(&format!(
                "302c300706032b656e{parameters}032100{ALICE_PUBLIC}"
            ));
            assert!(x25519_import_spki(&encoded).is_err());
        }
        for length in [0, 31, 33] {
            let bytes = [0x12; 33];
            let encoded = SubjectPublicKeyInfoRef {
                algorithm: X25519_ALGORITHM,
                subject_public_key: BitStringRef::from_bytes(&bytes[..length]).unwrap(),
            }
            .to_der()
            .unwrap();
            assert!(x25519_import_spki(&encoded).is_err());
        }
        let mut unaligned = valid.clone();
        unaligned[11] = 1; // The final public byte is even: valid DER, 255 bits.
        assert!(x25519_import_spki(&unaligned).is_err());
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(x25519_import_spki(&trailing).is_err());
        let mut noncanonical_length = vec![0x30, 0x81, 0x2a];
        noncanonical_length.extend_from_slice(&valid[2..]);
        assert!(x25519_import_spki(&noncanonical_length).is_err());
        for length in 0..valid.len() {
            assert!(x25519_import_spki(&valid[..length]).is_err());
        }
        for unusual in [[0; 32], [0xff; 32], public] {
            assert_eq!(
                x25519_import_spki(&x25519_export_spki(&unusual).unwrap()).unwrap(),
                unusual
            );
        }
    }

    #[test]
    fn pkcs8_rejects_bad_algorithm_version_and_der() {
        let valid = hex(&format!("302e020100300506032b656e04220420{ALICE_PRIVATE}"));
        for oid in [0x6f, 0x70, 0x71] {
            let mut wrong = valid.clone();
            wrong[11] = oid;
            assert!(x25519_import_pkcs8(&wrong).is_err());
        }
        for parameters in ["0500", "0400"] {
            let encoded = hex(&format!(
                "3030020100300706032b656e{parameters}04220420{ALICE_PRIVATE}"
            ));
            assert!(x25519_import_pkcs8(&encoded).is_err());
        }
        for version in [1, 2, 0x80] {
            let mut wrong = valid.clone();
            wrong[4] = version;
            assert!(x25519_import_pkcs8(&wrong).is_err());
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(x25519_import_pkcs8(&trailing).is_err());
        let mut noncanonical_length = vec![0x30, 0x81, 0x2e];
        noncanonical_length.extend_from_slice(&valid[2..]);
        assert!(x25519_import_pkcs8(&noncanonical_length).is_err());
        for length in 0..valid.len() {
            assert!(x25519_import_pkcs8(&valid[..length]).is_err());
        }
    }

    #[test]
    fn pkcs8_requires_one_exactly_32_byte_nested_octet_string() {
        let private = key(ALICE_PRIVATE);
        let nested = hex(&format!("0420{ALICE_PRIVATE}"));
        let mut nested_trailing = nested.clone();
        nested_trailing.push(0);
        let double_nested = OctetStringRef::new(&nested).unwrap().to_der().unwrap();
        for malformed in [private.to_vec(), nested_trailing, double_nested] {
            assert!(x25519_import_pkcs8(&private_document(&malformed, None)).is_err());
        }
        for length in [0, 31, 33] {
            let bytes = [0x12; 33];
            let malformed = OctetStringRef::new(&bytes[..length])
                .unwrap()
                .to_der()
                .unwrap();
            assert!(x25519_import_pkcs8(&private_document(&malformed, None)).is_err());
        }
    }

    #[test]
    fn optional_public_key_must_match_private_material_and_version() {
        let private = key(ALICE_PRIVATE);
        let public = key(ALICE_PUBLIC);
        let nested = hex(&format!("0420{ALICE_PRIVATE}"));
        let valid = private_document(&nested, Some(&public));
        assert_eq!(*x25519_import_pkcs8(&valid).unwrap(), private);
        let mut mismatched = public;
        mismatched[0] ^= 1;
        assert!(x25519_import_pkcs8(&private_document(&nested, Some(&mismatched))).is_err());
        let bytes = [0; 33];
        for length in [0, 31, 33] {
            assert!(
                x25519_import_pkcs8(&private_document(&nested, Some(&bytes[..length]))).is_err()
            );
        }
        let mut wrong_version = valid.clone();
        wrong_version[4] = 0;
        assert!(x25519_import_pkcs8(&wrong_version).is_err());
    }
}
