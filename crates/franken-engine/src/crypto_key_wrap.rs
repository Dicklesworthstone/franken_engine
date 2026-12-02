//! RFC 3394 AES Key Wrap over RustCrypto's existing AES 0.8 implementation.
//!
//! Runtime callers admit memory and all six passes of work before entering
//! this leaf. Output buffers are owned by Zeroizing before the primitive can
//! write any bytes, including unauthenticated unwrap output on an error path.

use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AesKwError {
    InvalidKeyLength,
    InvalidInputLength,
    AllocationFailed,
    AuthenticationFailed,
}

impl std::fmt::Display for AesKwError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidKeyLength => "AES-KW requires a 128, 192 or 256-bit key",
            Self::InvalidInputLength => "Invalid AES-KW input length",
            Self::AllocationFailed => "AES-KW output allocation failed",
            Self::AuthenticationFailed => "AES-KW authentication failed",
        })
    }
}

impl std::error::Error for AesKwError {}

/// RFC 3394 requires at least two 64-bit plaintext blocks and adds one
/// 64-bit integrity register. Padding is a serialization decision for JWK,
/// never part of this raw-key primitive (RFC 5649 is a different algorithm).
pub(crate) fn aes_kw_output_length(input: usize, unwrap: bool) -> Result<usize, AesKwError> {
    if !input.is_multiple_of(8) || input < if unwrap { 24 } else { 16 } {
        return Err(AesKwError::InvalidInputLength);
    }
    if unwrap {
        Ok(input - 8)
    } else {
        input.checked_add(8).ok_or(AesKwError::InvalidInputLength)
    }
}

pub(crate) fn aes_kw_transform(
    key: &[u8],
    input: &[u8],
    unwrap: bool,
) -> Result<Zeroizing<Vec<u8>>, AesKwError> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(AesKwError::InvalidKeyLength);
    }
    let length = aes_kw_output_length(input.len(), unwrap)?;
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(length)
        .map_err(|_| AesKwError::AllocationFailed)?;
    output.resize(length, 0);

    // aes-kw 0.2 shares aes 0.8 with the engine. Its expanded AES schedules
    // therefore inherit the engine's enabled zeroize feature. The borrowed
    // slice APIs cannot introduce an unaccounted output allocation.
    macro_rules! transform {
        ($kind:ty) => {{
            let kek = <$kind>::try_from(key).map_err(|_| AesKwError::InvalidKeyLength)?;
            if unwrap {
                kek.unwrap(input, &mut output)
            } else {
                kek.wrap(input, &mut output)
            }
        }};
    }
    let transformed = match key.len() {
        16 => transform!(aes_kw::KekAes128),
        24 => transform!(aes_kw::KekAes192),
        32 => transform!(aes_kw::KekAes256),
        _ => unreachable!("validated AES-KW key length"),
    };
    transformed.map_err(|error| match error {
        aes_kw::Error::IntegrityCheckFailed => AesKwError::AuthenticationFailed,
        aes_kw::Error::InvalidKekSize { .. } => AesKwError::InvalidKeyLength,
        aes_kw::Error::InvalidDataSize | aes_kw::Error::InvalidOutputSize { .. } => {
            AesKwError::InvalidInputLength
        }
    })?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 3394 sections 4.1-4.6, covering every AES KEK size and all three
    // AES key-data sizes. These are independent published known answers.
    const VECTORS: [(&str, &str, &str); 6] = [
        (
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "00112233445566778899aabbccddeeff",
            "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "00112233445566778899aabbccddeeff0001020304050607",
            "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff0001020304050607",
            "a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
            "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
        ),
    ];

    #[test]
    fn rfc3394_known_answers() {
        for (key, plaintext, ciphertext) in VECTORS {
            let key = hex::decode(key).unwrap();
            let plaintext = hex::decode(plaintext).unwrap();
            let ciphertext = hex::decode(ciphertext).unwrap();
            assert_eq!(
                &*aes_kw_transform(&key, &plaintext, false).unwrap(),
                &ciphertext
            );
            assert_eq!(
                &*aes_kw_transform(&key, &ciphertext, true).unwrap(),
                &plaintext
            );
        }
    }

    #[test]
    fn tamper_and_wrong_key_never_return_plaintext() {
        for (key, _, ciphertext) in VECTORS {
            let mut key = hex::decode(key).unwrap();
            let ciphertext = hex::decode(ciphertext).unwrap();
            for index in 0..ciphertext.len() {
                let mut tampered = ciphertext.clone();
                tampered[index] ^= 1;
                assert_eq!(
                    aes_kw_transform(&key, &tampered, true),
                    Err(AesKwError::AuthenticationFailed),
                );
            }
            key[0] ^= 1;
            assert_eq!(
                aes_kw_transform(&key, &ciphertext, true),
                Err(AesKwError::AuthenticationFailed),
            );
        }
    }

    #[test]
    fn rejects_invalid_key_and_payload_lengths() {
        for length in [0, 1, 8, 15, 17, 23, 25, 31, 33] {
            assert_eq!(
                aes_kw_transform(&vec![0; length], &[0; 16], false),
                Err(AesKwError::InvalidKeyLength),
            );
        }
        for length in [0, 1, 8, 15, 17, 23, 25, 31] {
            assert_eq!(
                aes_kw_transform(&[0; 16], &vec![0; length], false),
                Err(AesKwError::InvalidInputLength),
            );
        }
        for length in [0, 1, 8, 16, 23, 25, 31] {
            assert_eq!(
                aes_kw_transform(&[0; 16], &vec![0; length], true),
                Err(AesKwError::InvalidInputLength),
            );
        }
        assert_eq!(
            aes_kw_output_length(usize::MAX - 7, false),
            Err(AesKwError::InvalidInputLength),
        );
    }
}
