//! Callback-free AES-CBC and AES-CTR over the existing AES implementation.
//!
//! CBC follows NIST SP 800-38A §6.2 with the PKCS#7 padding required by
//! WebCrypto. CTR follows §6.5 and Appendix B.1, incrementing only the
//! rightmost requested counter bits. Runtime callers admit memory and charge
//! work before entering this leaf; it does not invoke guest code or providers.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use zeroize::{Zeroize, Zeroizing};

const BLOCK_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AesModeError {
    InvalidKeyLength,
    InvalidIvLength,
    InvalidCounterLength,
    InputTooLong,
    InvalidCiphertext,
    AllocationFailed,
}

impl std::fmt::Display for AesModeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidKeyLength => "AES requires a 128, 192 or 256-bit key",
            Self::InvalidIvLength => "AES requires a 16-byte IV or counter",
            Self::InvalidCounterLength => "AES-CTR counter length must be between 1 and 128 bits",
            Self::InputTooLong => "AES input exceeds the output or counter limit",
            Self::InvalidCiphertext => "Invalid AES-CBC ciphertext",
            Self::AllocationFailed => "AES output allocation failed",
        })
    }
}

impl std::error::Error for AesModeError {}

// The existing aes dependency enables zeroize for each expanded key schedule.
enum AesCipher {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self, AesModeError> {
        match key.len() {
            16 => aes::Aes128::new_from_slice(key).map(Self::Aes128),
            24 => aes::Aes192::new_from_slice(key).map(Self::Aes192),
            32 => aes::Aes256::new_from_slice(key).map(Self::Aes256),
            _ => return Err(AesModeError::InvalidKeyLength),
        }
        .map_err(|_| AesModeError::InvalidKeyLength)
    }

    fn encrypt_block(&self, bytes: &mut [u8; BLOCK_BYTES]) {
        let block = aes::Block::from_mut_slice(bytes);
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block),
            Self::Aes192(cipher) => cipher.encrypt_block(block),
            Self::Aes256(cipher) => cipher.encrypt_block(block),
        }
    }

    fn decrypt_block(&self, bytes: &mut [u8; BLOCK_BYTES]) {
        let block = aes::Block::from_mut_slice(bytes);
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(block),
            Self::Aes192(cipher) => cipher.decrypt_block(block),
            Self::Aes256(cipher) => cipher.decrypt_block(block),
        }
    }
}

fn zeroizing_output(input: &[u8], capacity: usize) -> Result<Zeroizing<Vec<u8>>, AesModeError> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(capacity)
        .map_err(|_| AesModeError::AllocationFailed)?;
    output.extend_from_slice(input);
    Ok(output)
}

fn cbc_output_length(input_length: usize) -> Result<usize, AesModeError> {
    input_length
        .checked_add(BLOCK_BYTES - input_length % BLOCK_BYTES)
        .ok_or(AesModeError::InputTooLong)
}

/// Encrypt with WebCrypto PKCS#7 padding, including a full block for aligned
/// inputs. The returned allocation and the chaining block are zeroized.
pub(crate) fn aes_cbc_encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AesModeError> {
    if iv.len() != BLOCK_BYTES {
        return Err(AesModeError::InvalidIvLength);
    }
    let output_length = cbc_output_length(plaintext.len())?;
    let cipher = AesCipher::new(key)?;
    let mut output = zeroizing_output(plaintext, output_length)?;
    let padding = (output_length - plaintext.len()) as u8;
    output.resize(output_length, padding);
    let mut previous = Zeroizing::new([0_u8; BLOCK_BYTES]);
    previous.copy_from_slice(iv);
    for block in output.as_chunks_mut::<BLOCK_BYTES>().0 {
        for (byte, previous_byte) in block.iter_mut().zip(previous.iter()) {
            *byte ^= previous_byte;
        }
        cipher.encrypt_block(block);
        previous.copy_from_slice(block);
    }
    Ok(output)
}

/// Reject malformed ciphertext with one error kind, without publishing partial
/// plaintext. Padding validation scans the entire final block without exiting
/// at the first mismatch; this is not a claim that the entire operation has a
/// constant execution time. CBC does not authenticate the plaintext.
pub(crate) fn aes_cbc_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AesModeError> {
    if iv.len() != BLOCK_BYTES {
        return Err(AesModeError::InvalidIvLength);
    }
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_BYTES) {
        return Err(AesModeError::InvalidCiphertext);
    }
    let cipher = AesCipher::new(key)?;
    let mut output = zeroizing_output(ciphertext, ciphertext.len())?;
    let mut previous = Zeroizing::new([0_u8; BLOCK_BYTES]);
    previous.copy_from_slice(iv);
    let mut next = Zeroizing::new([0_u8; BLOCK_BYTES]);
    for block in output.as_chunks_mut::<BLOCK_BYTES>().0 {
        next.copy_from_slice(block);
        cipher.decrypt_block(block);
        for (byte, previous_byte) in block.iter_mut().zip(previous.iter()) {
            *byte ^= previous_byte;
        }
        previous.copy_from_slice(&*next);
    }
    let padding = output[output.len() - 1];
    let mut mismatch = 0_u8;
    for offset in 0..BLOCK_BYTES {
        let mask = 0_u8.wrapping_sub(u8::from(offset < usize::from(padding)));
        mismatch |= (output[output.len() - 1 - offset] ^ padding) & mask;
    }
    if padding == 0 || usize::from(padding) > BLOCK_BYTES || mismatch != 0 {
        return Err(AesModeError::InvalidCiphertext);
    }
    let plaintext_length = output.len() - usize::from(padding);
    output[plaintext_length..].zeroize();
    output.truncate(plaintext_length);
    Ok(output)
}

fn validate_ctr_length(
    counter_length: usize,
    length: u8,
    input_length: usize,
) -> Result<(), AesModeError> {
    if counter_length != BLOCK_BYTES {
        return Err(AesModeError::InvalidIvLength);
    }
    if !(1..=128).contains(&length) {
        return Err(AesModeError::InvalidCounterLength);
    }
    let blocks = (input_length / BLOCK_BYTES) as u128
        + u128::from(!input_length.is_multiple_of(BLOCK_BYTES));
    // A counter may wrap from its initial value. It must not repeat a value
    // within this message, including the block for a partial final chunk.
    if length < 128 && blocks > (1_u128 << length) {
        return Err(AesModeError::InputTooLong);
    }
    Ok(())
}

fn increment_counter(counter: &mut [u8; BLOCK_BYTES], length: u8) {
    let whole_bytes = usize::from(length / 8);
    for index in (BLOCK_BYTES - whole_bytes..BLOCK_BYTES).rev() {
        let (value, carry) = counter[index].overflowing_add(1);
        counter[index] = value;
        if !carry {
            return;
        }
    }
    let remaining_bits = length % 8;
    if remaining_bits != 0 {
        let index = BLOCK_BYTES - whole_bytes - 1;
        let mask = (1_u8 << remaining_bits) - 1;
        counter[index] = (counter[index] & !mask) | (counter[index].wrapping_add(1) & mask);
    }
}

/// CTR encryption and decryption are the same transform, without padding.
/// Only the rightmost `length` bits of the supplied counter may change.
pub(crate) fn aes_ctr_transform(
    key: &[u8],
    counter: &[u8],
    length: u8,
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AesModeError> {
    validate_ctr_length(counter.len(), length, input.len())?;
    let cipher = AesCipher::new(key)?;
    let mut output = zeroizing_output(input, input.len())?;
    let mut block_counter = Zeroizing::new([0_u8; BLOCK_BYTES]);
    block_counter.copy_from_slice(counter);
    let mut keystream = Zeroizing::new([0_u8; BLOCK_BYTES]);
    for chunk in output.chunks_mut(BLOCK_BYTES) {
        keystream.copy_from_slice(&*block_counter);
        cipher.encrypt_block(&mut keystream);
        for (byte, mask) in chunk.iter_mut().zip(keystream.iter()) {
            *byte ^= mask;
        }
        increment_counter(&mut block_counter, length);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &str) -> Vec<u8> {
        let compact = value.split_whitespace().collect::<String>();
        assert!(compact.len().is_multiple_of(2));
        compact
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |byte: u8| (byte as char).to_digit(16).expect("hex digit") as u8;
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    fn nist_plaintext() -> Vec<u8> {
        hex("6bc1bee22e409f96e93d7e117393172a
             ae2d8a571e03ac9c9eb76fac45af8e51
             30c81c46a35ce411e5fbc1191a0a52ef
             f69f2445df4f9b17ad2b417be66c3710")
    }

    #[test]
    fn cbc_nist_vectors_and_independent_pkcs7_tail_all_key_sizes() {
        // NIST SP 800-38A F.2.1/F.2.3/F.2.5 provide the first four
        // ciphertext blocks. The mandatory full padding block was verified
        // independently with Node v24.22.3 crypto.subtle.encrypt.
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let plaintext = nist_plaintext();
        let vectors = [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "7649abac8119b246cee98e9b12e9197d
                 5086cb9b507219ee95db113a917678b2
                 73bed6b8e3c1743b7116e69e22229516
                 3ff1caa1681fac09120eca307586e1a7
                 8cb82807230e1321d3fae00d18cc2012",
            ),
            (
                "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                "4f021db243bc633d7178183a9fa071e8
                 b4d9ada9ad7dedf4e5e738763f69145a
                 571b242012fb7ae07fa9baac3df102e0
                 08b0e27988598881d920a9e64f5615cd
                 612ccd79224b350935d45dd6a98f8176",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6
                 9cfc4e967edb808d679f777bc6702c7d
                 39f23369a9d9bacfa530e26304231461
                 b2eb05e2c39be9fcda6c19078c6a9d1b
                 3f461796d6b0d6b2e0c2a72b4d80e644",
            ),
        ];
        for (key, expected) in vectors {
            let key = hex(key);
            let expected = hex(expected);
            assert_eq!(
                aes_cbc_encrypt(&key, &iv, &plaintext).unwrap().as_slice(),
                expected
            );
            assert_eq!(
                aes_cbc_decrypt(&key, &iv, &expected).unwrap().as_slice(),
                plaintext
            );
        }
    }

    #[test]
    fn cbc_padding_boundaries_match_independent_vectors() {
        // Independent Node WebCrypto outputs for zero key, IV and plaintext.
        let vectors = [
            (0, "0143db63ee66b0cdff9f69917680151e"),
            (1, "7adc99b29e82b1b2b0a65a38bc578a01"),
            (15, "58e2fccefa7e3061367f1d57a4e7455a"),
            (
                16,
                "66e94bd4ef8a2c3b884cfa59ca342b2e9434dec2d00fdac765f00c0c11628cd1",
            ),
            (
                17,
                "66e94bd4ef8a2c3b884cfa59ca342b2e0d93634682f3d0b6bdbc4fffa11b2b83",
            ),
            (
                31,
                "66e94bd4ef8a2c3b884cfa59ca342b2e5cf1917625b1165fd0a955f5767cbea0",
            ),
        ];
        for (length, expected) in vectors {
            let plaintext = vec![0; length];
            let expected = hex(expected);
            assert_eq!(
                aes_cbc_encrypt(&[0; 16], &[0; 16], &plaintext)
                    .unwrap()
                    .as_slice(),
                expected
            );
            assert_eq!(
                aes_cbc_decrypt(&[0; 16], &[0; 16], &expected)
                    .unwrap()
                    .as_slice(),
                plaintext
            );
        }
        for key_length in [16, 24, 32] {
            let key = vec![0x42; key_length];
            for length in 0..=48 {
                let input = (0..length).map(|index| index as u8).collect::<Vec<_>>();
                let ciphertext = aes_cbc_encrypt(&key, &[0x37; 16], &input).unwrap();
                assert_eq!(ciphertext.len(), length + 16 - length % 16);
                assert_eq!(
                    aes_cbc_decrypt(&key, &[0x37; 16], &ciphertext)
                        .unwrap()
                        .as_slice(),
                    input
                );
            }
        }
    }

    #[test]
    fn cbc_malformed_lengths_and_every_padding_byte_fail_uniformly() {
        let ciphertext = hex("0143db63ee66b0cdff9f69917680151e");
        for index in 0..16 {
            let mut iv = [0; 16];
            iv[index] = 1;
            assert_eq!(
                aes_cbc_decrypt(&[0; 16], &iv, &ciphertext),
                Err(AesModeError::InvalidCiphertext),
                "padding byte {index}"
            );
        }
        for invalid_padding in [0, 17, 255] {
            let mut iv = [0; 16];
            iv[15] = 16 ^ invalid_padding;
            assert_eq!(
                aes_cbc_decrypt(&[0; 16], &iv, &ciphertext),
                Err(AesModeError::InvalidCiphertext)
            );
        }
        for length in [0, 1, 15, 17, 31, 33] {
            assert_eq!(
                aes_cbc_decrypt(&[0; 16], &[0; 16], &vec![0; length]),
                Err(AesModeError::InvalidCiphertext)
            );
        }
    }

    #[test]
    fn ctr_nist_vectors_all_key_sizes_and_partial_final_blocks() {
        // NIST SP 800-38A F.5.1/F.5.3/F.5.5.
        let counter = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let plaintext = nist_plaintext();
        let vectors = [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "874d6191b620e3261bef6864990db6ce
                 9806f66b7970fdff8617187bb9fffdff
                 5ae4df3edbd5d35e5b4f09020db03eab
                 1e031dda2fbe03d1792170a0f3009cee",
            ),
            (
                "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                "1abc932417521ca24f2b0459fe7e6e0b
                 090339ec0aa6faefd5ccc2c6f4ce8e94
                 1e36b26bd1ebc670d1bd1d665620abf7
                 4f78a7f6d29809585a97daec58c6b050",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "601ec313775789a5b7a7f504bbf3d228
                 f443e3ca4d62b59aca84e990cacaf5c5
                 2b0930daa23de94ce87017ba2d84988d
                 dfc9c58db67aada613c2dd08457941a6",
            ),
        ];
        for (key, expected) in vectors {
            let key = hex(key);
            let expected = hex(expected);
            for length in 0..=plaintext.len() {
                assert_eq!(
                    aes_ctr_transform(&key, &counter, 128, &plaintext[..length])
                        .unwrap()
                        .as_slice(),
                    &expected[..length]
                );
                assert_eq!(
                    aes_ctr_transform(&key, &counter, 128, &expected[..length])
                        .unwrap()
                        .as_slice(),
                    &plaintext[..length]
                );
            }
        }
    }

    #[test]
    fn ctr_wrap_preserves_nonce_bits_and_matches_independent_vectors() {
        // Node WebCrypto independently verified these rollover cases. A
        // one-bit counter admits two blocks even when its initial value is 1.
        let first = "3f5b8cc9ea855a0afa7347d23e8d664e";
        let vectors = [
            (1, "5c005e72c1418c44f569f2ea33ba54f3"),
            (5, "8568261797de176bf0b43becc6285afb"),
            (9, "7f692b03945867d16179a8cefc83ea3f"),
            (127, "3ad78e726c1ec02b7ebfe92b23d9ec34"),
            (128, "66e94bd4ef8a2c3b884cfa59ca342b2e"),
        ];
        for (length, second) in vectors {
            let expected = hex(&format!("{first}{second}"));
            assert_eq!(
                aes_ctr_transform(&[0; 16], &[255; 16], length, &[0; 32])
                    .unwrap()
                    .as_slice(),
                expected
            );
        }
    }

    #[test]
    fn ctr_increment_matches_integer_oracle_for_every_width() {
        for length in 1..=128 {
            let mask = if length == 128 {
                u128::MAX
            } else {
                (1_u128 << length) - 1
            };
            for start in [0, 1, u128::MAX - 1, u128::MAX, 0xa5a5_a5a5_a5a5] {
                let expected = (start & !mask) | (start.wrapping_add(1) & mask);
                let mut counter = start.to_be_bytes();
                increment_counter(&mut counter, length);
                assert_eq!(u128::from_be_bytes(counter), expected, "width {length}");
            }
        }
    }

    #[test]
    fn parameter_and_output_limits_are_checked_before_processing() {
        for key_length in [0, 1, 15, 17, 23, 25, 31, 33] {
            let key = vec![0; key_length];
            assert_eq!(
                aes_cbc_encrypt(&key, &[0; 16], &[]),
                Err(AesModeError::InvalidKeyLength)
            );
            assert_eq!(
                aes_ctr_transform(&key, &[0; 16], 128, &[]),
                Err(AesModeError::InvalidKeyLength)
            );
        }
        for iv_length in [0, 1, 15, 17, 32] {
            let iv = vec![0; iv_length];
            assert_eq!(
                aes_cbc_encrypt(&[0; 16], &iv, &[]),
                Err(AesModeError::InvalidIvLength)
            );
            assert_eq!(
                aes_cbc_decrypt(&[0; 16], &iv, &[0; 16]),
                Err(AesModeError::InvalidIvLength)
            );
            assert_eq!(
                aes_ctr_transform(&[0; 16], &iv, 128, &[]),
                Err(AesModeError::InvalidIvLength)
            );
        }
        for length in [0, 129, 255] {
            assert_eq!(
                aes_ctr_transform(&[0; 16], &[0; 16], length, &[]),
                Err(AesModeError::InvalidCounterLength)
            );
        }
        for length in 1..=12 {
            let exact_cycle = (1_usize << length) * BLOCK_BYTES;
            assert_eq!(validate_ctr_length(16, length, exact_cycle), Ok(()));
            assert_eq!(
                validate_ctr_length(16, length, exact_cycle + 1),
                Err(AesModeError::InputTooLong)
            );
        }
        assert_eq!(
            aes_ctr_transform(&[0; 16], &[0; 16], 1, &[0; 33]),
            Err(AesModeError::InputTooLong)
        );
        assert_eq!(validate_ctr_length(16, 128, usize::MAX), Ok(()));
        assert_eq!(
            cbc_output_length(usize::MAX),
            Err(AesModeError::InputTooLong)
        );
        assert_eq!(
            cbc_output_length(usize::MAX - 15),
            Err(AesModeError::InputTooLong)
        );
        assert_eq!(cbc_output_length(usize::MAX - 16), Ok(usize::MAX - 15));
    }
}
