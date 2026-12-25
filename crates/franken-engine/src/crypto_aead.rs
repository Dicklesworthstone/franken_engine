//! Shared AES-GCM over the existing AES and GHASH implementations.
//!
//! SP 800-38D §§6.2, 6.5 and 7 define the padding, low-word counter and
//! authenticated lengths used here. Runtime callers admit memory and charge
//! work before entering this leaf; it does not invoke guest code or providers.
//! Decryption authenticates borrowed ciphertext before allocating plaintext.

use aes::cipher::{BlockEncrypt, KeyInit};
use ghash::universal_hash::UniversalHash;
use ghash::{GHash, universal_hash};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// SP 800-38D §5.2.1.1: at most 2^39 - 256 bits, or 2^32 - 2 blocks.
pub(crate) const AES_GCM_MAX_INPUT_BYTES: u64 = (1_u64 << 36) - 32;

pub(crate) type AesGcmOutput = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AesGcmError {
    InvalidKeyLength,
    InvalidIvLength,
    InvalidTagLength,
    InputTooLong,
    AllocationFailed,
    AuthenticationFailed,
}

impl std::fmt::Display for AesGcmError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidKeyLength => "AES-GCM requires a 128, 192 or 256-bit key",
            Self::InvalidIvLength => {
                "AES-GCM requires a nonempty IV with a representable bit length"
            }
            Self::InvalidTagLength => "unsupported AES-GCM authentication tag length",
            Self::InputTooLong => "AES-GCM input exceeds the authenticated length or counter limit",
            Self::AllocationFailed => "AES-GCM output allocation failed",
            Self::AuthenticationFailed => "AES-GCM authentication failed",
        })
    }
}

impl std::error::Error for AesGcmError {}

// The existing aes dependency enables zeroize for each expanded key schedule.
enum AesCipher {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self, AesGcmError> {
        match key.len() {
            16 => aes::Aes128::new_from_slice(key).map(Self::Aes128),
            24 => aes::Aes192::new_from_slice(key).map(Self::Aes192),
            32 => aes::Aes256::new_from_slice(key).map(Self::Aes256),
            _ => return Err(AesGcmError::InvalidKeyLength),
        }
        .map_err(|_| AesGcmError::InvalidKeyLength)
    }

    fn encrypt_block(&self, bytes: &mut [u8; 16]) {
        let block = aes::Block::from_mut_slice(bytes);
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block),
            Self::Aes192(cipher) => cipher.encrypt_block(block),
            Self::Aes256(cipher) => cipher.encrypt_block(block),
        }
    }
}

fn validate_lengths(
    key: usize,
    iv: usize,
    aad: usize,
    input: usize,
    tag: usize,
) -> Result<(), AesGcmError> {
    if !matches!(key, 16 | 24 | 32) {
        return Err(AesGcmError::InvalidKeyLength);
    }
    if iv == 0 || bit_length(iv).is_none() {
        return Err(AesGcmError::InvalidIvLength);
    }
    if !matches!(tag, 4 | 8 | 12 | 13 | 14 | 15 | 16) {
        return Err(AesGcmError::InvalidTagLength);
    }
    if bit_length(aad).is_none()
        || u64::try_from(input)
            .ok()
            .is_none_or(|length| length > AES_GCM_MAX_INPUT_BYTES)
    {
        return Err(AesGcmError::InputTooLong);
    }
    Ok(())
}

fn bit_length(bytes: usize) -> Option<u64> {
    u64::try_from(bytes).ok()?.checked_mul(8)
}

struct GcmState {
    cipher: AesCipher,
    hash_key: Zeroizing<[u8; 16]>,
    initial_counter: Zeroizing<[u8; 16]>,
}

impl GcmState {
    /// The public entry points validate lengths before entering the primitive.
    fn new(key: &[u8], iv: &[u8]) -> Result<Self, AesGcmError> {
        let cipher = AesCipher::new(key)?;
        let mut hash_key = Zeroizing::new([0_u8; 16]);
        cipher.encrypt_block(&mut hash_key);
        let mut initial_counter = Zeroizing::new([0_u8; 16]);
        if iv.len() == 12 {
            initial_counter[..12].copy_from_slice(iv);
            initial_counter[15] = 1;
        } else {
            let mut hash = GHash::new(universal_hash::Key::<GHash>::from_slice(&hash_key[..]));
            hash.update_padded(iv);
            let mut lengths = [0_u8; 16];
            lengths[8..].copy_from_slice(
                &bit_length(iv.len())
                    .ok_or(AesGcmError::InvalidIvLength)?
                    .to_be_bytes(),
            );
            hash.update(&[lengths.into()]);
            let mut derived = hash.finalize();
            initial_counter.copy_from_slice(&derived);
            derived.as_mut_slice().zeroize();
        }
        Ok(Self {
            cipher,
            hash_key,
            initial_counter,
        })
    }

    fn tag(&self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<[u8; 16]>, AesGcmError> {
        let mut hash = GHash::new(universal_hash::Key::<GHash>::from_slice(&self.hash_key[..]));
        // AAD and ciphertext are independently padded to complete blocks.
        hash.update_padded(aad);
        hash.update_padded(ciphertext);
        let mut lengths = [0_u8; 16];
        lengths[..8].copy_from_slice(
            &bit_length(aad.len())
                .ok_or(AesGcmError::InputTooLong)?
                .to_be_bytes(),
        );
        lengths[8..].copy_from_slice(
            &bit_length(ciphertext.len())
                .ok_or(AesGcmError::InputTooLong)?
                .to_be_bytes(),
        );
        hash.update(&[lengths.into()]);
        let mut digest = hash.finalize();
        let mut tag = Zeroizing::new(*self.initial_counter);
        self.cipher.encrypt_block(&mut tag);
        for (byte, hashed) in tag.iter_mut().zip(digest.iter()) {
            *byte ^= hashed;
        }
        digest.as_mut_slice().zeroize();
        Ok(tag)
    }

    fn transform(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, AesGcmError> {
        let mut output = zeroizing_copy(input)?;
        let mut counter = Zeroizing::new(*self.initial_counter);
        for chunk in output.chunks_mut(16) {
            increment_counter(&mut counter);
            let mut keystream = Zeroizing::new(*counter);
            self.cipher.encrypt_block(&mut keystream);
            for (byte, mask) in chunk.iter_mut().zip(keystream.iter()) {
                *byte ^= mask;
            }
        }
        Ok(output)
    }
}

/// Where GCM begins for `key` and `iv`: the hash that its tag is made of, and
/// the counter block that masks the tag. The text uses the blocks after it.
pub(crate) fn gcm_start(
    key: &[u8],
    iv: &[u8],
) -> Result<(GcmHash, Zeroizing<[u8; 16]>), AesGcmError> {
    validate_lengths(key.len(), iv.len(), 0, 0, 16)?;
    let state = GcmState::new(key, iv)?;
    let hash = GcmHash {
        key: state.hash_key,
        value: Zeroizing::new([0; 16]),
        partial: Zeroizing::new([0; 16]),
        partial_bytes: 0,
        data_bytes: 0,
        text_bytes: 0,
    };
    Ok((hash, state.initial_counter))
}

/// GHASH over associated data and then a ciphertext, each given in parts.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GcmHash {
    key: Zeroizing<[u8; 16]>,
    value: Zeroizing<[u8; 16]>,
    partial: Zeroizing<[u8; 16]>,
    partial_bytes: usize,
    data_bytes: u64,
    text_bytes: u64,
}

impl GcmHash {
    /// More of the data that is authenticated only. All of it comes before
    /// the text.
    pub(crate) fn associated_data(&mut self, data: &[u8]) {
        debug_assert_eq!(self.text_bytes, 0);
        self.data_bytes = self.data_bytes.saturating_add(data.len() as u64);
        self.absorb(data);
    }

    /// More of the ciphertext.
    pub(crate) fn text(&mut self, text: &[u8]) {
        if self.text_bytes == 0 && !text.is_empty() {
            self.fill_block();
        }
        self.text_bytes = self.text_bytes.saturating_add(text.len() as u64);
        self.absorb(text);
    }

    /// The hash of all that was given and of its two lengths.
    pub(crate) fn finish(&self) -> Zeroizing<[u8; 16]> {
        let mut hash = self.clone();
        hash.fill_block();
        let mut lengths = [0; 16];
        lengths[..8].copy_from_slice(&hash.data_bytes.saturating_mul(8).to_be_bytes());
        lengths[8..].copy_from_slice(&hash.text_bytes.saturating_mul(8).to_be_bytes());
        hash.blocks(&lengths);
        hash.value.clone()
    }

    fn absorb(&mut self, mut bytes: &[u8]) {
        if self.partial_bytes > 0 {
            let taken = bytes.len().min(16 - self.partial_bytes);
            self.partial[self.partial_bytes..][..taken].copy_from_slice(&bytes[..taken]);
            self.partial_bytes += taken;
            bytes = &bytes[taken..];
            if self.partial_bytes < 16 {
                return;
            }
            self.fill_block();
        }
        let (whole, rest) = bytes.split_at(bytes.len() - bytes.len() % 16);
        self.blocks(whole);
        self.partial[..rest.len()].copy_from_slice(rest);
        self.partial_bytes = rest.len();
    }

    /// End an unfinished block with zeros.
    fn fill_block(&mut self) {
        if self.partial_bytes > 0 {
            self.partial[self.partial_bytes..].fill(0);
            let block = self.partial.clone();
            self.partial_bytes = 0;
            self.blocks(&block[..]);
        }
    }

    /// GHASH goes on from a value when that is added to the next block.
    fn blocks(&mut self, blocks: &[u8]) {
        let Some((first, rest)) = blocks.split_first_chunk::<16>() else {
            return;
        };
        let mut first = Zeroizing::new(*first);
        for (byte, before) in first.iter_mut().zip(self.value.iter()) {
            *byte ^= before;
        }
        let mut hash = GHash::new(universal_hash::Key::<GHash>::from_slice(&self.key[..]));
        hash.update_padded(&first[..]);
        hash.update_padded(rest);
        let mut value = hash.finalize();
        self.value.copy_from_slice(&value);
        value.as_mut_slice().zeroize();
    }
}

fn increment_counter(counter: &mut [u8; 16]) {
    let low = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    // inc32 wraps only the low word. The input bound admits fewer than a full
    // counter cycle, including for a GHASH-derived J0 whose low word is not 1.
    counter[12..].copy_from_slice(&low.wrapping_add(1).to_be_bytes());
}

fn zeroizing_copy(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, AesGcmError> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(input.len())
        .map_err(|_| AesGcmError::AllocationFailed)?;
    output.extend_from_slice(input);
    Ok(output)
}

/// Encrypt with a detached tag. Dynamic workspace consists only of the two
/// returned vectors: `plaintext.len() + tag_len` bytes. AES/GHASH state and
/// intermediate blocks stay on the stack; callers can reserve a conservative
/// 2048-byte fixed allowance in addition to their input and output carriers.
pub(crate) fn aes_gcm_encrypt(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<AesGcmOutput, AesGcmError> {
    validate_lengths(key.len(), iv.len(), aad.len(), plaintext.len(), tag_len)?;
    let state = GcmState::new(key, iv)?;
    let ciphertext = state.transform(plaintext)?;
    let tag = state.tag(aad, &ciphertext)?;
    let tag = zeroizing_copy(&tag[..tag_len])?;
    Ok((ciphertext, tag))
}

/// Authenticate before plaintext allocation or counter-mode decryption. A
/// failing tag returns no output, and all caller-provided buffers are borrowed.
/// Dynamic workspace on success is exactly the returned plaintext vector.
pub(crate) fn aes_gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AesGcmError> {
    validate_lengths(key.len(), iv.len(), aad.len(), ciphertext.len(), tag.len())?;
    let state = GcmState::new(key, iv)?;
    let expected = state.tag(aad, ciphertext)?;
    if !bool::from(expected[..tag.len()].ct_eq(tag)) {
        return Err(AesGcmError::AuthenticationFailed);
    }
    state.transform(ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2));
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |value: u8| match value {
                    b'0'..=b'9' => value - b'0',
                    b'a'..=b'f' => value - b'a' + 10,
                    b'A'..=b'F' => value - b'A' + 10,
                    _ => panic!("invalid test vector hex"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn zero_key_single_block_vectors_cover_all_aes_widths() {
        // Original GCM specification, Appendix B, cases 2, 8 and 14.
        for (key_len, ciphertext, tag) in [
            (
                16,
                "0388dace60b6a392f328c2b971b2fe78",
                "ab6e47d42cec13bdf53a67b21257bddf",
            ),
            (
                24,
                "98e7247c07f0fe411c267e4384b0f600",
                "2ff58d80033927ab8ef4d4587514f0fb",
            ),
            (
                32,
                "cea7403d4d606b6e074ec5d3baf39d18",
                "d0d1c8a799996bf0265b98b5d48ab919",
            ),
        ] {
            let key = vec![0; key_len];
            let plaintext = [0; 16];
            let (actual, actual_tag) =
                aes_gcm_encrypt(&key, &[0; 12], &[], &plaintext, 16).unwrap();
            assert_eq!(actual.as_slice(), hex(ciphertext));
            assert_eq!(actual_tag.as_slice(), hex(tag));
            assert_eq!(
                aes_gcm_decrypt(&key, &[0; 12], &[], &actual, &actual_tag)
                    .unwrap()
                    .as_slice(),
                plaintext
            );
        }
    }

    #[test]
    fn nist_aad_variable_iv_vector_accepts_every_supported_tag_width() {
        // NIST CAVP gcmEncryptExtIV128.rsp, Count 0 under IVlen=1024,
        // PTlen=128, AADlen=128, Taglen=128:
        // https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
        let key = hex("ca91e2414409a439b06573d772f90afb");
        let iv = hex(concat!(
            "177008f920a06169ccdf753a338553fefd46845869c9244da44997f83d4ce805a1",
            "8707c84d114f9c68427b22841591e6caecf5c3e72a25167aa860c51bdc1aa56d",
            "cd69f29a2f35e70a322b9eba092a98d66a956b4d294383a0ebab26f7c4df1a5d",
            "4060dfc45a14155100ea7d9e32debb6537406b757291710505142e7659fc77",
        ));
        let aad = hex("bfeb15fcf7b15f0e14c04439b67950bd");
        let plaintext = hex("28003e30c4a4ca9e41aafefac1e1c3de");
        let ciphertext = hex("00e472971f3a7770aa7158fd92f17bb7");
        let tag = hex("16661b85eb51646c94cf2be4e42d7a8e");
        for tag_len in [4, 8, 12, 13, 14, 15, 16] {
            let (actual, actual_tag) =
                aes_gcm_encrypt(&key, &iv, &aad, &plaintext, tag_len).unwrap();
            assert_eq!(actual.as_slice(), ciphertext);
            assert_eq!(actual_tag.as_slice(), &tag[..tag_len]);
            assert_eq!(
                aes_gcm_decrypt(&key, &iv, &aad, &ciphertext, &tag[..tag_len])
                    .unwrap()
                    .as_slice(),
                plaintext
            );
        }
    }

    #[test]
    fn authentication_rejects_changed_key_iv_aad_ciphertext_and_tag_without_output() {
        for key_len in [16, 24, 32] {
            for tag_len in [4, 8, 12, 13, 14, 15, 16] {
                let key = vec![0x42; key_len];
                let iv = vec![0x24; 8];
                let aad = vec![0x53; 19];
                let plaintext = vec![0x31; 37];
                let (ciphertext, tag) =
                    aes_gcm_encrypt(&key, &iv, &aad, &plaintext, tag_len).unwrap();
                for changed in 0..5 {
                    let mut inputs = [
                        key.clone(),
                        iv.clone(),
                        aad.clone(),
                        ciphertext.to_vec(),
                        tag.to_vec(),
                    ];
                    inputs[changed][0] ^= 0x80;
                    assert_eq!(
                        aes_gcm_decrypt(&inputs[0], &inputs[1], &inputs[2], &inputs[3], &inputs[4]),
                        Err(AesGcmError::AuthenticationFailed),
                        "key_len={key_len}, tag_len={tag_len}, changed={changed}"
                    );
                }
                assert_eq!(
                    aes_gcm_decrypt(&key, &iv, &aad, &ciphertext, &tag)
                        .unwrap()
                        .as_slice(),
                    plaintext
                );
            }
        }
    }

    #[test]
    fn invalid_parameters_and_length_boundaries_are_refused() {
        assert_eq!(
            validate_lengths(15, 12, 0, 0, 16),
            Err(AesGcmError::InvalidKeyLength)
        );
        assert_eq!(
            validate_lengths(16, 0, 0, 0, 16),
            Err(AesGcmError::InvalidIvLength)
        );
        for tag in 0..=20 {
            if !matches!(tag, 4 | 8 | 12 | 13 | 14 | 15 | 16) {
                assert_eq!(
                    validate_lengths(16, 12, 0, 0, tag),
                    Err(AesGcmError::InvalidTagLength)
                );
            }
        }
        if let Ok(maximum) = usize::try_from(AES_GCM_MAX_INPUT_BYTES) {
            assert_eq!(validate_lengths(16, 12, 0, maximum, 16), Ok(()));
            assert_eq!(
                validate_lengths(16, 12, 0, maximum + 1, 16),
                Err(AesGcmError::InputTooLong)
            );
        }
        if let Ok(maximum) = usize::try_from(u64::MAX / 8) {
            assert_eq!(validate_lengths(16, maximum, maximum, 0, 16), Ok(()));
            assert_eq!(
                validate_lengths(16, maximum + 1, 0, 0, 16),
                Err(AesGcmError::InvalidIvLength)
            );
            assert_eq!(
                validate_lengths(16, 12, maximum + 1, 0, 16),
                Err(AesGcmError::InputTooLong)
            );
        }
    }

    #[test]
    fn inc32_wraps_without_carrying_into_the_iv_prefix() {
        let mut counter = [0xa5; 16];
        counter[12..].fill(0xff);
        increment_counter(&mut counter);
        assert_eq!(&counter[..12], &[0xa5; 12]);
        assert_eq!(&counter[12..], &[0; 4]);
        increment_counter(&mut counter);
        assert_eq!(&counter[12..], &[0, 0, 0, 1]);
    }
}
