//! AES in CBC, CTR, ECB and GCM mode over a text that arrives in parts.
//!
//! A [`CipherStream`] keeps what the next part needs and nothing more: the
//! key, the last block or the position in the keystream, an unfinished block,
//! and for GCM the running GHASH value. Its size does not grow with the text.
//!
//! [`CipherStream::update`] does not change the stream; it returns the output
//! together with the stream as it is afterwards. A caller can therefore still
//! refuse a part after working it out, by dropping the result.
//!
//! The callers admit memory and charge work before they enter this module. It
//! calls no guest code and no provider.

use aes::cipher::{
    BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher,
    StreamCipherSeek, inout::InOutBuf,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto_aead::{AES_GCM_MAX_INPUT_BYTES, GcmHash, gcm_start};

const BLOCK_BYTES: usize = 16;

type Block = [u8; BLOCK_BYTES];

/// How AES is applied. The length of the key selects AES-128, AES-192 or
/// AES-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CryptoCipherMode {
    Cbc,
    Ctr,
    Ecb,
    Gcm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CryptoCipherDirection {
    Encrypt,
    Decrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CipherError {
    InvalidKeyLength,
    InvalidIv,
    /// More text than one key and IV may be used for.
    TextTooLong,
    /// The text ends inside a block where it must not.
    WrongFinalBlockLength,
    /// The last block does not end with a valid padding.
    BadDecrypt,
    /// The authentication tag is missing or does not fit.
    Unauthentic,
}

/// The longest initialization vector that GCM accepts here, as in Node.
const GCM_MAX_IV_BYTES: usize = 128;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CipherStream {
    mode: CryptoCipherMode,
    direction: CryptoCipherDirection,
    key: Zeroizing<[u8; 32]>,
    key_bytes: usize,
    /// Whether CBC and ECB fill the last block up, or expect it filled.
    padding: bool,
    /// CBC: the ciphertext block before the next one. CTR and GCM: the first
    /// counter block.
    chain: Zeroizing<Block>,
    /// CTR and GCM: how much of the keystream is used up.
    position: u64,
    /// CBC and ECB: the text that no output exists for yet, one block at most.
    partial: Zeroizing<Block>,
    partial_bytes: usize,
    gcm: Option<GcmHash>,
}

/// What [`CipherStream::update`] worked out.
pub(crate) struct CipherStep {
    pub(crate) output: Zeroizing<Vec<u8>>,
    pub(crate) next: CipherStream,
}

/// The rest of the output, and the tag of GCM.
pub(crate) type CipherEnd = (Zeroizing<Vec<u8>>, Option<Zeroizing<Block>>);

/// Evaluates `$body` with `$cipher` as the AES that the key of `$stream` is
/// long enough for. [`CipherStream::new`] admits only the three lengths.
macro_rules! with_aes_of {
    ($stream:expr, $cipher:ident => $body:expr) => {
        match $stream.key_bytes {
            16 => {
                type $cipher = aes::Aes128;
                $body
            }
            24 => {
                type $cipher = aes::Aes192;
                $body
            }
            _ => {
                type $cipher = aes::Aes256;
                $body
            }
        }
    };
}

impl CipherStream {
    pub(crate) fn new(
        mode: CryptoCipherMode,
        direction: CryptoCipherDirection,
        key: &[u8],
        iv: &[u8],
    ) -> Result<Self, CipherError> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(CipherError::InvalidKeyLength);
        }
        let mut stream = Self {
            mode,
            direction,
            key: Zeroizing::new([0; 32]),
            key_bytes: key.len(),
            padding: true,
            chain: Zeroizing::new([0; BLOCK_BYTES]),
            position: 0,
            partial: Zeroizing::new([0; BLOCK_BYTES]),
            partial_bytes: 0,
            gcm: None,
        };
        stream.key[..key.len()].copy_from_slice(key);
        if !Self::iv_fits(mode, iv.len()) {
            return Err(CipherError::InvalidIv);
        }
        match mode {
            CryptoCipherMode::Ecb => {}
            CryptoCipherMode::Cbc | CryptoCipherMode::Ctr => stream.chain.copy_from_slice(iv),
            CryptoCipherMode::Gcm => {
                let (hash, counter) = gcm_start(key, iv).map_err(|_| CipherError::InvalidIv)?;
                stream.gcm = Some(hash);
                stream.chain = counter;
            }
        }
        Ok(stream)
    }

    /// Whether an initialization vector of `bytes` fits `mode`.
    pub(crate) fn iv_fits(mode: CryptoCipherMode, bytes: usize) -> bool {
        match mode {
            CryptoCipherMode::Ecb => bytes == 0,
            CryptoCipherMode::Cbc | CryptoCipherMode::Ctr => bytes == BLOCK_BYTES,
            CryptoCipherMode::Gcm => (1..=GCM_MAX_IV_BYTES).contains(&bytes),
        }
    }

    pub(crate) fn direction(&self) -> CryptoCipherDirection {
        self.direction
    }

    /// Whether the plaintext must wait for the tag. The caller then collects
    /// the ciphertext and hands all of it to [`CipherStream::open`].
    pub(crate) fn withholds_output(&self) -> bool {
        self.mode == CryptoCipherMode::Gcm && self.direction == CryptoCipherDirection::Decrypt
    }

    pub(crate) fn set_padding(&mut self, padding: bool) {
        self.padding = padding;
    }

    /// Add to the data that GCM authenticates without encrypting it. False
    /// for another mode and once the text has begun.
    pub(crate) fn add_associated_data(&mut self, data: &[u8]) -> bool {
        match &mut self.gcm {
            Some(hash) if self.position == 0 => {
                hash.associated_data(data);
                true
            }
            _ => false,
        }
    }

    /// The most bytes that `update` returns for `input_bytes`.
    pub(crate) fn output_bound(input_bytes: usize) -> usize {
        input_bytes.saturating_add(BLOCK_BYTES)
    }

    pub(crate) fn update(&self, input: &[u8]) -> Result<CipherStep, CipherError> {
        let mut next = self.clone();
        let output = match self.mode {
            CryptoCipherMode::Ctr | CryptoCipherMode::Gcm => {
                let mut output = Zeroizing::new(input.to_vec());
                next.apply_keystream(&mut output)?;
                if let Some(hash) = &mut next.gcm {
                    hash.text(&output);
                }
                output
            }
            CryptoCipherMode::Cbc | CryptoCipherMode::Ecb => next.whole_blocks(input),
        };
        Ok(CipherStep { output, next })
    }

    /// Encrypt or decrypt the blocks that are complete. The last one waits
    /// when it can be the one with the padding.
    fn whole_blocks(&mut self, input: &[u8]) -> Zeroizing<Vec<u8>> {
        let total = self.partial_bytes + input.len();
        let mut ready = total - total % BLOCK_BYTES;
        if ready == total
            && ready > 0
            && self.padding
            && self.direction == CryptoCipherDirection::Decrypt
        {
            ready -= BLOCK_BYTES;
        }
        let mut output = Zeroizing::new(Vec::with_capacity(ready));
        let rest = if ready == 0 {
            input
        } else {
            let (now, rest) = input.split_at(ready - self.partial_bytes);
            output.extend_from_slice(&self.partial[..self.partial_bytes]);
            output.extend_from_slice(now);
            self.partial_bytes = 0;
            rest
        };
        self.partial[self.partial_bytes..][..rest.len()].copy_from_slice(rest);
        self.partial_bytes += rest.len();
        self.transform_blocks(&mut output);
        output
    }

    fn transform_blocks(&mut self, text: &mut [u8]) {
        let key = &self.key[..self.key_bytes];
        let last_given = text
            .last_chunk::<BLOCK_BYTES>()
            .copied()
            .map(Zeroizing::new);
        let Some(last_given) = last_given else {
            return;
        };
        let blocks = InOutBuf::from(&mut *text).into_chunks().0;
        match (self.mode, self.direction) {
            (CryptoCipherMode::Ecb, CryptoCipherDirection::Encrypt) => {
                with_aes_of!(self, Aes => Aes::new(key.into()).encrypt_blocks_inout(blocks));
            }
            (CryptoCipherMode::Ecb, CryptoCipherDirection::Decrypt) => {
                with_aes_of!(self, Aes => Aes::new(key.into()).decrypt_blocks_inout(blocks));
            }
            (_, CryptoCipherDirection::Encrypt) => {
                with_aes_of!(self, Aes => {
                    cbc::Encryptor::<Aes>::new(key.into(), (&*self.chain).into())
                        .encrypt_blocks_inout_mut(blocks);
                });
                if let Some(last) = text.last_chunk::<BLOCK_BYTES>() {
                    *self.chain = *last;
                }
            }
            (_, CryptoCipherDirection::Decrypt) => {
                with_aes_of!(self, Aes => {
                    cbc::Decryptor::<Aes>::new(key.into(), (&*self.chain).into())
                        .decrypt_blocks_inout_mut(blocks);
                });
                self.chain = last_given;
            }
        }
    }

    /// The keystream from `position` on, applied to `text`.
    fn apply_keystream(&mut self, text: &mut [u8]) -> Result<(), CipherError> {
        let key = &self.key[..self.key_bytes];
        let added = u64::try_from(text.len()).map_err(|_| CipherError::TextTooLong)?;
        let end = self
            .position
            .checked_add(added)
            .ok_or(CipherError::TextTooLong)?;
        let counter = (&*self.chain).into();
        let applied = if self.mode == CryptoCipherMode::Gcm {
            if end > AES_GCM_MAX_INPUT_BYTES {
                return Err(CipherError::TextTooLong);
            }
            // The first block masks the tag.
            let position = self.position + BLOCK_BYTES as u64;
            with_aes_of!(self, Aes => {
                let mut cipher = ctr::Ctr32BE::<Aes>::new(key.into(), counter);
                cipher.try_seek(position).and_then(|()| cipher.try_apply_keystream(text))
            })
        } else {
            let position = self.position;
            with_aes_of!(self, Aes => {
                let mut cipher = ctr::Ctr128BE::<Aes>::new(key.into(), counter);
                cipher.try_seek(position).and_then(|()| cipher.try_apply_keystream(text))
            })
        };
        applied.map_err(|_| CipherError::TextTooLong)?;
        self.position = end;
        Ok(())
    }

    /// The authentication tag of all text and associated data so far.
    fn tag(&self) -> Option<Zeroizing<Block>> {
        let mut tag = self.gcm.as_ref()?.finish();
        let mask = (&*self.chain).into();
        let key = &self.key[..self.key_bytes];
        with_aes_of!(self, Aes => {
            ctr::Ctr32BE::<Aes>::new(key.into(), mask).apply_keystream(&mut *tag);
        });
        Some(tag)
    }

    /// The end of the text: the rest of the output, and for GCM the tag. A
    /// stream that [withholds its output](CipherStream::withholds_output) ends
    /// with [`CipherStream::open`] instead.
    pub(crate) fn finish(&self) -> Result<CipherEnd, CipherError> {
        if matches!(self.mode, CryptoCipherMode::Ctr | CryptoCipherMode::Gcm) {
            return Ok((Zeroizing::new(Vec::new()), self.tag()));
        }
        let mut last = Zeroizing::new(self.partial[..self.partial_bytes].to_vec());
        if self.direction == CryptoCipherDirection::Encrypt && self.padding {
            // One to sixteen bytes that hold their own number.
            let added = BLOCK_BYTES - last.len() % BLOCK_BYTES;
            let mut padded = Zeroizing::new(Vec::with_capacity(BLOCK_BYTES));
            padded.extend_from_slice(&last);
            padded.resize(last.len() + added, added as u8);
            last = padded;
        } else if last.is_empty() && !self.padding {
            return Ok((last, None));
        } else if last.len() != BLOCK_BYTES {
            return Err(CipherError::WrongFinalBlockLength);
        }
        self.clone().transform_blocks(&mut last);
        if self.direction == CryptoCipherDirection::Decrypt && self.padding {
            let kept = unpadded_length(&last).ok_or(CipherError::BadDecrypt)?;
            last.truncate(kept);
        }
        Ok((last, None))
    }

    /// The plaintext of a GCM `ciphertext`, in the same allocation, provided
    /// that `tag` is its authentication tag.
    pub(crate) fn open(
        &self,
        mut ciphertext: Zeroizing<Vec<u8>>,
        tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CipherError> {
        let mut stream = self.clone();
        let hash = stream.gcm.as_mut().ok_or(CipherError::Unauthentic)?;
        hash.text(&ciphertext);
        let expected = stream.tag().ok_or(CipherError::Unauthentic)?;
        let fits = expected
            .get(..tag.len())
            .is_some_and(|expected| !tag.is_empty() && bool::from(expected.ct_eq(tag)));
        if !fits {
            return Err(CipherError::Unauthentic);
        }
        stream.apply_keystream(&mut ciphertext)?;
        Ok(ciphertext)
    }
}

/// The length of a last block without its padding. All sixteen bytes are
/// looked at, whichever of them is wrong.
fn unpadded_length(block: &[u8]) -> Option<usize> {
    let padding = usize::from(*block.last()?);
    let wrong = block
        .iter()
        .rev()
        .enumerate()
        .fold(0, |wrong, (index, byte)| {
            wrong | (usize::from(index < padding) * (usize::from(*byte) ^ padding))
        });
    ((1..=BLOCK_BYTES).contains(&padding) && wrong == 0).then(|| block.len() - padding)
}

/// The key and the text do not belong in a log.
impl std::fmt::Debug for CipherStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CipherStream")
            .field("mode", &self.mode)
            .field("direction", &self.direction)
            .field("padding", &self.padding)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CryptoCipherDirection::{Decrypt, Encrypt};
    use CryptoCipherMode::{Cbc, Ctr, Ecb, Gcm};

    fn bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("hex");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect()
    }

    /// The whole text in parts of `size` bytes, `size` 0 for one part.
    fn run(mut stream: CipherStream, text: &[u8], size: usize) -> Result<Vec<u8>, CipherError> {
        let mut output = Vec::new();
        for part in text.chunks(if size == 0 { text.len().max(1) } else { size }) {
            let step = stream.update(part)?;
            output.extend_from_slice(&step.output);
            stream = step.next;
        }
        output.extend_from_slice(&stream.finish()?.0);
        Ok(output)
    }

    /// NIST SP 800-38A, appendix F: the first two blocks of F.1, F.2 and F.5.
    const TEXT: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51";
    const KEYS: [&str; 3] = [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
    ];
    const VECTORS: [(CryptoCipherMode, &str, [&str; 3]); 3] = [
        (
            Ecb,
            "",
            [
                "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf",
                "bd334f1d6e45f25ff712a214571fa5cc974104846d0ad3ad7734ecb3ecee4eef",
                "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870",
            ],
        ),
        (
            Cbc,
            "000102030405060708090a0b0c0d0e0f",
            [
                "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
                "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
            ],
        ),
        (
            Ctr,
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            [
                "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff",
                "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94",
                "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5",
            ],
        ),
    ];

    #[test]
    fn published_vectors_in_every_part_size() {
        for (mode, iv, ciphertexts) in VECTORS {
            for (key, ciphertext) in KEYS.iter().zip(ciphertexts) {
                for (direction, given, expected) in
                    [(Encrypt, TEXT, ciphertext), (Decrypt, ciphertext, TEXT)]
                {
                    for size in 0..=33 {
                        let mut stream =
                            CipherStream::new(mode, direction, &bytes(key), &bytes(iv))
                                .expect("a valid key and IV");
                        stream.set_padding(false);
                        assert_eq!(
                            run(stream, &bytes(given), size).expect("whole blocks"),
                            bytes(expected),
                            "{mode:?} {direction:?} in parts of {size}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn padded_text_comes_back_whatever_its_length_and_parts() {
        for mode in [Cbc, Ecb] {
            let iv: &[u8] = if mode == Cbc { &[9; 16] } else { &[] };
            for length in 0..50_usize {
                let text: Vec<u8> = (0..length).map(|index| index as u8).collect();
                let new = |direction| CipherStream::new(mode, direction, &[7; 32], iv).unwrap();
                let sealed = run(new(Encrypt), &text, 0).unwrap();
                assert_eq!(sealed.len(), length / 16 * 16 + 16);
                for size in 1..=33 {
                    assert_eq!(run(new(Encrypt), &text, size).unwrap(), sealed);
                    assert_eq!(run(new(Decrypt), &sealed, size).unwrap(), text);
                }
            }
        }
    }

    #[test]
    fn a_decipher_keeps_back_only_the_block_that_may_hold_the_padding() {
        let sizes = |padding, parts: &[usize]| {
            let mut stream = CipherStream::new(Cbc, Decrypt, &[7; 32], &[9; 16]).unwrap();
            stream.set_padding(padding);
            parts
                .iter()
                .map(|part| {
                    let step = stream.update(&vec![0; *part]).unwrap();
                    stream = step.next;
                    step.output.len()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            sizes(true, &[13, 13, 13, 13, 13, 13, 13, 5]),
            [0, 16, 16, 16, 16, 0, 16, 0]
        );
        assert_eq!(sizes(true, &[16, 0, 16, 1]), [0, 0, 16, 16]);
        assert_eq!(sizes(false, &[16, 20, 12]), [16, 16, 16]);
    }

    #[test]
    fn a_wrong_end_is_refused() {
        let end = |mode, direction, padding, text: &[u8]| {
            let iv: &[u8] = if mode == Cbc { &[9; 16] } else { &[] };
            let mut stream = CipherStream::new(mode, direction, &[7; 32], iv).unwrap();
            stream.set_padding(padding);
            run(stream, text, 0).map(|output| output.len())
        };
        for mode in [Cbc, Ecb] {
            assert_eq!(
                end(mode, Encrypt, false, &[1; 3]),
                Err(CipherError::WrongFinalBlockLength)
            );
            assert_eq!(
                end(mode, Decrypt, false, &[1; 17]),
                Err(CipherError::WrongFinalBlockLength)
            );
            assert_eq!(
                end(mode, Decrypt, true, &[1; 7]),
                Err(CipherError::WrongFinalBlockLength)
            );
            assert_eq!(
                end(mode, Decrypt, true, &[]),
                Err(CipherError::WrongFinalBlockLength)
            );
            assert_eq!(
                end(mode, Decrypt, true, &[1; 32]),
                Err(CipherError::BadDecrypt)
            );
            assert_eq!(end(mode, Encrypt, false, &[]), Ok(0));
            assert_eq!(end(mode, Decrypt, false, &[]), Ok(0));
        }
    }

    #[test]
    fn every_wrong_padding_is_found() {
        assert_eq!(unpadded_length(&[16; 16]), Some(0));
        for padding in 1..=16_u8 {
            let mut block = [0xAA; 16];
            block[16 - usize::from(padding)..].fill(padding);
            assert_eq!(unpadded_length(&block), Some(16 - usize::from(padding)));
            for index in 16 - usize::from(padding)..15 {
                let mut wrong = block;
                wrong[index] ^= 0x40;
                assert_eq!(
                    unpadded_length(&wrong),
                    None,
                    "padding {padding} at {index}"
                );
            }
        }
        for padding in [0, 17, 255] {
            let mut block = [padding; 16];
            block[0] = 1;
            assert_eq!(unpadded_length(&block), None);
        }
    }

    #[test]
    fn gcm_in_parts_equals_the_transform_of_the_whole() {
        let text: Vec<u8> = (0..70).collect();
        let data: Vec<u8> = (100..133).collect();
        for key in [&[1; 16][..], &[2; 24], &[3; 32]] {
            for iv in [&[4; 12][..], &[5; 1], &[6; 16], &[7; 128]] {
                for length in [0, 1, 15, 16, 17, 48, 70] {
                    let text = &text[..length];
                    for aad_length in [0, 5, 16, 33] {
                        let data = &data[..aad_length];
                        let (sealed, tag) =
                            crate::crypto_aead::aes_gcm_encrypt(key, iv, data, text, 16).unwrap();
                        for size in [1, 7, 16, 19, 70] {
                            let mut stream = CipherStream::new(Gcm, Encrypt, key, iv).unwrap();
                            for part in data.chunks(size) {
                                assert!(stream.add_associated_data(part));
                            }
                            let mut output = Vec::new();
                            for part in text.chunks(size) {
                                let step = stream.update(part).unwrap();
                                output.extend_from_slice(&step.output);
                                stream = step.next;
                            }
                            assert_eq!(output, sealed.as_slice());
                            let (rest, own_tag) = stream.finish().unwrap();
                            assert!(rest.is_empty());
                            assert_eq!(own_tag.unwrap().as_slice(), tag.as_slice());

                            let mut stream = CipherStream::new(Gcm, Decrypt, key, iv).unwrap();
                            assert!(stream.withholds_output());
                            assert!(stream.add_associated_data(data));
                            for tag_length in [4, 12, 16] {
                                assert_eq!(
                                    stream
                                        .open(sealed.clone(), &tag[..tag_length])
                                        .unwrap()
                                        .as_slice(),
                                    text
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn gcm_refuses_what_its_tag_does_not_cover() {
        let new = |direction| CipherStream::new(Gcm, direction, &[1; 32], &[2; 12]).unwrap();
        let mut stream = new(Encrypt);
        assert!(stream.add_associated_data(b"head"));
        let step = stream.update(b"body").unwrap();
        assert!(!step.next.clone().add_associated_data(b"late"));
        let tag = step.next.finish().unwrap().1.unwrap();

        let mut reader = new(Decrypt);
        assert!(reader.add_associated_data(b"head"));
        assert_eq!(
            reader
                .open(step.output.clone(), &tag[..])
                .unwrap()
                .as_slice(),
            b"body"
        );
        for index in 0..16 {
            let mut wrong = tag.clone();
            wrong[index] ^= 1;
            assert_eq!(
                reader.open(step.output.clone(), &wrong[..]),
                Err(CipherError::Unauthentic)
            );
        }
        let mut wrong = step.output.clone();
        wrong[0] ^= 1;
        assert_eq!(reader.open(wrong, &tag[..]), Err(CipherError::Unauthentic));
        assert_eq!(
            reader.open(step.output.clone(), &[]),
            Err(CipherError::Unauthentic)
        );
        assert_eq!(
            new(Decrypt).open(step.output, &tag[..]),
            Err(CipherError::Unauthentic)
        );
        assert!(
            !CipherStream::new(Cbc, Encrypt, &[1; 32], &[2; 16])
                .unwrap()
                .add_associated_data(b"head")
        );
    }

    #[test]
    fn a_counter_carries_beyond_its_low_word() {
        // Every block of the text starts a new part, so each position is
        // reached by seeking as well as by going on.
        let iv = [0xFF; 16];
        let whole = run(
            CipherStream::new(Ctr, Encrypt, &[1; 16], &iv).unwrap(),
            &[0; 80],
            0,
        );
        let parts = run(
            CipherStream::new(Ctr, Encrypt, &[1; 16], &iv).unwrap(),
            &[0; 80],
            16,
        );
        assert_eq!(whole, parts);
        let after_wrap = run(
            CipherStream::new(Ctr, Encrypt, &[1; 16], &[0; 16]).unwrap(),
            &[0; 64],
            0,
        );
        assert_eq!(whole.unwrap()[16..], after_wrap.unwrap());
    }

    #[test]
    fn keys_and_ivs_of_other_lengths_are_refused() {
        for length in [0, 15, 17, 33] {
            assert_eq!(
                CipherStream::new(Cbc, Encrypt, &vec![0; length], &[0; 16]),
                Err(CipherError::InvalidKeyLength)
            );
        }
        for (mode, length) in [
            (Cbc, 0),
            (Cbc, 15),
            (Ctr, 12),
            (Ecb, 16),
            (Gcm, 0),
            (Gcm, 129),
        ] {
            assert_eq!(
                CipherStream::new(mode, Encrypt, &[0; 32], &vec![0; length]),
                Err(CipherError::InvalidIv),
                "{mode:?} {length}"
            );
        }
    }

    #[test]
    fn debug_output_shows_no_key() {
        let stream = CipherStream::new(Ctr, Encrypt, &[0xAB; 16], &[0xCD; 16]).unwrap();
        let text = format!("{stream:?}");
        assert!(!text.contains("171") && !text.contains("205"), "{text}");
    }
}
