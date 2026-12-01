//! Fetch integrity metadata over the exact received body bytes.
//!
//! Implements SRI's hash selection with the interoperable base64url and
//! missing-padding forms covered by Web Platform Tests. Unsupported algorithms
//! are ignored, but a recognized stronger algorithm remains authoritative even
//! when its digest is malformed: a matching weaker hash cannot bypass it.
//! No metadata-sized allocation or body copy is needed.
//!
//! https://www.w3.org/TR/SRI/#parse-metadata
//! https://github.com/web-platform-tests/wpt/blob/master/fetch/api/basic/integrity.sub.any.js

use base64::Engine as _;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("sha256") {
            Some(Self::Sha256)
        } else if name.eq_ignore_ascii_case("sha384") {
            Some(Self::Sha384)
        } else if name.eq_ignore_ascii_case("sha512") {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    fn digest(self, body: &[u8], output: &mut [u8; 64]) -> usize {
        match self {
            Self::Sha256 => {
                output[..32].copy_from_slice(&Sha256::digest(body));
                32
            }
            Self::Sha384 => {
                output[..48].copy_from_slice(&Sha384::digest(body));
                48
            }
            Self::Sha512 => {
                output.copy_from_slice(&Sha512::digest(body));
                64
            }
        }
    }
}

fn entries(metadata: &str) -> impl Iterator<Item = (Algorithm, &str)> {
    metadata
        // Infra ASCII whitespace excludes vertical tab and non-ASCII spaces.
        .split(['\t', '\n', '\u{000c}', '\r', ' '])
        .filter_map(|token| {
            // Options are reserved and ignored. Algorithm recognition is
            // deliberately independent of digest syntax: dropping a malformed
            // SHA-512 entry here would permit downgrade to a valid SHA-256.
            let (expression, _) = token.split_once('?').unwrap_or((token, ""));
            let (name, encoded) = expression.split_once('-').unwrap_or((expression, ""));
            let algorithm = Algorithm::parse(name)?;
            Some((algorithm, encoded))
        })
}

pub(super) struct Metadata<'a> {
    source: &'a str,
    strongest: Option<Algorithm>,
}

impl<'a> Metadata<'a> {
    pub(super) fn parse(source: &'a str) -> Self {
        Self {
            source,
            strongest: entries(source).map(|(algorithm, _)| algorithm).max(),
        }
    }

    pub(super) fn requires_hash(&self) -> bool {
        self.strongest.is_some()
    }

    pub(super) fn matches(&self, body: &[u8]) -> bool {
        let Some(strongest) = self.strongest else {
            return true;
        };
        let mut digest = [0; 64];
        let length = strongest.digest(body, &mut digest);
        let mut encoded = [0; 88];
        let length = base64::engine::general_purpose::STANDARD
            .encode_slice(&digest[..length], &mut encoded)
            .expect("a SHA-512 digest fits 88 base64 bytes");
        let unpadded_length = encoded[..length]
            .iter()
            .rposition(|byte| *byte != b'=')
            .map_or(0, |index| index + 1);
        let actual = &encoded[..unpadded_length];
        entries(self.source).any(|(algorithm, encoded)| {
            let expected = encoded.trim_end_matches('=');
            if algorithm != strongest
                || encoded.len() - expected.len() > 2
                || expected.len() != actual.len()
            {
                return false;
            }
            let mut normalized = [0; 88];
            for (target, source) in normalized.iter_mut().zip(expected.bytes()) {
                *target = match source {
                    b'-' => b'+',
                    b'_' => b'/',
                    byte => byte,
                };
            }
            // Compare canonical encoded text, not permissively decoded bytes:
            // alternate nonzero trailing bits must not match a valid digest.
            bool::from(normalized[..expected.len()].ct_eq(actual))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256_ABC: &str = "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
    const SHA384_ABC: &str =
        "sha384-ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCWn";
    const SHA512_ABC: &str = concat!(
        "sha512-3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkp",
        "kqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw=="
    );

    #[test]
    fn known_sha2_vectors_and_exact_binary_bytes() {
        for metadata in [SHA256_ABC, SHA384_ABC, SHA512_ABC] {
            assert!(Metadata::parse(metadata).matches(b"abc"), "{metadata}");
            for body in [b"ab".as_slice(), b"abc\n", b"\xef\xbb\xbfabc", b"abc\0"] {
                assert!(!Metadata::parse(metadata).matches(body), "{metadata}");
            }
        }
        let empty = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert!(Metadata::parse(empty).matches(b""));
        assert!(!Metadata::parse(empty).matches(b"\0"));
    }

    #[test]
    fn strongest_algorithm_wins_independent_of_order() {
        for separator in [" ", "\t", "\n", "\r", "\u{000c}"] {
            for metadata in [
                format!("{SHA256_ABC}{separator}sha512-AAAA"),
                format!("sha512-AAAA{separator}{SHA256_ABC}"),
                format!("{SHA384_ABC}{separator}sha512-AAAA"),
            ] {
                assert!(!Metadata::parse(&metadata).matches(b"abc"), "{metadata}");
            }
            for metadata in [
                format!("sha256-AAAA{separator}{SHA384_ABC}"),
                format!("sha512-AAAA{separator}{SHA512_ABC}"),
                format!("{SHA512_ABC}{separator}sha512-AAAA"),
                format!("{SHA256_ABC}{separator}{SHA384_ABC}{separator}{SHA512_ABC}"),
            ] {
                assert!(Metadata::parse(&metadata).matches(b"abc"), "{metadata}");
            }
        }
    }

    #[test]
    fn url_safe_alphabets_padding_and_options_do_not_change_digest() {
        for original in [SHA256_ABC, SHA384_ABC, SHA512_ABC] {
            for alphabet in [
                original.to_string(),
                original.replace('+', "-").replace('/', "_"),
            ] {
                let without_padding = alphabet.trim_end_matches('=');
                for padding in ["", "=", "=="] {
                    let metadata =
                        format!("{without_padding}{padding}?unknown-option?also-ignored");
                    assert!(Metadata::parse(&metadata).matches(b"abc"), "{metadata}");
                }
            }
            let mixed_case = original.replacen("sha", "sHa", 1);
            assert!(Metadata::parse(&mixed_case).matches(b"abc"));
            // Parse metadata ignores all currently undefined options, even
            // characters outside the authoring grammar's VCHAR production.
            for options in ["", "\0", "\u{00e9}", "\u{000b}", "one?two"] {
                assert!(Metadata::parse(&format!("{original}?{options}")).matches(b"abc"));
            }
        }
    }

    #[test]
    fn unsupported_algorithms_do_not_enforce_hashes() {
        for metadata in [
            "",
            " \t\r\n\u{000c}",
            "unknown-AAAA",
            "sha1-AAAA",
            "sha256x-AAAA",
            "sha256:AAAA",
            "-sha256",
            "\u{00a0}sha256-AAAA",
            "unknown\u{000b}sha512-AAAA",
        ] {
            let parsed = Metadata::parse(metadata);
            assert!(!parsed.requires_hash(), "{metadata:?}");
            assert!(parsed.matches(b"arbitrary bytes"), "{metadata:?}");
        }
    }

    #[test]
    fn malformed_stronger_digests_cannot_downgrade_integrity() {
        for malformed in [
            "sha512",
            "sha512-",
            "sha512-...",
            "sha512-AAAA===",
            "sha512-AA=A",
            "sha512-AAAA\u{000b}",
            "sha512-AAAA\u{00a0}",
            "sha512-AAAA?\0",
            "sha512--",
            "sha512-AAAA-extra",
            "sha512-A",
            "sHa512?ignored",
        ] {
            let parsed = Metadata::parse(malformed);
            assert!(parsed.requires_hash(), "{malformed:?}");
            assert!(!parsed.matches(b"abc"), "{malformed:?}");
            for weaker in [SHA256_ABC, SHA384_ABC] {
                for metadata in [
                    format!("{malformed} {weaker}"),
                    format!("{weaker} {malformed}"),
                ] {
                    assert!(!Metadata::parse(&metadata).matches(b"abc"), "{metadata:?}");
                }
            }
            // Any matching digest of the selected strongest algorithm may
            // authorize the body; malformed alternatives do not veto it.
            assert!(Metadata::parse(&format!("{malformed} {SHA512_ABC}")).matches(b"abc"));
        }
        for malformed in ["sha256", "sha256-", "sha256-...", "SHA256-AA=A"] {
            let parsed = Metadata::parse(malformed);
            assert!(parsed.requires_hash());
            assert!(!parsed.matches(b"abc"));
        }
    }

    #[test]
    fn digest_matching_is_case_sensitive_and_rejects_noncanonical_trailing_bits() {
        let different_case = SHA256_ABC.replacen("ungW", "UngW", 1);
        assert!(!Metadata::parse(&different_case).matches(b"abc"));
        // Both decode to the same bytes with permissive base64 decoders.
        let trailing_bits = SHA256_ABC.replacen("Fa0=", "Fa1=", 1);
        assert!(!Metadata::parse(&trailing_bits).matches(b"abc"));
        let excess_padding = format!("{}===", SHA256_ABC.trim_end_matches('='));
        assert!(!Metadata::parse(&excess_padding).matches(b"abc"));
        let huge = format!("sha512-{}", "A".repeat(100_000));
        assert!(!Metadata::parse(&huge).matches(b"abc"));
    }
}
