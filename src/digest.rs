//! SHA-256 file digests.
//!
//! Generations bind executables, configuration, and snapshots to their
//! SHA-256 digests, and launch gates recompute them immediately before exec.
//! Bash forked `sha256sum`, `shasum`, or `openssl` for every one of those;
//! here the digest is computed in-process. The implementation is the plain
//! FIPS 180-4 algorithm: digests only detect replacement by cooperating
//! same-user code (`docs/security.md`), so neither constant-time behavior nor
//! hardware acceleration matters, and avoiding a crypto dependency keeps the
//! trusted computing base small.

use crate::fileio;
use std::io::{self, Read};
use std::path::Path;

/// Round constants: the first 32 bits of the fractional parts of the cube
/// roots of the first 64 primes.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Initial hash value: the first 32 bits of the fractional parts of the
/// square roots of the first eight primes.
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const BLOCK: usize = 64;

/// A 256-bit digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    /// The lowercase hexadecimal form every record stores.
    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parse exactly the form [`to_hex`](Self::to_hex) writes: 64 lowercase
    /// hexadecimal digits. Bash matched recorded digests against
    /// `^[0-9a-f]{64}$`, so any other spelling is a corrupt record, not an
    /// alternative encoding.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let mut out = [0u8; 32];
        for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
            *byte = nibble(pair[0])? << 4 | nibble(pair[1])?;
        }
        Some(Self(out))
    }
}

/// Incremental SHA-256 state.
#[derive(Clone)]
pub struct Hasher {
    state: [u32; 8],
    buffer: [u8; BLOCK],
    buffered: usize,
    /// Total message length in bytes; the padding encodes it in bits.
    length: u64,
}

impl Default for Hasher {
    fn default() -> Self {
        Self {
            state: H0,
            buffer: [0; BLOCK],
            buffered: 0,
            length: 0,
        }
    }
}

impl Hasher {
    /// Absorb `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let take = (BLOCK - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < BLOCK {
                return;
            }
            let block = self.buffer;
            compress(&mut self.state, &block);
            self.buffered = 0;
        }
        let mut blocks = data.chunks_exact(BLOCK);
        for block in &mut blocks {
            compress(&mut self.state, block.try_into().expect("exact chunk"));
        }
        let rest = blocks.remainder();
        self.buffer[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    /// Apply the padding and return the digest.
    pub fn finish(mut self) -> Sha256 {
        let bits = self.length.wrapping_mul(8);
        // Padding: a single 1 bit, zeros to 56 bytes mod 64, then the
        // big-endian bit length.
        self.update(&[0x80]);
        let zeros = (BLOCK + 56 - self.buffered) % BLOCK;
        self.update(&[0u8; BLOCK][..zeros]);
        // `update` counted the padding in `length`; the bit count was taken
        // before it, as the standard requires.
        self.update(&bits.to_be_bytes());
        debug_assert_eq!(self.buffered, 0);
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        Sha256(out)
    }
}

/// One FIPS 180-4 compression round over a 64-byte block.
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK]) {
    let mut w = [0u32; 64];
    for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().expect("4-byte chunk"));
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(value);
    }
}

/// The digest of `bytes`.
pub fn sha256(bytes: &[u8]) -> Sha256 {
    let mut hasher = Hasher::default();
    hasher.update(bytes);
    hasher.finish()
}

/// The digest of everything readable from `reader`.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<Sha256> {
    let mut hasher = Hasher::default();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finish()),
            Ok(n) => hasher.update(&buffer[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// The digest of the regular file at `path`. A final symlink, FIFO, or
/// device is refused rather than followed or read, so a swapped path can
/// neither redirect nor hang the read; such a refusal is
/// `ErrorKind::InvalidInput`.
pub fn sha256_file(path: &Path) -> io::Result<Sha256> {
    sha256_reader(fileio::open_regular(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_empty_message() {
        assert_eq!(
            sha256(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn nist_abc() {
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn nist_two_block_message() {
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn nist_million_a() {
        assert_eq!(
            sha256(&vec![b'a'; 1_000_000]).to_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// Messages around the padding boundaries: 55 bytes is the longest that
    /// fits the length in one block, 56-64 spill the padding into a second,
    /// and 119/120 repeat that one block later. Expected digests come from
    /// Python's `hashlib`, an independent implementation, over byte `i` =
    /// `(7 * i + 3) mod 256`.
    const BOUNDARY_VECTORS: [(usize, &str); 12] = [
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            1,
            "084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5",
        ),
        (
            55,
            "e7313d333c272e639f790978283f9eb392e843d0f29b7016828bb1daa4aac70b",
        ),
        (
            56,
            "4324d65f3c103567f5589c710bc08f8523f929a9272e3af36fc968e52abc6c27",
        ),
        (
            57,
            "35df609437dcfea3279283ab79fd554e2bf78f8f7ae2de532d8ee300b09e8f73",
        ),
        (
            63,
            "81c80242132f230c3bd41b3e63bbcff16107339549214a99614ff26664625055",
        ),
        (
            64,
            "39e3d7b6b5d075d37d053ad89b24b41bef4f3c29760c84447cab3f3be1882241",
        ),
        (
            65,
            "aacca6ff74fdbb296d165a45cecfa04e5127bc008770fbbdd48006f2d2fae95e",
        ),
        (
            119,
            "9ce7368e4daf32341631b492e80359dc9f594b48453cd0dd5bf0b19279cc177e",
        ),
        (
            120,
            "7836b787757e95e58b3ca5aec90b1b004e8deba1e50e9675af9cabf1a13a04b5",
        ),
        (
            128,
            "d2742f1f4ac6bb7ca2b239ee18402ba8b3f9f8e652d2a72973c2b9ba11c08cf6",
        ),
        (
            300,
            "04773f8726c81cafcfa1a09a82664b98b00d2021031a1715bca1154f2dad3472",
        ),
    ];

    fn boundary_data() -> Vec<u8> {
        (0..300u32).map(|i| (i * 7 + 3) as u8).collect()
    }

    #[test]
    fn padding_boundaries_match_reference_vectors() {
        let data = boundary_data();
        for (len, want) in BOUNDARY_VECTORS {
            assert_eq!(sha256(&data[..len]).to_hex(), want, "len {len}");
        }
    }

    #[test]
    fn incremental_updates_match_reference_vectors() {
        // Uneven 13-byte pieces straddle every block boundary.
        let data = boundary_data();
        for (len, want) in BOUNDARY_VECTORS {
            let mut hasher = Hasher::default();
            for piece in data[..len].chunks(13) {
                hasher.update(piece);
            }
            assert_eq!(hasher.finish().to_hex(), want, "len {len}");
        }
    }

    #[test]
    fn file_digest_spans_read_buffers() {
        // Larger than the 64 KiB read buffer and not a multiple of it.
        let data: Vec<u8> = (0..200_003u32).map(|i| (i % 251) as u8).collect();
        let path = crate::test_support::test_dir("digest-file").join("data");
        std::fs::write(&path, &data).unwrap();
        assert_eq!(sha256_file(&path).unwrap(), sha256(&data));
    }

    #[test]
    fn missing_file_is_an_error() {
        let path = crate::test_support::test_dir("digest-missing").join("absent");
        assert_eq!(
            sha256_file(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn symlinked_file_is_refused() {
        let dir = crate::test_support::test_dir("digest-symlink");
        std::fs::write(dir.join("real"), b"data").unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();
        assert_eq!(
            sha256_file(&dir.join("link")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn directory_is_refused() {
        let dir = crate::test_support::test_dir("digest-directory");
        assert_eq!(
            sha256_file(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn hex_round_trips() {
        let digest = sha256(b"abc");
        assert_eq!(Sha256::from_hex(&digest.to_hex()), Some(digest));
    }

    #[test]
    fn hex_rejects_uppercase() {
        let upper = sha256(b"abc").to_hex().to_uppercase();
        assert_eq!(Sha256::from_hex(&upper), None);
    }

    #[test]
    fn hex_rejects_wrong_lengths() {
        for bad in ["", "abc", &"a".repeat(63), &"a".repeat(65)] {
            assert_eq!(Sha256::from_hex(bad), None, "{bad}");
        }
    }

    #[test]
    fn hex_rejects_non_hex_digits() {
        assert_eq!(Sha256::from_hex(&"g".repeat(64)), None);
    }

    #[test]
    fn hex_rejects_signs_that_integer_parsing_allows() {
        // `u8::from_str_radix("+a", 16)` succeeds; a record must not.
        assert_eq!(Sha256::from_hex(&format!("+a{}", "0".repeat(62))), None);
    }

    #[test]
    fn hex_rejects_multibyte_text() {
        // 64 bytes but not 64 ASCII characters.
        assert_eq!(Sha256::from_hex(&format!("{}é", "a".repeat(62))), None);
    }
}
