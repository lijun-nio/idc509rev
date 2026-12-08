//! Hash algorithms for C509 OCSP, identified by their code points in the IANA
//! "COSE Algorithms" registry (draft §"Hash Algorithms"), and the truncated
//! identifier `HashedId` (draft §"Identification of Certificates") used for
//! `issuerCertHash`, `requestorCertHash` and `responderCertHash`.
//!
//! The `hashAlgorithm` field takes values from the COSE Algorithms registry
//! (e.g. SHA-256 = -16). The hash MUST produce an output at least as long as
//! the `HashedId` values derived from it; SHA-256/64 (-15) and SHA-1 (-14)
//! MUST NOT be used, and truncated hashes such as SHA-512/256 (-17) SHOULD NOT
//! be used since `HashedId` already truncates.
//!
//! A `HashedId` is the leading 8 to 64 bytes of the hash value. The sender
//! chooses the length; a receiver compares as many leading bytes as it
//! received ([`matches_hashed_id`]).

use sha2::{Digest, Sha256, Sha384, Sha512};

/// SHA-256 (-16) — the constrained default; hardware-accelerated on the target.
pub const SHA_256: i64 = -16;
/// SHA-384 (-43).
pub const SHA_384: i64 = -43;
/// SHA-512 (-44).
pub const SHA_512: i64 = -44;
/// SHAKE128 (-18) — 256-bit output ({{RFC9054}}); not implemented in this build.
pub const SHAKE128: i64 = -18;
/// SHAKE256 (-45) — 512-bit output ({{RFC9054}}); not implemented in this build.
pub const SHAKE256: i64 = -45;

// Any hash algorithm in the COSE Algorithms registry may be used; SHA3-256,
// SHA3-384, SHA3-512, and SM3 are added here once they are registered there.
// This build computes only the SHA-2 family (see `digest`).

/// Smallest length of a `HashedId`, in bytes.
pub const HASHED_ID_MIN: usize = 8;
/// Largest length of a `HashedId`, in bytes.
pub const HASHED_ID_MAX: usize = 64;

/// Error from [`digest`] and [`hashed_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashError {
    /// The hash algorithm id is not implemented in this reference build.
    UnsupportedAlg(i64),
    /// The `HashedId` length is outside 8..64 or longer than the hash output.
    BadLength(usize),
}

impl std::fmt::Display for HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HashError::UnsupportedAlg(a) =>
                write!(f, "unsupported C509 hash algorithm id {a}"),
            HashError::BadLength(n) =>
                write!(f, "HashedId length {n} is not in 8..64 or exceeds the hash output"),
        }
    }
}

impl std::error::Error for HashError {}

/// Compute the full digest of `data` under C509 hash algorithm `alg`.
///
/// v1 implements the SHA-2 family (the crypto profile of the draft examples and
/// the constrained default). SM3, SHA-3, and SHAKE return
/// [`HashError::UnsupportedAlg`] until added behind this same dispatch.
pub fn digest(alg: i64, data: &[u8]) -> Result<Vec<u8>, HashError> {
    let out = match alg {
        SHA_256 => Sha256::digest(data).to_vec(),
        SHA_384 => Sha384::digest(data).to_vec(),
        SHA_512 => Sha512::digest(data).to_vec(),
        other => return Err(HashError::UnsupportedAlg(other)),
    };
    Ok(out)
}

/// Compute the `HashedId` of `data` under `alg`: the leading `len` bytes of the
/// hash value. `len` MUST be in 8..64 and not longer than the hash output.
pub fn hashed_id(alg: i64, data: &[u8], len: usize) -> Result<Vec<u8>, HashError> {
    let mut d = digest(alg, data)?;
    if !(HASHED_ID_MIN..=HASHED_ID_MAX).contains(&len) || len > d.len() {
        return Err(HashError::BadLength(len));
    }
    d.truncate(len);
    Ok(d)
}

/// Whether a received `HashedId` identifies `data` under `alg`: the hash value
/// of `data` is computed and its leading bytes, as many as `id` has, are
/// compared with `id`.
pub fn matches_hashed_id(alg: i64, data: &[u8], id: &[u8]) -> Result<bool, HashError> {
    Ok(hashed_id(alg, data, id.len())? == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    // SHA-256("") = e3b0c44298fc1c14...
    const SHA256_EMPTY: &str =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn hashed_id_is_the_leading_bytes() {
        let full = digest(SHA_256, b"").unwrap();
        assert_eq!(hex::encode(&full), SHA256_EMPTY);
        for len in [8usize, 16, 20, 32] {
            let id = hashed_id(SHA_256, b"", len).unwrap();
            assert_eq!(id.as_slice(), &full[..len]);
        }
        assert_eq!(hex::encode(hashed_id(SHA_256, b"", 8).unwrap()), "e3b0c44298fc1c14");
    }

    #[test]
    fn hashed_id_length_limits() {
        assert_eq!(hashed_id(SHA_256, b"", 7), Err(HashError::BadLength(7)));
        // Longer than the SHA-256 output.
        assert_eq!(hashed_id(SHA_256, b"", 33), Err(HashError::BadLength(33)));
        assert_eq!(hashed_id(SHA_512, b"", 64).unwrap().len(), 64);
        assert_eq!(hashed_id(SHA_512, b"", 65), Err(HashError::BadLength(65)));
    }

    #[test]
    fn receiver_compares_as_many_bytes_as_received() {
        let full = digest(SHA_256, b"abc").unwrap();
        assert_eq!(matches_hashed_id(SHA_256, b"abc", &full[..8]), Ok(true));
        assert_eq!(matches_hashed_id(SHA_256, b"abc", &full[..16]), Ok(true));
        assert_eq!(matches_hashed_id(SHA_256, b"abd", &full[..16]), Ok(false));
        // Not a prefix: the trailing bytes do not identify the data.
        assert_eq!(matches_hashed_id(SHA_256, b"abc", &full[16..]), Ok(false));
        assert_eq!(matches_hashed_id(SHA_256, b"abc", &full[..4]), Err(HashError::BadLength(4)));
    }

    #[test]
    fn unsupported_alg_errors() {
        assert_eq!(digest(SHAKE128, b"x"), Err(HashError::UnsupportedAlg(SHAKE128)));
        assert!(matches!(hashed_id(SHAKE256, b"x", 8), Err(HashError::UnsupportedAlg(_))));
    }
}
