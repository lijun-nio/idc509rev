//! C509 signature-algorithm identifiers used by the revocation structures.
//!
//! Only the two ids this crate signs and verifies with, and the ids that do
//! not identify a signature algorithm, are reproduced here. Values are from
//! Table "C509 Signature Algorithms" of draft-ietf-cose-cbor-encoded-cert and
//! match the upstream `c509::registry` (cose-wg/CBOR-certificates @ bd0da3ef,
//! BSD-3-Clause). The tests here and `registry_values_match_draft_examples` in
//! `lib.rs` pin the numeric values so any drift from the draft/upstream
//! registry is caught at test time.

/// ECDSA with SHA-256 (secp256r1) — C509 signature algorithm id `0`.
pub const SIG_ECDSA_SHA256: i64 = 0;

/// Ed25519 (PureEdDSA) — C509 signature algorithm id `12`.
pub const SIG_ED25519: i64 = 12;

/// `id-alg-unsigned` — C509 signature algorithm id `5`; produces no signature.
pub const SIG_ALG_UNSIGNED: i64 = 5;

/// The static Diffie-Hellman proof-of-possession algorithms — C509 signature
/// algorithm ids `14`, `15` and `16`; they produce a MAC, not a signature.
pub const SIG_ECDHPOP_SHA256: i64 = 14;
pub const SIG_ECDHPOP_SHA384: i64 = 15;
pub const SIG_ECDHPOP_SHA512: i64 = 16;

/// Whether `id` may be used as the signature algorithm of a C509 CRL or OCSP
/// message. The entries of the "C509 Signature Algorithms" registry that do not
/// produce a signature value ([`SIG_ALG_UNSIGNED`] and the three
/// proof-of-possession algorithms) MUST NOT be used.
pub fn is_signature_algorithm(id: i64) -> bool {
    !matches!(
        id,
        SIG_ALG_UNSIGNED | SIG_ECDHPOP_SHA256 | SIG_ECDHPOP_SHA384 | SIG_ECDHPOP_SHA512
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_and_proof_of_possession_are_not_signature_algorithms() {
        for id in [5, 14, 15, 16] {
            assert!(!is_signature_algorithm(id));
        }
        // Their neighbours in the registry, and the two ids used here.
        for id in [SIG_ECDSA_SHA256, 4, 6, SIG_ED25519, 13, 17, -256] {
            assert!(is_signature_algorithm(id));
        }
    }
}
