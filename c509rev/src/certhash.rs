//! Identification of certificates in C509 OCSP: the `HashedId` values
//! `issuerCertHash`, `responderCertHash` and `requestorCertHash` (draft
//! §"Identification of Certificates"), and the plain `serialNumber` (draft
//! §"Certificate Serial Numbers").
//!
//! The semantically important part of a certificate hash is the **hash input**:
//! the CBOR-encoded C509 certificate, or the DER-encoded X.509 certificate. A
//! CBOR re-encoded X.509 certificate (`c509CertificateType` = 3) is hashed in
//! its DER form.
//!
//! The serial number is carried in plain form: for a C509 certificate the
//! `certificateSerialNumber` as is, for an X.509 certificate the contents
//! octets of the DER INTEGER without a leading zero byte.

use crate::hashalg::{self, HashError};

/// Largest length of a `SerialNumber`, in bytes.
pub const SERIAL_NUMBER_MAX: usize = 20;

/// Hash a certificate's bytes (CBOR-encoded C509 or DER-encoded X.509) to a
/// `HashedId` of `len` bytes (8..64).
///
/// Use for `issuerCertHash`, `responderCertHash`, and `requestorCertHash`.
pub fn cert_hash(alg: i64, cert_bytes: &[u8], len: usize) -> Result<Vec<u8>, HashError> {
    hashalg::hashed_id(alg, cert_bytes, len)
}

/// Whether a received `HashedId` identifies the certificate `cert_bytes`.
pub fn cert_hash_matches(alg: i64, cert_bytes: &[u8], id: &[u8]) -> Result<bool, HashError> {
    hashalg::matches_hashed_id(alg, cert_bytes, id)
}

/// Error from [`serial_number_from_der`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialError {
    /// The INTEGER has no contents octets.
    Empty,
    /// The serial number is zero or negative.
    NotPositive,
    /// The serial number is longer than 20 bytes.
    TooLong(usize),
}

impl std::fmt::Display for SerialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SerialError::Empty => write!(f, "serial number has no contents octets"),
            SerialError::NotPositive => write!(f, "serial number is not a positive integer"),
            SerialError::TooLong(n) => write!(f, "serial number is {n} bytes, more than 20"),
        }
    }
}

impl std::error::Error for SerialError {}

/// The `serialNumber` of an X.509 certificate: the contents octets of its
/// DER-encoded serial number INTEGER (no tag and length) with a leading zero
/// byte, if present, removed. For example the contents `00 8F 01` give `8F 01`.
///
/// Serial numbers that are not positive, or longer than 20 bytes, are not
/// supported by the draft and are rejected.
pub fn serial_number_from_der(contents: &[u8]) -> Result<Vec<u8>, SerialError> {
    let first = *contents.first().ok_or(SerialError::Empty)?;
    if first & 0x80 != 0 {
        return Err(SerialError::NotPositive);
    }
    let value = if first == 0 { &contents[1..] } else { contents };
    if value.is_empty() {
        return Err(SerialError::NotPositive);
    }
    if value.len() > SERIAL_NUMBER_MAX {
        return Err(SerialError::TooLong(value.len()));
    }
    Ok(value.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashalg::SHA_256;

    // The CA certificate (C509, Type-2) from the draft's helper certs — the
    // COMPLETE CBOR-encoded certificate, i.e. the `8b` array[11] header included.
    // That whole byte string is the cert-hash input.
    const CA_CERT: &str = "8b0241010c73746573742063726c6f6373702d726f6f7463611a677485801a\
6b36ec7f6f746573742063726c6f6373702d63610c58205ef8a355a001a7c50d23494701208131a4bb2ab920\
d40bfb0ee1f6ab28ff74008801542f45e78d2caedf368cdf53c39005d492450e1056211860230107542da3a4\
03f7d2f4e0b3d8031a73ba8a839f557f0f5840e50465d60c02a2111ef3fc6e44f2a36008765b552351f9a3f5b\
2aa7c76f1f05d259847a4f4250b2e4b0ae2099762a2596d3cc1db2ccd180aa0a2d0e191310b0f";

    // The OCSP responder certificate (C509, Type-2), likewise with its `8b` header.
    const RESPONDER_CERT: &str = "8b024212350c6f746573742063726c6f6373702d63611a6775d7001a\
69570a806e6f6373702d726573706f6e6465720c582081947bbc248aac79738211a8d75bf92cb777d994073d\
f23ae06380ef2c573976880154b5b4caf35401d06151df9629db579dc8cca453a8210107542f45e78d2caedf\
368cdf53c39005d492450e105627095840a01b0cbf3e34a4762d05404fd08a7aec103035358314686d72b615\
9078c76e1d88597f37531886a3f52f256fd722192b289d6844014467f1f17f05acbb7b660a";

    // The draft examples use 16-byte identifiers.
    #[test]
    fn issuer_cert_hash_matches_example() {
        let ca = hex::decode(CA_CERT).unwrap();
        let h = cert_hash(SHA_256, &ca, 16).unwrap();
        assert_eq!(hex::encode(&h), "a01c73a5f3b063344257d02693059ded");
    }

    #[test]
    fn responder_cert_hash_matches_example() {
        let cert = hex::decode(RESPONDER_CERT).unwrap();
        let h = cert_hash(SHA_256, &cert, 16).unwrap();
        assert_eq!(hex::encode(&h), "0600867838e3311aa78b9ed60c631c86");
    }

    #[test]
    fn shorter_identifier_is_a_prefix_and_matches() {
        let ca = hex::decode(CA_CERT).unwrap();
        let id8 = cert_hash(SHA_256, &ca, 8).unwrap();
        assert_eq!(hex::encode(&id8), "a01c73a5f3b06334");
        assert_eq!(cert_hash_matches(SHA_256, &ca, &id8), Ok(true));
        let id16 = cert_hash(SHA_256, &ca, 16).unwrap();
        assert_eq!(cert_hash_matches(SHA_256, &ca, &id16), Ok(true));
        let responder = hex::decode(RESPONDER_CERT).unwrap();
        assert_eq!(cert_hash_matches(SHA_256, &responder, &id16), Ok(false));
    }

    #[test]
    fn serial_number_from_der_contents() {
        // The draft's example: 02 03 00 8F 01 gives h'8F01'.
        assert_eq!(serial_number_from_der(&[0x00, 0x8F, 0x01]), Ok(vec![0x8F, 0x01]));
        // The draft's second example: 02 02 0F 01 gives h'0F01'.
        assert_eq!(serial_number_from_der(&[0x0F, 0x01]), Ok(vec![0x0F, 0x01]));
        assert_eq!(serial_number_from_der(&[0x12, 0x34]), Ok(vec![0x12, 0x34]));
        // 20 bytes with the top bit set: 21 contents octets, 20 after the zero.
        let mut c = vec![0x00];
        c.extend([0xFFu8; 20]);
        assert_eq!(serial_number_from_der(&c).unwrap().len(), 20);
    }

    #[test]
    fn serial_number_rejects_unsupported_values() {
        assert_eq!(serial_number_from_der(&[]), Err(SerialError::Empty));
        assert_eq!(serial_number_from_der(&[0x00]), Err(SerialError::NotPositive));
        assert_eq!(serial_number_from_der(&[0x8F, 0x01]), Err(SerialError::NotPositive));
        assert_eq!(serial_number_from_der(&[0x01; 21]), Err(SerialError::TooLong(21)));
    }
}
