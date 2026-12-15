//! C509 OCSP **response** structures (draft §"C509 OCSP Response").
//!
//! Three response types:
//! - `C509ErrorOCSPResponse` (0) — `array[2]` `[type, responseStatus]`;
//! - `C509BasicOCSPResponse` (1) — `array[10]`: the `TBSBasicOCSPResponse` group
//!   of 9 flattened plus `signatureValue`;
//! - `C509SimpleOCSPResponse` (2) — `array[14]`: the `TBSSimpleOCSPResponse`
//!   group of 13 flattened plus `signatureValue`.
//!
//! `responses` is a `PerIssuerOCSPResponses` array of **3-element** flattened
//! `PerIssuerOCSPResponse` groups `(issuerCertHash, extensions, singleResponses)`,
//! where `singleResponses` is an array of **5-element** flattened
//! `SingleCertResponse` groups `(serialNumber, certStatus, thisUpdate,
//! nextUpdate, extensions)`.
//!
//! As in `ocsp_req`, certificate hashes (`HashedId`, 8 to 64 bytes) and serial
//! numbers (plain, 1 to 20 bytes) are carried as bytes here. `responderCerts`
//! is a `CertChainVariant` or `null`.

use crate::lcbor;

use crate::common::{
    encode_extensions, encode_opt_bytes, encode_opt_chain, CertChainVariant, Extension,
};
use crate::discriminator;
use crate::time;

/// `CertStatus` (draft): good / not-issued / unknown / revoked.
#[derive(Clone, Debug)]
pub enum CertStatus {
    /// `0` — good.
    Good,
    /// `1` — not-issued (issuer recognised, serial not issued).
    NotIssued,
    /// `2` — unknown (issuer not recognised).
    Unknown,
    /// `RevokedInfo = [revocationTime: ~time, revocationReason: int]`.
    Revoked { revocation_time: u64, revocation_reason: i64 },
}

impl CertStatus {
    fn encode(&self) -> Vec<u8> {
        match self {
            CertStatus::Good => lcbor::lcbor_uint(0),
            CertStatus::NotIssued => lcbor::lcbor_uint(1),
            CertStatus::Unknown => lcbor::lcbor_uint(2),
            CertStatus::Revoked { revocation_time, revocation_reason } =>
                lcbor::lcbor_array(&[
                    time::encode_abs(*revocation_time),
                    lcbor::lcbor_int(*revocation_reason),
                ]),
        }
    }
}

/// One `SingleCertResponse`.
#[derive(Clone, Debug)]
pub struct SingleCertResponse {
    pub serial_number: Vec<u8>,
    pub cert_status: CertStatus,
    /// `thisUpdate`: seconds *before* `producedAt` (encoded `nint / 0`).
    pub this_update_back: u64,
    /// `nextUpdate`: seconds *after* `producedAt` (`uint`), or `None` for null.
    pub next_update_forward: Option<u64>,
    pub extensions: Vec<Extension>,
}

impl SingleCertResponse {
    /// The 5 flattened array elements.
    fn items(&self) -> Vec<Vec<u8>> {
        vec![
            lcbor::lcbor_bytes(&self.serial_number),
            self.cert_status.encode(),
            time::encode_delta_back(self.this_update_back),
            match self.next_update_forward {
                Some(s) => time::encode_delta_forward(s),
                None => crate::common::null(),
            },
            encode_extensions(&self.extensions),
        ]
    }
}

/// One issuer's grouped responses.
#[derive(Clone, Debug)]
pub struct PerIssuerOCSPResponse {
    pub issuer_cert_hash: Vec<u8>,
    pub extensions: Vec<Extension>,
    pub single_responses: Vec<SingleCertResponse>,
}

impl PerIssuerOCSPResponse {
    /// The 3 flattened array elements.
    fn items(&self) -> Vec<Vec<u8>> {
        let mut singles = Vec::new();
        for s in &self.single_responses {
            singles.extend(s.items());
        }
        vec![
            lcbor::lcbor_bytes(&self.issuer_cert_hash),
            encode_extensions(&self.extensions),
            lcbor::lcbor_array(&singles),
        ]
    }
}

fn encode_responses(responses: &[PerIssuerOCSPResponse]) -> Vec<u8> {
    let mut items = Vec::new();
    for r in responses {
        items.extend(r.items());
    }
    lcbor::lcbor_array(&items)
}

/// A C509 OCSP response.
#[derive(Clone, Debug)]
pub enum C509OcspResponse {
    /// `C509ErrorOCSPResponse` (type 0); `responseStatus` is -128..127.
    Error { response_status: i8 },
    /// `C509BasicOCSPResponse` (type 1).
    Basic {
        signature_algorithm: i64,
        hash_algorithm: i64,
        nonce: Option<Vec<u8>>,
        responder_cert_hash: Vec<u8>,
        produced_at: u64,
        extensions: Vec<Extension>,
        responses: Vec<PerIssuerOCSPResponse>,
        responder_certs: Option<CertChainVariant>,
        signature_value: Vec<u8>,
    },
    /// `C509SimpleOCSPResponse` (type 2).
    Simple {
        signature_algorithm: i64,
        hash_algorithm: i64,
        nonce: Option<Vec<u8>>,
        responder_cert_hash: Vec<u8>,
        issuer_cert_hash: Vec<u8>,
        serial_number: Vec<u8>,
        cert_status: CertStatus,
        produced_at: u64,
        this_update_back: u64,
        next_update_forward: Option<u64>,
        extensions: Vec<Extension>,
        responder_certs: Option<CertChainVariant>,
        signature_value: Vec<u8>,
    },
}

impl C509OcspResponse {
    /// The TBS items (everything but `signatureValue`) for the signed responses.
    /// Panics for `Error`, which is unsigned.
    fn tbs_items(&self) -> Vec<Vec<u8>> {
        match self {
            C509OcspResponse::Error { .. } =>
                panic!("Error response has no TBS"),
            C509OcspResponse::Basic {
                signature_algorithm, hash_algorithm, nonce, responder_cert_hash,
                produced_at, extensions, responses, responder_certs, ..
            } => vec![
                lcbor::lcbor_uint(discriminator::OCSP_RESP_BASIC),
                lcbor::lcbor_int(*signature_algorithm),
                lcbor::lcbor_int(*hash_algorithm),
                encode_opt_bytes(nonce),
                lcbor::lcbor_bytes(responder_cert_hash),
                time::encode_abs(*produced_at),
                encode_extensions(extensions),
                encode_responses(responses),
                encode_opt_chain(responder_certs),
            ],
            C509OcspResponse::Simple {
                signature_algorithm, hash_algorithm, nonce, responder_cert_hash,
                issuer_cert_hash, serial_number, cert_status, produced_at,
                this_update_back, next_update_forward, extensions, responder_certs, ..
            } => vec![
                lcbor::lcbor_uint(discriminator::OCSP_RESP_SIMPLE),
                lcbor::lcbor_int(*signature_algorithm),
                lcbor::lcbor_int(*hash_algorithm),
                encode_opt_bytes(nonce),
                lcbor::lcbor_bytes(responder_cert_hash),
                lcbor::lcbor_bytes(issuer_cert_hash),
                lcbor::lcbor_bytes(serial_number),
                cert_status.encode(),
                time::encode_abs(*produced_at),
                time::encode_delta_back(*this_update_back),
                match next_update_forward {
                    Some(s) => time::encode_delta_forward(*s),
                    None => crate::common::null(),
                },
                encode_extensions(extensions),
                encode_opt_chain(responder_certs),
            ],
        }
    }

    /// Encode the `TBS{Basic,Simple}OCSPResponse` CBOR sequence (what is signed).
    /// Panics for `Error`.
    pub fn encode_tbs(&self) -> Vec<u8> {
        self.tbs_items().concat()
    }

    /// Encode the full response array.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            C509OcspResponse::Error { response_status } => lcbor::lcbor_array(&[
                lcbor::lcbor_uint(discriminator::OCSP_RESP_ERROR),
                lcbor::lcbor_int(i64::from(*response_status)),
            ]),
            C509OcspResponse::Basic { signature_value, .. }
            | C509OcspResponse::Simple { signature_value, .. } => {
                let mut items = self.tbs_items();
                items.push(lcbor::lcbor_bytes(signature_value));
                lcbor::lcbor_array(&items)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hashalg;

    pub(crate) const SIMPLE_RESP: &str = "8e020c2f5011111111111111111111111111111111500600867838\
e3311aa78b9ed60c631c8650a01c73a5f3b063344257d02693059ded501234123412341234123412341234123400\
1a67c4f10039707f19627080f658404d74460a8f59a1b2a27a558a08097aa0b3a825702393061abc20d627c7fb4b\
d391fe921ca16e9ca8f3ba53694abafc020e702dc975a34ff97d8444909f4a770c";

    pub(crate) const BASIC_RESP: &str = "8a010c2f5011111111111111111111111111111111500600867838e\
3311aa78b9ed60c631c861a67c4f100808650a01c73a5f3b063344257d02693059ded808f501234123412341234\
12341234123412340039707f1962708050345634563456345634563456345634560139707f196270805056785678\
567856785678567856785678821a67c32f000439707f19627080502222222222222222222222222222222280855022\
3322332233223322332233223322330239707f19627080f65840786bf27c05b6b315cef0443ee6b495e776ae7583\
77e90b27ce7984aef2e4118e9075ce9d87e82a60fd902e3a4478525ec0a5e92c53b32097e58c46b88d1b3006";

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// Everything but the leading array header and the 66-byte `signatureValue`
    /// item (2-byte header + 64-byte Ed25519 signature).
    fn example_tbs(full_hex: &str) -> Vec<u8> {
        let full = h(full_hex);
        full[1..full.len() - 66].to_vec()
    }

    fn example_signature(full_hex: &str) -> Vec<u8> {
        let full = h(full_hex);
        full[full.len() - 64..].to_vec()
    }

    #[test]
    fn error_response_matches_example() {
        let resp = C509OcspResponse::Error { response_status: 6 };
        assert_eq!(hex::encode(resp.encode()), "820006");
    }

    pub(crate) fn example_simple_response() -> C509OcspResponse {
        C509OcspResponse::Simple {
            signature_algorithm: crate::registry::SIG_ED25519,
            hash_algorithm: hashalg::SHA_256,
            nonce: Some(vec![0x11; 16]),
            responder_cert_hash: h("0600867838e3311aa78b9ed60c631c86"),
            issuer_cert_hash: h("a01c73a5f3b063344257d02693059ded"),
            serial_number: h("12341234123412341234123412341234"),
            cert_status: CertStatus::Good,
            produced_at: 1740960000,
            this_update_back: 28800,
            next_update_forward: Some(25200),
            extensions: vec![],
            responder_certs: None,
            signature_value: example_signature(SIMPLE_RESP),
        }
    }

    #[test]
    fn simple_response_matches_example() {
        let resp = example_simple_response();
        assert_eq!(hex::encode(resp.encode_tbs()), hex::encode(example_tbs(SIMPLE_RESP)));
        assert_eq!(hex::encode(resp.encode()), SIMPLE_RESP);
    }

    pub(crate) fn example_basic_response() -> C509OcspResponse {
        let sr = |serial: &str, status: CertStatus| SingleCertResponse {
            serial_number: h(serial),
            cert_status: status,
            this_update_back: 28800,
            next_update_forward: Some(25200),
            extensions: vec![],
        };
        C509OcspResponse::Basic {
            signature_algorithm: crate::registry::SIG_ED25519,
            hash_algorithm: hashalg::SHA_256,
            nonce: Some(vec![0x11; 16]),
            responder_cert_hash: h("0600867838e3311aa78b9ed60c631c86"),
            produced_at: 1740960000,
            extensions: vec![],
            responses: vec![
                PerIssuerOCSPResponse {
                    issuer_cert_hash: h("a01c73a5f3b063344257d02693059ded"),
                    extensions: vec![],
                    single_responses: vec![
                        sr("12341234123412341234123412341234", CertStatus::Good),
                        sr("34563456345634563456345634563456", CertStatus::NotIssued),
                        sr("56785678567856785678567856785678", CertStatus::Revoked {
                            revocation_time: 1740844800, revocation_reason: 4,
                        }),
                    ],
                },
                PerIssuerOCSPResponse {
                    issuer_cert_hash: vec![0x22; 16],
                    extensions: vec![],
                    single_responses: vec![
                        sr("22332233223322332233223322332233", CertStatus::Unknown),
                    ],
                },
            ],
            responder_certs: None,
            signature_value: example_signature(BASIC_RESP),
        }
    }

    #[test]
    fn basic_response_matches_example() {
        let resp = example_basic_response();
        assert_eq!(hex::encode(resp.encode_tbs()), hex::encode(example_tbs(BASIC_RESP)));
        assert_eq!(hex::encode(resp.encode()), BASIC_RESP);
    }

    #[test]
    fn responder_chain_is_carried_with_its_type() {
        let mut resp = example_simple_response();
        if let C509OcspResponse::Simple { responder_certs, .. } = &mut resp {
            // A one-element COSE_X509 stand-in: a byte string.
            *responder_certs = Some(CertChainVariant::X509(lcbor::lcbor_bytes(&[0xAA, 0xBB])));
        }
        let enc = hex::encode(resp.encode());
        // extensions = [], then [0, h'AABB'], then signatureValue.
        assert!(enc.contains("80820042aabb5840"), "{}", enc);
    }
}
