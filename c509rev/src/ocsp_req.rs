//! C509 OCSP **request** structures (draft §"C509 OCSP Request").
//!
//! Two request types, discriminated by the leading `ocspRequestType`:
//! - `C509BasicOCSPRequest` (1) — unsigned: `array[6]`
//!   `[type, signatureAlgorithm = null, hashAlgorithm, nonce, extensions, requests]`;
//!   signed: `array[9]`, the same six with a non-null `signatureAlgorithm`,
//!   followed by `requestorCertHash`, `requestorCerts` and `signatureValue`;
//! - `C509SimpleOCSPRequest` (2) — `array[6]`
//!   `[type, hashAlgorithm, nonce, issuerCertHash, serialNumber, extensions]`.
//!
//! `requests` is a `PerIssuerOCSPRequests` array of **3-element** flattened
//! `PerIssuerOCSPRequest` groups `(issuerCertHash, extensions, singleRequests)`,
//! where `singleRequests` is an array of **2-element** flattened
//! `SingleCertRequest` groups `(serialNumber, extensions)`.
//!
//! Certificate hashes are `HashedId` values (8 to 64 bytes, see
//! [`crate::hashalg`]) and serial numbers are plain (1 to 20 bytes, see
//! [`crate::certhash`]); both are carried as bytes here.

use crate::lcbor;

use crate::common::{
    encode_extensions, encode_opt_bytes, encode_opt_chain, null, CertChainVariant, Extension,
};
use crate::discriminator;

/// One `SingleCertRequest`: a target serial number plus its extensions.
#[derive(Clone, Debug)]
pub struct SingleCertRequest {
    pub serial_number: Vec<u8>,
    pub extensions: Vec<Extension>,
}

impl SingleCertRequest {
    /// The 2 flattened array elements.
    fn items(&self) -> Vec<Vec<u8>> {
        vec![
            lcbor::lcbor_bytes(&self.serial_number),
            encode_extensions(&self.extensions),
        ]
    }
}

/// One issuer's grouped requests.
#[derive(Clone, Debug)]
pub struct PerIssuerOCSPRequest {
    pub issuer_cert_hash: Vec<u8>,
    pub extensions: Vec<Extension>,
    pub single_requests: Vec<SingleCertRequest>,
}

impl PerIssuerOCSPRequest {
    /// The 3 flattened array elements (the inner `singleRequests` is one array).
    fn items(&self) -> Vec<Vec<u8>> {
        let mut singles = Vec::new();
        for s in &self.single_requests {
            singles.extend(s.items());
        }
        vec![
            lcbor::lcbor_bytes(&self.issuer_cert_hash),
            encode_extensions(&self.extensions),
            lcbor::lcbor_array(&singles),
        ]
    }
}

/// Encode a `PerIssuerOCSPRequests` array (flattened 3-element groups).
fn encode_requests(requests: &[PerIssuerOCSPRequest]) -> Vec<u8> {
    let mut items = Vec::new();
    for r in requests {
        items.extend(r.items());
    }
    lcbor::lcbor_array(&items)
}

/// The fields that make a `C509BasicOCSPRequest` a signed request. They are
/// present together or not at all: `signatureAlgorithm` is `null` and the
/// three trailing fields are absent in an unsigned request.
#[derive(Clone, Debug)]
pub struct RequestSignature {
    pub signature_algorithm: i64,
    pub requestor_cert_hash: Vec<u8>,
    /// The requestor's certificate chain, or `None` for `null`.
    pub requestor_certs: Option<CertChainVariant>,
    pub signature_value: Vec<u8>,
}

/// A C509 OCSP request.
#[derive(Clone, Debug)]
pub enum C509OcspRequest {
    /// `C509BasicOCSPRequest` (type 1), unsigned (`signature` is `None`) or signed.
    Basic {
        hash_algorithm: i64,
        nonce: Option<Vec<u8>>,
        extensions: Vec<Extension>,
        requests: Vec<PerIssuerOCSPRequest>,
        signature: Option<RequestSignature>,
    },
    /// `C509SimpleOCSPRequest` (type 2).
    Simple {
        hash_algorithm: i64,
        nonce: Option<Vec<u8>>,
        issuer_cert_hash: Vec<u8>,
        serial_number: Vec<u8>,
        extensions: Vec<Extension>,
    },
}

impl C509OcspRequest {
    /// The items of a basic request from `ocspRequestType` to `requests`, and
    /// for a signed request also `requestorCertHash` and `requestorCerts`:
    /// everything but `signatureValue`. Panics for a simple request.
    fn basic_items(&self) -> Vec<Vec<u8>> {
        match self {
            C509OcspRequest::Basic { hash_algorithm, nonce, extensions, requests, signature } => {
                let mut items = vec![
                    lcbor::lcbor_uint(discriminator::OCSP_REQ_BASIC),
                    match signature {
                        Some(s) => lcbor::lcbor_int(s.signature_algorithm),
                        None => null(),
                    },
                    lcbor::lcbor_int(*hash_algorithm),
                    encode_opt_bytes(nonce),
                    encode_extensions(extensions),
                    encode_requests(requests),
                ];
                if let Some(s) = signature {
                    items.push(lcbor::lcbor_bytes(&s.requestor_cert_hash));
                    items.push(encode_opt_chain(&s.requestor_certs));
                }
                items
            }
            _ => panic!("basic_items only applies to C509BasicOCSPRequest"),
        }
    }

    /// Encode what is signed in a signed basic request: the CBOR sequence of
    /// all elements of the array except `signatureValue`. Panics for a simple
    /// or an unsigned request.
    pub fn encode_tbs(&self) -> Vec<u8> {
        match self {
            C509OcspRequest::Basic { signature: Some(_), .. } => self.basic_items().concat(),
            _ => panic!("encode_tbs only applies to a signed C509BasicOCSPRequest"),
        }
    }

    /// Encode the full request array.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            C509OcspRequest::Basic { signature, .. } => {
                let mut items = self.basic_items();
                if let Some(s) = signature {
                    items.push(lcbor::lcbor_bytes(&s.signature_value));
                }
                lcbor::lcbor_array(&items)
            }
            C509OcspRequest::Simple {
                hash_algorithm, nonce, issuer_cert_hash, serial_number, extensions,
            } => {
                lcbor::lcbor_array(&[
                    lcbor::lcbor_uint(discriminator::OCSP_REQ_SIMPLE),
                    lcbor::lcbor_int(*hash_algorithm),
                    encode_opt_bytes(nonce),
                    lcbor::lcbor_bytes(issuer_cert_hash),
                    lcbor::lcbor_bytes(serial_number),
                    encode_extensions(extensions),
                ])
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hashalg;

    pub(crate) const SIMPLE_REQ: &str = "86022f501111111111111111111111111111111150a01c73a5f3b0\
63344257d02693059ded501234123412341234123412341234123480";

    pub(crate) const UNSIGNED_REQ: &str = "8601f62f5011111111111111111111111111111111808650a01c\
73a5f3b063344257d02693059ded80865012341234123412341234123412341234805034563456345634563456\
3456345634568050567856785678567856785678567856788050222222222222222222222222222222228082\
502233223322332233223322332233223380";

    pub(crate) const SIGNED_REQ_NO_CERT: &str = "89010c2f5011111111111111111111111111111111808650\
a01c73a5f3b063344257d02693059ded8086501234123412341234123412341234123480503456345634563456\
34563456345634568050567856785678567856785678567856788050222222222222222222222222222222228082\
5022332233223322332233223322332233805044f0528b56f35ad998049b306ff9a8b0f65840510d01c9baebcefc\
4a95a184a976919214380629192b2254c690f8fb17c8a150056b8320871b5a8a4596cca47bb27b6f243315cc16\
38bb99dde8e2a28243b404";

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// The nonce and the two per-issuer groups used by the basic request examples.
    pub(crate) fn example_nonce() -> Vec<u8> {
        vec![0x11; 16]
    }

    pub(crate) fn example_requests() -> Vec<PerIssuerOCSPRequest> {
        let sc = |serial: &str| SingleCertRequest { serial_number: h(serial), extensions: vec![] };
        vec![
            PerIssuerOCSPRequest {
                issuer_cert_hash: h("a01c73a5f3b063344257d02693059ded"),
                extensions: vec![],
                single_requests: vec![
                    sc("12341234123412341234123412341234"),
                    sc("34563456345634563456345634563456"),
                    sc("56785678567856785678567856785678"),
                ],
            },
            PerIssuerOCSPRequest {
                issuer_cert_hash: vec![0x22; 16],
                extensions: vec![],
                single_requests: vec![sc("22332233223322332233223322332233")],
            },
        ]
    }

    #[test]
    fn simple_request_matches_example() {
        let req = C509OcspRequest::Simple {
            hash_algorithm: hashalg::SHA_256,
            nonce: Some(example_nonce()),
            issuer_cert_hash: h("a01c73a5f3b063344257d02693059ded"),
            serial_number: h("12341234123412341234123412341234"),
            extensions: vec![],
        };
        assert_eq!(hex::encode(req.encode()), SIMPLE_REQ);
    }

    #[test]
    fn unsigned_basic_request_matches_example() {
        let req = C509OcspRequest::Basic {
            hash_algorithm: hashalg::SHA_256,
            nonce: Some(example_nonce()),
            extensions: vec![],
            requests: example_requests(),
            signature: None,
        };
        assert_eq!(hex::encode(req.encode()), UNSIGNED_REQ);
    }

    #[test]
    fn signed_basic_request_no_cert_matches_example() {
        let full = h(SIGNED_REQ_NO_CERT);
        let req = C509OcspRequest::Basic {
            hash_algorithm: hashalg::SHA_256,
            nonce: Some(example_nonce()),
            extensions: vec![],
            requests: example_requests(),
            signature: Some(RequestSignature {
                signature_algorithm: crate::registry::SIG_ED25519,
                requestor_cert_hash: h("44f0528b56f35ad998049b306ff9a8b0"),
                requestor_certs: None,
                signature_value: full[full.len() - 64..].to_vec(),
            }),
        };
        // What is signed: every element except signatureValue (2-byte header + 64).
        assert_eq!(hex::encode(req.encode_tbs()), hex::encode(&full[1..full.len() - 66]));
        assert_eq!(hex::encode(req.encode()), SIGNED_REQ_NO_CERT);
    }

    #[test]
    fn signed_request_with_a_chain_carries_it_with_its_type() {
        // A one-element COSE_C509 stand-in: a byte string.
        let chain = lcbor::lcbor_bytes(&[0xAA, 0xBB]);
        let req = C509OcspRequest::Basic {
            hash_algorithm: hashalg::SHA_256,
            nonce: None,
            extensions: vec![],
            requests: example_requests(),
            signature: Some(RequestSignature {
                signature_algorithm: crate::registry::SIG_ED25519,
                requestor_cert_hash: vec![0x44; 8],
                requestor_certs: Some(CertChainVariant::C509(chain)),
                signature_value: vec![0x55; 64],
            }),
        };
        let enc = hex::encode(req.encode());
        // ... requestorCertHash (8 bytes), [4, h'AABB'], signatureValue.
        assert!(enc.contains("484444444444444444820442aabb5840"), "{}", enc);
    }
}
