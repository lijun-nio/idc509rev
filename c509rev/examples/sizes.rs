//! Size harness for the LRev follow-up (experiment E1/E2, Tier 0).
//!
//! Emits CSV of encoded byte sizes for C509 OCSP and C509 CRL as a function of
//! the number of validated certificates (N) and revoked entries (R), for three
//! combinations of `HashedId` length and serial number length: `id8-sn8` (the
//! shortest identifier, 8-byte serial numbers), `id16-sn16` (as in the draft's
//! examples) and `id32-sn20` (a full SHA-256 value, the longest serial number).
//! Hashes, serial numbers and nonces are placeholders (their *length* is what
//! matters for size).
//!
//!   cargo run --example sizes
//!
//! Reference tooling only.

use c509rev::common::Extension;
use c509rev::crl::{C509CertificateList, CrlInfo, PerIssuerRevokedCerts, RevokedCert, RevokedCertsControl};
use c509rev::ocsp_req::{C509OcspRequest, PerIssuerOCSPRequest, SingleCertRequest};
use c509rev::ocsp_resp::{
    C509OcspResponse, CertStatus, PerIssuerOCSPResponse, SingleCertResponse,
};

const SHA256: i64 = -16;
const ED25519: i64 = 12;

fn h(l: usize) -> Vec<u8> {
    vec![0u8; l]
}

/// C509 Simple OCSP request (one certificate). `cl` = `HashedId` length,
/// `sl` = serial number length.
fn simple_req(cl: usize, sl: usize) -> usize {
    C509OcspRequest::Simple {
        hash_algorithm: SHA256,
        nonce: Some(vec![0u8; 16]),
        issuer_cert_hash: h(cl),
        serial_number: h(sl),
        extensions: vec![],
    }
    .encode()
    .len()
}

/// C509 Basic OCSP request, unsigned, one issuer, `n` certificates.
fn unsigned_req(n: usize, cl: usize, sl: usize) -> usize {
    let singles = (0..n)
        .map(|_| SingleCertRequest { serial_number: h(sl), extensions: vec![] })
        .collect();
    C509OcspRequest::Basic {
        hash_algorithm: SHA256,
        nonce: Some(vec![0u8; 16]),
        extensions: vec![],
        requests: vec![PerIssuerOCSPRequest {
            issuer_cert_hash: h(cl),
            extensions: vec![],
            single_requests: singles,
        }],
        signature: None,
    }
    .encode()
    .len()
}

/// C509 Basic OCSP response, one issuer, `n` statuses.
fn basic_resp(n: usize, cl: usize, sl: usize) -> usize {
    let singles = (0..n)
        .map(|_| SingleCertResponse {
            serial_number: h(sl),
            cert_status: CertStatus::Good,
            this_update_back: 28800,
            next_update_forward: Some(25200),
            extensions: vec![],
        })
        .collect();
    C509OcspResponse::Basic {
        signature_algorithm: ED25519,
        hash_algorithm: SHA256,
        nonce: Some(vec![0u8; 16]),
        responder_cert_hash: h(cl),
        produced_at: 1_781_027_830,
        extensions: vec![],
        responses: vec![PerIssuerOCSPResponse {
            issuer_cert_hash: h(cl),
            extensions: vec![],
            single_responses: singles,
        }],
        responder_certs: None,
        signature_value: vec![0u8; 64],
    }
    .encode()
    .len()
}

/// C509 CRL, one issuer, `r` revoked certs (2-byte serial, 3-byte date, reason).
fn crl(r: usize) -> usize {
    let revoked = (0..r)
        .map(|i| RevokedCert {
            serial: (i as u16).to_be_bytes().to_vec(),
            revocation_date: 1_735_690_354 + i as u64,
            reason: Some(1),
        })
        .collect();
    C509CertificateList {
        info: CrlInfo {
            crl_type: 0,
            signature_algorithm: ED25519,
            authority_subject: c509rev::common::NameVariant::C509(
                c509rev::common::Name::Text("test crlocsp-ca".into())),
            authority_key_identifier: vec![0u8; 20],
            crl_number: 1,
            this_update: 1_736_208_754,
            next_update: Some(1_736_813_554),
            base_crl_number: None,
            crl_extensions: Vec::<Extension>::new(),
        },
        revoked_certs_list: Some(vec![PerIssuerRevokedCerts {
            issuer: None,
            control: Some(RevokedCertsControl {
                flags: 0x03,
                serial_number_length: 2,
                date_length: 3,
                base_date: 1_735_690_354,
            }),
            extensions: vec![],
            revoked,
            removed: vec![],
        }]),
        signature_value: vec![0u8; 64],
    }
    .encode()
    .len()
}

fn main() {
    println!("scenario,N,hashmode,bytes");
    // (label, HashedId length, serial number length).
    for (mode, cl, sl) in [("id8-sn8", 8usize, 8usize), ("id16-sn16", 16, 16), ("id32-sn20", 32, 20)] {
        println!("simple_req,1,{mode},{}", simple_req(cl, sl));
        for n in 1..=16 {
            println!("unsigned_req,{n},{mode},{}", unsigned_req(n, cl, sl));
            println!("basic_resp,{n},{mode},{}", basic_resp(n, cl, sl));
        }
    }
    for r in [0usize, 1, 10, 100, 1000, 10000] {
        // No hashes in a CRL (fixed-width serial numbers); use R in the N column.
        println!("crl,{r},-,{}", crl(r));
    }
}
