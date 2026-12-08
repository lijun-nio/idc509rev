//! Checks a receiver makes on a decoded OCSP message beyond its structure:
//! that the certificate carried with a signed message is the one its
//! certificate hash identifies, and that a response answers the request that
//! was sent.
//!
//! These checks do not authenticate anything. They come in addition to the
//! verification of the signature, the validation of the signer's certificate
//! chain and authorization, and the check of the validity interval.

use crate::certhash::cert_hash_matches;
use crate::common::CertChainVariant;
use crate::hashalg::HashError;
use crate::ocsp_req::C509OcspRequest;
use crate::ocsp_resp::C509OcspResponse;

/// Why an OCSP message failed a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckError {
    /// The carried certificates are not one byte string or an array of two or
    /// more.
    MalformedChain,
    /// The first carried certificate is a CBOR re-encoded X.509 certificate
    /// (`c509CertificateType` 3). Its hash is computed over the DER-encoded
    /// X.509 certificate, which is not reconstructed here.
    ReencodedCertificate,
    /// The hash of the first carried certificate could not be computed.
    Hash(HashError),
    /// The first carried certificate is not the one `requestorCertHash` /
    /// `responderCertHash` identifies.
    SignerCertMismatch,
    /// The response is an Error response with this `responseStatus`. It says
    /// nothing about any certificate, whatever the status value.
    ErrorResponse(i8),
    /// `hashAlgorithm` of the response is not that of the request.
    HashAlgorithmMismatch,
    /// An `issuerCertHash` of the response is not one of the request.
    IssuerCertHashMismatch,
    /// The request carries a nonce and the response does not carry the same.
    NonceMismatch,
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckError::MalformedChain => write!(f, "malformed certificate chain"),
            CheckError::ReencodedCertificate =>
                write!(f, "the carried certificate is hashed in its DER form, which is not available"),
            CheckError::Hash(e) => write!(f, "certificate hash: {e:?}"),
            CheckError::SignerCertMismatch =>
                write!(f, "the first carried certificate does not match the signer's certificate hash"),
            CheckError::ErrorResponse(status) =>
                write!(f, "error response (responseStatus {status})"),
            CheckError::HashAlgorithmMismatch =>
                write!(f, "hashAlgorithm of the response differs from the request"),
            CheckError::IssuerCertHashMismatch =>
                write!(f, "issuerCertHash of the response is not in the request"),
            CheckError::NonceMismatch =>
                write!(f, "the response does not carry the nonce of the request"),
        }
    }
}

impl std::error::Error for CheckError {}

/// The leading bytes of a CBOR re-encoded X.509 certificate: an array of 11
/// elements whose first, `c509CertificateType`, is 3.
const REENCODED_X509: [u8; 2] = [0x8b, 0x03];

/// Check that the first certificate of `certs`, when certificates are carried,
/// hashes to `cert_hash` under `hash_algorithm`.
fn check_signer_cert(
    hash_algorithm: i64,
    certs: &Option<CertChainVariant>,
    cert_hash: &[u8],
) -> Result<(), CheckError> {
    let Some(chain) = certs else { return Ok(()) };
    let certificates = chain.certificates().map_err(|_| CheckError::MalformedChain)?;
    // `certificates()` returns at least one certificate.
    let signer = &certificates[0];
    if matches!(chain, CertChainVariant::C509(_)) && signer.starts_with(&REENCODED_X509) {
        return Err(CheckError::ReencodedCertificate);
    }
    match cert_hash_matches(hash_algorithm, signer, cert_hash) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CheckError::SignerCertMismatch),
        Err(e) => Err(CheckError::Hash(e)),
    }
}

impl C509OcspRequest {
    /// Check that the first certificate of `requestorCerts` is the one
    /// `requestorCertHash` identifies. A responder rejects a request that
    /// fails this check as malformed. Passes when no certificates are carried,
    /// and for a request that is not signed.
    pub fn check_requestor_certs(&self) -> Result<(), CheckError> {
        match self {
            C509OcspRequest::Basic { hash_algorithm, signature: Some(s), .. } =>
                check_signer_cert(*hash_algorithm, &s.requestor_certs, &s.requestor_cert_hash),
            _ => Ok(()),
        }
    }
}

impl C509OcspResponse {
    /// Check that the first certificate of `responderCerts` is the one
    /// `responderCertHash` identifies. Passes when no certificates are
    /// carried, and for an Error response.
    pub fn check_responder_certs(&self) -> Result<(), CheckError> {
        match self {
            C509OcspResponse::Error { .. } => Ok(()),
            C509OcspResponse::Basic { hash_algorithm, responder_cert_hash, responder_certs, .. }
            | C509OcspResponse::Simple { hash_algorithm, responder_cert_hash, responder_certs, .. } =>
                check_signer_cert(*hash_algorithm, responder_certs, responder_cert_hash),
        }
    }

    /// Check that this response answers `request`: it is not an Error
    /// response, it uses the `hashAlgorithm` of the request, each of its
    /// `issuerCertHash` values is one of the request, and it carries the nonce
    /// of the request when the request has one.
    ///
    /// The serial numbers and the validity interval are not compared; the
    /// caller looks up the status of the certificates it asked about.
    pub fn check_against_request(&self, request: &C509OcspRequest) -> Result<(), CheckError> {
        let (req_alg, req_nonce, req_issuers): (i64, &Option<Vec<u8>>, Vec<&[u8]>) = match request {
            C509OcspRequest::Basic { hash_algorithm, nonce, requests, .. } => (
                *hash_algorithm,
                nonce,
                requests.iter().map(|r| r.issuer_cert_hash.as_slice()).collect(),
            ),
            C509OcspRequest::Simple { hash_algorithm, nonce, issuer_cert_hash, .. } =>
                (*hash_algorithm, nonce, vec![issuer_cert_hash.as_slice()]),
        };
        let (alg, nonce, issuers): (i64, &Option<Vec<u8>>, Vec<&[u8]>) = match self {
            C509OcspResponse::Error { response_status } =>
                return Err(CheckError::ErrorResponse(*response_status)),
            C509OcspResponse::Basic { hash_algorithm, nonce, responses, .. } => (
                *hash_algorithm,
                nonce,
                responses.iter().map(|r| r.issuer_cert_hash.as_slice()).collect(),
            ),
            C509OcspResponse::Simple { hash_algorithm, nonce, issuer_cert_hash, .. } =>
                (*hash_algorithm, nonce, vec![issuer_cert_hash.as_slice()]),
        };
        if alg != req_alg {
            return Err(CheckError::HashAlgorithmMismatch);
        }
        if issuers.iter().any(|issuer| !req_issuers.contains(issuer)) {
            return Err(CheckError::IssuerCertHashMismatch);
        }
        if req_nonce.is_some() && nonce != req_nonce {
            return Err(CheckError::NonceMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::CheckError;
    use crate::certhash::cert_hash_matches;
    use crate::common::CertChainVariant;
    use crate::decode::tests::{
        BASIC_RESP_WITH_CERT, BASIC_RESP_WITH_CHAIN, SIGNED_REQ_WITH_CERT, SIGNED_REQ_WITH_CHAIN,
    };
    use crate::hashalg::SHA_256;
    use crate::lcbor;
    use crate::ocsp_req::tests::{SIGNED_REQ_NO_CERT, SIMPLE_REQ, UNSIGNED_REQ};
    use crate::ocsp_req::C509OcspRequest;
    use crate::ocsp_resp::tests::{BASIC_RESP, SIMPLE_RESP};
    use crate::ocsp_resp::C509OcspResponse;

    /// `issuerCertHash` of the examples: the CA certificate.
    const CA_CERT_HASH: &str = "a01c73a5f3b063344257d02693059ded";

    fn req(hexstr: &str) -> C509OcspRequest {
        C509OcspRequest::decode(&hex::decode(hexstr).unwrap()).unwrap()
    }

    fn resp(hexstr: &str) -> C509OcspResponse {
        C509OcspResponse::decode(&hex::decode(hexstr).unwrap()).unwrap()
    }

    /// The carried chain has `expected_len` C509 certificates, and in the
    /// chain examples the second one is the CA certificate.
    fn check_chain(chain: &Option<CertChainVariant>, expected_len: usize) {
        let certs = chain.as_ref().unwrap().certificates().unwrap();
        assert_eq!(certs.len(), expected_len);
        // A C509 certificate is a CBOR array of 11 elements.
        assert!(certs.iter().all(|c| c.first() == Some(&0x8b)));
        if let Some(issuer) = certs.get(1) {
            let ca = hex::decode(CA_CERT_HASH).unwrap();
            assert_eq!(cert_hash_matches(SHA_256, issuer, &ca), Ok(true));
        }
    }

    #[test]
    fn requestor_certificates_match_requestor_cert_hash() {
        for (example, len) in [(SIGNED_REQ_WITH_CERT, 1), (SIGNED_REQ_WITH_CHAIN, 2)] {
            let request = req(example);
            assert_eq!(request.check_requestor_certs(), Ok(()));
            match request {
                C509OcspRequest::Basic { signature: Some(s), .. } => {
                    assert_eq!(hex::encode(&s.requestor_cert_hash),
                               "44f0528b56f35ad998049b306ff9a8b0");
                    check_chain(&s.requestor_certs, len);
                }
                other => panic!("not a signed basic request: {:?}", other),
            }
        }
        // Nothing to check without carried certificates or without a signature.
        for example in [SIGNED_REQ_NO_CERT, UNSIGNED_REQ, SIMPLE_REQ] {
            assert_eq!(req(example).check_requestor_certs(), Ok(()));
        }
    }

    #[test]
    fn responder_certificates_match_responder_cert_hash() {
        for (example, len) in [(BASIC_RESP_WITH_CERT, 1), (BASIC_RESP_WITH_CHAIN, 2)] {
            let response = resp(example);
            assert_eq!(response.check_responder_certs(), Ok(()));
            match response {
                C509OcspResponse::Basic { responder_certs, .. } => check_chain(&responder_certs, len),
                other => panic!("not a basic response: {:?}", other),
            }
        }
        for example in [BASIC_RESP, SIMPLE_RESP, "820006"] {
            assert_eq!(resp(example).check_responder_certs(), Ok(()));
        }
    }

    #[test]
    fn carried_certificate_must_be_the_signer() {
        // A responderCertHash that identifies another certificate.
        let mut response = resp(BASIC_RESP_WITH_CHAIN);
        if let C509OcspResponse::Basic { responder_cert_hash, .. } = &mut response {
            *responder_cert_hash = hex::decode(CA_CERT_HASH).unwrap();
        }
        assert_eq!(response.check_responder_certs(), Err(CheckError::SignerCertMismatch));

        let mut request = req(SIGNED_REQ_WITH_CERT);
        if let C509OcspRequest::Basic { signature: Some(s), .. } = &mut request {
            s.requestor_cert_hash[0] ^= 0x01;
        }
        assert_eq!(request.check_requestor_certs(), Err(CheckError::SignerCertMismatch));

        // A hash algorithm the certificate hash cannot be computed with.
        let mut request = req(SIGNED_REQ_WITH_CERT);
        if let C509OcspRequest::Basic { hash_algorithm, .. } = &mut request {
            *hash_algorithm = 0;
        }
        assert!(matches!(request.check_requestor_certs(), Err(CheckError::Hash(_))));
    }

    #[test]
    fn carried_chain_shape_is_checked() {
        let with_certs = |certs: CertChainVariant| {
            let mut response = resp(BASIC_RESP_WITH_CERT);
            if let C509OcspResponse::Basic { responder_certs, .. } = &mut response {
                *responder_certs = Some(certs);
            }
            response.check_responder_certs()
        };
        let cert = lcbor::lcbor_bytes(&[0x8b, 0x02]);
        // An empty array, an array of one, and a certificate that is not a
        // byte string.
        assert_eq!(with_certs(CertChainVariant::C509(vec![0x80])), Err(CheckError::MalformedChain));
        assert_eq!(with_certs(CertChainVariant::C509(lcbor::lcbor_array(&[cert.clone()]))),
                   Err(CheckError::MalformedChain));
        assert_eq!(with_certs(CertChainVariant::C509(vec![0x82, 0x01, 0x02])),
                   Err(CheckError::MalformedChain));
        // A well-formed chain of other certificates.
        assert_eq!(with_certs(CertChainVariant::C509(lcbor::lcbor_array(&[cert.clone(), cert]))),
                   Err(CheckError::SignerCertMismatch));
        // A CBOR re-encoded X.509 certificate is hashed in its DER form.
        let reencoded = lcbor::lcbor_bytes(&[0x8b, 0x03]);
        assert_eq!(with_certs(CertChainVariant::C509(reencoded.clone())),
                   Err(CheckError::ReencodedCertificate));
        // The same bytes carried as an X.509 certificate are hashed as they are.
        assert_eq!(with_certs(CertChainVariant::X509(reencoded)),
                   Err(CheckError::SignerCertMismatch));
    }

    #[test]
    fn example_responses_answer_example_requests() {
        assert_eq!(resp(SIMPLE_RESP).check_against_request(&req(SIMPLE_REQ)), Ok(()));
        for request in [UNSIGNED_REQ, SIGNED_REQ_NO_CERT, SIGNED_REQ_WITH_CERT, SIGNED_REQ_WITH_CHAIN] {
            for response in [BASIC_RESP, BASIC_RESP_WITH_CERT, BASIC_RESP_WITH_CHAIN] {
                assert_eq!(resp(response).check_against_request(&req(request)), Ok(()));
            }
        }
        // The Basic response covers an issuer the Simple request did not name.
        assert_eq!(resp(BASIC_RESP).check_against_request(&req(SIMPLE_REQ)),
                   Err(CheckError::IssuerCertHashMismatch));
    }

    #[test]
    fn error_response_is_not_an_answer() {
        let request = req(SIMPLE_REQ);
        assert_eq!(resp("820006").check_against_request(&request), Err(CheckError::ErrorResponse(6)));
        // responseStatus 0 is not "successful".
        assert_eq!(resp("820000").check_against_request(&request), Err(CheckError::ErrorResponse(0)));
    }

    #[test]
    fn response_must_match_the_request() {
        let response = resp(SIMPLE_RESP);

        let mut request = req(SIMPLE_REQ);
        if let C509OcspRequest::Simple { hash_algorithm, .. } = &mut request {
            *hash_algorithm = -43;
        }
        assert_eq!(response.check_against_request(&request), Err(CheckError::HashAlgorithmMismatch));

        // A shorter identifier of the same certificate is not the same value.
        let mut request = req(SIMPLE_REQ);
        if let C509OcspRequest::Simple { issuer_cert_hash, .. } = &mut request {
            issuer_cert_hash.truncate(8);
        }
        assert_eq!(response.check_against_request(&request), Err(CheckError::IssuerCertHashMismatch));

        let mut request = req(SIMPLE_REQ);
        if let C509OcspRequest::Simple { nonce, .. } = &mut request {
            *nonce = Some(vec![0x12; 16]);
        }
        assert_eq!(response.check_against_request(&request), Err(CheckError::NonceMismatch));

        // A request without a nonce accepts a response with or without one.
        if let C509OcspRequest::Simple { nonce, .. } = &mut request {
            *nonce = None;
        }
        assert_eq!(response.check_against_request(&request), Ok(()));

        // A request with a nonce does not accept a response without one.
        let mut response = resp(SIMPLE_RESP);
        if let C509OcspResponse::Simple { nonce, .. } = &mut response {
            *nonce = None;
        }
        assert_eq!(response.check_against_request(&req(SIMPLE_REQ)), Err(CheckError::NonceMismatch));
    }
}
