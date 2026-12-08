//! Decoding (CBOR → structs) for C509 CRL and OCSP, plus shared helpers.
//!
//! Decoding uses `serde_cbor::Value` to parse, then maps to the crate's structs.
//! The draft mandates deterministic CBOR, and both `serde_cbor` and the
//! `crate::lcbor` encoder emit canonical/minimal encodings, so a decode→re-encode
//! round-trip reproduces the original bytes. The `decode` functions require
//! it: input that does not encode back to itself is rejected.
//!
//! SECURITY: the length fields that size fixed-width entries
//! (`serialNumberLength`, `dateLength`) ARE range-checked on decode (see
//! `decode_control`), and all time arithmetic is checked, so malformed input
//! yields `DecodeError::Malformed` rather than a panic. The lengths of the OCSP
//! `nonce` (16..=128 bytes), of every `HashedId` (8..=64 bytes) and of every
//! `serialNumber` (1..=20 bytes, no leading zero byte) are enforced as well.
//!
//! The decoder also applies the rules a receiver MUST reject on: a signature
//! algorithm that does not produce a signature, an extension repeated within
//! one extensions field, an issuer repeated in a CRL, a serial number repeated
//! for one issuer, entries that are not in ascending order although the CRL
//! says they are, and entry lists without a `revokedCertsControl`. What a
//! sender MUST NOT produce but a receiver is not told to reject (reserved
//! flags, lengths that are not the smallest, a `baseDate` without dates, and
//! so on) decodes; `C509CertificateList::validate` reports it.
//!
//! NOTE (conformance, TODO): the remaining draft CDDL value ranges —
//! `crlType`/`ocsp*Type` (`uint15`), `crlNumber`/`baseCrlNumber`
//! (`uint63 .ge 1`), `nextUpdate`/`baseDate` (`uint63`), `revocationReason`
//! (`uint8`) — are parsed but not yet range-enforced. These are stored, not
//! used to size memory, so this is a spec-conformance gap, not a memory-safety
//! issue. See README "Input validation".

use std::collections::HashSet;

use serde_cbor::Value;

use crate::certhash::SERIAL_NUMBER_MAX;
use crate::common::{
    cert_type, duplicate_extension, CertChainVariant, Extension, Name, NameVariant, NONCE_MAX,
    NONCE_MIN,
};
use crate::crl::{
    C509CertificateList, CrlInfo, PerIssuerRevokedCerts, RemovedCert, RevokedCert,
    RevokedCertsControl,
};
use crate::discriminator;
use crate::hashalg::{HASHED_ID_MAX, HASHED_ID_MIN};
use crate::ocsp_req::{
    C509OcspRequest, PerIssuerOCSPRequest, RequestSignature, SingleCertRequest,
};
use crate::ocsp_resp::{
    C509OcspResponse, CertStatus, PerIssuerOCSPResponse, SingleCertResponse,
};
use crate::registry;

/// Decoding error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The CBOR was malformed or not the expected major type / shape.
    Malformed(&'static str),
    /// A field held a value outside the supported subset (e.g. a non-text Name).
    Unsupported(&'static str),
    /// The underlying CBOR parser failed.
    Cbor(String),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Malformed(s) => write!(f, "malformed C509 revocation object: {s}"),
            DecodeError::Unsupported(s) => write!(f, "unsupported in v1: {s}"),
            DecodeError::Cbor(s) => write!(f, "CBOR parse error: {s}"),
        }
    }
}

impl std::error::Error for DecodeError {}

// --- small Value accessors -------------------------------------------------

fn as_array(v: &Value, ctx: &'static str) -> Result<Vec<Value>, DecodeError> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        _ => Err(DecodeError::Malformed(ctx)),
    }
}

fn as_u64(v: &Value, ctx: &'static str) -> Result<u64, DecodeError> {
    match v {
        Value::Integer(i) if *i >= 0 => Ok(*i as u64),
        _ => Err(DecodeError::Malformed(ctx)),
    }
}

fn as_i64(v: &Value, ctx: &'static str) -> Result<i64, DecodeError> {
    match v {
        Value::Integer(i) => i64::try_from(*i).map_err(|_| DecodeError::Malformed(ctx)),
        _ => Err(DecodeError::Malformed(ctx)),
    }
}

/// Decode a `signatureAlgorithm`: an integer that identifies an algorithm
/// producing a signature.
fn signature_algorithm(v: &Value) -> Result<i64, DecodeError> {
    let id = as_i64(v, "signatureAlgorithm")?;
    if !registry::is_signature_algorithm(id) {
        return Err(DecodeError::Malformed("signatureAlgorithm is not a signature algorithm"));
    }
    Ok(id)
}

fn as_bytes(v: &Value, ctx: &'static str) -> Result<Vec<u8>, DecodeError> {
    match v {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(DecodeError::Malformed(ctx)),
    }
}

fn is_null(v: &Value) -> bool {
    matches!(v, Value::Null)
}

fn opt_bytes(v: &Value, ctx: &'static str) -> Result<Option<Vec<u8>>, DecodeError> {
    if is_null(v) { Ok(None) } else { Ok(Some(as_bytes(v, ctx)?)) }
}

/// Decode an OCSP `nonce`: `null`, or a byte string of 16 to 128 bytes.
fn opt_nonce(v: &Value) -> Result<Option<Vec<u8>>, DecodeError> {
    let nonce = opt_bytes(v, "nonce")?;
    if let Some(n) = &nonce {
        if n.len() < NONCE_MIN || n.len() > NONCE_MAX {
            return Err(DecodeError::Malformed("nonce length out of range (16..=128)"));
        }
    }
    Ok(nonce)
}

/// Decode a `HashedId`: a byte string of 8 to 64 bytes.
fn hashed_id(v: &Value, ctx: &'static str) -> Result<Vec<u8>, DecodeError> {
    let id = as_bytes(v, ctx)?;
    if id.len() < HASHED_ID_MIN || id.len() > HASHED_ID_MAX {
        return Err(DecodeError::Malformed("HashedId length out of range (8..=64)"));
    }
    Ok(id)
}

/// Decode a `SerialNumber`: a byte string of 1 to 20 bytes without a leading
/// zero byte.
fn serial_number(v: &Value) -> Result<Vec<u8>, DecodeError> {
    let serial = as_bytes(v, "serialNumber")?;
    if serial.is_empty() || serial.len() > SERIAL_NUMBER_MAX {
        return Err(DecodeError::Malformed("serialNumber length out of range (1..=20)"));
    }
    if serial[0] == 0 {
        return Err(DecodeError::Malformed("serialNumber has a leading zero byte"));
    }
    Ok(serial)
}

fn opt_u64(v: &Value, ctx: &'static str) -> Result<Option<u64>, DecodeError> {
    if is_null(v) { Ok(None) } else { Ok(Some(as_u64(v, ctx)?)) }
}

/// Decode a `Name` (v1: the single-CN text form only).
fn decode_name(v: &Value) -> Result<Name, DecodeError> {
    match v {
        Value::Text(s) => Ok(Name::Text(s.clone())),
        _ => Err(DecodeError::Unsupported("non-text Name")),
    }
}

/// Decode a `NameVariant`: `[0, bytes]` (DER-encoded X.509 name) or
/// `[4, Name]` (C509 name). Other certificate types are not supported.
fn decode_name_variant(v: &Value) -> Result<NameVariant, DecodeError> {
    let a = as_array(v, "NameVariant")?;
    if a.len() != 2 {
        return Err(DecodeError::Malformed("NameVariant must be array[2]"));
    }
    match as_u64(&a[0], "NameVariant type")? {
        cert_type::X509 => Ok(NameVariant::X509(as_bytes(&a[1], "X.509 name")?)),
        cert_type::C509 => Ok(NameVariant::C509(decode_name(&a[1])?)),
        _ => Err(DecodeError::Unsupported("NameVariant certificate type")),
    }
}

/// The draft's CBOR is deterministically encoded, so the encoding of a decoded
/// object is the input it was decoded from; anything else is rejected. With
/// that, a signature verified over the encoding of the decoded fields is a
/// signature over the bytes as received.
fn deterministic(encoded: &[u8], bytes: &[u8]) -> Result<(), DecodeError> {
    if encoded == bytes {
        Ok(())
    } else {
        Err(DecodeError::Malformed("not deterministically encoded"))
    }
}

/// Re-serialise a CBOR `Value` to its canonical bytes (for extension values).
fn value_bytes(v: &Value) -> Result<Vec<u8>, DecodeError> {
    serde_cbor::to_vec(v).map_err(|e| DecodeError::Cbor(e.to_string()))
}

/// Decode an extensions array of flattened `(id, value)` pairs. An extension
/// (the absolute value of its id) appears at most once.
fn decode_extensions(v: &Value) -> Result<Vec<Extension>, DecodeError> {
    let a = as_array(v, "extensions")?;
    if a.len() % 2 != 0 {
        return Err(DecodeError::Malformed("odd-length extensions array"));
    }
    let mut out = Vec::with_capacity(a.len() / 2);
    for pair in a.chunks(2) {
        out.push(Extension {
            id: as_i64(&pair[0], "extension id")?,
            value: value_bytes(&pair[1])?,
        });
    }
    if duplicate_extension(&out).is_some() {
        return Err(DecodeError::Malformed("extension appears more than once"));
    }
    Ok(out)
}

// --- fixed-width revoked/removed entry parsing -----------------------------

fn be_to_u64(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | b as u64;
    }
    v
}

fn decode_revoked(
    body: &[u8],
    c: &RevokedCertsControl,
) -> Result<Vec<RevokedCert>, DecodeError> {
    let with_reason = c.flags & RevokedCertsControl::FLAG_REASON != 0;
    // stride <= 20 + 8 + 1 = 29 (decode_control bounds serial/date lengths), so
    // this sum cannot overflow and every sub-slice below stays within `e`.
    let stride = c.serial_number_length + c.date_length + usize::from(with_reason);
    if body.is_empty() {
        return Err(DecodeError::Malformed("revokedCerts is empty, not null"));
    }
    if stride == 0 || body.len() % stride != 0 {
        return Err(DecodeError::Malformed("revokedCerts not a multiple of entry width"));
    }
    let mut out = Vec::new();
    for e in body.chunks(stride) {
        let serial = e[..c.serial_number_length].to_vec();
        let mut p = c.serial_number_length;
        let offset = be_to_u64(&e[p..p + c.date_length]);
        p += c.date_length;
        let reason = if with_reason { Some(e[p]) } else { None };
        let revocation_date = entry_date(c, offset)
            .ok_or(DecodeError::Malformed("revocationDate offset overflows baseDate"))?;
        out.push(RevokedCert { serial, revocation_date, reason });
    }
    Ok(out)
}

/// The absolute date of an entry with the given offset from `baseDate`, or
/// `None` on overflow. Without dates (`dateLength` 0) `baseDate` is ignored and
/// the date is 0.
///
/// SECURITY: baseDate + offset are attacker-controlled u64s; a checked add
/// turns a degenerate overflowing offset into Malformed instead of a
/// debug-build overflow panic / release-build wraparound.
fn entry_date(c: &RevokedCertsControl, offset: u64) -> Option<u64> {
    if c.date_length == 0 { Some(0) } else { c.base_date.checked_add(offset) }
}

fn decode_removed(
    body: &[u8],
    c: &RevokedCertsControl,
) -> Result<Vec<RemovedCert>, DecodeError> {
    // Removed entries never carry a reason byte.
    let stride = c.serial_number_length + c.date_length;
    if body.is_empty() {
        return Err(DecodeError::Malformed("removedFromCRLCerts is empty, not null"));
    }
    if stride == 0 || body.len() % stride != 0 {
        return Err(DecodeError::Malformed("removedFromCRLCerts not a multiple of entry width"));
    }
    let mut out = Vec::new();
    for e in body.chunks(stride) {
        let serial = e[..c.serial_number_length].to_vec();
        let offset = be_to_u64(&e[c.serial_number_length..]);
        let removal_date = entry_date(c, offset)
            .ok_or(DecodeError::Malformed("removalDate offset overflows baseDate"))?;
        out.push(RemovedCert { serial, removal_date });
    }
    Ok(out)
}

/// Check the serial numbers of one issuer's entries: each list is in strictly
/// ascending order when the control says so, and no serial number appears
/// twice, in one list or across both.
fn check_serials(
    revoked: &[RevokedCert],
    removed: &[RemovedCert],
    c: &RevokedCertsControl,
) -> Result<(), DecodeError> {
    let revoked: Vec<&[u8]> = revoked.iter().map(|e| e.serial.as_slice()).collect();
    let removed: Vec<&[u8]> = removed.iter().map(|e| e.serial.as_slice()).collect();
    if c.flags & RevokedCertsControl::FLAG_SORTED != 0 {
        // Equal-length big-endian values order like the integers they encode.
        if [&revoked, &removed].iter().any(|list| list.windows(2).any(|w| w[0] >= w[1])) {
            return Err(DecodeError::Malformed(
                "entries not in strictly ascending order of serial number"));
        }
    }
    let mut seen = HashSet::new();
    if !revoked.iter().chain(&removed).all(|s| seen.insert(*s)) {
        return Err(DecodeError::Malformed("serial number appears more than once"));
    }
    Ok(())
}

fn decode_control(v: &Value) -> Result<RevokedCertsControl, DecodeError> {
    let a = as_array(v, "revokedCertsControl")?;
    if a.len() != 4 {
        return Err(DecodeError::Malformed("revokedCertsControl must be array[4]"));
    }
    // SECURITY (hardening): `serialNumberLength` and `dateLength` are
    // attacker-controlled and are used to size the fixed-width entry `stride`
    // and the per-entry sub-slices in decode_revoked/decode_removed. Enforce the
    // draft CDDL bounds (serialNumberLength: uint .le 20 and "MUST be > 0"
    // §"revokedCertsControl"; dateLength: uint .le 8) BEFORE the `as usize`
    // cast, so `stride <= 20 + 8 + 1 = 29` cannot overflow `usize` and no
    // sub-slice can run past its chunk. Without this an oversized length turns a
    // malformed CRL into an out-of-bounds / overflow panic (a DoS). Range-check
    // the u64 (a real CBOR uint is <= 2^64-1, so `as u64` is exact).
    let serial_number_length = as_u64(&a[1], "serialNumberLength")?;
    if !(1..=20).contains(&serial_number_length) {
        return Err(DecodeError::Malformed("serialNumberLength out of range (1..=20)"));
    }
    let date_length = as_u64(&a[2], "dateLength")?;
    if date_length > 8 {
        return Err(DecodeError::Malformed("dateLength out of range (0..=8)"));
    }
    Ok(RevokedCertsControl {
        flags: as_u64(&a[0], "flags")?,
        serial_number_length: serial_number_length as usize,
        date_length: date_length as usize,
        base_date: as_u64(&a[3], "baseDate")?,
    })
}

fn decode_per_issuer(
    group: &[Value],
) -> Result<PerIssuerRevokedCerts, DecodeError> {
    let issuer = if is_null(&group[0]) { None } else { Some(decode_name_variant(&group[0])?) };
    let control = if is_null(&group[1]) { None } else { Some(decode_control(&group[1])?) };
    let extensions = decode_extensions(&group[2])?;
    let (revoked, removed) = match &control {
        None => {
            // The entries cannot be interpreted without the control.
            if !is_null(&group[3]) || !is_null(&group[4]) {
                return Err(DecodeError::Malformed("entries without revokedCertsControl"));
            }
            (vec![], vec![])
        }
        Some(c) => {
            let revoked = match opt_bytes(&group[3], "revokedCerts")? {
                Some(b) => decode_revoked(&b, c)?,
                None => vec![],
            };
            let removed = match opt_bytes(&group[4], "removedFromCRLCerts")? {
                Some(b) => decode_removed(&b, c)?,
                None => vec![],
            };
            check_serials(&revoked, &removed, c)?;
            (revoked, removed)
        }
    };
    Ok(PerIssuerRevokedCerts { issuer, control, extensions, revoked, removed })
}

impl C509CertificateList {
    /// Decode a `C509CertificateList` from its CBOR bytes.
    pub fn decode(bytes: &[u8]) -> Result<C509CertificateList, DecodeError> {
        let crl = Self::decode_fields(bytes)?;
        deterministic(&crl.encode(), bytes)?;
        Ok(crl)
    }

    fn decode_fields(bytes: &[u8]) -> Result<C509CertificateList, DecodeError> {
        let v: Value = serde_cbor::from_slice(bytes)
            .map_err(|e| DecodeError::Cbor(e.to_string()))?;
        let a = as_array(&v, "C509CertificateList top-level")?;
        if a.len() != 11 {
            return Err(DecodeError::Malformed("C509CertificateList must be array[11]"));
        }
        // nextUpdate is a forward delta from thisUpdate (§5.3.6); reconstruct the
        // absolute time the struct holds.
        let this_update = as_u64(&a[5], "thisUpdate")?;
        let next_update = match opt_u64(&a[6], "nextUpdate")? {
            Some(d) => Some(this_update.checked_add(d)
                .ok_or(DecodeError::Malformed("nextUpdate overflows thisUpdate"))?),
            None => None,
        };
        let info = CrlInfo {
            crl_type: as_u64(&a[0], "crlType")?,
            signature_algorithm: signature_algorithm(&a[1])?,
            authority_subject: decode_name_variant(&a[2])?,
            authority_key_identifier: as_bytes(&a[3], "authorityKeyIdentifier")?,
            crl_number: as_u64(&a[4], "crlNumber")?,
            this_update,
            next_update,
            base_crl_number: opt_u64(&a[7], "baseCrlNumber")?,
            crl_extensions: decode_extensions(&a[8])?,
        };
        let revoked_certs_list = if is_null(&a[9]) {
            None
        } else {
            let list = as_array(&a[9], "revokedCertsList")?;
            if list.is_empty() {
                return Err(DecodeError::Malformed("revokedCertsList is empty, not null"));
            }
            if list.len() % 5 != 0 {
                return Err(DecodeError::Malformed("revokedCertsList not a multiple of 5"));
            }
            let mut pers: Vec<PerIssuerRevokedCerts> = Vec::new();
            for g in list.chunks(5) {
                let per = decode_per_issuer(g)?;
                // An issuer of `null` is the CRL's own authoritySubject.
                let issuer = per.issuer.as_ref().unwrap_or(&info.authority_subject);
                if pers.iter().any(|p| p.issuer.as_ref().unwrap_or(&info.authority_subject) == issuer) {
                    return Err(DecodeError::Malformed("issuer appears more than once"));
                }
                pers.push(per);
            }
            Some(pers)
        };
        let signature_value = as_bytes(&a[10], "signatureValue")?;
        Ok(C509CertificateList { info, revoked_certs_list, signature_value })
    }
}

// --- OCSP request -----------------------------------------------------------

/// Decode `requestorCerts` / `responderCerts`: `null`, or a `CertChainVariant`
/// `[0, COSE_X509]` / `[4, COSE_C509]` whose chain is kept as its encoded item.
fn opt_certs(v: &Value) -> Result<Option<CertChainVariant>, DecodeError> {
    if is_null(v) {
        return Ok(None);
    }
    let a = as_array(v, "CertChainVariant")?;
    if a.len() != 2 {
        return Err(DecodeError::Malformed("CertChainVariant must be array[2]"));
    }
    let chain = value_bytes(&a[1])?;
    match as_u64(&a[0], "CertChainVariant type")? {
        cert_type::X509 => Ok(Some(CertChainVariant::X509(chain))),
        cert_type::C509 => Ok(Some(CertChainVariant::C509(chain))),
        _ => Err(DecodeError::Unsupported("CertChainVariant certificate type")),
    }
}

fn decode_req_requests(v: &Value) -> Result<Vec<PerIssuerOCSPRequest>, DecodeError> {
    let a = as_array(v, "requests")?;
    if a.len() % 3 != 0 {
        return Err(DecodeError::Malformed("requests not a multiple of 3"));
    }
    let mut out = Vec::new();
    for g in a.chunks(3) {
        let singles = as_array(&g[2], "singleRequests")?;
        if singles.len() % 2 != 0 {
            return Err(DecodeError::Malformed("singleRequests not a multiple of 2"));
        }
        let mut single_requests = Vec::new();
        for s in singles.chunks(2) {
            single_requests.push(SingleCertRequest {
                serial_number: serial_number(&s[0])?,
                extensions: decode_extensions(&s[1])?,
            });
        }
        out.push(PerIssuerOCSPRequest {
            issuer_cert_hash: hashed_id(&g[0], "issuerCertHash")?,
            extensions: decode_extensions(&g[1])?,
            single_requests,
        });
    }
    Ok(out)
}

impl C509OcspRequest {
    /// Decode a `C509OCSPRequest` from its CBOR bytes.
    pub fn decode(bytes: &[u8]) -> Result<C509OcspRequest, DecodeError> {
        let request = Self::decode_fields(bytes)?;
        deterministic(&request.encode(), bytes)?;
        Ok(request)
    }

    fn decode_fields(bytes: &[u8]) -> Result<C509OcspRequest, DecodeError> {
        let v: Value = serde_cbor::from_slice(bytes)
            .map_err(|e| DecodeError::Cbor(e.to_string()))?;
        let a = as_array(&v, "C509OCSPRequest top-level")?;
        let ty = as_u64(a.first().ok_or(DecodeError::Malformed("empty array"))?,
                        "ocspRequestType")?;
        match ty {
            discriminator::OCSP_REQ_BASIC => {
                // Unsigned: array[6] with signatureAlgorithm = null. Signed:
                // array[9] with a signatureAlgorithm and the three trailing
                // fields. Any other combination is malformed.
                if a.len() != 6 && a.len() != 9 {
                    return Err(DecodeError::Malformed("Basic request must be array[6] or array[9]"));
                }
                let signature = match (is_null(&a[1]), a.len()) {
                    (true, 6) => None,
                    (false, 9) => Some(RequestSignature {
                        signature_algorithm: signature_algorithm(&a[1])?,
                        requestor_cert_hash: hashed_id(&a[6], "requestorCertHash")?,
                        requestor_certs: opt_certs(&a[7])?,
                        signature_value: as_bytes(&a[8], "signatureValue")?,
                    }),
                    (true, _) => return Err(DecodeError::Malformed(
                        "unsigned Basic request with signature fields")),
                    (false, _) => return Err(DecodeError::Malformed(
                        "signed Basic request without signature fields")),
                };
                Ok(C509OcspRequest::Basic {
                    hash_algorithm: as_i64(&a[2], "hashAlgorithm")?,
                    nonce: opt_nonce(&a[3])?,
                    extensions: decode_extensions(&a[4])?,
                    requests: decode_req_requests(&a[5])?,
                    signature,
                })
            }
            discriminator::OCSP_REQ_SIMPLE => {
                if a.len() != 6 {
                    return Err(DecodeError::Malformed("Simple request must be array[6]"));
                }
                Ok(C509OcspRequest::Simple {
                    hash_algorithm: as_i64(&a[1], "hashAlgorithm")?,
                    nonce: opt_nonce(&a[2])?,
                    issuer_cert_hash: hashed_id(&a[3], "issuerCertHash")?,
                    serial_number: serial_number(&a[4])?,
                    extensions: decode_extensions(&a[5])?,
                })
            }
            _ => Err(DecodeError::Malformed("unknown ocspRequestType")),
        }
    }
}

// --- OCSP response ------------------------------------------------------------

fn decode_cert_status(v: &Value) -> Result<CertStatus, DecodeError> {
    match v {
        Value::Integer(0) => Ok(CertStatus::Good),
        Value::Integer(1) => Ok(CertStatus::NotIssued),
        Value::Integer(2) => Ok(CertStatus::Unknown),
        Value::Array(a) if a.len() == 2 => Ok(CertStatus::Revoked {
            revocation_time: as_u64(&a[0], "revocationTime")?,
            revocation_reason: as_i64(&a[1], "revocationReason")?,
        }),
        _ => Err(DecodeError::Malformed("certStatus")),
    }
}

/// OCSP `thisUpdate` is `nint / 0` (non-positive); return seconds *back*.
fn decode_this_update_back(v: &Value) -> Result<u64, DecodeError> {
    let i = as_i64(v, "thisUpdate")?;
    if i > 0 {
        return Err(DecodeError::Malformed("thisUpdate must be <= 0"));
    }
    // i64::MIN has no positive counterpart for the encoder to negate.
    let back = i.checked_neg().ok_or(DecodeError::Malformed("thisUpdate out of range"))?;
    Ok(back as u64)
}

fn decode_resp_responses(v: &Value) -> Result<Vec<PerIssuerOCSPResponse>, DecodeError> {
    let a = as_array(v, "responses")?;
    if a.len() % 3 != 0 {
        return Err(DecodeError::Malformed("responses not a multiple of 3"));
    }
    let mut out = Vec::new();
    for g in a.chunks(3) {
        let singles = as_array(&g[2], "singleResponses")?;
        if singles.len() % 5 != 0 {
            return Err(DecodeError::Malformed("singleResponses not a multiple of 5"));
        }
        let mut single_responses = Vec::new();
        for s in singles.chunks(5) {
            single_responses.push(SingleCertResponse {
                serial_number: serial_number(&s[0])?,
                cert_status: decode_cert_status(&s[1])?,
                this_update_back: decode_this_update_back(&s[2])?,
                next_update_forward: opt_u64(&s[3], "nextUpdate")?,
                extensions: decode_extensions(&s[4])?,
            });
        }
        out.push(PerIssuerOCSPResponse {
            issuer_cert_hash: hashed_id(&g[0], "issuerCertHash")?,
            extensions: decode_extensions(&g[1])?,
            single_responses,
        });
    }
    Ok(out)
}

impl C509OcspResponse {
    /// Decode a `C509OCSPResponse` from its CBOR bytes.
    pub fn decode(bytes: &[u8]) -> Result<C509OcspResponse, DecodeError> {
        let response = Self::decode_fields(bytes)?;
        deterministic(&response.encode(), bytes)?;
        Ok(response)
    }

    fn decode_fields(bytes: &[u8]) -> Result<C509OcspResponse, DecodeError> {
        let v: Value = serde_cbor::from_slice(bytes)
            .map_err(|e| DecodeError::Cbor(e.to_string()))?;
        let a = as_array(&v, "C509OCSPResponse top-level")?;
        let ty = as_u64(a.first().ok_or(DecodeError::Malformed("empty array"))?,
                        "ocspResponseType")?;
        match ty {
            discriminator::OCSP_RESP_ERROR => {
                if a.len() != 2 {
                    return Err(DecodeError::Malformed("Error response must be array[2]"));
                }
                // responseStatus is -128..127 in the draft CDDL.
                let status = i8::try_from(as_i64(&a[1], "responseStatus")?)
                    .map_err(|_| DecodeError::Malformed("responseStatus out of range (-128..=127)"))?;
                Ok(C509OcspResponse::Error { response_status: status })
            }
            discriminator::OCSP_RESP_BASIC => {
                if a.len() != 10 {
                    return Err(DecodeError::Malformed("Basic response must be array[10]"));
                }
                Ok(C509OcspResponse::Basic {
                    signature_algorithm: signature_algorithm(&a[1])?,
                    hash_algorithm: as_i64(&a[2], "hashAlgorithm")?,
                    nonce: opt_nonce(&a[3])?,
                    responder_cert_hash: hashed_id(&a[4], "responderCertHash")?,
                    produced_at: as_u64(&a[5], "producedAt")?,
                    extensions: decode_extensions(&a[6])?,
                    responses: decode_resp_responses(&a[7])?,
                    responder_certs: opt_certs(&a[8])?,
                    signature_value: as_bytes(&a[9], "signatureValue")?,
                })
            }
            discriminator::OCSP_RESP_SIMPLE => {
                if a.len() != 14 {
                    return Err(DecodeError::Malformed("Simple response must be array[14]"));
                }
                Ok(C509OcspResponse::Simple {
                    signature_algorithm: signature_algorithm(&a[1])?,
                    hash_algorithm: as_i64(&a[2], "hashAlgorithm")?,
                    nonce: opt_nonce(&a[3])?,
                    responder_cert_hash: hashed_id(&a[4], "responderCertHash")?,
                    issuer_cert_hash: hashed_id(&a[5], "issuerCertHash")?,
                    serial_number: serial_number(&a[6])?,
                    cert_status: decode_cert_status(&a[7])?,
                    produced_at: as_u64(&a[8], "producedAt")?,
                    this_update_back: decode_this_update_back(&a[9])?,
                    next_update_forward: opt_u64(&a[10], "nextUpdate")?,
                    extensions: decode_extensions(&a[11])?,
                    responder_certs: opt_certs(&a[12])?,
                    signature_value: as_bytes(&a[13], "signatureValue")?,
                })
            }
            _ => Err(DecodeError::Malformed("unknown ocspResponseType")),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::common::{CertChainVariant, NameVariant};
    use crate::crl::tests::{CRL_DELTA, CRL_INDIRECT, CRL_NO_REVOKED, CRL_REVOKED};
    use crate::crl::C509CertificateList;
    use crate::ocsp_req::tests::{SIGNED_REQ_NO_CERT, SIMPLE_REQ, UNSIGNED_REQ};
    use crate::ocsp_req::C509OcspRequest;
    use crate::ocsp_resp::tests::{BASIC_RESP, SIMPLE_RESP};
    use crate::ocsp_resp::C509OcspResponse;

    // The examples that carry a certificate or a certificate chain.
    pub(crate) const SIGNED_REQ_WITH_CERT: &str = "89010c2f50111111111111111111111111111111118418818200011882840cf600820118188650a01c73a5f3\
b063344257d02693059ded808650123412341234123412341234123412348050345634563456345634563456\
3456345680505678567856785678567856785678567880502222222222222222222222222222222280825022\
332233223322332233223322332233805044f0528b56f35ad998049b306ff9a8b0820458c38b024212360c6f\
746573742063726c6f6373702d63611a6775d7001a69570a806e6f6373702d726571756573746f720c582004\
530b1764edd4b4e33ab44af0f838961c007176d74b6a3546ecb7fd57320dd3860154dd51bdb2a2c791c062d4\
027856dbacf52607f0be210107542f45e78d2caedf368cdf53c39005d492450e10565840f8c6183ecf8c3efd\
50dd4942d172814c46ec0fc01dd586a597178df864a0d9da86b7ca17fc9f772ff04c80e98b60d5b4b62408a2\
77a5b70d0d2a3f5ed5442d075840a35f16ceca647427345bff6be9502f903db7b4f8e23a7db288fa88e52f24\
26ff36d42c2b5298c7834e2d3364929518502f190c7ee10c37e9ea3f78c07856440f";
    pub(crate) const SIGNED_REQ_WITH_CHAIN: &str = "89010c2f50111111111111111111111111111111118418818200011882840cf600820118188650a01c73a5f3\
b063344257d02693059ded808650123412341234123412341234123412348050345634563456345634563456\
3456345680505678567856785678567856785678567880502222222222222222222222222222222280825022\
332233223322332233223322332233805044f0528b56f35ad998049b306ff9a8b082048258c38b024212360c\
6f746573742063726c6f6373702d63611a6775d7001a69570a806e6f6373702d726571756573746f720c5820\
04530b1764edd4b4e33ab44af0f838961c007176d74b6a3546ecb7fd57320dd3860154dd51bdb2a2c791c062\
d4027856dbacf52607f0be210107542f45e78d2caedf368cdf53c39005d492450e10565840f8c6183ecf8c3e\
fd50dd4942d172814c46ec0fc01dd586a597178df864a0d9da86b7ca17fc9f772ff04c80e98b60d5b4b62408\
a277a5b70d0d2a3f5ed5442d0758ca8b0241010c73746573742063726c6f6373702d726f6f7463611a677485\
801a6b36ec7f6f746573742063726c6f6373702d63610c58205ef8a355a001a7c50d23494701208131a4bb2a\
b920d40bfb0ee1f6ab28ff74008801542f45e78d2caedf368cdf53c39005d492450e1056211860230107542d\
a3a403f7d2f4e0b3d8031a73ba8a839f557f0f5840e50465d60c02a2111ef3fc6e44f2a36008765b552351f9\
a3f5b2aa7c76f1f05d259847a4f4250b2e4b0ae2099762a2596d3cc1db2ccd180aa0a2d0e191310b0f5840a5\
33371bbbc0c4155d2da33e948d1dcbb63070eb5f69aa6fcfd0720b050fe7650eacae7d714237b03b1f795a78\
9c28140e250eea9d86d53c59ac998c03bae305";
    pub(crate) const BASIC_RESP_WITH_CERT: &str = "8a010c2f5011111111111111111111111111111111500600867838e3311aa78b9ed60c631c861a67c4f10080\
8650a01c73a5f3b063344257d02693059ded808f50123412341234123412341234123412340039707f196270\
8050345634563456345634563456345634560139707f19627080505678567856785678567856785678567882\
1a67c32f000439707f1962708050222222222222222222222222222222228085502233223322332233223322\
33223322330239707f19627080820458c58b024212350c6f746573742063726c6f6373702d63611a6775d700\
1a69570a806e6f6373702d726573706f6e6465720c582081947bbc248aac79738211a8d75bf92cb777d99407\
3df23ae06380ef2c573976880154b5b4caf35401d06151df9629db579dc8cca453a8210107542f45e78d2cae\
df368cdf53c39005d492450e105627095840a01b0cbf3e34a4762d05404fd08a7aec103035358314686d72b6\
159078c76e1d88597f37531886a3f52f256fd722192b289d6844014467f1f17f05acbb7b660a584062b7066c\
43464c370cd22d50d7f7573cfe8e3472dc95c345ea8596f66b796aeb07e7a6914f54d8dec4984bf9782a166e\
6c82d9d8100bd30be590d5b0a3ba3309";
    pub(crate) const BASIC_RESP_WITH_CHAIN: &str = "8a010c2f5011111111111111111111111111111111500600867838e3311aa78b9ed60c631c861a67c4f10080\
8650a01c73a5f3b063344257d02693059ded808f50123412341234123412341234123412340039707f196270\
8050345634563456345634563456345634560139707f19627080505678567856785678567856785678567882\
1a67c32f000439707f1962708050222222222222222222222222222222228085502233223322332233223322\
33223322330239707f1962708082048258c58b024212350c6f746573742063726c6f6373702d63611a6775d7\
001a69570a806e6f6373702d726573706f6e6465720c582081947bbc248aac79738211a8d75bf92cb777d994\
073df23ae06380ef2c573976880154b5b4caf35401d06151df9629db579dc8cca453a8210107542f45e78d2c\
aedf368cdf53c39005d492450e105627095840a01b0cbf3e34a4762d05404fd08a7aec103035358314686d72\
b6159078c76e1d88597f37531886a3f52f256fd722192b289d6844014467f1f17f05acbb7b660a58ca8b0241\
010c73746573742063726c6f6373702d726f6f7463611a677485801a6b36ec7f6f746573742063726c6f6373\
702d63610c58205ef8a355a001a7c50d23494701208131a4bb2ab920d40bfb0ee1f6ab28ff74008801542f45\
e78d2caedf368cdf53c39005d492450e1056211860230107542da3a403f7d2f4e0b3d8031a73ba8a839f557f\
0f5840e50465d60c02a2111ef3fc6e44f2a36008765b552351f9a3f5b2aa7c76f1f05d259847a4f4250b2e4b\
0ae2099762a2596d3cc1db2ccd180aa0a2d0e191310b0f5840f8b3dcbaf5016bc3aff85e53fd0c25b341fbbf\
730accef355c57a5b932d52d07b1ff967aa7980c40c5dd793c4fa649c16c19af34d0d03498df758454b7ac25\
06";
    const ERROR_RESP: &str = "820006";

    fn round_trip(hexstr: &str) {
        let bytes = hex::decode(hexstr).unwrap();
        let crl = C509CertificateList::decode(&bytes).unwrap();
        assert_eq!(hex::encode(crl.encode()), hexstr,
                   "decode->encode must reproduce the original bytes");
    }

    #[test]
    fn crl_round_trips_all_examples() {
        round_trip(CRL_NO_REVOKED);
        round_trip(CRL_REVOKED);
        round_trip(CRL_DELTA);
        round_trip(CRL_INDIRECT);
    }

    #[test]
    fn crl_names_are_name_variants() {
        let crl = C509CertificateList::decode(&hex::decode(CRL_INDIRECT).unwrap()).unwrap();
        assert!(matches!(crl.info.authority_subject, NameVariant::C509(_)));
        let list = crl.revoked_certs_list.unwrap();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|p| matches!(p.issuer, Some(NameVariant::C509(_)))));

        // [0, h'3000'] in place of [4, "test crlocsp-ca"]: a DER-encoded X.509 name.
        let c509 = "82046f746573742063726c6f6373702d6361";
        let x509 = hex::decode(CRL_NO_REVOKED.replacen(c509, "8200423000", 1)).unwrap();
        let crl = C509CertificateList::decode(&x509).unwrap();
        assert!(matches!(&crl.info.authority_subject, NameVariant::X509(der) if der == &[0x30, 0x00]));
        assert_eq!(crl.encode(), x509);

        // Certificate type 2 is not defined for names.
        let other = hex::decode(CRL_NO_REVOKED.replacen(c509, "8202423000", 1)).unwrap();
        assert!(matches!(C509CertificateList::decode(&other), Err(super::DecodeError::Unsupported(_))));
        // A bare Name, as before NameVariant, is rejected.
        let bare = hex::decode(CRL_NO_REVOKED.replacen(c509, &c509[4..], 1)).unwrap();
        assert!(matches!(C509CertificateList::decode(&bare), Err(super::DecodeError::Malformed(_))));
    }

    // --- security hardening regression tests (decode-bounds) --------------
    // These inputs would panic (index-out-of-bounds / arithmetic overflow)
    // before the decode_control bounds + checked date arithmetic were added.
    pub(super) fn ctrl_value(flags: i128, snl: i128, dl: i128, base: i128) -> serde_cbor::Value {
        use serde_cbor::Value::{Array, Integer};
        Array(vec![Integer(flags), Integer(snl), Integer(dl), Integer(base)])
    }

    #[test]
    fn control_rejects_out_of_range_lengths() {
        use super::{decode_control, DecodeError};
        // serialNumberLength must be 1..=20, dateLength 0..=8 (draft CDDL) —
        // unbounded values would overflow the entry stride / index past a chunk.
        assert!(matches!(decode_control(&ctrl_value(0, 0, 4, 0)), Err(DecodeError::Malformed(_)))); // snl==0
        assert!(matches!(decode_control(&ctrl_value(0, 21, 4, 0)), Err(DecodeError::Malformed(_)))); // snl>20
        assert!(matches!(decode_control(&ctrl_value(0, 1i128 << 40, 4, 0)), Err(DecodeError::Malformed(_)))); // huge
        assert!(matches!(decode_control(&ctrl_value(0, 8, 9, 0)), Err(DecodeError::Malformed(_)))); // dl>8
        assert!(decode_control(&ctrl_value(0, 20, 8, 0)).is_ok()); // in range
    }

    #[test]
    fn revoked_rejects_date_overflow() {
        use super::{decode_control, decode_revoked, DecodeError};
        // baseDate = u64::MAX + an 8-byte offset of 1 overflows -> Malformed, not panic.
        let c = decode_control(&ctrl_value(0, 2, 8, u64::MAX as i128)).unwrap();
        let body = [0x00u8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x01]; // 2B serial + 8B offset=1
        assert!(matches!(decode_revoked(&body, &c), Err(DecodeError::Malformed(_))));
    }

    fn rt_req(hexstr: &str) -> C509OcspRequest {
        let bytes = hex::decode(hexstr).unwrap();
        let req = C509OcspRequest::decode(&bytes).unwrap();
        assert_eq!(hex::encode(req.encode()), hexstr);
        req
    }

    fn rt_resp(hexstr: &str) -> C509OcspResponse {
        let bytes = hex::decode(hexstr).unwrap();
        let resp = C509OcspResponse::decode(&bytes).unwrap();
        assert_eq!(hex::encode(resp.encode()), hexstr);
        resp
    }

    #[test]
    fn ocsp_request_round_trips_all_examples() {
        rt_req(SIMPLE_REQ);
        let unsigned = rt_req(UNSIGNED_REQ);
        assert!(matches!(unsigned, C509OcspRequest::Basic { signature: None, .. }));
        let signed = rt_req(SIGNED_REQ_NO_CERT);
        assert!(matches!(signed, C509OcspRequest::Basic { signature: Some(_), .. }));
        for with_certs in [SIGNED_REQ_WITH_CERT, SIGNED_REQ_WITH_CHAIN] {
            match rt_req(with_certs) {
                C509OcspRequest::Basic { signature: Some(s), .. } =>
                    assert!(matches!(s.requestor_certs, Some(CertChainVariant::C509(_)))),
                other => panic!("not a signed basic request: {:?}", other),
            }
        }
    }

    #[test]
    fn ocsp_response_round_trips_all_examples() {
        rt_resp(ERROR_RESP);
        rt_resp(SIMPLE_RESP);
        rt_resp(BASIC_RESP);
        for with_certs in [BASIC_RESP_WITH_CERT, BASIC_RESP_WITH_CHAIN] {
            match rt_resp(with_certs) {
                C509OcspResponse::Basic { responder_certs, .. } =>
                    assert!(matches!(responder_certs, Some(CertChainVariant::C509(_)))),
                other => panic!("not a basic response: {:?}", other),
            }
        }
    }

    #[test]
    fn basic_request_signature_fields_go_together() {
        use super::DecodeError;
        // Unsigned example with a signatureAlgorithm instead of null: array[6].
        let sig_alg_only = hex::decode(UNSIGNED_REQ.replacen("8601f6", "86010c", 1)).unwrap();
        assert!(matches!(C509OcspRequest::decode(&sig_alg_only), Err(DecodeError::Malformed(_))));
        // Signed example with signatureAlgorithm = null: array[9].
        let null_alg = hex::decode(SIGNED_REQ_NO_CERT.replacen("89010c", "8901f6", 1)).unwrap();
        assert!(matches!(C509OcspRequest::decode(&null_alg), Err(DecodeError::Malformed(_))));
        // Request type 0 no longer exists.
        let type0 = hex::decode(UNSIGNED_REQ.replacen("8601f6", "8600f6", 1)).unwrap();
        assert!(matches!(C509OcspRequest::decode(&type0), Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn nonce_length_is_enforced() {
        use super::DecodeError;
        // SIMPLE_REQ carries a 16-byte nonce (0x50 ‖ 16 × 0x11); swap in others.
        let orig = format!("50{}", "11".repeat(16));
        let with = |nonce_item: String| hex::decode(SIMPLE_REQ.replacen(&orig, &nonce_item, 1)).unwrap();

        let short = with(format!("4f{}", "11".repeat(15)));            // 15 bytes
        let long = with(format!("5881{}", "11".repeat(129)));          // 129 bytes
        let max = with(format!("5880{}", "11".repeat(128)));           // 128 bytes
        let null = with("f6".to_string());                             // null

        assert!(matches!(C509OcspRequest::decode(&short), Err(DecodeError::Malformed(_))));
        assert!(matches!(C509OcspRequest::decode(&long), Err(DecodeError::Malformed(_))));
        assert!(C509OcspRequest::decode(&max).is_ok());
        assert!(C509OcspRequest::decode(&null).is_ok());
    }

    #[test]
    fn hashed_id_and_serial_number_lengths_are_enforced() {
        use super::DecodeError;
        // SIMPLE_REQ: issuerCertHash (16 bytes) then serialNumber (16 bytes).
        let id = "50a01c73a5f3b063344257d02693059ded";
        let serial = "5012341234123412341234123412341234";
        let with = |old: &str, new: String| hex::decode(SIMPLE_REQ.replacen(old, &new, 1)).unwrap();

        assert!(C509OcspRequest::decode(&with(id, format!("48{}", "aa".repeat(8)))).is_ok());
        assert!(C509OcspRequest::decode(&with(id, format!("5840{}", "aa".repeat(64)))).is_ok());
        assert!(matches!(C509OcspRequest::decode(&with(id, format!("47{}", "aa".repeat(7)))),
                         Err(DecodeError::Malformed(_))));
        assert!(matches!(C509OcspRequest::decode(&with(id, format!("5841{}", "aa".repeat(65)))),
                         Err(DecodeError::Malformed(_))));

        assert!(C509OcspRequest::decode(&with(serial, "4101".to_string())).is_ok());
        assert!(C509OcspRequest::decode(&with(serial, format!("54{}", "01".repeat(20)))).is_ok());
        assert!(matches!(C509OcspRequest::decode(&with(serial, "40".to_string())),
                         Err(DecodeError::Malformed(_))));
        assert!(matches!(C509OcspRequest::decode(&with(serial, format!("55{}", "01".repeat(21)))),
                         Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn authority_key_identifier_must_be_bytes() {
        use super::DecodeError;
        // CRL_NO_REVOKED carries a 20-byte authorityKeyIdentifier (0x54 ‖ 20 bytes).
        let aki = "542f45e78d2caedf368cdf53c39005d492450e1056";
        let null = hex::decode(CRL_NO_REVOKED.replacen(aki, "f6", 1)).unwrap();
        assert!(matches!(C509CertificateList::decode(&null), Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn response_status_range_is_enforced() {
        use super::DecodeError;
        let decode = |h: &str| C509OcspResponse::decode(&hex::decode(h).unwrap());
        assert!(decode("8200187f").is_ok());  //  127
        assert!(decode("8200387f").is_ok());  // -128
        assert!(matches!(decode("82001880"), Err(DecodeError::Malformed(_)))); //  128
        assert!(matches!(decode("82003880"), Err(DecodeError::Malformed(_)))); // -129
    }
}

#[cfg(test)]
mod rejections {
    //! Input a receiver rejects although it has the right shape, and input a
    //! sender must not produce that a receiver nevertheless accepts. Each case
    //! is one of the draft's examples with a field replaced.
    use super::tests::{BASIC_RESP_WITH_CERT, SIGNED_REQ_WITH_CERT};
    use super::DecodeError::{self, Malformed};
    use crate::crl::tests::{CRL_DELTA, CRL_INDIRECT, CRL_NO_REVOKED, CRL_REVOKED};
    use crate::crl::{C509CertificateList, CrlError};
    use crate::ocsp_req::tests::{SIGNED_REQ_NO_CERT, SIMPLE_REQ};
    use crate::ocsp_req::C509OcspRequest;
    use crate::ocsp_resp::tests::{BASIC_RESP, SIMPLE_RESP};
    use crate::ocsp_resp::C509OcspResponse;
    use serde_cbor::Value;

    /// `example` with the first occurrence of the item `old` replaced by `new`.
    fn edit(example: &str, old: &str, new: &str) -> Vec<u8> {
        let at = example.find(old).expect("the example contains the item");
        assert_eq!(at % 2, 0, "the item starts on a byte boundary");
        hex::decode(example.replacen(old, new, 1)).unwrap()
    }

    fn crl(bytes: &[u8]) -> Result<C509CertificateList, DecodeError> {
        C509CertificateList::decode(bytes)
    }

    /// Decodes, and encodes to the same bytes.
    fn accepted(bytes: &[u8]) -> C509CertificateList {
        let crl = crl(bytes).unwrap();
        assert_eq!(crl.encode(), bytes);
        crl
    }

    // Fields of the "revoked" CRL example.
    const CONTROL: &str = "840310031a67748872";
    const PER_ISSUER_EXTENSIONS: &str = "8218801a67748580";
    const SERIAL_1122: &str = "11221122112211221122112211221122";
    const SERIAL_1234: &str = "12341234123412341234123412341234";

    #[test]
    fn examples_satisfy_the_sender_rules() {
        for example in [CRL_NO_REVOKED, CRL_REVOKED, CRL_DELTA, CRL_INDIRECT] {
            assert_eq!(accepted(&hex::decode(example).unwrap()).validate(), Ok(()));
        }
    }

    #[test]
    fn signature_algorithm_must_produce_a_signature() {
        const NOT_A_SIGNATURE: DecodeError =
            Malformed("signatureAlgorithm is not a signature algorithm");
        // signatureAlgorithm is the second element of each of these arrays,
        // after a one-byte type: the third byte.
        let with_alg = |example: &str, alg: u8| {
            let mut bytes = hex::decode(example).unwrap();
            assert_eq!(bytes[2], 0x0c);
            bytes[2] = alg;
            bytes
        };
        // id-alg-unsigned and the three proof-of-possession algorithms.
        for alg in [5, 14, 15, 16] {
            assert_eq!(crl(&with_alg(CRL_NO_REVOKED, alg)).err(), Some(NOT_A_SIGNATURE));
            for example in [SIGNED_REQ_NO_CERT, SIGNED_REQ_WITH_CERT] {
                assert_eq!(C509OcspRequest::decode(&with_alg(example, alg)).err(),
                           Some(NOT_A_SIGNATURE));
            }
            for example in [BASIC_RESP, BASIC_RESP_WITH_CERT, SIMPLE_RESP] {
                assert_eq!(C509OcspResponse::decode(&with_alg(example, alg)).err(),
                           Some(NOT_A_SIGNATURE));
            }
        }
        // Another signature algorithm decodes, whether or not it is implemented.
        assert!(crl(&with_alg(CRL_NO_REVOKED, 0)).is_ok());
        assert!(crl(&with_alg(CRL_NO_REVOKED, 13)).is_ok());
    }

    #[test]
    fn extension_appears_once_per_extensions_field() {
        let twice = Malformed("extension appears more than once");
        // ExpiredCertsOnCRL (128) twice, and once more as critical (-128).
        let same = edit(CRL_REVOKED, PER_ISSUER_EXTENSIONS, "8418801a6774858018801a67748580");
        let critical = edit(CRL_REVOKED, PER_ISSUER_EXTENSIONS, "8418801a67748580387f1a67748580");
        assert_eq!(crl(&same).err(), Some(twice.clone()));
        assert_eq!(crl(&critical).err(), Some(twice.clone()));
        // Two different extensions.
        accepted(&edit(CRL_REVOKED, PER_ISSUER_EXTENSIONS, "8418801a6774858018811a67748580"));

        // The same rule in an OCSP request: `extensions` of the simple request.
        let serial = "5012341234123412341234123412341234";
        let req = edit(SIMPLE_REQ, &format!("{serial}80"), &format!("{serial}8401f62000"));
        assert_eq!(C509OcspRequest::decode(&req).err(), Some(twice));
    }

    #[test]
    fn entries_need_a_control() {
        let no_control = edit(CRL_REVOKED, CONTROL, "f6");
        assert_eq!(crl(&no_control).err(), Some(Malformed("entries without revokedCertsControl")));
    }

    #[test]
    fn empty_lists_are_null() {
        // revokedCertsList = [] in place of null.
        let empty_list = edit(CRL_NO_REVOKED, "f680f65840", "f680805840");
        assert_eq!(crl(&empty_list).err(), Some(Malformed("revokedCertsList is empty, not null")));

        let c = super::decode_control(&super::tests::ctrl_value(3, 16, 3, 0)).unwrap();
        assert_eq!(super::decode_revoked(&[], &c).err(),
                   Some(Malformed("revokedCerts is empty, not null")));
        assert_eq!(super::decode_removed(&[], &c).err(),
                   Some(Malformed("removedFromCRLCerts is empty, not null")));
    }

    #[test]
    fn reserved_flags_are_ignored() {
        let reserved = accepted(&edit(CRL_REVOKED, CONTROL, "840710031a67748872"));
        assert_eq!(reserved.revoked_certs_list.as_ref().unwrap()[0].revoked.len(), 6);
        // A sender must not set them.
        assert_eq!(reserved.validate(), Err(CrlError::ReservedFlags));
    }

    #[test]
    fn sorted_entries_must_be_strictly_ascending() {
        let not_ascending = Malformed("entries not in strictly ascending order of serial number");
        let unsorted = "840210031a67748872";
        // The first serial number becomes larger than the second.
        let swapped = hex::encode(edit(CRL_REVOKED, SERIAL_1122, "13001300130013001300130013001300"));
        assert_eq!(crl(&hex::decode(&swapped).unwrap()).err(), Some(not_ascending.clone()));
        // Without the sorted flag any order is accepted, and kept.
        accepted(&edit(&swapped, CONTROL, unsorted));

        // The removed list of the delta CRL example is checked as well.
        let removed = edit(CRL_DELTA, "55665566556655665566556655665566", SERIAL_1122);
        assert_eq!(crl(&removed).err(), Some(not_ascending.clone()));

        // Equal neighbours are not strictly ascending.
        let equal = edit(CRL_REVOKED, SERIAL_1234, SERIAL_1122);
        assert_eq!(crl(&equal).err(), Some(not_ascending));
    }

    #[test]
    fn serial_number_appears_once_per_issuer() {
        let twice = Malformed("serial number appears more than once");
        // Twice in revokedCerts, which does not claim to be sorted.
        let unsorted = hex::encode(edit(CRL_REVOKED, CONTROL, "840210031a67748872"));
        assert_eq!(crl(&edit(&unsorted, SERIAL_1234, SERIAL_1122)).err(), Some(twice.clone()));

        // In revokedCerts and in removedFromCRLCerts; both remain sorted.
        let both = edit(CRL_DELTA, "33443344334433443344334433443344",
                        "34123412341234123412341234123412");
        assert_eq!(crl(&both).err(), Some(twice));
    }

    #[test]
    fn issuer_appears_once() {
        let twice = Malformed("issuer appears more than once");
        let ca = "82046f746573742063726c6f6373702d6361";       // [4, "test crlocsp-ca"]
        let example_ca = "82046a6578616d706c65204341";          // [4, "example CA"]
        let crl_signer = "82046a63726c2d7369676e6572";          // [4, "crl-signer"]

        // The second entry names the issuer of the first.
        assert_eq!(crl(&edit(CRL_INDIRECT, example_ca, ca)).err(), Some(twice.clone()));

        // An issuer of null is authoritySubject: the first entry gets null,
        // and the second names authoritySubject.
        let null_first = hex::encode(edit(CRL_INDIRECT, ca, "f6"));
        accepted(&hex::decode(&null_first).unwrap());
        // authoritySubject is the first occurrence of its own encoding, so
        // replace "example CA" instead.
        assert_eq!(crl(&edit(&null_first, example_ca, crl_signer)).err(), Some(twice));

        // One entry that names authoritySubject where null is required: the
        // receiver accepts it, a sender must not produce it.
        let named = accepted(&edit(CRL_INDIRECT, ca, crl_signer));
        assert_eq!(named.validate(), Err(CrlError::IssuerIsAuthoritySubject));
    }

    #[test]
    fn serial_number_has_no_leading_zero() {
        let leading_zero = Malformed("serialNumber has a leading zero byte");
        let serial = "5012341234123412341234123412341234";
        for bad in ["420001", "4100"] {
            assert_eq!(C509OcspRequest::decode(&edit(SIMPLE_REQ, serial, bad)).err(),
                       Some(leading_zero.clone()));
            assert_eq!(C509OcspResponse::decode(&edit(SIMPLE_RESP, serial, bad)).err(),
                       Some(leading_zero.clone()));
        }
        // A zero byte elsewhere is part of the value.
        assert!(C509OcspRequest::decode(&edit(SIMPLE_REQ, serial, "420100")).is_ok());
    }

    #[test]
    fn times_do_not_overflow() {
        // nextUpdate = 2^64 - 1 seconds after thisUpdate.
        let far = edit(CRL_NO_REVOKED, "1a6775d7001a00093a80", "1a6775d7001bffffffffffffffff");
        assert_eq!(crl(&far).err(), Some(Malformed("nextUpdate overflows thisUpdate")));

        // Integers outside the 64-bit signed range are not wrapped.
        assert_eq!(super::as_i64(&Value::Integer(1 << 63), "int"), Err(Malformed("int")));
        assert_eq!(super::as_i64(&Value::Integer(-(1 << 63) - 1), "int"), Err(Malformed("int")));
        assert_eq!(super::as_i64(&Value::Integer(i64::MIN as i128), "int"), Ok(i64::MIN));

        // OCSP thisUpdate, the seconds back from producedAt.
        assert_eq!(super::decode_this_update_back(&Value::Integer(-(i64::MAX as i128))),
                   Ok(i64::MAX as u64));
        assert_eq!(super::decode_this_update_back(&Value::Integer(i64::MIN as i128)),
                   Err(Malformed("thisUpdate out of range")));
    }

    #[test]
    fn encoding_must_be_deterministic() {
        let not_deterministic = Malformed("not deterministically encoded");
        // crlNumber 1 in two bytes.
        let long_int = edit(CRL_NO_REVOKED, "1056011a", "105618011a");
        assert_eq!(crl(&long_int).err(), Some(not_deterministic.clone()));
        // crlExtensions as an indefinite-length array.
        let indefinite = edit(CRL_NO_REVOKED, "f680f65840", "f69ffff65840");
        assert_eq!(crl(&indefinite).err(), Some(not_deterministic.clone()));
        // The length of the signature in two bytes where one is enough.
        let long_len = edit(CRL_NO_REVOKED, "f680f65840", "f680f6590040");
        assert_eq!(crl(&long_len).err(), Some(not_deterministic.clone()));

        // An extension value: the map {1: 0, -1: 0}, and the same with its
        // keys in the other order.
        let serial = "5012341234123412341234123412341234";
        let with_extension = |value: &str| {
            C509OcspRequest::decode(&edit(SIMPLE_REQ, &format!("{serial}80"),
                                          &format!("{serial}8218c8{value}")))
        };
        assert!(with_extension("a201002000").is_ok());
        assert_eq!(with_extension("a220000100").err(), Some(not_deterministic.clone()));

        // responseStatus 6 in two bytes.
        assert_eq!(C509OcspResponse::decode(&[0x82, 0x00, 0x18, 0x06]).err(),
                   Some(not_deterministic));
    }

    #[test]
    fn base_date_is_ignored_without_dates() {
        use super::tests::ctrl_value;
        // dateLength 0 with a baseDate, which a sender must set to 0.
        let c = super::decode_control(&ctrl_value(0, 2, 0, 1000)).unwrap();
        let revoked = super::decode_revoked(&[0x00, 0x01, 0x00, 0x02], &c).unwrap();
        assert_eq!(revoked.len(), 2);
        assert!(revoked.iter().all(|e| e.revocation_date == 0));
        let removed = super::decode_removed(&[0x00, 0x03], &c).unwrap();
        assert_eq!(removed[0].removal_date, 0);
    }

    #[test]
    fn error_response_with_status_zero_is_an_error_response() {
        let resp = C509OcspResponse::decode(&[0x82, 0x00, 0x00]).unwrap();
        assert!(matches!(resp, C509OcspResponse::Error { response_status: 0 }));
    }
}
