//! C509 CRL (draft §"C509 CRL").
//!
//! `C509CertificateList` is the flat CBOR array
//! `[crlType, signatureAlgorithm, authoritySubject, authorityKeyIdentifier,
//!   crlNumber, thisUpdate, nextUpdate, baseCrlNumber, crlExtensions,
//!   revokedCertsList, signatureValue]` (11 elements). The signature is over the
//! **CBOR Sequence** of the first ten (the `TBSCertList`); `signatureValue` is
//! the eleventh.
//!
//! `revokedCertsList` is `null` or an array holding one or more
//! `PerIssuerRevokedCerts` *groups* — each contributing **5** consecutive array
//! elements `(issuer, revokedCertsControl, extensions, revokedCerts,
//! removedFromCRLCerts)`. Within `revokedCerts`/`removedFromCRLCerts`, entries
//! are fixed-width (`serialNumberLength` + `dateLength` [+ 1 reason byte]) so a
//! sorted list is binary-searchable.
//!
//! `authoritySubject` and `issuer` are `NameVariant` values: `[0, bytes]` with
//! the DER-encoded name of an X.509 certificate, or `[4, Name]` with the name
//! of a C509 certificate. The C509 `Name` codec covers the single-CN text form
//! used by all CRL examples.
//!
//! The draft constrains what a sender may put in a CRL beyond the CDDL: the
//! lengths in `revokedCertsControl` are the smallest that fit, an issuer and a
//! serial number appear once, and so on. [`RevokedCertsControl::for_entries`]
//! derives a conforming control from the entries, and
//! [`C509CertificateList::validate`] checks a whole CRL against those rules;
//! `sign()` refuses a CRL that fails it.

use std::collections::HashSet;

use crate::lcbor;

use crate::certhash::SERIAL_NUMBER_MAX;
use crate::common::{duplicate_extension, encode_extensions, Extension, NameVariant, CBOR_NULL};
use crate::registry;
use crate::time;

/// The reason code `removeFromCRL` of RFC 5280. It is not a revocation reason
/// in a C509 CRL; removals are listed in `removedFromCRLCerts`.
pub const REASON_REMOVE_FROM_CRL: u8 = 8;

/// `RevokedCertsControl`: fixed-width parameters for one issuer's entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedCertsControl {
    /// [`Self::FLAG_SORTED`] and [`Self::FLAG_REASON`]; the other bits are
    /// reserved and zero.
    pub flags: u64,
    /// Length of each serial number: the smallest that fits the largest one.
    pub serial_number_length: usize,
    /// Length of each date offset: the smallest that fits the largest one, or
    /// 0 when the entries carry no dates.
    pub date_length: usize,
    /// Reference time; entry dates are stored as non-negative offsets from it.
    /// 0 when the entries carry no dates.
    pub base_date: u64,
}

/// The smallest positive number of bytes that can encode `value`.
fn min_len(value: u64) -> usize {
    ((u64::BITS - value.leading_zeros()) as usize).div_ceil(8).max(1)
}

/// A big-endian serial number without its leading zero bytes.
fn serial_value(serial: &[u8]) -> &[u8] {
    let zeros = serial.iter().take_while(|&&b| b == 0).count();
    &serial[zeros..]
}

impl RevokedCertsControl {
    /// `flags` bit 0: the entries of both lists are in strictly ascending
    /// order of serial number.
    pub const FLAG_SORTED: u64 = 0x01;
    /// `flags` bit 1: each revoked entry carries a reason code.
    pub const FLAG_REASON: u64 = 0x02;

    /// The control for the given entries of one issuer, or `None` when there
    /// are none (`revokedCertsControl` is then `null`).
    ///
    /// `serial_number_length` is the smallest length that fits the largest
    /// serial number. With `with_dates`, `base_date` is the earliest date and
    /// `date_length` the smallest length that fits the largest offset from it;
    /// without, both are 0 and the entries are encoded without dates. The
    /// reason flag is set when a revoked entry has a reason code. The sorted
    /// flag is set, so the entries are encoded in ascending order of serial
    /// number; clear [`Self::FLAG_SORTED`] to keep the given order.
    pub fn for_entries(
        revoked: &[RevokedCert],
        removed: &[RemovedCert],
        with_dates: bool,
    ) -> Option<RevokedCertsControl> {
        let serials = revoked.iter().map(|e| &e.serial).chain(removed.iter().map(|e| &e.serial));
        let serial_number_length = serials.map(|s| serial_value(s).len()).max()?.max(1);
        let mut flags = Self::FLAG_SORTED;
        if revoked.iter().any(|e| e.reason.is_some()) {
            flags |= Self::FLAG_REASON;
        }
        let (date_length, base_date) = if with_dates {
            let dates = || {
                revoked.iter().map(|e| e.revocation_date)
                    .chain(removed.iter().map(|e| e.removal_date))
            };
            // Both are `Some`: there is at least one entry.
            let earliest = dates().min()?;
            let latest = dates().max()?;
            (min_len(latest - earliest), earliest)
        } else {
            (0, 0)
        };
        Some(RevokedCertsControl { flags, serial_number_length, date_length, base_date })
    }

    fn encode(&self) -> Vec<u8> {
        lcbor::lcbor_array(&[
            lcbor::lcbor_uint(self.flags),
            lcbor::lcbor_uint(self.serial_number_length as u64),
            lcbor::lcbor_uint(self.date_length as u64),
            time::encode_abs(self.base_date),
        ])
    }
}

/// One revoked certificate.
#[derive(Clone, Debug)]
pub struct RevokedCert {
    /// Big-endian serial number (any length; left-padded to `serialNumberLength`).
    pub serial: Vec<u8>,
    /// Absolute revocation time (POSIX); stored as an offset from `base_date`.
    /// Not encoded, and 0 after decoding, when the control's `date_length` is 0.
    pub revocation_date: u64,
    /// Reason code byte (included iff the control's reason flag is set; `None`
    /// is then encoded as 0, unspecified).
    pub reason: Option<u8>,
}

/// One certificate removed from the CRL (delta CRL `removeFromCRL`).
#[derive(Clone, Debug)]
pub struct RemovedCert {
    pub serial: Vec<u8>,
    /// Absolute removal time (POSIX); as `RevokedCert::revocation_date`.
    pub removal_date: u64,
}

/// Revocation information for one issuer.
#[derive(Clone, Debug)]
pub struct PerIssuerRevokedCerts {
    /// `None` ⇒ encoded as `null` ⇒ issuer is the CRL's own `authoritySubject`.
    pub issuer: Option<NameVariant>,
    pub control: Option<RevokedCertsControl>,
    pub extensions: Vec<Extension>,
    pub revoked: Vec<RevokedCert>,
    pub removed: Vec<RemovedCert>,
}

/// `CRLInfoData` — every CRL field except `revokedCertsList`.
#[derive(Clone, Debug)]
pub struct CrlInfo {
    pub crl_type: u64,
    pub signature_algorithm: i64,
    pub authority_subject: NameVariant,
    pub authority_key_identifier: Vec<u8>,
    pub crl_number: u64,
    pub this_update: u64,
    /// Absolute next-update time, or `None` for null. Encoded on the wire as a
    /// forward delta in seconds from `this_update` (draft §5.3.6); see
    /// `time::crl_next_update`.
    pub next_update: Option<u64>,
    pub base_crl_number: Option<u64>,
    pub crl_extensions: Vec<Extension>,
}

/// A full `C509CertificateList`.
#[derive(Clone, Debug)]
pub struct C509CertificateList {
    pub info: CrlInfo,
    pub revoked_certs_list: Option<Vec<PerIssuerRevokedCerts>>,
    /// Set by `sign()`; required by `encode()`.
    pub signature_value: Vec<u8>,
}

/// A rule for the contents of a CRL that [`C509CertificateList::validate`]
/// found violated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlError {
    /// `signatureAlgorithm` does not identify a signature algorithm.
    SignatureAlgorithm(i64),
    /// An extension appears more than once in one extensions field.
    DuplicateExtension(i64),
    /// `revokedCertsList` is an empty array, or says nothing: no entries, no
    /// per-issuer extensions and no issuer but `authoritySubject`. It MUST be
    /// `null`.
    RevokedCertsListNotNull,
    /// `issuer` repeats `authoritySubject`; it MUST be `null`.
    IssuerIsAuthoritySubject,
    /// An issuer appears in more than one `PerIssuerRevokedCerts`.
    DuplicateIssuer,
    /// `revokedCertsControl` is missing although there are entries, or present
    /// although there are none.
    ControlPresence,
    /// A reserved bit of `flags` is set.
    ReservedFlags,
    /// A revoked entry has a reason code but the reason flag is not set.
    ReasonWithoutFlag,
    /// `removeFromCRL` (8) is used as a reason code.
    RemoveFromCrlReason,
    /// `removedFromCRLCerts` has entries but the CRL is not a delta CRL.
    RemovedInFullCrl,
    /// A serial number is longer than 20 bytes.
    SerialNumberTooLong,
    /// `serialNumberLength` is not the smallest length that fits the largest
    /// serial number.
    SerialNumberLength,
    /// A serial number appears more than once in `revokedCerts` or
    /// `removedFromCRLCerts`, or in both.
    DuplicateSerialNumber,
    /// `dateLength` is more than 8, or not the smallest length that fits the
    /// largest offset from `baseDate`.
    DateLength,
    /// A revocation or removal date is earlier than `baseDate`.
    DateBeforeBaseDate,
    /// `baseDate` is not 0 although `dateLength` is 0.
    BaseDateWithoutDates,
}

impl std::fmt::Display for CrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CrlError::SignatureAlgorithm(id) =>
                write!(f, "{id} does not identify a signature algorithm"),
            CrlError::DuplicateExtension(id) =>
                write!(f, "extension {id} appears more than once in one extensions field"),
            CrlError::RevokedCertsListNotNull =>
                write!(f, "revokedCertsList has nothing to say and must be null"),
            CrlError::IssuerIsAuthoritySubject =>
                write!(f, "an issuer identical to authoritySubject must be null"),
            CrlError::DuplicateIssuer =>
                write!(f, "an issuer appears in more than one PerIssuerRevokedCerts"),
            CrlError::ControlPresence =>
                write!(f, "revokedCertsControl must be present exactly when there are entries"),
            CrlError::ReservedFlags => write!(f, "a reserved bit of flags is set"),
            CrlError::ReasonWithoutFlag =>
                write!(f, "a revoked entry has a reason code but the reason flag is not set"),
            CrlError::RemoveFromCrlReason =>
                write!(f, "removeFromCRL (8) is not a revocation reason"),
            CrlError::RemovedInFullCrl =>
                write!(f, "removedFromCRLCerts is only permitted in a delta CRL"),
            CrlError::SerialNumberTooLong => write!(f, "a serial number is longer than 20 bytes"),
            CrlError::SerialNumberLength =>
                write!(f, "serialNumberLength is not the smallest that fits the serial numbers"),
            CrlError::DuplicateSerialNumber =>
                write!(f, "a serial number appears more than once for one issuer"),
            CrlError::DateLength =>
                write!(f, "dateLength is not the smallest that fits the date offsets"),
            CrlError::DateBeforeBaseDate => write!(f, "a date is earlier than baseDate"),
            CrlError::BaseDateWithoutDates =>
                write!(f, "baseDate must be 0 when dateLength is 0"),
        }
    }
}

impl std::error::Error for CrlError {}

/// Big-endian fixed-width encoding of `value`, left-padded with zeros to `len`.
/// Panics if `value` does not fit in `len` bytes (a CA misconfiguration).
fn fixed_be(value: u64, len: usize) -> Vec<u8> {
    let be = value.to_be_bytes();
    let mut out = vec![0u8; len];
    let take = be.len().min(len);
    out[len - take..].copy_from_slice(&be[be.len() - take..]);
    // Guard against silent truncation of a value wider than `len`.
    assert!(be[..be.len() - take].iter().all(|&b| b == 0),
            "value {value} does not fit in {len} bytes");
    out
}

/// Left-pad a big-endian serial to `len` bytes (its value must fit in `len`).
fn pad_serial(serial: &[u8], len: usize) -> Vec<u8> {
    let serial = serial_value(serial);
    assert!(serial.len() <= len, "serial wider than serialNumberLength");
    let mut out = vec![0u8; len];
    out[len - serial.len()..].copy_from_slice(serial);
    out
}

impl PerIssuerRevokedCerts {
    /// Encode `revokedCerts` (or `removedFromCRLCerts`) as a CBOR byte string,
    /// or `null` when empty. `with_reason` includes the reason byte.
    fn encode_revoked(&self, c: &RevokedCertsControl) -> Vec<u8> {
        if self.revoked.is_empty() {
            return CBOR_NULL.to_vec();
        }
        let with_reason = c.flags & RevokedCertsControl::FLAG_REASON != 0;
        let mut entries: Vec<&RevokedCert> = self.revoked.iter().collect();
        if c.flags & RevokedCertsControl::FLAG_SORTED != 0 {
            // Equal-length big-endian values sort like the integers they encode.
            entries.sort_by_key(|e| pad_serial(&e.serial, c.serial_number_length));
        }
        let mut body = Vec::new();
        for e in entries {
            body.extend_from_slice(&pad_serial(&e.serial, c.serial_number_length));
            if c.date_length > 0 {
                let offset = e.revocation_date.checked_sub(c.base_date)
                    .expect("revocation date earlier than baseDate");
                body.extend_from_slice(&fixed_be(offset, c.date_length));
            }
            if with_reason {
                body.push(e.reason.unwrap_or(0));
            }
        }
        lcbor::lcbor_bytes(&body)
    }

    fn encode_removed(&self, c: &RevokedCertsControl) -> Vec<u8> {
        if self.removed.is_empty() {
            return CBOR_NULL.to_vec();
        }
        let mut entries: Vec<&RemovedCert> = self.removed.iter().collect();
        if c.flags & RevokedCertsControl::FLAG_SORTED != 0 {
            // Equal-length big-endian values sort like the integers they encode.
            entries.sort_by_key(|e| pad_serial(&e.serial, c.serial_number_length));
        }
        let mut body = Vec::new();
        for e in entries {
            body.extend_from_slice(&pad_serial(&e.serial, c.serial_number_length));
            if c.date_length > 0 {
                let offset = e.removal_date.checked_sub(c.base_date)
                    .expect("removal date earlier than baseDate");
                body.extend_from_slice(&fixed_be(offset, c.date_length));
            }
        }
        lcbor::lcbor_bytes(&body)
    }

    /// Check this entry against the rules for a sender; see
    /// [`C509CertificateList::validate`].
    fn validate(&self, delta: bool) -> Result<(), CrlError> {
        if let Some(id) = duplicate_extension(&self.extensions) {
            return Err(CrlError::DuplicateExtension(id));
        }
        if !self.removed.is_empty() && !delta {
            return Err(CrlError::RemovedInFullCrl);
        }
        let has_entries = !self.revoked.is_empty() || !self.removed.is_empty();
        let c = match &self.control {
            Some(c) if has_entries => c,
            None if !has_entries => return Ok(()),
            _ => return Err(CrlError::ControlPresence),
        };

        if c.flags & !(RevokedCertsControl::FLAG_SORTED | RevokedCertsControl::FLAG_REASON) != 0 {
            return Err(CrlError::ReservedFlags);
        }
        if self.revoked.iter().any(|e| e.reason == Some(REASON_REMOVE_FROM_CRL)) {
            return Err(CrlError::RemoveFromCrlReason);
        }
        if c.flags & RevokedCertsControl::FLAG_REASON == 0
            && self.revoked.iter().any(|e| e.reason.is_some())
        {
            return Err(CrlError::ReasonWithoutFlag);
        }

        let serials = || {
            self.revoked.iter().map(|e| serial_value(&e.serial))
                .chain(self.removed.iter().map(|e| serial_value(&e.serial)))
        };
        let longest = serials().map(<[u8]>::len).max().unwrap_or(0).max(1);
        if longest > SERIAL_NUMBER_MAX {
            return Err(CrlError::SerialNumberTooLong);
        }
        if c.serial_number_length != longest {
            return Err(CrlError::SerialNumberLength);
        }
        let mut seen = HashSet::new();
        if !serials().all(|s| seen.insert(s)) {
            return Err(CrlError::DuplicateSerialNumber);
        }

        if c.date_length == 0 {
            if c.base_date != 0 {
                return Err(CrlError::BaseDateWithoutDates);
            }
            return Ok(());
        }
        let mut largest_offset = 0;
        let dates = self.revoked.iter().map(|e| e.revocation_date)
            .chain(self.removed.iter().map(|e| e.removal_date));
        for date in dates {
            let offset = date.checked_sub(c.base_date).ok_or(CrlError::DateBeforeBaseDate)?;
            largest_offset = largest_offset.max(offset);
        }
        if c.date_length != min_len(largest_offset) {
            return Err(CrlError::DateLength);
        }
        Ok(())
    }

    /// The 5 flattened array elements for this issuer.
    fn encode_group(&self) -> Vec<Vec<u8>> {
        let issuer = match &self.issuer {
            Some(n) => n.encode(),
            None => CBOR_NULL.to_vec(),
        };
        let (control, revoked, removed) = match &self.control {
            Some(c) => (c.encode(), self.encode_revoked(c), self.encode_removed(c)),
            None => (CBOR_NULL.to_vec(), CBOR_NULL.to_vec(), CBOR_NULL.to_vec()),
        };
        vec![issuer, control, encode_extensions(&self.extensions), revoked, removed]
    }
}

impl C509CertificateList {
    /// The ten `TBSCertList` elements, each as a complete CBOR item.
    fn tbs_items(&self) -> Vec<Vec<u8>> {
        let i = &self.info;
        vec![
            lcbor::lcbor_uint(i.crl_type),
            lcbor::lcbor_int(i.signature_algorithm),
            i.authority_subject.encode(),
            lcbor::lcbor_bytes(&i.authority_key_identifier),
            lcbor::lcbor_uint(i.crl_number),
            time::encode_abs(i.this_update),
            match i.next_update {
                Some(nu) => time::crl_next_update(nu, i.this_update),
                None => CBOR_NULL.to_vec(),
            },
            match i.base_crl_number {
                Some(n) => lcbor::lcbor_uint(n),
                None => CBOR_NULL.to_vec(),
            },
            encode_extensions(&i.crl_extensions),
            match &self.revoked_certs_list {
                None => CBOR_NULL.to_vec(),
                Some(list) => {
                    let mut items = Vec::new();
                    for per in list {
                        items.extend(per.encode_group());
                    }
                    lcbor::lcbor_array(&items)
                }
            },
        ]
    }

    /// Encode the `TBSCertList` — the CBOR Sequence of the first ten elements
    /// (everything but `signatureValue`). This is exactly what is signed.
    pub fn encode_tbs(&self) -> Vec<u8> {
        self.tbs_items().concat()
    }

    /// Encode the full `C509CertificateList` array (requires `signature_value`).
    pub fn encode(&self) -> Vec<u8> {
        let mut items = self.tbs_items();
        items.push(lcbor::lcbor_bytes(&self.signature_value));
        lcbor::lcbor_array(&items)
    }

    /// Check the CRL against the rules the draft sets for a sender, beyond the
    /// structure itself: the signature algorithm produces a signature; an
    /// extension appears once per extensions field; `revokedCertsList` is
    /// `null` when it has nothing to say; an issuer appears once, and as `null`
    /// when it is `authoritySubject`; `revokedCertsControl` is present exactly
    /// when there are entries, with no reserved flag, the smallest
    /// `serialNumberLength` and `dateLength`, a `baseDate` no later than any
    /// date, and a `baseDate` of 0 when `dateLength` is 0; a serial number
    /// appears once per issuer; `removeFromCRL` is not a reason code; and
    /// `removedFromCRLCerts` is used only in a delta CRL.
    ///
    /// The value ranges of the integer fields and the contents of extensions
    /// are not checked. A CRL that passes can be encoded without a panic.
    /// `sign()` calls this; it can also be applied to a decoded CRL.
    pub fn validate(&self) -> Result<(), CrlError> {
        let i = &self.info;
        if !registry::is_signature_algorithm(i.signature_algorithm) {
            return Err(CrlError::SignatureAlgorithm(i.signature_algorithm));
        }
        if let Some(id) = duplicate_extension(&i.crl_extensions) {
            return Err(CrlError::DuplicateExtension(id));
        }
        let Some(list) = &self.revoked_certs_list else { return Ok(()) };
        let says_nothing = |per: &PerIssuerRevokedCerts| {
            per.issuer.is_none() && per.extensions.is_empty()
                && per.revoked.is_empty() && per.removed.is_empty()
        };
        if list.is_empty() || (list.len() == 1 && says_nothing(&list[0])) {
            return Err(CrlError::RevokedCertsListNotNull);
        }
        let mut issuers: Vec<&NameVariant> = Vec::with_capacity(list.len());
        for per in list {
            if per.issuer.as_ref() == Some(&i.authority_subject) {
                return Err(CrlError::IssuerIsAuthoritySubject);
            }
            let issuer = per.issuer.as_ref().unwrap_or(&i.authority_subject);
            if issuers.contains(&issuer) {
                return Err(CrlError::DuplicateIssuer);
            }
            issuers.push(issuer);
            per.validate(i.base_crl_number.is_some())?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::common::Name;

    /// The example serial numbers: a 2-byte pattern repeated to 16 bytes.
    fn serial16(pattern: u16) -> Vec<u8> {
        pattern.to_be_bytes().repeat(8)
    }

    fn c509_name(cn: &str) -> NameVariant {
        NameVariant::C509(Name::Text(cn.to_string()))
    }

    const AKI: [u8; 20] = [
        0x2f, 0x45, 0xe7, 0x8d, 0x2c, 0xae, 0xdf, 0x36, 0x8c, 0xdf,
        0x53, 0xc3, 0x90, 0x05, 0xd4, 0x92, 0x45, 0x0e, 0x10, 0x56,
    ];

    fn base_info(crl_number: u64, this_update: u64, next_update: u64) -> CrlInfo {
        CrlInfo {
            crl_type: 0,
            signature_algorithm: crate::registry::SIG_ED25519,
            authority_subject: c509_name("test crlocsp-ca"),
            authority_key_identifier: AKI.to_vec(),
            crl_number,
            this_update,
            next_update: Some(next_update),
            base_crl_number: None,
            crl_extensions: vec![],
        }
    }

    /// Strip the array header (1 byte) and the trailing Ed25519 signatureValue
    /// (`58 40` + 64 bytes = 66 bytes) to get the example's TBS bytes.
    fn example_tbs(full_hex: &str) -> Vec<u8> {
        let full = hex::decode(full_hex).unwrap();
        full[1..full.len() - 66].to_vec()
    }

    pub(crate) const CRL_NO_REVOKED: &str = "8b000c82046f746573742063726c6f6373702d6361542f45e78d2caedf368cdf53c39005d492450e1056011a\
6775d7001a00093a80f680f65840c0b34844655b30e03dfba07705452fd5f9394b083430acdb679fee32a450\
3f05719e546838897f9f5dc9a509c3cbdbcb32b4780ec76ddb5ef2aaad7a92a4f20e";

    pub(crate) const CRL_REVOKED: &str = "8b000c82046f746573742063726c6f6373702d6361542f45e78d2caedf368cdf53c39005d492450e1056021a\
677c71721a00093a80f68085f6840310031a677488728218801a677485805878112211221122112211221122\
1122112206978006123412341234123412341234123412340000000133443344334433443344334433443344\
03f4800655665566556655665566556655665566015180065678567856785678567856785678567805460000\
9abc9abc9abc9abc9abc9abc9abc9abc02a30000f65840e4bcf220cecfb32410fb6ad0b90993f87cb3630f39\
6cff0016cbe45a86315edc53f3c5275188a53da4912ca2e37c4c5154349cb1e3ac3f4414579c7e1ce65c0d";

    #[test]
    fn tbs_matches_no_revoked_example() {
        let crl = C509CertificateList {
            info: base_info(1, 1735776000, 1736380800),
            revoked_certs_list: None,
            signature_value: vec![],
        };
        assert_eq!(hex::encode(crl.encode_tbs()),
                   hex::encode(example_tbs(CRL_NO_REVOKED)));
    }

    // The draft now publishes the example signing keys (idc509rev issue #4), so
    // the examples double as cross-implementation KATs. The "no revoked" CRL is
    // signed by the crlocsp-ca Ed25519 key; Ed25519 is deterministic (RFC 8032),
    // so signing our TBS must reproduce the example's signatureValue byte-for-byte.
    const CA_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MC4CAQAwBQYDK2VwBCIEIDP+AdMbqXudBAN3YNAwoR0i3nl4IuoSSA6Hazy2oAKc\n\
-----END PRIVATE KEY-----\n";
    // crlocsp-ca raw Ed25519 public key (from the CA certificate, draft §ca-cert).
    const CA_PUB_HEX: &str =
        "5ef8a355a001a7c50d23494701208131a4bb2ab920d40bfb0ee1f6ab28ff7400";

    #[test]
    fn signs_no_revoked_example_with_published_ca_key() {
        let mut crl = C509CertificateList {
            info: base_info(1, 1735776000, 1736380800),
            revoked_certs_list: None,
            signature_value: vec![],
        };
        crl.sign(CA_PRIV_PEM).unwrap();

        // The example's signatureValue = the trailing 64 bytes (after `58 40`).
        let full = hex::decode(CRL_NO_REVOKED).unwrap();
        let want = &full[full.len() - 64..];
        assert_eq!(crl.signature_value, want,
                   "signature must match the published example byte-for-byte");

        let pk = hex::decode(CA_PUB_HEX).unwrap();
        assert!(crl.verify(&pk).is_ok());
    }

    // crl-signer AKI used by the indirect CRL example.
    const AKI_SIGNER: [u8; 20] = [
        0x09, 0xe4, 0x33, 0x58, 0x25, 0x56, 0x55, 0x0a, 0x27, 0xdb,
        0x4a, 0x19, 0xbc, 0xe2, 0xd6, 0x60, 0x88, 0x47, 0x22, 0xb6,
    ];

    pub(crate) const CRL_DELTA: &str = "8b000c82046f746573742063726c6f6373702d6361542f45e78d2caedf368cdf53c39005d492450e1056031a\
677dc2f21a0002a300028085f6840310021a677d1a3280583934123412341234123412341234123412000001\
78567856785678567856785678567856a84800bc9abc9abc9abc9abc9abc9abc9abc9aa7d000583611221122\
1122112211221122112211220e10334433443344334433443344334433441c20556655665566556655665566\
556655662a305840070cc4db7217d0a23ac5b6808602290e7d58e3d8ac2bec32936f27c7271b26b4bc646dc8\
cdcbcf3f513cbc734df36b2dbd8a1b237e1fb26342928497985ae706";

    pub(crate) const CRL_INDIRECT: &str = "8b000c82046a63726c2d7369676e65725409e433582556550a27db4a19bce2d660884722b6041a677c71721a\
00093a80f6808a82046f746573742063726c6f6373702d6361840310031a6774887280583c12341234123412\
3412341234123412340000000156785678567856785678567856785678054600009abc9abc9abc9abc9abc9a\
bc9abc9abc02a30000f682046a6578616d706c65204341840310031a6775d9f280583c112211221122112211\
22112211221122054600063344334433443344334433443344334402a3000655665566556655665566556655\
66556600000006f65840514a1e910a7cbb56e652b18779a8dc6427dd55b5313dd1f20dde47777a6f6b3d8398\
8991828092278e7088e7fdbd40d107b9f30b6ac0e4219ce495cf0caec70a";

    #[test]
    fn tbs_matches_delta_example() {
        let base_date = 1736251954;
        let rc = |csn: u16, off: u16, reason: u8| RevokedCert {
            serial: serial16(csn),
            revocation_date: base_date + off as u64,
            reason: Some(reason),
        };
        let rm = |csn: u16, off: u16| RemovedCert {
            serial: serial16(csn),
            removal_date: base_date + off as u64,
        };
        let per = PerIssuerRevokedCerts {
            issuer: None,
            control: Some(RevokedCertsControl {
                flags: 0x03, serial_number_length: 16, date_length: 2, base_date,
            }),
            extensions: vec![],
            revoked: vec![rc(0x3412, 0x0000, 1), rc(0x7856, 0xa848, 0), rc(0xbc9a, 0xa7d0, 0)],
            removed: vec![rm(0x1122, 0x0e10), rm(0x3344, 0x1c20), rm(0x5566, 0x2a30)],
        };
        let mut info = base_info(3, 1736295154, 1736467954);
        info.base_crl_number = Some(2);
        let crl = C509CertificateList { info, revoked_certs_list: Some(vec![per]), signature_value: vec![] };
        assert_eq!(hex::encode(crl.encode_tbs()),
                   hex::encode(example_tbs(CRL_DELTA)));
    }

    #[test]
    fn tbs_matches_indirect_example() {
        let mk = |base_date: u64, entries: &[(u16, u32, u8)]| PerIssuerRevokedCerts {
            issuer: None, // set by caller
            control: Some(RevokedCertsControl {
                flags: 0x03, serial_number_length: 16, date_length: 3, base_date,
            }),
            extensions: vec![],
            revoked: entries.iter().map(|&(csn, off, r)| RevokedCert {
                serial: serial16(csn),
                revocation_date: base_date + off as u64,
                reason: Some(r),
            }).collect(),
            removed: vec![],
        };
        let mut g0 = mk(1735690354, &[(0x1234, 0x000000, 1), (0x5678, 0x054600, 0), (0x9abc, 0x02a300, 0)]);
        g0.issuer = Some(c509_name("test crlocsp-ca"));
        let mut g1 = mk(1735776754, &[(0x1122, 0x054600, 6), (0x3344, 0x02a300, 6), (0x5566, 0x000000, 6)]);
        g1.issuer = Some(c509_name("example CA"));

        let info = CrlInfo {
            crl_type: 0,
            signature_algorithm: crate::registry::SIG_ED25519,
            authority_subject: c509_name("crl-signer"),
            authority_key_identifier: AKI_SIGNER.to_vec(),
            crl_number: 4,
            this_update: 1736208754,
            next_update: Some(1736813554),
            base_crl_number: None,
            crl_extensions: vec![],
        };
        let crl = C509CertificateList { info, revoked_certs_list: Some(vec![g0, g1]), signature_value: vec![] };
        assert_eq!(hex::encode(crl.encode_tbs()),
                   hex::encode(example_tbs(CRL_INDIRECT)));
    }

    #[test]
    fn tbs_matches_revoked_example() {
        let control = RevokedCertsControl {
            flags: 0x03,                 // sorted + with reason
            serial_number_length: 16,
            date_length: 3,
            base_date: 1735690354,
        };
        // Entries listed out of order to exercise the sort.
        let rc = |csn: u16, off: u32, reason: u8| RevokedCert {
            serial: serial16(csn),
            revocation_date: 1735690354 + off as u64,
            reason: Some(reason),
        };
        let per = PerIssuerRevokedCerts {
            issuer: None,
            control: Some(control),
            extensions: vec![Extension {
                id: 128,                 // ExpiredCertsOnCRL (suggested value)
                value: time::encode_abs(1735689600),
            }],
            revoked: vec![
                rc(0x9abc, 0x02a300, 0),
                rc(0x1122, 0x069780, 6),
                rc(0x5678, 0x054600, 0),
                rc(0x1234, 0x000000, 1),
                rc(0x5566, 0x015180, 6),
                rc(0x3344, 0x03f480, 6),
            ],
            removed: vec![],
        };
        let crl = C509CertificateList {
            info: base_info(2, 1736208754, 1736813554),
            revoked_certs_list: Some(vec![per]),
            signature_value: vec![],
        };
        assert_eq!(hex::encode(crl.encode_tbs()),
                   hex::encode(example_tbs(CRL_REVOKED)));
    }

    // ---- Rules for a sender ----

    fn decode(example: &str) -> C509CertificateList {
        C509CertificateList::decode(&hex::decode(example).unwrap()).unwrap()
    }

    /// The first `PerIssuerRevokedCerts` of a CRL.
    fn first(crl: &mut C509CertificateList) -> &mut PerIssuerRevokedCerts {
        &mut crl.revoked_certs_list.as_mut().unwrap()[0]
    }

    fn control(crl: &mut C509CertificateList) -> &mut RevokedCertsControl {
        first(crl).control.as_mut().unwrap()
    }

    /// What `validate()` says about an example after `change`.
    fn changed(example: &str, change: impl FnOnce(&mut C509CertificateList)) -> Result<(), CrlError> {
        let mut crl = decode(example);
        change(&mut crl);
        crl.validate()
    }

    fn ctrl(flags: u64, serial_number_length: usize, date_length: usize, base_date: u64)
        -> Option<RevokedCertsControl>
    {
        Some(RevokedCertsControl { flags, serial_number_length, date_length, base_date })
    }

    #[test]
    fn control_for_entries_reproduces_the_examples() {
        for example in [CRL_REVOKED, CRL_DELTA, CRL_INDIRECT] {
            for per in decode(example).revoked_certs_list.unwrap() {
                assert_eq!(RevokedCertsControl::for_entries(&per.revoked, &per.removed, true),
                           per.control);
            }
        }
        assert_eq!(first(&mut decode(CRL_REVOKED)).control, ctrl(3, 16, 3, 1735690354));
        assert_eq!(first(&mut decode(CRL_DELTA)).control, ctrl(3, 16, 2, 1736251954));
    }

    #[test]
    fn control_for_entries_is_the_smallest_that_fits() {
        let for_entries = RevokedCertsControl::for_entries;
        let mut revoked = vec![
            RevokedCert { serial: vec![0x01, 0x00], revocation_date: 1300, reason: None },
            // Leading zero bytes are not part of the value.
            RevokedCert { serial: vec![0x00, 0x00, 0x05], revocation_date: 1000, reason: None },
        ];
        let removed = vec![RemovedCert { serial: vec![0x00], removal_date: 900 }];

        assert_eq!(for_entries(&[], &[], true), None);
        assert_eq!(for_entries(&[], &[], false), None);
        // The earliest date is the base; the largest offset, 400, takes 2 bytes.
        assert_eq!(for_entries(&revoked, &removed, true), ctrl(1, 2, 2, 900));
        assert_eq!(for_entries(&revoked, &removed, false), ctrl(1, 2, 0, 0));
        // Offsets that are all zero take one byte, and so does serial number 0.
        assert_eq!(for_entries(&revoked[1..], &[], true), ctrl(1, 1, 1, 1000));
        assert_eq!(for_entries(&[], &removed, true), ctrl(1, 1, 1, 900));
        // 255 and 256 seconds apart.
        revoked[0].revocation_date = 1255;
        assert_eq!(for_entries(&revoked, &[], true), ctrl(1, 2, 1, 1000));
        revoked[0].revocation_date = 1256;
        assert_eq!(for_entries(&revoked, &[], true), ctrl(1, 2, 2, 1000));
        // One reason code is enough for the reason flag.
        revoked[1].reason = Some(1);
        assert_eq!(for_entries(&revoked, &removed, true), ctrl(3, 2, 2, 900));

        // The entries are encoded with those lengths, in ascending order.
        let per = PerIssuerRevokedCerts {
            issuer: None,
            control: for_entries(&revoked, &removed, true),
            extensions: vec![],
            revoked,
            removed,
        };
        let c = per.control.as_ref().unwrap();
        assert_eq!(hex::encode(per.encode_revoked(c)), "4a00050064010100016400");
        assert_eq!(hex::encode(per.encode_removed(c)), "4400000000");
        let mut info = base_info(3, 1300, 2000);
        info.base_crl_number = Some(2);
        let crl = C509CertificateList { info, revoked_certs_list: Some(vec![per]), signature_value: vec![] };
        assert_eq!(crl.validate(), Ok(()));
    }

    #[test]
    fn validate_checks_signature_algorithm_and_extensions() {
        for alg in [5, 14, 15, 16] {
            assert_eq!(changed(CRL_NO_REVOKED, |c| c.info.signature_algorithm = alg),
                       Err(CrlError::SignatureAlgorithm(alg)));
        }
        assert_eq!(changed(CRL_NO_REVOKED, |c| c.info.signature_algorithm = 0), Ok(()));

        // An extension and its critical form are the same extension.
        let ext = |id| Extension { id, value: CBOR_NULL.to_vec() };
        assert_eq!(changed(CRL_NO_REVOKED, |c| c.info.crl_extensions = vec![ext(1), ext(2), ext(-1)]),
                   Err(CrlError::DuplicateExtension(-1)));
        assert_eq!(changed(CRL_REVOKED, |c| first(c).extensions.push(ext(128))),
                   Err(CrlError::DuplicateExtension(128)));
        assert_eq!(changed(CRL_REVOKED, |c| first(c).extensions.push(ext(129))), Ok(()));
    }

    #[test]
    fn validate_checks_the_list_of_issuers() {
        let nothing = || PerIssuerRevokedCerts {
            issuer: None, control: None, extensions: vec![], revoked: vec![], removed: vec![],
        };
        let other = || Some(c509_name("example CA"));

        assert_eq!(changed(CRL_NO_REVOKED, |c| c.revoked_certs_list = Some(vec![])),
                   Err(CrlError::RevokedCertsListNotNull));
        assert_eq!(changed(CRL_NO_REVOKED, |c| c.revoked_certs_list = Some(vec![nothing()])),
                   Err(CrlError::RevokedCertsListNotNull));
        // Another issuer, or an extension, is something to say.
        assert_eq!(changed(CRL_NO_REVOKED, |c| {
            c.revoked_certs_list = Some(vec![PerIssuerRevokedCerts { issuer: other(), ..nothing() }])
        }), Ok(()));
        assert_eq!(changed(CRL_NO_REVOKED, |c| {
            let extensions = vec![Extension { id: 128, value: time::encode_abs(0) }];
            c.revoked_certs_list = Some(vec![PerIssuerRevokedCerts { extensions, ..nothing() }])
        }), Ok(()));

        assert_eq!(changed(CRL_REVOKED, |c| first(c).issuer = Some(c509_name("test crlocsp-ca"))),
                   Err(CrlError::IssuerIsAuthoritySubject));
        assert_eq!(changed(CRL_REVOKED, |c| first(c).issuer = other()), Ok(()));

        // The same name twice, and authoritySubject (null) twice.
        assert_eq!(changed(CRL_INDIRECT, |c| first(c).issuer = other()),
                   Err(CrlError::DuplicateIssuer));
        assert_eq!(changed(CRL_INDIRECT, |c| {
            for per in c.revoked_certs_list.as_mut().unwrap() {
                per.issuer = None;
            }
        }), Err(CrlError::DuplicateIssuer));
        assert_eq!(changed(CRL_INDIRECT, |c| first(c).issuer = None), Ok(()));
    }

    #[test]
    fn validate_checks_the_control() {
        assert_eq!(changed(CRL_REVOKED, |c| first(c).control = None),
                   Err(CrlError::ControlPresence));
        assert_eq!(changed(CRL_REVOKED, |c| first(c).revoked.clear()),
                   Err(CrlError::ControlPresence));

        assert_eq!(changed(CRL_REVOKED, |c| control(c).flags |= 0x04),
                   Err(CrlError::ReservedFlags));
        assert_eq!(changed(CRL_REVOKED, |c| control(c).flags = RevokedCertsControl::FLAG_SORTED),
                   Err(CrlError::ReasonWithoutFlag));
        assert_eq!(changed(CRL_REVOKED, |c| first(c).revoked[2].reason = Some(REASON_REMOVE_FROM_CRL)),
                   Err(CrlError::RemoveFromCrlReason));
        // Any other reason code may be used.
        assert_eq!(changed(CRL_REVOKED, |c| first(c).revoked[2].reason = Some(10)), Ok(()));

        assert_eq!(changed(CRL_DELTA, |c| c.info.base_crl_number = None),
                   Err(CrlError::RemovedInFullCrl));
    }

    #[test]
    fn validate_checks_serial_numbers() {
        assert_eq!(changed(CRL_REVOKED, |c| first(c).revoked[0].serial = vec![0x01; 21]),
                   Err(CrlError::SerialNumberTooLong));
        // 21 bytes that encode a 20-byte value are not too long, but then
        // serialNumberLength is 20.
        let padded: Vec<u8> = [vec![0x00], vec![0x01; 20]].concat();
        assert_eq!(changed(CRL_REVOKED, |c| first(c).revoked[0].serial = padded.clone()),
                   Err(CrlError::SerialNumberLength));
        assert_eq!(changed(CRL_REVOKED, |c| {
            first(c).revoked[0].serial = padded.clone();
            control(c).serial_number_length = 20;
        }), Ok(()));

        assert_eq!(changed(CRL_REVOKED, |c| control(c).serial_number_length = 17),
                   Err(CrlError::SerialNumberLength));
        assert_eq!(changed(CRL_REVOKED, |c| control(c).serial_number_length = 15),
                   Err(CrlError::SerialNumberLength));

        // Twice in revokedCerts, also when written with a leading zero byte,
        // and once in each list.
        assert_eq!(changed(CRL_REVOKED, |c| first(c).revoked[1].serial = serial16(0x1122)),
                   Err(CrlError::DuplicateSerialNumber));
        assert_eq!(changed(CRL_REVOKED, |c| {
            first(c).revoked[1].serial = [vec![0x00], serial16(0x1122)].concat()
        }), Err(CrlError::DuplicateSerialNumber));
        assert_eq!(changed(CRL_DELTA, |c| first(c).removed[0].serial = serial16(0x3412)),
                   Err(CrlError::DuplicateSerialNumber));
    }

    #[test]
    fn validate_checks_dates() {
        assert_eq!(changed(CRL_REVOKED, |c| control(c).date_length = 4), Err(CrlError::DateLength));
        assert_eq!(changed(CRL_REVOKED, |c| control(c).date_length = 2), Err(CrlError::DateLength));
        assert_eq!(changed(CRL_REVOKED, |c| control(c).date_length = 9), Err(CrlError::DateLength));
        // An earlier baseDate is permitted while dateLength still is the smallest.
        assert_eq!(changed(CRL_REVOKED, |c| control(c).base_date -= 1), Ok(()));
        assert_eq!(changed(CRL_REVOKED, |c| control(c).base_date += 1),
                   Err(CrlError::DateBeforeBaseDate));
        assert_eq!(changed(CRL_DELTA, |c| first(c).removed[0].removal_date = 0),
                   Err(CrlError::DateBeforeBaseDate));

        assert_eq!(changed(CRL_REVOKED, |c| control(c).date_length = 0),
                   Err(CrlError::BaseDateWithoutDates));
        assert_eq!(changed(CRL_REVOKED, |c| {
            control(c).date_length = 0;
            control(c).base_date = 0;
        }), Ok(()));
    }

    #[test]
    fn invalid_crl_is_not_signed() {
        let mut crl = decode(CRL_REVOKED);
        crl.signature_value.clear();
        control(&mut crl).serial_number_length = 20;
        assert!(matches!(crl.sign(CA_PRIV_PEM),
                         Err(crate::sign::SignError::Invalid(CrlError::SerialNumberLength))));
        assert!(crl.signature_value.is_empty());

        // With the right length it signs, and gives the example's signature.
        control(&mut crl).serial_number_length = 16;
        crl.sign(CA_PRIV_PEM).unwrap();
        assert_eq!(hex::encode(crl.encode()), CRL_REVOKED);
    }
}
